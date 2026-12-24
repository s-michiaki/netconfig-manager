"""
WebSocket SSHターミナル
- フロントエンドのxterm.jsと双方向通信
- Paramikoでインタラクティブシェルを確立

プロトコル:
  クライアント -> サーバー : すべてJSON
    {"type": "auth", "token": "<JWT>", "cols": 120, "rows": 40}   … 接続直後に1回（10秒以内）
    {"type": "input", "data": "show version\r"}
    {"type": "resize", "cols": 120, "rows": 40}
  サーバー -> クライアント : 端末に表示するテキスト（そのまま xterm に write する）

監査: 接続・切断を操作履歴に残し、画面出力を asciicast v2 形式で記録する（app/services/audit.py）

認証の照合は接続の最初（と SSH の接続後にもう一度）だけ行う。接続中に管理者が強制ログアウト・無効化・
パスワードのリセット・削除をしたときは、close_user_sessions でそのユーザーのターミナルを切る（API が 1 プロセスのとき）。
無操作の時間（IDLE_TIMEOUT_MIN。services/idle.py）は、接続中も idle.watch_ws が定期的に確かめ、過ぎたら切る
（close の reason は "idle_timeout"。記録の終了理由は「無操作による切断」）

終了の理由: 終わった・始まらなかった理由を種類（services/terminal_end.py）で 1 つ記録する
（terminal.close / terminal.open（失敗）の detail の reason、ターミナルの記録の end_kind）。
機器側・接続の失敗で切るときは、WebSocket の close の reason にも種類を入れる（画面の表示に使う）
"""
import asyncio
import codecs
import contextlib
import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import paramiko
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.api.deps import authenticate_ws
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.permissions import Perm, has_permission
from app.core.ssh_hostkeys import describe_ssh_error, load_known_hosts
from app.core.ssh_hostkeys import take_events as take_hostkey_events
from app.core.ssh_jump import JumpHostError, connect_jump, open_tunnel
from app.core.ssh_keys import PrivateKeyError, load_private_key
from app.core.timeutil import utcnow
from app.models.audit import TerminalSession
from app.models.user import User
from app.services import idle, sessions, terminal_end
from app.services.audit import TerminalRecorder, make_log
from app.services.config_service import DeviceConnectionInfo
from app.services.connection import load_connection_info
from app.services.hostkeys import record_events as record_hostkey_events

logger = logging.getLogger(__name__)
router = APIRouter()

AUTH_TIMEOUT_SEC = 10
WS_CLOSE_UNAUTHORIZED = 4401
WS_CLOSE_FORBIDDEN = 4403
WS_CLOSE_NOT_FOUND = 4404
# 本人の操作（パスワード変更・2 段階認証の設定と解除）で、その操作に使ったトークンで開いた接続を切るときのコード。
# 画面には新しいトークンを返しているので、画面側はログイン画面へ移らずに（トークンを消さずに）つなぎ直せる
WS_CLOSE_TOKEN_REFRESHED = 4409
MIN_SIZE, MAX_SIZE = 1, 1000
# 機器への入力の送信（長い貼り付けで、機器の SSH の受信ウィンドウが空くのを待つことがある）
SEND_CHUNK = 65536  # 1 回に渡すバイト数（実際に送れる量は paramiko がウィンドウに合わせて決める）
SEND_STALL_SEC = 60  # 1 バイトも送れない時間がこれを超えたら、接続が切れたものとして終える
# 送信中のもの（1 回の貼り付け）の後ろにためておける入力の文字数。超えたら理由を出して切る（受信を待たせると、その間
# ブラウザの切断・Ctrl-C に気づけないため。1 回の貼り付けの大きさは制限しない。直前の打鍵の送信中に届いたものも、
# ほかに待っているものが無ければ同じ）
MAX_WAITING_INPUT = 1024 * 1024
CTRL_C = "\x03"
# Ctrl-C を押したときに、まだ送っていない入力がこの文字数以下なら、捨てずに順に送る（ほぼ同時に打った y・Enter などを
# 落とさないため）。前の Ctrl-C をまだ送れていないうちに、もう一度押したときは、文字数によらず捨てる（機器が詰まっていて、
# 待っている短いコマンドを取り消したいとき）
CTRL_C_KEEP_CHARS = 256
PASTE_START, PASTE_END = b"\x1b[200~", b"\x1b[201~"  # 括弧つき貼り付け（bracketed paste）の始まり・終わり
INPUT_FLUSH_SEC = 1  # ブラウザが切れたとき、受け取り済みの入力を送り終えるのを待つ時間
CLOSE_WAIT_SEC = 2  # SSH をふつうの手順で閉じるのを待つ時間。過ぎたら（送信が詰まっている）通信ごと閉じる

# 切断後の後片付けタスク（途中で破棄されないよう参照を保持する）
_cleanup_tasks: set[asyncio.Task] = set()


async def wait_cleanup(timeout: float) -> None:
    """API の停止時（lifespan の後片付け）に、このループの切断後の後片付け（SSH の切断・記録の終了時刻・監査ログの
    terminal.close の保存）が終わるのを、timeout 秒まで待つ"""
    loop = asyncio.get_running_loop()
    tasks = {t for t in _cleanup_tasks if not t.done() and t.get_loop() is loop}
    if tasks:
        await asyncio.wait(tasks, timeout=timeout)


@dataclass(eq=False)
class _LiveTerminal:
    websocket: WebSocket
    revoked: str | None = None  # 管理者の操作・パスワードの変更などで切ったときの理由（記録の終了理由に使う）
    kind: str = "terminal"  # terminal / ping（Ping 監視の WebSocket も同じ表で切る。api/ping.py）
    token_key: str | None = None  # 接続に使ったログインのトークン（sessions.token_key）。本人のログアウトでその接続だけ切る


# 接続中のターミナル・Ping 監視（ユーザー ID ごと）。管理者が強制ログアウト・無効化・パスワードのリセット・削除・
# ターミナルの権限が無いロールへの変更をしたとき、本人がパスワードの変更・2 段階認証の設定と解除・ログアウトをしたときに切るため。
# プロセス内の記録なので、API を 1 プロセスで動かしている場合（既定の構成）だけ有効。
# 複数のプロセス（uvicorn --workers など）にすると、ほかのプロセスが受け持つ接続は切れない
_live: dict[str, set[_LiveTerminal]] = {}
ALL_KINDS = ("terminal", "ping")
# 本人の操作で切ったときの理由（記録の終了理由は「本人の○○で切断」。ほかは「管理者が切断（○○）」。
# 理由の文の定数は services/terminal_end.py の REVOKE_*）
SELF_REASONS = terminal_end.SELF_REASONS
# 無操作の時間を過ぎたので切ったときの理由（services/idle.py。記録の終了理由は IDLE_END_REASON）
IDLE_END_REASON = terminal_end.LABELS[terminal_end.IDLE_TIMEOUT]


async def close_user_sessions(user_id: str, reason: str, kinds: tuple[str, ...] = ALL_KINDS,
                              token_key: str | None = None, refreshed_key: str | None = None,
                              exclude_key: str | None = None) -> int:
    """そのユーザーの接続中のターミナル（と Ping 監視）を切る。切ったターミナルの数を返す

    SSH の切断と記録は各接続の後片付けで行う。

    kinds: 切る種類（ロールの変更でターミナルの権限が無くなったときは terminal だけ）
    token_key: 指定すると、そのトークンで開いた接続だけ（本人のログアウト）
    refreshed_key: このトークンで開いた接続は WS_CLOSE_TOKEN_REFRESHED で切る（本人の操作で新しいトークンを返したとき。
                   ほかのトークンで開いたもの＝ほかの端末は今までどおり 4401）
    exclude_key: このトークンで開いた接続は切らない（本人の操作で、ほかの端末の分だけを応答の前に切るとき）
    """
    targets = [t for t in _live.get(user_id, ()) if t.kind in kinds and (token_key is None or t.token_key == token_key)
               and (exclude_key is None or t.token_key != exclude_key)]
    is_idle = reason == idle.CLOSE_REASON
    for t in targets:
        if is_idle and t.revoked is not None:
            continue  # 切断済み（無操作の確認が重なったときなど）
        t.revoked = reason
        try:
            if t.kind == "terminal":
                msg = "操作が無い時間が続いたため" if is_idle else f"{reason}のため"
                await t.websocket.send_text(f"\r\n[{msg}、ターミナルを切断しました]\r\n")
            refreshed = refreshed_key is not None and t.token_key == refreshed_key
            await t.websocket.close(code=WS_CLOSE_TOKEN_REFRESHED if refreshed else WS_CLOSE_UNAUTHORIZED,
                                    reason="refreshed" if refreshed else idle.REASON_CODE if is_idle else "revoked")
        except Exception:  # noqa: BLE001 - すでに切れている
            pass
    return sum(1 for t in targets if t.kind == "terminal")


def _register(user_id: str, websocket: WebSocket, kind: str = "terminal", token: str | None = None) -> _LiveTerminal:
    live = _LiveTerminal(websocket, kind=kind, token_key=sessions.token_key(token) if token else None)
    _live.setdefault(user_id, set()).add(live)
    return live


def _unregister(user_id: str, live: _LiveTerminal) -> None:
    group = _live.get(user_id)
    if group is not None:
        group.discard(live)
        if not group:
            del _live[user_id]


def _clamp_size(value, default: int) -> int:
    try:
        return max(MIN_SIZE, min(MAX_SIZE, int(value)))
    except (TypeError, ValueError):
        return default


class SSHTerminal:
    """SSHターミナルセッション（ブロッキング処理はすべてスレッド側で呼ぶ）"""

    def __init__(self, device: DeviceConnectionInfo):
        self.device = device
        self.jump_client: paramiko.SSHClient | None = None
        self.ssh: paramiko.SSHClient | None = None
        self.channel: paramiko.Channel | None = None
        # いま送っている入力の進み（送り終えたバイト数・最後に送れた時刻）。送信のスレッドが書き、受け付け側が読む
        self.sent_bytes = 0
        self.moved_at = 0.0

    def connect(self, cols: int, rows: int) -> None:
        # 秘密鍵は接続前に読み込み、形式・パスフレーズの誤りを分かりやすいエラーにする
        pkey = load_private_key(self.device.private_key, self.device.key_passphrase) if self.device.private_key else None
        sock = None
        if self.device.jump:
            # 踏み台へ接続し、機器宛ての direct-tcpip チャネルをソケットとして使う
            self.jump_client = connect_jump(self.device.jump)
            sock = open_tunnel(self.jump_client, self.device.jump.name, self.device.hostname, self.device.port)
        self.ssh = paramiko.SSHClient()
        jump = self.device.jump
        policy = load_known_hosts(
            self.ssh, jump_id=jump.scope if jump else None, host=self.device.hostname, port=self.device.port,
            context={"target": "device", "device_id": self.device.id, "device_name": self.device.name,
                     "via": jump.name if jump else None},
        )
        self.ssh.connect(
            hostname=self.device.hostname,
            port=self.device.port,
            username=self.device.username,
            password=self.device.password or None,
            pkey=pkey,  # 鍵とパスワードの両方がある場合は鍵 → パスワードの順に試す
            timeout=settings.SSH_TIMEOUT,
            auth_timeout=settings.SSH_AUTH_TIMEOUT,
            banner_timeout=settings.SSH_TIMEOUT,
            look_for_keys=False,
            allow_agent=False,
            sock=sock,
        )
        policy.after_connect(self.ssh)
        self.channel = self.ssh.get_transport().open_session()
        self.channel.get_pty(term="xterm-256color", width=cols, height=rows)
        self.channel.invoke_shell()
        # recv() を一定時間で戻し、停止フラグを確認できるようにする（ビジーループ防止）
        self.channel.settimeout(0.5)

    def resize(self, cols: int, rows: int) -> None:
        if self.channel and not self.channel.closed:
            self.channel.resize_pty(width=cols, height=rows)

    def send(self, data: str | bytes, cancelled: Callable[[], bool] = lambda: False) -> bool:
        """入力を機器へ送る（ブロッキング）。SEND_STALL_SEC の間まったく進まなければ False

        channel の時間切れ（settimeout）は recv のためのものだが、送信にも効く。機器の処理が遅くて受信ウィンドウが
        空かないだけなら、残りを持ったまま続ける（channel.send は何も送っていないときだけ時間切れになるので、
        二重に送ることはない）。止める合図（cancelled）・チャンネルの終了では、残りを捨てて戻る（終了の理由は
        読み取り側が決める）。どこまで送れたかは sent_bytes に残る
        """
        self.sent_bytes, self.moved_at = 0, time.monotonic()
        payload = data if isinstance(data, bytes) else data.encode("utf-8")
        while self.sent_bytes < len(payload):
            ch = self.channel
            if cancelled() or ch is None or ch.closed:
                return True
            try:
                sent = ch.send(payload[self.sent_bytes:self.sent_bytes + SEND_CHUNK])
            except TimeoutError:
                if time.monotonic() - self.moved_at >= SEND_STALL_SEC:
                    return False
                continue
            except OSError:
                if ch.closed:  # 確かめた直後に閉じた
                    return True
                raise
            if sent == 0:  # チャンネルが閉じた
                return True
            self.sent_bytes += sent
            self.moved_at = time.monotonic()
        return True

    def close(self) -> None:
        """SSH を閉じる（例外は出さず、ログに残す）

        TCP の送信まで詰まっていると、チャンネルを閉じる合図も送れずに止まる（送信中のスレッドも戻らない）。ふつうの手順は
        別のスレッドで行い、CLOSE_WAIT_SEC で終わらなければ、踏み台・機器の順に通信ごと閉じて、止まっている送信を解く
        （機器との通信は踏み台のチャンネルの中を通るので、踏み台が先）
        """
        transport = self.ssh.get_transport() if self.ssh else None

        def quietly(target) -> None:
            if target is not None:
                try:
                    target.close()
                except Exception as e:  # noqa: BLE001 - 閉じる途中の失敗で、残りの後片付けを止めない
                    logger.warning("SSH の切断の途中でエラーが起きました device=%s: %r", self.device.name, e)

        def polite() -> None:
            quietly(self.channel)
            quietly(self.ssh)

        t = threading.Thread(target=polite, daemon=True, name="terminal-close")
        t.start()
        t.join(CLOSE_WAIT_SEC)
        quietly(self.jump_client)
        if t.is_alive():
            logger.warning("送信が詰まっているため、SSH の通信ごと閉じます device=%s", self.device.name)
            quietly(transport)


class _Input:
    """機器へ送る入力 1 つ（discards: 前の入力を捨てる Ctrl-C か。dropped: 捨てた、送信待ちの文字数）"""

    def __init__(self, data: str, waiting: bool, discards: bool = False, dropped: int = 0):
        self.data = data
        self.waiting = waiting  # 送信待ちの量に数えたか（すぐ送り始めるもの・1 回の大きな貼り付けは数えない）
        self.discards = discards
        self.dropped = dropped
        self.lead = b""  # この入力の前に送るもの（途中で切った貼り付けの後始末。_SentTail）
        self.abort = threading.Event()  # 残りを送らずに捨てる合図（Ctrl-C）

    def unsent_chars(self, sent_bytes: int) -> int:
        """送れなかった文字数（lead は利用者の入力ではないので数えない）"""
        return _unsent_chars(self.data, max(0, sent_bytes - len(self.lead)))


class _SentTail:
    """機器へ送った入力の終わりの様子（途中でやめたあと、Ctrl-C の前に送る後始末を決める）

    どこで切れるかは機器の受信ウィンドウで決まり、こちらでは選べない。文字や制御シーケンスの途中で切れていたら残りを送って
    完結させ、括弧つき貼り付けの中なら終わりの印を足す（足さないと、機器が Ctrl-C まで貼り付けの文字として扱う）
    """

    def __init__(self) -> None:
        self.last = b""  # 最後に送った数バイト（印が入力の境目をまたぐときのため）
        self.in_paste = False  # 括弧つき貼り付けの始まりを送って、終わりをまだ送っていない
        self.rest = b""  # 途中で切れた文字・印の残り

    def sent(self, payload: bytes, n: int) -> None:
        """payload の先頭 n バイトを送った（n が全体より小さいのは、途中でやめたとき）"""
        buf = self.last + payload
        n += len(self.last)
        start, end = buf.rfind(PASTE_START, 0, n), buf.rfind(PASTE_END, 0, n)
        if start != end:  # どちらも無ければ -1 どうし
            self.in_paste = start > end
        self.last = buf[max(0, n - len(PASTE_START) + 1):n]
        stop = n
        while stop < len(buf) and buf[stop] & 0xC0 == 0x80:  # UTF-8 の 2 バイト目以降
            stop += 1
        for mark in (PASTE_START, PASTE_END):
            at = buf.find(mark, max(0, n - len(mark) + 1), n + len(mark) - 1)
            if 0 <= at < n:
                stop = at + len(mark)
        self.rest = buf[n:stop]

    def closing(self) -> bytes:
        """Ctrl-C の前に送るもの（要らなければ空）"""
        in_paste = self.in_paste
        for mark, opens in ((PASTE_START, True), (PASTE_END, False)):
            if self.rest and (self.last + self.rest).endswith(mark):
                in_paste = opens
        return self.rest + (PASTE_END if in_paste else b"")


def _unsent_chars(data: str, sent_bytes: int) -> int:
    """送れなかった文字数（中身は記録しない）"""
    if not sent_bytes:
        return len(data)
    return len(data.encode("utf-8", "replace")[sent_bytes:].decode("utf-8", "ignore"))


async def _load_device(device_id: str) -> DeviceConnectionInfo | None:
    async with AsyncSessionLocal() as db:
        return await load_connection_info(db, device_id)


async def _save(*objs) -> None:
    """監査用の記録を保存する（失敗してもターミナル自体は止めない）"""
    try:
        async with AsyncSessionLocal() as db:
            for o in objs:
                await db.merge(o)
            await db.commit()
    except Exception:  # noqa: BLE001
        logger.exception("ターミナルの監査ログを保存できませんでした")


async def _save_hostkeys(device: DeviceConnectionInfo, user: User, ip: str | None) -> None:
    """この接続で TOFU により新しく登録したホスト鍵（機器・踏み台）を、アクティビティ・監査ログに残す"""
    jump_id = device.jump.id if device.jump else None
    events = take_hostkey_events(lambda e: e.get("device_id") == device.id
                                 or (jump_id is not None and e.get("jump_id") == jump_id))
    if not events:
        return
    try:
        async with AsyncSessionLocal() as db:
            record_hostkey_events(db, events, actor=user.username, user=user, ip=ip)
            await db.commit()
    except Exception:  # noqa: BLE001 - 記録の失敗でターミナルを止めない
        logger.exception("新しいホスト鍵の記録に失敗しました")


@router.websocket("/ws/{device_id}")
async def terminal_ws(websocket: WebSocket, device_id: str):
    await websocket.accept()

    # --- 1. 認証（トークンはURLに載せずメッセージで受け取る。アクセスログに残さないため）
    ip = websocket.client.host if websocket.client else None
    why = "unauthorized"
    try:
        first = json.loads(await asyncio.wait_for(websocket.receive_text(), AUTH_TIMEOUT_SEC))
        user, why = (await authenticate_ws(str(first.get("token", "")), ip)) if first.get("type") == "auth" \
            else (None, why)
    except (TimeoutError, json.JSONDecodeError, AttributeError, WebSocketDisconnect):
        user = None
    if user is None:
        await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason=why)
        return
    if not has_permission(user.role, Perm.TERMINAL):
        logger.warning("ターミナル権限なし user=%s role=%s device=%s", user.username, user.role, device_id)
        await websocket.send_text("\r\nターミナルを使用する権限がありません。\r\n")
        await websocket.close(code=WS_CLOSE_FORBIDDEN, reason="forbidden")
        return
    cols = _clamp_size(first.get("cols"), 120)
    rows = _clamp_size(first.get("rows"), 40)
    # 以降は管理者の強制ログアウトなどで切れるよう登録しておく（解除は _session の終わり）
    live = _register(user.id, websocket, "terminal", str(first.get("token", "")))
    # 無操作の時間を、要求が来なくても確かめる（過ぎたら close_user_sessions で切る）
    watcher = asyncio.create_task(idle.watch_ws(user, str(first.get("token", "")), ip))
    try:
        await _session(websocket, device_id, user, str(first.get("token", "")), cols, rows, live)
    finally:
        watcher.cancel()
        _unregister(user.id, live)


async def _session(websocket: WebSocket, device_id: str, user: User, token: str, cols: int, rows: int,
                   live: _LiveTerminal) -> None:
    # --- 2. デバイス取得
    device = await _load_device(device_id)
    if device is None:
        await websocket.send_text("\r\nDevice not found.\r\n")
        await websocket.close(code=WS_CLOSE_NOT_FOUND)
        return

    # --- 3. SSH接続（ブロッキングなのでスレッドで実行し、イベントループを止めない）
    loop = asyncio.get_running_loop()
    ip = websocket.client.host if websocket.client else None
    via = device.jump.name if device.jump else None
    target = {"target_type": "device", "target_id": device.id, "target_name": device.name}
    session = SSHTerminal(device)
    try:
        await loop.run_in_executor(None, session.connect, cols, rows)
    except Exception as e:  # noqa: BLE001
        await _save_hostkeys(device, user, ip)  # 鍵を登録してから認証などで失敗した場合も残す
        logger.warning("SSH接続失敗 user=%s device=%s: %r", user.username, device.name, e)
        await loop.run_in_executor(None, session.close)
        if isinstance(e, JumpHostError):
            reason = str(e)
        elif isinstance(e, PrivateKeyError):
            reason = f"機器の秘密鍵: {e}"
        else:
            reason = describe_ssh_error(e)
        # 種類は例外の型だけで決める（説明の文は上の無害化したもの。内部の例外の文は残さない）
        fail_kind = terminal_end.connect_error_kind(e)
        await _save(make_log("terminal.open", user=user, ip=ip, success=False,
                             detail={"error": reason, "via": via, "reason": fail_kind}, **target))
        if live.revoked is None:
            await websocket.send_text(f"\r\nSSH接続に失敗しました: {reason}\r\n")
            await websocket.close(reason=fail_kind)
        return
    await _save_hostkeys(device, user, ip)
    # 接続を待つ間に強制ログアウト・ロールの変更などがあった場合（認証の照合と登録の間に起きた場合も含め、ここで確かめ直す）
    now_user, why = (None, "unauthorized") if live.revoked is not None else await authenticate_ws(token, ip)
    if now_user is None or not has_permission(now_user.role, Perm.TERMINAL):
        await loop.run_in_executor(None, session.close)
        if live.revoked is None:
            await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason=why)
        return

    # --- 監査: セッションを登録し、画面出力の記録を開始する
    started = utcnow()
    record = TerminalSession(
        id=str(uuid.uuid4()), user_id=user.id, username=user.username, device_id=device.id,
        device_name=device.name, device_host=device.hostname, via=via, ip=ip, started_at=started,
        cols=cols, rows=rows, bytes_out=0, truncated=False,
    )
    recorder = TerminalRecorder(record.id, started, cols, rows, f"{user.username}@{device.name}")
    record.log_file = recorder.rel_path if recorder.available else None
    await _save(record, make_log("terminal.open", user=user, ip=ip,
                                 detail={"session_id": record.id, "via": via}, **target))
    logger.info(
        "ターミナル開始 user=%s device=%s(%s)%s",
        user.username,
        device.name,
        device.hostname,
        f" via={device.jump.name}" if device.jump else "",
    )

    stop = threading.Event()
    remote_closed = threading.Event()
    remote_kind: list[str] = []  # 機器・回線側で終わったときの種類（読み取りのスレッドが入れる）

    def read_from_ssh() -> None:
        """SSH出力をWebSocketに転送するスレッド"""
        # マルチバイト文字がrecvの境界で分割されても化けないよう、インクリメンタルにデコード
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        try:
            while not stop.is_set():
                try:
                    data = session.channel.recv(4096)
                except TimeoutError:
                    continue
                except Exception:  # noqa: BLE001 - SSH の接続が壊れた（こちらから閉じた場合は stop が立っている）
                    data = None
                if not data:  # リモート側がシェルを閉じた（こちらから閉じた場合は stop が立っている）
                    if not stop.is_set():
                        remote_kind.append(terminal_end.CONNECTION_LOST if data is None
                                           else terminal_end.remote_end_kind(session.channel))
                        remote_closed.set()
                    break
                text = decoder.decode(data)
                if text:
                    recorder.output(text)
                    # 送信完了を待つことで順序保証とバックプレッシャーを得る
                    asyncio.run_coroutine_threadsafe(websocket.send_text(text), loop).result(timeout=30)
        except Exception:  # noqa: BLE001 - WebSocket切断等
            pass
        finally:
            if not stop.is_set():
                asyncio.run_coroutine_threadsafe(_close_ws(websocket, remote_kind[0] if remote_kind else None), loop)

    reader = threading.Thread(target=read_from_ssh, daemon=True)
    reader.start()

    # --- 4. クライアントからの入力
    # 送信は、受け取った順に専用のスレッド 1 本で行う。機器が受け取るのを待つ間も、WebSocket の受信（切断の検出）を止めず、
    # 共用のスレッド（ほかの人の接続・後片付け）もふさがないため
    inputs: asyncio.Queue[_Input] = asyncio.Queue()
    queued = 0  # inputs にたまっている文字数
    queued_ctrl_c = 0  # そのうち、Ctrl-C の数
    waiting = 0  # そのうち、上限（MAX_WAITING_INPUT）に数えるもの（_Input.waiting）
    current: _Input | None = None  # 送信中のもの
    sending: asyncio.Future | None = None  # その送信（スレッド）
    failed = False  # 送信をやめた（以後の入力は捨てる）
    unsent = 0  # 送らずに捨てた文字数（監査ログに数だけを残す）
    send_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="terminal-send")

    def drop_waiting() -> int:
        """送信待ちの入力をすべて捨てる。画面に出す、捨てた文字数を返す

        捨てる入力が Ctrl-C なら、それが捨てた文字数（まだ画面に出していない）も含める。unsent には数え済み
        """
        nonlocal queued, queued_ctrl_c, waiting, unsent
        shown = 0
        while not inputs.empty():
            item = inputs.get_nowait()
            shown += len(item.data) + item.dropped
            unsent += len(item.data)
            inputs.task_done()
        queued = queued_ctrl_c = waiting = 0
        return shown

    def ctrl_c_discards() -> bool:
        """いま届いた Ctrl-C で、残り（送信待ちと、送信中の残り。捨てる合図を出したものは除く）を捨てるか"""
        left, ctrl_c = queued, queued_ctrl_c
        if left <= CTRL_C_KEEP_CHARS and current is not None and not current.abort.is_set():
            rest = current.unsent_chars(session.sent_bytes)
            left += rest
            if current.data == CTRL_C:
                ctrl_c += rest
        # 残りが Ctrl-C だけなら、取り消すものは無い
        return left > CTRL_C_KEEP_CHARS or 0 < ctrl_c < left

    async def give_up(kind: str, text: str | None) -> None:
        """送信をやめて、理由を出して切る"""
        nonlocal failed
        failed = True
        if stop.is_set() or live.revoked is not None:
            return
        remote_kind.append(kind)
        remote_closed.set()
        await _close_ws(websocket, kind, text)

    async def send_one(item: _Input) -> bool:
        """1 つ送る。まったく進まなければ False"""
        nonlocal sending

        def cancelled() -> bool:
            return stop.is_set() or live.revoked is not None or failed or item.abort.is_set()

        session.sent_bytes, session.moved_at = 0, time.monotonic()
        data = item.lead + item.data.encode("utf-8") if item.lead else item.data
        sending = loop.run_in_executor(send_pool, session.send, data, cancelled)
        sending.add_done_callback(lambda f: f.cancelled() or f.exception())  # 待たずに終わるときに、例外の警告を出さない
        while not (await asyncio.wait({sending}, timeout=1))[0]:
            # TCP の送信まで詰まると、send の中で止まって戻らないので、ここでも進みを見る
            if time.monotonic() - session.moved_at > SEND_STALL_SEC + 1:
                return False
        return sending.result()

    async def send_inputs() -> None:
        nonlocal queued, queued_ctrl_c, waiting, current, unsent
        aborted = 0  # 直前の、Ctrl-C で途中でやめた送信の残り
        tail = _SentTail()
        while True:
            item = await inputs.get()
            queued -= len(item.data)
            queued_ctrl_c -= item.data == CTRL_C
            if item.waiting:
                waiting -= len(item.data)
            if item.discards:
                item.lead = tail.closing()
            current = item
            session.sent_bytes = 0
            if not failed:
                try:
                    if n := item.dropped + aborted:
                        with contextlib.suppress(Exception):  # ブラウザが切れている
                            await websocket.send_text(f"\r\n[Ctrl-C のため、まだ送っていなかった入力 {n} 文字を捨てました]\r\n")
                    if not await send_one(item):
                        await give_up(terminal_end.CONNECTION_LOST, _SEND_STALLED_TEXT)
                except Exception:  # noqa: BLE001
                    logger.exception("ターミナルの入力を送信できませんでした user=%s device=%s", user.username, device.name)
                    await give_up(terminal_end.INTERNAL_ERROR, None)
            rest = item.unsent_chars(session.sent_bytes)
            tail.sent(item.lead + item.data.encode("utf-8", "replace"), session.sent_bytes)
            unsent += rest
            aborted = rest if item.abort.is_set() else 0
            current = None
            inputs.task_done()

    sender = asyncio.create_task(send_inputs())
    end_kind = terminal_end.USER_CLOSED  # ブラウザ側から終わったときの種類（強制の切断・機器側の終了が優先）
    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue
            kind = msg.get("type")
            if kind == "input" and isinstance(msg.get("data"), str):
                data = msg["data"]
                dropped = 0
                discards = data == CTRL_C and ctrl_c_discards()
                if discards:
                    # 流し込みを止める: 送信待ちと送信中の残りを捨ててから、Ctrl-C を送る（機器が受信済みの分は戻せない）
                    dropped = drop_waiting()
                    if current is not None:
                        current.abort.set()
                # 上限に数えるか: ほかに待っているものが無ければ、すぐ送り始めるもの・1 件で上限を超えるもの（1 回の貼り付け）は
                # 数えない（待っているものがあれば必ず数えるので、大きなものを続けて送っても、たまる量には上限がある）
                wait = not inputs.empty() or (current is not None and len(data) <= MAX_WAITING_INPUT)
                queued += len(data)
                queued_ctrl_c += data == CTRL_C
                if wait:
                    waiting += len(data)
                inputs.put_nowait(_Input(data, wait, discards, dropped))
                if waiting > MAX_WAITING_INPUT and not failed:
                    await give_up(terminal_end.CONNECTION_LOST, _TOO_MUCH_INPUT_TEXT)
            elif kind == "resize":
                c, r = _clamp_size(msg.get("cols"), cols), _clamp_size(msg.get("rows"), rows)
                recorder.resize(c, r)
                await loop.run_in_executor(None, session.resize, c, r)
    except WebSocketDisconnect as e:
        # 1012 は、サーバーが停止の処理に入った印があるときだけ「サーバーの停止」（クライアントが送った 1012 は信用しない）
        end_kind = terminal_end.ws_disconnect_kind(e.code)
        # コマンドを打ってすぐ閉じたときも、受け取り済みの入力は送る（機器が受け取らないときは待ち切らずに捨てる）
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(inputs.join(), INPUT_FLUSH_SEC)
    except RuntimeError:
        pass  # こちらから閉じたあと（機器側の終了・強制の切断）。種類はそちらで決まる
    except asyncio.CancelledError:
        end_kind = terminal_end.UNKNOWN
        raise
    except Exception:
        end_kind = terminal_end.INTERNAL_ERROR
        raise
    finally:
        stop.set()
        sender.cancel()  # 送信中のスレッドは、stop かチャンネルの終了を見て戻る
        send_pool.shutdown(wait=False)

        async def finish() -> None:
            try:
                await loop.run_in_executor(None, session.close)
            except Exception:  # noqa: BLE001 - 切断の失敗で、記録と監査ログの保存を止めない
                logger.exception("SSH の切断に失敗しました user=%s device=%s", user.username, device.name)
            if sending is not None:
                await asyncio.wait({sending}, timeout=2)  # どこまで送れたかが決まるのを待つ
            left = current.unsent_chars(session.sent_bytes) if current is not None else 0
            drop_waiting()
            await loop.run_in_executor(None, reader.join, 2)  # 出力の書き込みが終わるのを待つ
            recorder.close()
            # 読める形のテキストも保存する（大きな記録でも応答を止めないよう、別スレッドで変換する）
            await loop.run_in_executor(None, recorder.write_text)
            ended = utcnow()
            record.ended_at = ended
            # 理由の優先順: 強制の切断（管理者・本人の操作・無操作）→ 機器・回線側の終了 → ブラウザ側
            if live.revoked:
                final_kind = terminal_end.revoke_kind(live.revoked)
                record.end_reason = terminal_end.describe_revoked(live.revoked)
            else:
                final_kind = remote_kind[0] if remote_closed.is_set() and remote_kind else end_kind
                record.end_reason = terminal_end.describe(final_kind)
            record.end_kind = final_kind
            record.bytes_out = recorder.bytes
            record.truncated = recorder.truncated
            detail = {"session_id": record.id, "seconds": int((ended - started).total_seconds()),
                      "reason": final_kind, "reason_text": record.end_reason}
            if recorder.stopped:
                detail["recording"] = recorder.stopped  # 記録が途中で止まった理由（limit / write_failed）
            if unsent + left:
                detail["unsent_chars"] = unsent + left  # 機器へ送らずに捨てた入力の文字数（中身は残さない）
            await _save(record, make_log("terminal.close", user=user, ip=ip, detail=detail, **target))
            logger.info("ターミナル終了 user=%s device=%s", user.username, device.name)

        # 接続が切れたときにこの処理自体がキャンセルされても、SSH の切断と記録の保存は最後まで行う
        task = asyncio.ensure_future(finish())
        _cleanup_tasks.add(task)
        task.add_done_callback(_cleanup_tasks.discard)
        await asyncio.shield(task)


# 機器・回線側で終わったときに端末へ出す文（種類 → 文）
_REMOTE_END_TEXTS = {
    terminal_end.REMOTE_LOGOUT: "機器側でセッションが終了しました",
    terminal_end.CONNECTION_LOST: "機器・回線側で SSH の接続が切れました",
}


# 機器が入力を受け取らないまま SEND_STALL_SEC を過ぎたときの文
_SEND_STALLED_TEXT = ("機器が入力を受け取らない状態が続いたため、切断しました。"
                      "貼り付けた内容は途中までしか入っていない可能性があります。機器の設定を確かめてください")

# 送信待ちの入力が MAX_WAITING_INPUT を超えたときの文
_TOO_MUCH_INPUT_TEXT = ("機器の受け取りが追いつかず、送信待ちの入力が多くなりすぎたため、切断しました。"
                        "貼り付けた内容は途中までしか入っていない可能性があります。機器の設定を確かめてください")


async def _close_ws(websocket: WebSocket, kind: str | None = None, text: str | None = None) -> None:
    """機器からの出力が終わったので WebSocket を閉じる。close の reason に種類を入れる（画面の表示に使う）"""
    try:
        await websocket.send_text(f"\r\n[{text or _REMOTE_END_TEXTS.get(kind, 'セッションが終了しました')}]\r\n")
        await websocket.close(reason=kind)
    except Exception:  # noqa: BLE001
        pass
