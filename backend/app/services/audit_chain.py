"""監査ログのハッシュの連鎖（改ざん検知）と、syslog への外部転送

監査ログ（audit_logs）は DB の中だけにあるので、DB を触れる人が消したり書き換えたりしても分からない。そこで:

1. 連鎖（AUDIT_HASH_CHAIN=true か、syslog の転送が有効なとき）
   - API・道具は今までどおりハッシュなしで書く（chain_seq = NULL）。書き込みのたびに直前の行をロックして読む方式は、
     監査ログの書き込みを直列にして遅くするので使わない
   - worker の定期タスク（audit_chain_tick。30 秒ごと）が、まだ埋まっていない行を (at, id) の順に読み、順番
     （chain_seq = 1, 2, 3, …）とハッシュ（chain_hash）を埋める。順番は worker が決めるので、複数の API プロセス・
     worker が同時に書いても、連鎖の順番は 1 つに決まる。埋める処理は状態の行（audit_chain_state）を
     SELECT … FOR UPDATE でロックして 1 つずつにする（Redis のロックが外れても二重に埋めない）
   - ハッシュ = SHA-256(前の行のハッシュ + "\\n" + 正規化した JSON)。JSON に入れるのは、あとから変わらない列だけ
     （canonical() の項目。キーは辞書順・区切りの空白なし・時刻は「YYYY-MM-DDTHH:MM:SS.ffffff」の UTC）。
     先頭の前のハッシュは GENESIS（0 が 64 個）
   - この仕組みを入れる前からある行は chain_seq = 0（対象外。マイグレーション 0050 で付ける）
2. 保持期間の削除（purge_before）
   - 連鎖に入った行は、順番の先頭から連続した範囲だけを消す（at だけで消すと、遅れて書かれた行のために途中が抜ける）。
     消した最後の行の順番とハッシュをアンカー（anchor_seq / anchor_hash）として残し、検証はそこから始める
     （古い側が消えたことを「改ざん」と報告しない）
   - syslog へ送る前に消えた件数を dropped_unsent に足し、警告する
3. 検証（verify）: アンカーから順に、順番の抜け（途中の削除）・ハッシュの不一致（書き換え）・末尾の削除・
   後から「対象外（0）」にされた行を探す。worker が 1 日 1 回、直近の範囲（VERIFY_RECENT_ROWS 件）を確かめて
   結果を状態に残す（システム状態に出す）。全体は python -m app.tools.verify_audit
4. syslog（AUDIT_SYSLOG_HOST）: 連鎖に入った行を、送った位置（sent_seq。DB）の次から順番に、1 件 1 行（RFC 5424）で送る。
   UDP は届いたか分からないので「送った」で進める。TCP は接続・送信に失敗したらそこで止め、次の回にそこから送る。
   API のリクエストの中では送らない（転送の失敗・遅さで、監査ログの記録を止めない・遅らせない）

限界: DB と worker（またはこのコード）を両方触れる人は、連鎖をまるごと作り直せる。
外（syslog の受け側）に出たハッシュと DB を突き合わせて初めて検出できる（docs/security.md）。
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import socket
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import _SYSLOG_FACILITIES, settings
from app.core.timeutil import utcnow
from app.models.audit import AuditChainState, AuditLog

logger = logging.getLogger(__name__)

STATE_ID = 1
GENESIS = "0" * 64
# ハッシュの正規化の版（canonical() の "v"）。版ごとの記録の持ち方は増やしていない（今は 1 つだけ）。
# 変えるとき（項目・表記を変える）は、切り替えた順番（seq）を状態の行に持たせるマイグレーションと一緒に入れ、
# 検証はその順番の前後で版を使い分ける（既存の連鎖を計算し直さない。計算し直すと改ざんと区別できなくなる）
HASH_VERSION = 1
CHAIN_BATCH = 500  # 1 回のトランザクションで埋める件数
CHAIN_MAX_PER_RUN = 20_000  # 1 回のタスクで埋める件数の上限（溜まっていても、残りは次の回）
SEND_BATCH = 500
SEND_MAX_PER_RUN = 2_000  # 1 回のタスクで送る件数の上限（溜まりすぎたときも、古いものから順に少しずつ送る）
SEND_TIMEOUT = 5.0  # 秒（名前の解決は除く。TCP の接続・1 件の送信の待ち）
STALE_MIN = 15  # 有効なのに、この分数より古い記録を送れていない・連鎖に入れていなければ注意（通知）
VERIFY_INTERVAL = timedelta(hours=24)
VERIFY_RECENT_ROWS = 100_000  # 定期的な検証で確かめる直近の件数
VERIFY_BATCH = 2_000
PURGE_GRACE = timedelta(days=1)  # 保持期間の削除で、先頭の側の時刻の先の行を越えて消すときの猶予
# 越えて消してよい「保持期間の内側の行」の上限。これを超えるなら、時刻の先の行が先頭にあるのではなく、
# 古い時刻の行が後ろに紛れ込んだ（時計が戻っていた）とみなし、越えて消さない（保持期間内の記録を消しすぎない）
PURGE_FORCE_LIMIT = 20
STUCK_GRACE = timedelta(days=2)  # システム状態で「保持期間を過ぎたのに残っている」とみなす猶予（毎日の削除の間隔より長く）
MAX_PROBLEMS = 50  # 結果に残す問題の数（件数は全部数える）
DETAIL_MAX_CHARS = 1_000  # syslog に入れる detail の長さの上限（JSON の文字数）
MESSAGE_MAX_BYTES = 4_096  # syslog の 1 行の上限。超えたら detail を外す
APP_NAME = "netconfig-manager"
MSGID = "audit"

# syslog に入れない detail のキー（名前にこれらを含むもの。大文字小文字を区別しない）。
# 今の監査ログの detail は秘密の値を「（変更）」に置き換えて残す作り（audit.changed_fields）だが、念のため外す
SECRET_KEY_WORDS = (
    "password", "passwd", "secret", "passphrase", "private_key", "privkey", "priv_key", "auth_key", "community",
    "token", "api_key", "apikey", "credential", "authorization", "cookie", "webhook", "otp", "recovery",
)
ALLOWED_KEYS = frozenset({"via_token"})  # API トークンの名前（値ではない）

# 検証で見つかった問題の種類
PROBLEM_TEXT = {
    "missing": "途中の削除（順番が抜けている）",
    "modified": "書き換え（内容かハッシュが記録と合わない）",
    "duplicate": "順番の重複",
    "tail_missing": "末尾の削除（最後に連鎖に入れた行が無い）",
    "tail_modified": "末尾の書き換え（最後に連鎖に入れた行のハッシュが状態と合わない）",
    "unknown_rows": "連鎖に入れた覚えのない順番の行",
    "before_anchor": "保持期間の削除で消えたはずの範囲に残っている行（アンカーの書き換えの疑い）",
    "legacy_marked": "あとから「対象外（0）」にされた疑いのある行",
    "no_state": "連鎖の状態（audit_chain_state）の行がない",
}


# ---------------------------------------------------------------- 設定


def syslog_enabled() -> bool:
    return bool(settings.AUDIT_SYSLOG_HOST.strip())


def chain_active() -> bool:
    """連鎖を計算するか（明示して有効にしたか、syslog の転送で送る順番が要るとき）"""
    return settings.AUDIT_HASH_CHAIN or syslog_enabled()


def destination() -> str:
    host = settings.AUDIT_SYSLOG_HOST.strip()
    shown = f"[{host}]" if ":" in host else host
    return f"{settings.AUDIT_SYSLOG_PROTOCOL}://{shown}:{settings.AUDIT_SYSLOG_PORT}"


# ---------------------------------------------------------------- ハッシュ


# ハッシュに入れる列（あとから変わらない列だけ。順番は canonical() の中で固定する）
HASH_COLUMNS = (AuditLog.id, AuditLog.at, AuditLog.user_id, AuditLog.username, AuditLog.action, AuditLog.target_type,
                AuditLog.target_id, AuditLog.target_name, AuditLog.detail, AuditLog.ip, AuditLog.success)
ROW_COLUMNS = (*HASH_COLUMNS, AuditLog.chain_seq, AuditLog.chain_hash)


def format_at(at) -> str:
    """時刻の表記を固定する（UTC・マイクロ秒まで・タイムゾーンの印なし）"""
    if isinstance(at, str):
        at = datetime.fromisoformat(at)
    if at.tzinfo is not None:
        at = at.astimezone(UTC).replace(tzinfo=None)
    return at.strftime("%Y-%m-%dT%H:%M:%S.%f")


def canonical(seq: int, row) -> str:
    """ハッシュの対象（正規化した JSON）。row は HASH_COLUMNS の属性を持つもの（ORM の行・Core の行）"""
    success = row.success
    obj = {
        "v": HASH_VERSION, "seq": int(seq), "id": row.id, "at": format_at(row.at), "user_id": row.user_id,
        "username": row.username, "action": row.action, "target_type": row.target_type, "target_id": row.target_id,
        "target_name": row.target_name, "detail": row.detail, "ip": row.ip,
        "success": None if success is None else bool(success),
    }
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_hash(prev_hash: str, seq: int, row) -> str:
    return hashlib.sha256((prev_hash + "\n" + canonical(seq, row)).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- 状態


async def load_state(db: AsyncSession, lock: bool = False) -> AuditChainState | None:
    q = select(AuditChainState).where(AuditChainState.id == STATE_ID).execution_options(populate_existing=True)
    if lock:
        q = q.with_for_update()
    return (await db.execute(q)).scalar_one_or_none()


# ---------------------------------------------------------------- 連鎖を埋める


async def fill_chain(db: AsyncSession, now: datetime | None = None, limit: int = CHAIN_BATCH) -> int:
    """まだ埋まっていない行に、順番とハッシュを埋める（1 トランザクション）。埋めた件数を返す"""
    now = now or utcnow()
    state = await load_state(db, lock=True)
    if state is None:
        await db.rollback()
        logger.error("監査ログの連鎖の状態（audit_chain_state）の行がありません。連鎖を埋められません")
        return 0
    rows = (await db.execute(
        select(*HASH_COLUMNS).where(AuditLog.chain_seq.is_(None)).order_by(AuditLog.at, AuditLog.id).limit(limit)
    )).all()
    if not rows:
        await db.rollback()
        return 0
    seq, prev = state.chained_seq, state.chained_hash or GENESIS
    for r in rows:
        seq += 1
        h = compute_hash(prev, seq, r)
        res = await db.execute(update(AuditLog).where(AuditLog.id == r.id, AuditLog.chain_seq.is_(None))
                               .values(chain_seq=seq, chain_hash=h).execution_options(synchronize_session=False))
        if res.rowcount != 1:  # 読んだあとに消えた・ほかが埋めた（ロックしているので通常は起きない）。この回は取り消す
            await db.rollback()
            logger.warning("監査ログの連鎖を埋める途中で行が変わりました。次の回にやり直します")
            return 0
        prev = h
    state.chained_seq, state.chained_hash, state.chained_at = seq, prev, now
    await db.commit()
    return len(rows)


async def fill_all(db: AsyncSession, now: datetime | None = None, max_rows: int | None = None) -> int:
    max_rows = max_rows or CHAIN_MAX_PER_RUN
    total = 0
    while total < max_rows:
        n = await fill_chain(db, now, min(CHAIN_BATCH, max_rows - total))
        total += n
        if n < CHAIN_BATCH:
            break
    return total


# ---------------------------------------------------------------- syslog


def _secret_key(key: str) -> bool:
    k = str(key).lower()
    return k not in ALLOWED_KEYS and any(w in k for w in SECRET_KEY_WORDS)


def _clean(value, depth: int = 0):
    if depth > 4:
        return "…"
    if isinstance(value, dict):
        return {k: _clean(v, depth + 1) for k, v in value.items() if not _secret_key(k)}
    if isinstance(value, list):
        return [_clean(v, depth + 1) for v in value[:50]]
    if isinstance(value, str):
        return value[:200]
    return value


def safe_detail(detail: str | None):
    """syslog に入れる detail（秘密のキーを外し、長さを抑える）。JSON として読めなければ入れない（None, 読めたか）"""
    if not detail:
        return None, True
    try:
        data = json.loads(detail)
    except ValueError:
        return None, False  # 長さの上限で切られた detail など。中身を確かめられないので外へ出さない
    cleaned = _clean(data)
    text = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))
    if len(text) > DETAIL_MAX_CHARS:
        return text[:DETAIL_MAX_CHARS] + "…", True
    return cleaned, True


def _hostname() -> str:
    host = urlsplit(settings.PUBLIC_URL.strip()).hostname if settings.PUBLIC_URL.strip() else None
    host = host or socket.gethostname() or "-"
    host = "".join(ch for ch in host if "!" <= ch <= "~")[:255]
    return host or "-"


def build_message(row, prev_hash: str | None = None, hostname: str | None = None) -> bytes:
    """1 件を RFC 5424 の 1 行にする。メッセージ部は JSON（時刻・操作した人・操作・対象・結果・接続元・ID・ハッシュ）"""
    facility = _SYSLOG_FACILITIES[settings.AUDIT_SYSLOG_FACILITY]
    severity = 6 if row.success else 5  # 成功 = info、失敗 = notice
    at = format_at(row.at)
    body = {
        "seq": int(row.chain_seq), "id": row.id, "at": at + "Z", "user": row.username, "user_id": row.user_id,
        "action": row.action, "target_type": row.target_type, "target_id": row.target_id,
        "target_name": (row.target_name or "")[:256] or None, "success": None if row.success is None else bool(row.success),
        "ip": row.ip, "hash": row.chain_hash,
    }
    if prev_hash:
        body["prev"] = prev_hash
    detail, parsed = safe_detail(row.detail)
    if detail is not None:
        body["detail"] = detail
    elif not parsed:
        body["detail_omitted"] = True
    header = f"<{facility * 8 + severity}>1 {at}Z {hostname or _hostname()} {APP_NAME} - {MSGID} -"

    def encode(b: dict) -> bytes:
        return (header + " " + json_line(b)).encode("utf-8")

    data = encode(body)
    if len(data) > MESSAGE_MAX_BYTES:
        body.pop("detail", None)
        body["detail_omitted"] = True
        data = encode(body)
    return data


# JSON の文字列の中に生のまま残ると、受け側で行が分かれる・行の終わりとして扱われることがある文字
# （json.dumps は \n・\r などの制御文字はエスケープするが、これらは ensure_ascii=False のとき生のまま出す）
_LINE_BREAKERS = {"\x7f": "\\u007f", "\x85": "\\u0085", "\u2028": "\\u2028", "\u2029": "\\u2029"}
_LINE_BREAKERS_RE = re.compile("[\x7f\x85\u2028\u2029]")


def json_line(obj) -> str:
    """1 行の JSON（改行・行の区切りになりうる文字はすべてエスケープする。利用者が入れた文字で偽の行を作らせない）"""
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return _LINE_BREAKERS_RE.sub(lambda m: _LINE_BREAKERS[m.group(0)], text)


class SyslogSender:
    """syslog の送り口（1 回のタスクで 1 つ。TCP は 1 本の接続で送る）。プロキシは使わない"""

    def __init__(self, host: str, port: int, protocol: str, timeout: float = SEND_TIMEOUT):
        self.host, self.port, self.protocol, self.timeout = host, port, protocol, timeout
        self.sock: socket.socket | None = None
        self.addr = None

    def open(self) -> None:
        if self.protocol == "tcp":
            self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            return
        family, _, _, _, addr = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)[0]
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.settimeout(self.timeout)
        self.addr = addr

    def send(self, data: bytes) -> None:
        assert self.sock is not None
        if self.protocol == "tcp":
            # RFC 6587 の octet-counting（「長さ 空白 本文」。本文に改行があっても区切りを誤らない）
            self.sock.sendall(f"{len(data)} ".encode() + data)
        else:
            self.sock.sendto(data, self.addr)

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def make_sender() -> SyslogSender:
    return SyslogSender(settings.AUDIT_SYSLOG_HOST.strip(), settings.AUDIT_SYSLOG_PORT, settings.AUDIT_SYSLOG_PROTOCOL)


def error_text(e: BaseException) -> str:
    """失敗の文（宛先は .env の値なので画面にも出す。秘密は扱わないが、念のため長さを抑える）"""
    return f"{type(e).__name__}: {e}"[:300]


async def forward(db: AsyncSession, now: datetime | None = None, max_rows: int | None = None) -> dict:
    """連鎖に入った行のうち、まだ送っていないものを古い順に送る。{"sent": 件数, "error": 文 or None}"""
    now = now or utcnow()
    max_rows = max_rows or SEND_MAX_PER_RUN
    if not syslog_enabled():
        return {"sent": 0, "error": None, "disabled": True}
    state = await load_state(db)
    if state is None:
        return {"sent": 0, "error": "連鎖の状態の行がありません"}
    start = pos = state.sent_seq
    prev_hash: str | None = None
    sender: SyslogSender | None = None
    error = None
    hostname = _hostname()
    send_error = state.send_error
    await db.rollback()  # 通信の間は DB のトランザクションを持たない（読む → 閉じる → 送る → 位置を書く）
    try:
        while pos - start < max_rows:
            rows = (await db.execute(select(*ROW_COLUMNS).where(AuditLog.chain_seq > pos)
                                     .order_by(AuditLog.chain_seq, AuditLog.id)
                                     .limit(min(SEND_BATCH, max_rows - (pos - start))))).all()
            await db.rollback()
            if not rows:
                break
            if sender is None:
                sender = make_sender()
                sender.open()
            for r in rows:
                sender.send(build_message(r, prev_hash, hostname))
                prev_hash, pos = r.chain_hash, int(r.chain_seq)
            if len(rows) < SEND_BATCH:
                break
    except OSError as e:  # 名前の解決（gaierror）・接続・送信の失敗。送れたところまでで止め、次の回にそこから
        error = error_text(e)
    finally:
        if sender is not None:
            sender.close()
    if pos > start:
        await db.execute(update(AuditChainState).where(AuditChainState.id == STATE_ID, AuditChainState.sent_seq < pos)
                         .values(sent_seq=pos, sent_at=now))
    if error:
        logger.warning("監査ログを syslog（%s）へ送れませんでした: %s", destination(), error)
        await db.execute(update(AuditChainState).where(AuditChainState.id == STATE_ID)
                         .values(send_error=error, send_error_at=now))
    elif pos > start and send_error:  # 送れたら、前の失敗の文を消す（送るものが無い回は、確かめていないので残す）
        await db.execute(update(AuditChainState).where(AuditChainState.id == STATE_ID).values(send_error=None))
    await db.commit()
    return {"sent": pos - start, "error": error}


# ---------------------------------------------------------------- 保持期間の削除


async def purge_before(db: AsyncSession, cutoff: datetime) -> dict:
    """保持期間を過ぎた監査ログを消す（commit は呼び出し側）。
    {"deleted": 件数, "unsent": 送る前に消えた件数, "forced": 時刻がまだ新しいのに一緒に消した件数,
     "stuck": 保持期間を過ぎたのに、時刻の新しい行の後ろにあるため残した件数}

    連鎖に入った行は、順番の先頭から連続した範囲だけを消してアンカーを進める。対象外（0）の行は時刻で消す。
    まだ連鎖に入っていない行は、連鎖が有効なら消さない（すぐ連鎖に入り、次の回に消える）。
    先頭の側に時刻の先の行（時計が進んだ状態で書かれた行）が少しある（PURGE_FORCE_LIMIT 件まで）ときは、止まり続けない
    よう「cutoff - PURGE_GRACE」より古い行のうち最大の順番まで消す（間に挟まった時刻の新しい行も一緒に消え、件数を
    forced に数える）。挟まる行がそれより多いときは、古い時刻の行が後ろに紛れ込んだとみなして越えて消さず、
    残した件数を stuck に数える（保持期間内の記録を消しすぎない。システム状態で注意にする）
    """
    state = await load_state(db, lock=True)
    if state is None:
        logger.error("監査ログの連鎖の状態の行がないため、時刻だけで削除します")
        r = await db.execute(delete(AuditLog).where(AuditLog.at < cutoff))
        return {"deleted": r.rowcount or 0, "unsent": 0, "forced": 0, "stuck": 0}
    deleted = unsent = forced = stuck = 0
    chained = AuditLog.chain_seq >= 1
    first_new = (await db.execute(select(func.min(AuditLog.chain_seq)).where(chained, AuditLog.at >= cutoff))).scalar()
    cond = [chained, AuditLog.chain_seq < first_new] if first_new is not None else [chained, AuditLog.at < cutoff]
    last = (await db.execute(select(func.max(AuditLog.chain_seq)).where(*cond))).scalar()
    old_max = (await db.execute(select(func.max(AuditLog.chain_seq)).where(
        chained, AuditLog.at < cutoff - PURGE_GRACE))).scalar()
    if old_max is not None and (last is None or old_max > last):
        between = (await db.execute(select(func.count()).select_from(AuditLog).where(
            chained, AuditLog.chain_seq > (last or 0), AuditLog.chain_seq <= old_max,
            AuditLog.at >= cutoff))).scalar_one()
        if between <= PURGE_FORCE_LIMIT:
            forced, last = between, old_max
        else:
            stuck = (await db.execute(select(func.count()).select_from(AuditLog).where(
                chained, AuditLog.chain_seq > (last or 0), AuditLog.at < cutoff))).scalar_one()
            logger.warning("保持期間を過ぎた監査ログが、時刻の新しい記録の後ろに %d 件残っています（時計が戻っていた"
                           "可能性。保持期間内の記録 %d 件を消さないため、越えては消しません）", stuck, between)
    if last is not None:
        if last > state.anchor_seq:
            last_hash = (await db.execute(select(AuditLog.chain_hash).where(AuditLog.chain_seq == last)
                                          .order_by(AuditLog.id).limit(1))).scalar()
            if syslog_enabled():
                unsent = (await db.execute(select(func.count()).select_from(AuditLog).where(
                    chained, AuditLog.chain_seq > state.sent_seq, AuditLog.chain_seq <= last))).scalar_one()
            state.anchor_seq, state.anchor_hash = int(last), last_hash
        # アンカーより前（確認済みとして受け入れた範囲を含む）の行も、保持期間を過ぎていれば消す
        r = await db.execute(delete(AuditLog).where(chained, AuditLog.chain_seq <= last))
        deleted += r.rowcount or 0
        if unsent:
            state.dropped_unsent = (state.dropped_unsent or 0) + unsent
            logger.warning("監査ログ %d 件を、syslog へ送る前に保持期間の削除で消しました", unsent)
        if forced:
            logger.warning("監査ログの先頭の側に時刻の先の記録があったため、保持期間の内側の記録 %d 件も一緒に消しました"
                           "（順番 %d まで）", forced, last)
    r = await db.execute(delete(AuditLog).where(AuditLog.chain_seq == 0, AuditLog.at < cutoff))
    deleted += r.rowcount or 0
    if not chain_active():
        r = await db.execute(delete(AuditLog).where(AuditLog.chain_seq.is_(None), AuditLog.at < cutoff))
        deleted += r.rowcount or 0
    return {"deleted": deleted, "unsent": unsent, "forced": forced, "stuck": stuck}


# ---------------------------------------------------------------- 検証


class _Problems:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def add(self, kind: str, **kw) -> None:
        self.items.append({"kind": kind, "text": PROBLEM_TEXT[kind], **kw})


def _where(r) -> dict:
    return {"seq": int(r.chain_seq), "id": r.id, "at": format_at(r.at)}


async def verify(db: AsyncSession, recent: int | None = None) -> dict:
    """連鎖を確かめる（読むだけ）。recent を指定すると、末尾から recent 件の範囲だけ（定期的な検証）"""
    p = _Problems()
    state = await load_state(db)
    if state is None:
        p.add("no_state")
        return {"ok": False, "checked": 0, "problems": p.items, "problem_count": 1, "mode": "full"}
    anchor_seq, end_seq = int(state.anchor_seq), int(state.chained_seq)
    start, prev_hash, prev_known = anchor_seq, state.anchor_hash or GENESIS, True
    mode = "full"
    if recent is not None and end_seq - recent > anchor_seq:
        mode, start = "recent", end_seq - recent
        r = (await db.execute(select(*ROW_COLUMNS).where(AuditLog.chain_seq == start).limit(1))).first()
        if r is None or r.chain_hash is None:
            p.add("missing", seq_from=start, seq_to=start)
            prev_known = False
        else:
            prev_hash = r.chain_hash
    if mode == "full":
        # 確認済みとして受け入れた範囲（accepted_seq まで）は、消えずに残っていてよい
        n = (await db.execute(select(func.count()).select_from(AuditLog).where(
            AuditLog.chain_seq > int(state.accepted_seq or 0), AuditLog.chain_seq <= anchor_seq))).scalar_one()
        if n:
            p.add("before_anchor", count=n, seq_to=anchor_seq)
    expected, last_seq, last_id, checked, last_row = start + 1, start, "", 0, None
    while True:
        rows = (await db.execute(
            select(*ROW_COLUMNS).where(
                or_(AuditLog.chain_seq > last_seq, and_(AuditLog.chain_seq == last_seq, AuditLog.id > last_id)),
                AuditLog.chain_seq > start, AuditLog.chain_seq <= end_seq)
            .order_by(AuditLog.chain_seq, AuditLog.id).limit(VERIFY_BATCH))).all()
        if not rows:
            break
        for r in rows:
            seq = int(r.chain_seq)
            last_seq, last_id = seq, r.id
            if seq < expected:
                p.add("duplicate", **_where(r))
                continue
            gap = seq > expected
            if gap:
                p.add("missing", seq_from=expected, seq_to=seq - 1)
            if r.chain_hash is None:
                p.add("modified", **_where(r))
                prev_known = False
            else:
                if prev_known and not gap and compute_hash(prev_hash, seq, r) != r.chain_hash:
                    p.add("modified", **_where(r))
                prev_hash, prev_known = r.chain_hash, True
            expected, last_row = seq + 1, r
            checked += 1
    if expected - 1 < end_seq:
        p.add("tail_missing", seq_from=expected, seq_to=end_seq)
    elif last_row is not None and int(last_row.chain_seq) == end_seq and last_row.chain_hash != state.chained_hash:
        p.add("tail_modified", **_where(last_row))
    # 検証の間に進んだ分（埋める処理・保持期間の削除）を、問題にしない
    after = await load_state(db) or state
    extra = (await db.execute(select(func.count()).select_from(AuditLog).where(
        AuditLog.chain_seq > int(after.chained_seq)))).scalar_one()
    if extra:
        p.add("unknown_rows", count=extra, seq_from=int(after.chained_seq) + 1)
    legacy = AuditLog.chain_seq == 0
    if state.legacy_until is not None:
        legacy = and_(legacy, AuditLog.at > state.legacy_until)
    n = (await db.execute(select(func.count()).select_from(AuditLog).where(legacy))).scalar_one()
    if n:
        p.add("legacy_marked", count=n)
    if int(after.anchor_seq) > anchor_seq:  # 検証の途中で保持期間の削除が進んだ
        moved = int(after.anchor_seq)
        p.items = [x for x in p.items if not (x["kind"] in ("missing", "modified", "duplicate", "tail_missing")
                                               and (x.get("seq_to") or x.get("seq") or 0) <= moved)]
    await db.rollback()  # 読むだけ（長いトランザクションを残さない）
    return {"ok": not p.items, "mode": mode, "checked": checked, "seq_from": start + 1, "seq_to": end_seq,
            "anchor_seq": anchor_seq, "problems": p.items[:MAX_PROBLEMS], "problem_count": len(p.items)}


async def run_periodic_verify(db: AsyncSession, now: datetime | None = None, force: bool = False) -> dict | None:
    """1 日 1 回の検証（直近の範囲）。前回から VERIFY_INTERVAL 経っていなければ何もしない。結果を状態に残す"""
    now = now or utcnow()
    state = await load_state(db)
    if state is None:
        return None
    if not force and state.verify_at is not None and now - state.verify_at < VERIFY_INTERVAL:
        await db.rollback()
        return None
    result = await verify(db, recent=VERIFY_RECENT_ROWS)
    result["at"] = now.isoformat()
    await db.execute(update(AuditChainState).where(AuditChainState.id == STATE_ID).values(
        verify_at=now, verify_ok=result["ok"], verify_result=json.dumps(result, ensure_ascii=False)))
    if not result["ok"]:
        from app.services.activity import record as record_activity

        logger.error("監査ログの改ざん検知: 連鎖に問題が見つかりました（%d 件）: %s", result["problem_count"],
                     [x["text"] for x in result["problems"][:5]])
        record_activity(db, "system.audit_verify",
                        f"監査ログの連鎖の検証で問題が見つかりました（{result['problem_count']} 件）。"
                        "python -m app.tools.verify_audit で確かめてください",
                        level="error", detail={"problem_count": result["problem_count"],
                                               "problems": result["problems"][:10]})
    await db.commit()
    return result


# ---------------------------------------------------------------- 確認済みとして受け入れる


class AcceptError(ValueError):
    """受け入れられない（文はそのまま利用者に見せる）"""


async def accept(db: AsyncSession, seq: int, reason: str, actor: dict, now: datetime | None = None) -> dict:
    """検証で見つかった問題を調べ終えたあと、順番 seq までを確認済みとしてアンカーを進める（verify_audit --accept）。

    行は消さない（保持期間の削除で消える）。あわせて、いまある「対象外（0）」の行も確認済みにする（legacy_until を進める）。
    だれが（OS の利用者）・なぜ・前後のアンカーを、監査ログ（連鎖に入る）とアクティビティに残す
    """
    from app.services.activity import record as record_activity
    from app.services.audit import make_log

    now = now or utcnow()
    reason = (reason or "").strip()
    if not reason:
        raise AcceptError("理由（--reason）を書いてください")
    state = await load_state(db, lock=True)
    if state is None:
        raise AcceptError("連鎖の状態（audit_chain_state）の行がありません")
    if seq <= state.anchor_seq:
        raise AcceptError(f"順番 {seq} は、すでに確かめる範囲の前です（いまのアンカーは {state.anchor_seq}）")
    if seq > state.chained_seq:
        raise AcceptError(f"順番 {seq} はまだ連鎖に入っていません（最後の順番は {state.chained_seq}）")
    row = (await db.execute(select(*ROW_COLUMNS).where(AuditLog.chain_seq == seq).order_by(AuditLog.id).limit(1))).first()
    if row is None or row.chain_hash is None:
        raise AcceptError(f"順番 {seq} の行が無いか、ハッシュがありません。抜けの直後の、残っている行の順番を指定してください")
    # アンカーにするハッシュが、後ろの連鎖とつながっているか（書き換えでハッシュも変わった行をアンカーにしない）
    if seq == state.chained_seq:
        if row.chain_hash != state.chained_hash:
            raise AcceptError(f"順番 {seq} の記録は書き換えられています（ハッシュが状態の末尾と合いません）。次の記録が連鎖に"
                              "入ってから、その順番を指定してください")
    else:
        nxt = (await db.execute(select(*ROW_COLUMNS).where(AuditLog.chain_seq == seq + 1)
                                .order_by(AuditLog.id).limit(1))).first()
        if nxt is None or nxt.chain_hash is None:
            raise AcceptError(f"順番 {seq + 1} の行が無いか、ハッシュがありません。抜けの直後の、残っている行の順番を"
                              "指定してください")
        if compute_hash(row.chain_hash, seq + 1, nxt) != nxt.chain_hash:
            raise AcceptError(f"順番 {seq + 1} の記録が、順番 {seq} のハッシュから計算したものと合いません（順番 {seq} の"
                              f"ハッシュも書き換えられている可能性）。1 つ後ろの順番（{seq + 1}）を指定してください")
    legacy_max = (await db.execute(select(func.max(AuditLog.at)).where(AuditLog.chain_seq == 0))).scalar()
    detail = {"reason": reason[:500], **actor, "anchor_before": int(state.anchor_seq), "hash_before": state.anchor_hash,
              "anchor_after": int(seq), "hash_after": row.chain_hash}
    if legacy_max is not None and (state.legacy_until is None or legacy_max > state.legacy_until):
        detail.update(legacy_until_before=state.legacy_until.isoformat() if state.legacy_until else None,
                      legacy_until_after=legacy_max.isoformat())
        state.legacy_until = legacy_max
    state.anchor_seq, state.anchor_hash, state.accepted_seq = int(seq), row.chain_hash, int(seq)
    db.add(make_log("audit.chain_accept", username="サーバー上のコマンド", target_type="audit_chain", target_id=str(seq),
                    target_name=f"順番 {seq} まで", detail=detail))
    record_activity(db, "system.audit_accept",
                    f"監査ログの連鎖の順番 {seq} までを確認済みとして受け入れました（実行: {actor.get('os_user')}。理由: "
                    f"{reason[:200]}）", level="warning", detail=detail)
    await db.commit()
    logger.warning("監査ログの連鎖の順番 %d までを確認済みとして受け入れました（%s）", seq, actor.get("os_user"))
    return detail


# ---------------------------------------------------------------- 定期タスクの本体


async def tick(db: AsyncSession, now: datetime | None = None) -> dict:
    """worker の定期タスク（30 秒ごと）。連鎖を埋める → syslog へ送る → 1 日 1 回の検証"""
    now = now or utcnow()
    out: dict = {"chained": 0}
    if not chain_active():
        return {"disabled": True}
    out["chained"] = await fill_all(db, now)
    if syslog_enabled():
        out["forward"] = await forward(db, now)
    v = await run_periodic_verify(db, now)
    if v is not None:
        out["verify"] = {"ok": v["ok"], "problem_count": v["problem_count"]}
    return out


# ---------------------------------------------------------------- システム状態のための集計


async def status_numbers(db: AsyncSession) -> dict:
    """システム状態の 2 項目に出す数（状態の行・未計算・未送信の件数と、その最も古い時刻）。

    システム状態は 30 秒ごとに読まれるので、全体を数えない: 未送信の件数は「連鎖の末尾 - 送った位置」、
    最も古い時刻は次に送る行の時刻から出す。syslog が無効なら未送信は計算しない
    """
    state = await load_state(db)
    pending_chain = (await db.execute(select(func.count(), func.min(AuditLog.at)).where(
        AuditLog.chain_seq.is_(None)))).one()
    out = {"state": state, "pending_chain": pending_chain[0], "pending_chain_oldest": pending_chain[1]}
    if state is not None and syslog_enabled():
        # 次に送る行 = 送った位置より後ろの最小の順番（索引で 1 件。受け入れたアンカーより前の行も、残っていれば送る）
        nxt = (await db.execute(select(AuditLog.chain_seq, AuditLog.at).where(AuditLog.chain_seq > state.sent_seq)
                                .order_by(AuditLog.chain_seq).limit(1))).first()
        unsent = max(int(state.chained_seq) - (int(nxt.chain_seq) - 1), 0) if nxt is not None else 0
        oldest = [x for x in ((nxt.at if nxt is not None else None), pending_chain[1]) if x is not None]
        out.update(unsent=unsent + pending_chain[0], unsent_oldest=min(oldest, default=None))
    if state is not None and settings.AUDIT_LOG_RETENTION_DAYS:
        # 保持期間を過ぎたのに残っている（時刻の新しい記録の後ろにあり、越えて消さなかった）記録。at の索引で数える
        border = utcnow() - timedelta(days=settings.AUDIT_LOG_RETENTION_DAYS) - STUCK_GRACE
        out["stuck"] = (await db.execute(select(func.count()).select_from(AuditLog).where(
            AuditLog.at < border, AuditLog.chain_seq >= 1))).scalar_one()
    return out
