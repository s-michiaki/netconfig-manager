"""ターミナルの終了の理由（種類）

ブラウザの SSH ターミナル（api/terminal.py）が終わった・始まらなかった理由を、決まった種類のコードで 1 つ記録する。
- 監査ログ: terminal.close の detail の reason（種類）と reason_text（人が読む短い説明）。
  SSH の接続に失敗して始まらなかったときは terminal.open（失敗）の detail の reason（種類）と error（説明）
- ターミナルの記録（terminal_sessions）: end_kind（種類）と end_reason（人が読む短い説明）。
  end_kind が NULL の行は、この版より前の記録か、終了を記録できなかったもの（接続中・プロセスの異常終了）

ここでは理由を「記録する」だけで、切断の条件・タイミングは変えない。
説明の文には、パスワード・鍵・機器の出力そのもの・内部の例外の文を入れない（接続の失敗は describe_ssh_error を通した文）。
"""
import logging
import signal
import threading

import paramiko

from app.core.ssh_hostkeys import UnknownHostKeyError
from app.core.ssh_jump import JumpHostError
from app.core.ssh_keys import PrivateKeyError

# --- 始まったあとに終わった理由
USER_CLOSED = "user_closed"  # 利用者がタブ・接続を閉じた（「切断」ボタン・画面の移動・タブを閉じた）
CLIENT_LOST = "client_lost"  # ブラウザとの通信が途中で切れた（WebSocket の異常終了 1006。回線・スリープなど）
REMOTE_LOGOUT = "remote_logout"  # 機器側がセッションを正常に閉じた（exit・logout など）
CONNECTION_LOST = "connection_lost"  # 機器・回線側の予期しない切断（SSH の接続そのものが切れた。キープアライブの失敗を含む）
IDLE_TIMEOUT = "idle_timeout"  # 無操作の時間を過ぎた（services/idle.py）
ADMIN_LOGOUT = "admin_logout"  # 管理者による強制ログアウト
ACCOUNT_CHANGED = "account_changed"  # ロールの変更・無効化・削除・パスワードの変更やリセット・2 段階認証の変更
APP_LOGOUT = "app_logout"  # 本人がこのアプリからログアウトした
SERVER_SHUTDOWN = "server_shutdown"  # サーバー（API）の停止・再起動（停止の処理に入った印があるときの WebSocket の 1012）
# --- 始まらなかった理由（SSH の接続の失敗）
AUTH_FAILED = "auth_failed"  # 機器・踏み台の SSH のログインに失敗した
KEY_ERROR = "key_error"  # 機器・踏み台の秘密鍵を読み込めない（形式・パスフレーズ）
HOSTKEY_MISMATCH = "hostkey_mismatch"  # ホスト鍵が登録済みのものと一致しない
HOSTKEY_UNKNOWN = "hostkey_unknown"  # ホスト鍵が未登録（自動登録が無効）
UNREACHABLE = "unreachable"  # 接続できない（到達不能・タイムアウト・踏み台から先へつなげない）
# --- どちらでも
INTERNAL_ERROR = "internal_error"  # このアプリの内部のエラー
UNKNOWN = "unknown"  # 判定できなかった

# 認証情報が 1 つも無いときの paramiko の例外の文（paramiko/client.py の SSHClient._auth）
NO_AUTH_METHODS = "No authentication methods available"

# 種類 → 一覧・絞り込みに出す名前（frontend/src/terminalEnd.ts と合わせる）
LABELS: dict[str, str] = {
    USER_CLOSED: "利用者が切断",
    CLIENT_LOST: "ブラウザとの通信が切断",
    REMOTE_LOGOUT: "機器側で終了",
    CONNECTION_LOST: "機器・回線側の切断",
    IDLE_TIMEOUT: "無操作による切断",
    ADMIN_LOGOUT: "管理者による強制ログアウト",
    ACCOUNT_CHANGED: "アカウントの変更による切断",
    APP_LOGOUT: "本人のログアウト",
    SERVER_SHUTDOWN: "サーバーの停止・再起動",
    AUTH_FAILED: "認証の失敗",
    KEY_ERROR: "秘密鍵を読み込めない",
    HOSTKEY_MISMATCH: "ホスト鍵の不一致",
    HOSTKEY_UNKNOWN: "ホスト鍵が未登録",
    UNREACHABLE: "接続できない",
    INTERNAL_ERROR: "内部のエラー",
    UNKNOWN: "不明",
}
KINDS = tuple(LABELS)
# 絞り込みで「種類の記録が無い（この版より前の記録・終了を記録できなかった）」を選ぶ値
NONE_FILTER = "none"

# --- 強制の切断の理由の文（api/terminal.py の close_user_sessions に渡す。呼び出し元はこの定数を使う）
# 文は端末の表示（「〇〇のため、ターミナルを切断しました」）と記録の終了理由（「管理者が切断（〇〇）」など）にも使う
REVOKE_IDLE = "無操作"  # services/idle.py の CLOSE_REASON
REVOKE_ADMIN_LOGOUT = "管理者による強制ログアウト"
REVOKE_ROLE_CHANGE = "ロールの変更"
REVOKE_DEACTIVATE = "ユーザーの無効化"
REVOKE_PASSWORD_RESET = "パスワードのリセット"
REVOKE_USER_DELETE = "ユーザーの削除"
REVOKE_MFA_RESET = "2 段階認証の強制解除"
REVOKE_PASSWORD_CHANGE = "パスワードの変更"
REVOKE_MFA_ENABLE = "2 段階認証の設定"
REVOKE_MFA_DISABLE = "2 段階認証の解除"
REVOKE_LOGOUT = "ログアウト"
REVOKE_LOGOUT_ALL = "すべての端末からのログアウト"

# 理由の文 → 種類
_REVOKE_KINDS: dict[str, str] = {
    REVOKE_IDLE: IDLE_TIMEOUT,
    REVOKE_ADMIN_LOGOUT: ADMIN_LOGOUT,
    REVOKE_ROLE_CHANGE: ACCOUNT_CHANGED,
    REVOKE_DEACTIVATE: ACCOUNT_CHANGED,
    REVOKE_PASSWORD_RESET: ACCOUNT_CHANGED,
    REVOKE_USER_DELETE: ACCOUNT_CHANGED,
    REVOKE_MFA_RESET: ACCOUNT_CHANGED,
    REVOKE_PASSWORD_CHANGE: ACCOUNT_CHANGED,
    REVOKE_MFA_ENABLE: ACCOUNT_CHANGED,
    REVOKE_MFA_DISABLE: ACCOUNT_CHANGED,
    REVOKE_LOGOUT: APP_LOGOUT,
    REVOKE_LOGOUT_ALL: APP_LOGOUT,
}
# 本人の操作で切ったときの理由の文 → 記録の終了理由の「本人の〇〇で切断」の〇〇（ほかは「管理者が切断（〇〇）」）
SELF_REASONS: dict[str, str] = {
    REVOKE_PASSWORD_CHANGE: "パスワード変更",
    REVOKE_MFA_ENABLE: REVOKE_MFA_ENABLE,
    REVOKE_MFA_DISABLE: REVOKE_MFA_DISABLE,
    REVOKE_LOGOUT: REVOKE_LOGOUT,
    REVOKE_LOGOUT_ALL: REVOKE_LOGOUT_ALL,
}

# WebSocket の切断のコード
WS_CODE_SERVICE_RESTART = 1012  # uvicorn の停止（--timeout-graceful-shutdown の前に送る）
# 正常に閉じたコード: 1000（ふつうの切断）・1001（タブを閉じた・画面を移った）・1005（コードなし）
WS_CODES_NORMAL = (1000, 1001, 1005)


def revoke_kind(reason: str) -> str:
    """close_user_sessions の理由の文から種類を返す"""
    return _REVOKE_KINDS.get(reason, UNKNOWN)


# --- サーバーが停止の処理に入った印
# uvicorn は停止の合図（SIGTERM・SIGINT）を受けると、開いている WebSocket を 1012 で閉じ、アプリには切断のコード 1012 を渡す。
# ところが 1012 はクライアントも自由に送れる（独自のクライアントが送ると「サーバーの停止」と記録されてしまう。12/14 のレビュー）。
# そこで、クライアントが送ってきたコードは信用せず、この印が立っているときだけ 1012 を「サーバーの停止」にする。
# 印は、uvicorn が入れた合図の受け手を包んで立てる（install_shutdown_marker。lifespan の始めに呼ぶ）。
# 包めなかった環境（メインのスレッド以外・合図を受けられない）では、lifespan の終わり（main.py）で mark_server_stopping を呼ぶ。
# ただし uvicorn は合図を受けてから WebSocket を閉じ、そのあとで lifespan の終わりを動かすので、それでは間に合わないことが多い
# （その場合、停止で切れたターミナルは client_lost と記録される）
_logger = logging.getLogger(__name__)
_stopping = threading.Event()
_SHUTDOWN_SIGNALS = (signal.SIGTERM, signal.SIGINT)


def mark_server_stopping() -> None:
    _stopping.set()


def server_stopping() -> bool:
    return _stopping.is_set()


def install_shutdown_marker() -> bool:
    """停止の合図で印を立てるよう、いまの合図の受け手を包む（もとの受け手＝uvicorn の停止の処理もそのまま呼ぶ）。
    合図はメインのスレッドでしか受け手を変えられないので、ほかのスレッド（テストの TestClient など）では何もしない。
    返り値: 包んだか（False のときは、lifespan の終わりの mark_server_stopping だけが印を立てる）"""
    if threading.current_thread() is not threading.main_thread():
        return False
    for sig in _SHUTDOWN_SIGNALS:
        prev = signal.getsignal(sig)
        if getattr(prev, "_ncm_shutdown_marker", False):
            continue

        def handler(signum, frame, _prev=prev):
            _stopping.set()
            if callable(_prev):
                _prev(signum, frame)
            elif _prev is None or _prev == signal.SIG_DFL:
                # もとが既定の動き（終了）か、Python 以外で入れた受け手（getsignal が None）なら、既定の動きに戻して
                # 合図を上げ直す（合図を飲んでプロセスが止まらなくなる経路を残さない）。SIG_IGN（無視）は無視のまま
                signal.signal(signum, signal.SIG_DFL)
                signal.raise_signal(signum)

        handler._ncm_shutdown_marker = True  # type: ignore[attr-defined]
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError) as e:  # 合図を受けられない環境。印は lifespan の終わり（main.py）でだけ立つ
            _logger.warning("停止の合図の受け手を包めませんでした（%s）。サーバーの停止で切れたターミナルは、"
                            "終了の理由が「ブラウザとの通信が切断」と記録されることがあります", e)
            return False
    return True


def ws_disconnect_kind(code: int | None, server_stopping_now: bool | None = None) -> str:
    """ブラウザ側から WebSocket が切れたときの種類（切断のコードから）

    1012 は、サーバーが停止の処理に入っている（server_stopping）ときだけサーバーの停止。印が無い 1012 はクライアントが
    送ってきたものなので信用せず、ブラウザとの通信の切断にする。正常なコード（と、コードが無いとき）は利用者の切断。
    それ以外（1006 の異常終了・1011 のエラーなど）は、ブラウザとの通信が途中で切れたものとして扱う
    """
    stopping = server_stopping() if server_stopping_now is None else server_stopping_now
    if code == WS_CODE_SERVICE_RESTART:
        return SERVER_SHUTDOWN if stopping else CLIENT_LOST
    if code is None or code in WS_CODES_NORMAL:
        return USER_CLOSED
    return CLIENT_LOST


def connect_error_kind(e: BaseException) -> str:
    """SSH の接続（踏み台・機器）の失敗の種類。踏み台のエラーは元の例外で判定する"""
    if isinstance(e, JumpHostError):
        if e.__cause__ is None:
            return UNREACHABLE  # 踏み台との接続が切れている
        e = e.__cause__
    if isinstance(e, PrivateKeyError):
        return KEY_ERROR
    # paramiko の例外は SSHException の子なので、細かいものから順に見る
    if isinstance(e, paramiko.BadHostKeyException):
        return HOSTKEY_MISMATCH
    if isinstance(e, UnknownHostKeyError):
        return HOSTKEY_UNKNOWN
    if isinstance(e, paramiko.AuthenticationException):
        return AUTH_FAILED
    if type(e) is paramiko.SSHException and str(e) == NO_AUTH_METHODS:
        # 認証情報（パスワード・鍵）が 1 つも無く、試せなかった。paramiko はこの場合に専用の型を持たず、
        # SSHClient._auth が素の SSHException をこの文で投げるので、ここだけは文で判定する
        return AUTH_FAILED
    if isinstance(e, paramiko.IncompatiblePeer):
        return INTERNAL_ERROR  # 暗号方式などの合意の失敗（機器には届いている。このアプリ側の対応の問題として扱う）
    if isinstance(e, OSError) and getattr(e, "filename", None) is not None:
        # ファイルの名前つきの OSError は、このサーバーのファイル（known_hosts など）の読み書きの失敗。
        # 通信のエラー（接続の拒否・到達不能）には名前が付かない
        return INTERNAL_ERROR
    if isinstance(e, (TimeoutError, OSError, EOFError, paramiko.SSHException)):
        return UNREACHABLE  # 到達不能・タイムアウト・バナーが来ない・踏み台から先へつなげない（ChannelException）
    return INTERNAL_ERROR


def remote_end_kind(channel: paramiko.Channel) -> str:
    """機器からの出力が終わった（recv が空を返した）ときに、正常な終了か回線側の切断かを見分ける（待たない）

    相手から EOF・終了コード（exit-status）・CLOSE のどれかを受けていれば、機器が閉じた（REMOTE_LOGOUT）。
    paramiko は相手の CLOSE を受けると（Channel._handle_close → _close_internal → _send_eof）こちらの EOF を送って
    eof_sent を立てる。SSH の接続ごと落ちたとき（Transport の終了 → Channel._unlink → _set_closed）は立てない。
    こちらから閉じたとき（利用者の切断・強制の切断）も eof_sent は立つが、そのときは呼び出し側が先に停止の印を立てて
    いて、この判定をしない（api/terminal.py の read_from_ssh）
    """
    if channel.eof_received or channel.exit_status != -1 or channel.eof_sent:
        return REMOTE_LOGOUT
    return CONNECTION_LOST


def describe_revoked(reason: str) -> str:
    """強制的に切ったときの、記録の終了理由の説明（今までの文言のまま）"""
    if reason == REVOKE_IDLE:
        return LABELS[IDLE_TIMEOUT]
    if reason in SELF_REASONS:
        return f"本人の{SELF_REASONS[reason]}で切断"
    return f"管理者が切断（{reason}）"


def describe(kind: str) -> str:
    """種類の説明（記録の終了理由）。強制的に切ったときは describe_revoked"""
    return LABELS.get(kind, LABELS[UNKNOWN])
