import re
from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import Depends, HTTPException, Request, WebSocketException, status
from fastapi.requests import HTTPConnection
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.token_policy import READ_METHODS, token_allowed
from app.core.config import settings
from app.core.database import AsyncSessionLocal, get_db
from app.core.permissions import TOKEN_SCOPE_FULL, Perm, token_permissions
from app.core.security import decode_access_token, password_fingerprint
from app.core.timeutil import utcnow
from app.models.user import User
from app.services import api_tokens, idle, login_limit, sessions

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/token")

SESSION_REQUIRED = "この操作は API トークンでは行えません。ログインして操作してください"

# 求められたパスワードの変更（users.must_change_password。初期管理者・管理者のリセットのあと）。
# true の間に使える API は下の一覧だけ。ほかは 403 と決まった理由
# （ヘッダー X-Password-Change: required。画面はこれを見てパスワード変更の画面を出す）
PASSWORD_CHANGE_DETAIL = ("パスワードを変更してください（初期のパスワード・管理者が設定したパスワードのままです。"
                          "変更するまで、ほかの操作はできません）")
PASSWORD_CHANGE_TOKEN_DETAIL = ("この利用者は求められたパスワードの変更が済んでいないため、API トークンは使えません。"
                                "画面でログインしてパスワードを変更してください")
PASSWORD_CHANGE_HEADER = "X-Password-Change"
PASSWORD_CHANGE_CODE = "required"
PASSWORD_CHANGE_ALLOWED = frozenset({
    ("GET", "/api/auth/me"),
    ("POST", "/api/auth/change-password"),
    ("POST", "/api/auth/logout"),
    ("POST", "/api/auth/logout-all"),
    ("POST", "/api/auth/activity"),  # 無操作のログアウトの数え直し（変更の画面を開いたまま切れないように）
})


# JSON の中の NUL（\u0000）。前の \ が偶数個のものだけ（\\u0000 は「\u0000」という 6 文字で、NUL ではない）
_JSON_NUL = re.compile(rb"(?<!\\)(?:\\\\)*\\u0000")
_FORM_TYPES = ("multipart/form-data", "application/x-www-form-urlencoded")
# 本文を調べない API。ログインの NUL を含むユーザー名は、存在しないユーザー名と同じ 401 にし、回数も数える（api/auth.py）
_NUL_BODY_EXEMPT = frozenset({"/api/auth/token"})


async def reject_nul(conn: HTTPConnection) -> None:
    """URL のパス・クエリ・本文のどこかに NUL があれば 422 にする（main.py で、すべての API の最初に付ける）。

    NUL は PostgreSQL の文字列に入れられず、検索・保存のどちらでも DB のエラー（500）になる。
    本文は FastAPI が読み終えたもの（request に残っている）を見るだけで、読み直さない。JSON は解釈せずにバイト列のまま探すので、
    大きな本文でも遅くならない。アップロードしたファイルの中身は見ない（CSV の取り込みは、文字コードの誤りとして自分で断る）
    """
    query = conn.scope.get("query_string", b"")
    found = "\x00" in conn.scope["path"] or b"%00" in query or b"\x00" in query
    if conn.scope["type"] == "websocket":
        if found:
            raise WebSocketException(code=status.WS_1008_POLICY_VIOLATION)
        return
    # 本文を使わない API（body_field が無い）では、本文を読まない
    if not found and getattr(conn.scope.get("route"), "body_field", None) and conn.scope["path"] not in _NUL_BODY_EXEMPT:
        found = await _body_has_nul(conn)
    if found:
        raise HTTPException(status_code=422, detail="使えない文字（NUL）が含まれています")


async def _body_has_nul(request: Request) -> bool:
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() in _FORM_TYPES:
        return any("\x00" in key or "\x00" in (v if isinstance(v, str) else v.filename or "")
                   for key, v in (await request.form()).multi_items())
    body = await request.body()
    # そのままの NUL は JSON では使えない（UTF-16 の本文も、ここで断る）
    return b"\x00" in body or (b"\\u0000" in body and _JSON_NUL.search(body) is not None)


class IdleExpired(Exception):
    """無操作の時間を過ぎたログイン（services/idle.py）。画面が理由を出せるよう、ほかの 401 と分ける"""


async def _load_active_user(db: AsyncSession, token: str, ip: str | None = None) -> User | None:
    """有効なログインのトークンなら利用者を返す。無操作の時間を過ぎていれば IdleExpired"""
    # API トークン（ncm_…）はここでは受け付けない（WebSocket などはログインのトークンだけ）
    if api_tokens.looks_like_token(token):
        return None
    payload = decode_access_token(token)
    # purpose 付き（2 段階認証の途中の印など）はログインのトークンとして使わせない
    if not payload or not payload.get("sub") or payload.get("purpose"):
        return None
    user = await db.get(User, payload["sub"])
    if user is None or not user.is_active:
        return None
    # パスワード変更・リセット後は、それ以前に発行されたトークンを無効にする
    if payload.get("pwv") != password_fingerprint(user.hashed_password):
        return None
    # 管理者による強制ログアウト・無効化の後は、それ以前に発行されたトークンを無効にする
    # （tv を持たない以前のトークンは 0 とみなす。列の既定値も 0 なので、更新直後にログイン中の人は切れない）
    try:
        tv = int(payload.get("tv", 0))
    except (TypeError, ValueError):
        return None
    if tv != (user.token_version or 0):
        return None
    # 本人がログアウトしたトークン（services/sessions.py。Redis に期限つきで残す）
    if await sessions.is_revoked(token):
        # 無操作で失効させたものなら、そのあとの要求にも理由を返す（ほかのタブも理由つきでログイン画面へ）
        if await idle.is_expired(token, payload):
            raise IdleExpired
        return None
    # 無操作の時間（IDLE_TIMEOUT_MIN。ふつうの要求では時刻を進めない。進めるのはログインと /api/auth/activity）
    if not await idle.enforce(user, token, payload, ip):
        raise IdleExpired
    return user


def _unauthorized(detail: str = "認証情報が無効です") -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def password_change_required(detail: str = PASSWORD_CHANGE_DETAIL) -> HTTPException:
    """初回のパスワード変更が済んでいない利用者の 403（画面は X-Password-Change を見て、変更の画面を出す）"""
    return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail,
                         headers={PASSWORD_CHANGE_HEADER: PASSWORD_CHANGE_CODE})


def _idle_unauthorized() -> HTTPException:
    """無操作でログアウトしたときの 401（画面は X-Logout-Reason を見て、ログイン画面に理由を出す）"""
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=idle.DETAIL,
                         headers={"WWW-Authenticate": "Bearer", "X-Logout-Reason": idle.REASON_CODE})


async def _load_api_token_user(request: Request, db: AsyncSession, value: str) -> User:
    """API トークン（ncm_…）で認証する。値そのものはログ・監査ログ・例外の文言に出さない"""
    from app.services.audit import client_ip, make_log, record_now  # audit.py がこのファイルを読むため、ここで読む

    if not settings.API_TOKENS_ENABLED:
        raise _unauthorized("API トークンは使えない設定です（API_TOKENS_ENABLED）")
    ip = client_ip(request)
    t = await api_tokens.find(db, value)
    if t is None:
        # 照合に失敗したトークンだけを、ログインとは別のカウンタで数える。続いた接続元は一時的に 429
        # （正しいトークンはロック中でも通す。ログインのロックにも影響させない）
        wait, newly = await login_limit.token_failure(ip)
        if newly:
            await record_now(db, make_log("auth.login_locked", ip=ip, success=False,
                                          detail={"unit": "接続元（API トークン）", "minutes": -(-wait // 60)}))
        if wait:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"不正な API トークンが続いたため、一時的に受け付けません。{-(-wait // 60)} 分ほど待ってから"
                       "再度お試しください",
                headers={"Retry-After": str(wait)},
            )
        raise _unauthorized()
    now = utcnow()
    if not api_tokens.is_active(t, now):
        raise _unauthorized("API トークンが失効しているか、期限が切れています")
    user = await db.get(User, t.user_id)
    if user is None or not user.is_active:
        raise _unauthorized()
    # 最初のパスワードの変更が済むまでは、発行済みのトークンも使わせない（どの API も）
    if user.must_change_password:
        raise password_change_required(PASSWORD_CHANGE_TOKEN_DETAIL)
    if not token_allowed(request):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=SESSION_REQUIRED)
    if t.scope != TOKEN_SCOPE_FULL and request.method not in READ_METHODS:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="読み取り専用（read）の API トークンでは、この操作は行えません")
    if api_tokens.touch(t, ip, now):
        await db.commit()
    user.api_token = t
    return user


async def get_current_user(
    request: Request, token: str = Depends(oauth2_scheme), db: AsyncSession = Depends(get_db)
) -> User:
    if api_tokens.looks_like_token(token):
        return await _load_api_token_user(request, db, token)
    from app.services.audit import client_ip  # audit.py がこのファイルを読むため、ここで読む

    try:
        user = await _load_active_user(db, token, client_ip(request))
    except IdleExpired:
        raise _idle_unauthorized() from None
    if user is None:
        raise _unauthorized()
    if user.must_change_password and (request.method, request.url.path) not in PASSWORD_CHANGE_ALLOWED:
        raise password_change_required()
    return user


async def require_session(user: User = Depends(get_current_user)) -> User:
    """ログインのセッションでだけ通す（API トークンでは 403）。

    トークンで呼べる API は token_policy.TOKEN_ALLOWED の一覧で決まる（既定は不可）。
    これは、発行・パスワード変更などトークンで絶対に使わせないものに、念のため重ねて付ける
    """
    if user.api_token is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=SESSION_REQUIRED)
    return user


def effective_permissions(user: User) -> frozenset[Perm]:
    """このリクエストで使える権限（API トークンなら、その範囲で絞ったもの）"""
    return token_permissions(user.role, user.api_token.scope if user.api_token is not None else None)


def can_read_secrets(user: User) -> bool:
    """コンフィグのログインのパスワード・ハッシュを伏せずに返してよいか（CONFIG_READ_SECRET。API トークンは範囲でも絞る）"""
    return Perm.CONFIG_READ_SECRET in effective_permissions(user)


REDACTION_FAILED = "パスワードを伏せる処理に失敗したため、内容を返せません。管理者に連絡してください"


async def redact_or_fail(fn: Callable[..., Any], *args: Any) -> Any:
    """伏せ字の処理（services/config_redact.py）をスレッドで行う。失敗したら本文を返さずに 500 にする"""
    from fastapi.concurrency import run_in_threadpool

    from app.services.config_redact import RedactionError

    try:
        return await run_in_threadpool(fn, *args)
    except RedactionError as e:
        raise HTTPException(status_code=500, detail=REDACTION_FAILED) from e


def require(perm: Perm) -> Callable[..., Coroutine[Any, Any, User]]:
    """指定した権限を持つユーザーだけを通す依存関係

    使い方: @router.post("/", dependencies=[Depends(require(Perm.DEVICE_WRITE))])
    API トークンのときは、トークンの範囲（read / full）でも絞る（判定のたびにいまのロールを見る）
    """

    async def checker(user: User = Depends(get_current_user)) -> User:
        if perm not in effective_permissions(user):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="この操作を行う権限がありません",
            )
        return user

    checker.perm = perm  # token_policy が「トークンで呼べる API が要求する権限」を集めるときに見る
    return checker


async def authenticate_token(token: str) -> User | None:
    """WebSocket など Depends が使いにくい場所向け。ログインのトークンだけを受け付ける（API トークンは None）"""
    return (await authenticate_ws(token))[0]


async def authenticate_ws(token: str, ip: str | None = None) -> tuple[User | None, str]:
    """WebSocket の認証。（利用者か None, 断るときの close の reason: "unauthorized" / "idle_timeout"）"""
    async with AsyncSessionLocal() as db:
        try:
            user = await _load_active_user(db, token, ip)
        except IdleExpired:
            return None, idle.REASON_CODE
    # 初回のパスワード変更が済むまでは、ターミナル・Ping 監視も使わせない
    if user is not None and user.must_change_password:
        return None, "password_change_required"
    return user, "unauthorized"
