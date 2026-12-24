"""
認証エンドポイント
ユーザーはDBで管理し、初回起動時に ADMIN_USERNAME / ADMIN_PASSWORD から管理者を作成する。

2 段階認証（ワンタイムパスワード。app/core/totp.py）
- 本人が「アカウント」画面で設定する（/mfa/setup → 認証アプリで読み取り → /mfa/enable でコードを確認）。
  設定すると予備コード（10 個・1 回ずつ使える）を 1 度だけ表示する
- 設定した人のログインは 2 段階: /token でパスワードを確かめると mfa_token（5 分・API には使えない）を返し、
  /mfa/verify でワンタイムパスワード（または予備コード）を確かめてからトークンを発行する。
  コードの誤りもログインの失敗として数え、続けば一時停止する（パスワードが漏れていてもコードを総当たりさせない）
- 管理者は本人に代わって解除できる（認証アプリを無くしたとき。users.py の /{id}/mfa-reset）
"""

import json
import logging
import secrets
from typing import Annotated, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import AfterValidator, BaseModel, StringConstraints
from sqlalchemy import false, func, or_, select, true, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from app.api.deps import effective_permissions, get_current_user, oauth2_scheme, require_session
from app.api.terminal import close_user_sessions
from app.api.token_policy import token_route_perms
from app.core import totp
from app.core.config import settings
from app.core.database import get_db
from app.core.permissions import ROLE_LABELS, Perm, Role
from app.core.security import (
    DUMMY_HASH,
    MAX_PASSWORD_BYTES,
    create_access_token,
    create_mfa_token,
    decode_access_token,
    hash_password,
    password_fingerprint,
    verify_password,
)
from app.core.timeutil import utcnow
from app.models.user import User
from app.services import api_tokens, idle, login_limit, sessions, terminal_end, user_activity
from app.services.audit import client_ip, make_log, record_now

logger = logging.getLogger(__name__)
router = APIRouter()


async def _issue(user: User) -> str:
    """ログインのトークンを発行し、無操作の時間をここから数え始める（services/idle.py）"""
    token = create_access_token(user.id, user.hashed_password, user.token_version)
    await idle.start(token)
    return token


class Token(BaseModel):
    access_token: str | None = None  # 2 段階認証が必要なときは None（mfa_token でコードを送る）
    token_type: str = "bearer"
    mfa_required: bool = False
    mfa_token: str | None = None


def _check_password_bytes(v: str) -> str:
    if len(v.encode()) > MAX_PASSWORD_BYTES:
        raise ValueError(f"パスワードは{MAX_PASSWORD_BYTES}バイト以内にしてください")
    return v


# 新しく設定するパスワードの共通ルール（ユーザー管理APIでも使う）
NewPassword = Annotated[str, StringConstraints(min_length=10), AfterValidator(_check_password_bytes)]


class UserInfo(BaseModel):
    id: str
    username: str
    role: str
    role_label: str
    permissions: list[str]
    mfa_enabled: bool = False
    # API トークンで呼んだときは、その範囲（read / full）。permissions もその範囲で絞ったもの
    api_token_scope: str | None = None
    # 無操作でログアウトするまでの分（IDLE_TIMEOUT_MIN。0 は無効。API トークンは対象外なので 0）
    idle_timeout_min: int = 0
    # パスワードの変更が必要（初期管理者の最初のログイン・管理者のリセットのあと）。
    # true の間は、変更の画面だけが使える（app/api/deps.py）
    must_change_password: bool = False


class PasswordChange(BaseModel):
    current_password: str
    new_password: NewPassword
    revoke_api_tokens: bool = False  # API トークンもすべて失効させる（漏れた疑いがあるとき）


def user_info(user: User, token_perms: frozenset | None = None) -> UserInfo:
    """token_perms: API トークンのときに、トークンで呼べる API が要求する権限（これと重なるものだけ返す）"""
    try:
        label = ROLE_LABELS[Role(user.role)]
    except ValueError:
        label = user.role
    return UserInfo(
        id=user.id,
        username=user.username,
        role=user.role,
        role_label=label,
        permissions=sorted(p.value for p in effective_permissions(user)
                           if user.api_token is None or token_perms is None or p in token_perms
                           # 伏せない閲覧はそれだけで呼ぶ API が無いので、コンフィグの閲覧ができるなら一緒に返す
                           or (p == Perm.CONFIG_READ_SECRET and Perm.CONFIG_READ in token_perms)),
        mfa_enabled=bool(user.mfa_enabled),
        api_token_scope=user.api_token.scope if user.api_token is not None else None,
        idle_timeout_min=settings.IDLE_TIMEOUT_MIN if user.api_token is None else 0,
        must_change_password=bool(user.must_change_password),
    )


@router.post("/token", response_model=Token)
async def login(
    request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: AsyncSession = Depends(get_db)
):
    ip = client_ip(request)
    # NUL は PostgreSQL の文字列に入れられない（検索も監査ログの保存も DB のエラーになる）。そのようなユーザー名は
    # 存在しないので、検索せずに「存在しないユーザー名」と同じに扱う（試行の数え方・照合の時間・応答も同じ）
    has_nul = "\x00" in form_data.username
    log_name = form_data.username.replace("\x00", "\ufffd")[:64]
    # 照合の前に試行を数え、上限を超えたらパスワードを照合せずに止める（存在しないユーザー名でも同じ応答）。
    # 照合の後に数えると、同時に送られた大量のリクエストがすべて照合まで進んでしまう
    wait, newly = await login_limit.begin_attempt(form_data.username, ip)
    if newly:
        await record_now(
            db,
            make_log(
                "auth.login_locked", username=log_name, ip=ip, success=False,
                detail={"unit": "接続元" if newly == ["ip"] else "ユーザー名と接続元" if newly == ["user"] else "両方",
                        "minutes": -(-wait // 60)},
            ),
        )
    if wait:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"ログインの失敗が続いたため、一時的にログインできません。{-(-wait // 60)} 分ほど待ってから再度お試しください",
            headers={"Retry-After": str(wait)},
        )
    user = None
    if not has_nul:
        user = (await db.execute(select(User).where(User.username == form_data.username))).scalar_one_or_none()
    hashed = user.hashed_password if user else DUMMY_HASH
    # bcrypt は重い処理なのでイベントループを塞がないようスレッドで実行
    ok = await run_in_threadpool(verify_password, form_data.password, hashed)
    if not user or not ok or not user.is_active:
        reason = "ユーザーが存在しない" if not user else "無効なユーザー" if ok else "パスワード誤り"
        await record_now(
            db,
            make_log(
                "auth.login_failed", username=log_name, ip=ip,
                detail={"reason": reason}, success=False,
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="ユーザー名またはパスワードが正しくありません",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if user.mfa_enabled and user.mfa_secret:
        # 失敗の回数はまだ消さない（コードの確認が済んでから消す）
        return {"mfa_required": True, "mfa_token": create_mfa_token(user.id, user.hashed_password, user.token_version)}
    await login_limit.record_success(form_data.username, ip)
    await record_now(db, make_log("auth.login", user=user, ip=ip))
    token = await _issue(user)
    await user_activity.record_login(user.id, ip)
    return {"access_token": token, "token_type": "bearer"}


class MfaVerify(BaseModel):
    mfa_token: str
    code: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=32)]


async def consume_code(db: AsyncSession, user: User, code: str, *, allow_recovery: bool = True) -> str | None:
    """ワンタイムパスワードか予備コードを確かめ、正しければ使用済みにして、使った種類（totp / recovery）を返す。

    「使用済みにする」は条件付きの UPDATE 1 つで不可分に行い、更新できた 1 件だけを通す（同じコードを同時に
    2 回送っても、通るのは 1 回だけ）。
    - ワンタイムパスワード: 最後に使った時間枠（users.mfa_last_step）より新しい枠のときだけ、その枠に進める
      （WHERE mfa_last_step IS NULL OR mfa_last_step < 枠）
    - 予備コード: 読んだときの一覧（users.mfa_recovery）のままのときだけ、使ったコードを除いた一覧に置き換える。
      ほかの要求が先に一覧を変えていたら、読み直してやり直す（別の予備コードを同時に使った場合も通す）
    PostgreSQL（READ COMMITTED）では、後の側の UPDATE は先の側の行ロックを commit まで待ち、commit 後の行で
    条件を評価し直す。SQLite は書き込みが直列になる。どちらも後の側は 0 件になり、誤りと同じ扱いになる。
    行ロックは呼び出し側の commit・rollback まで持つ（呼び出し側はすぐに commit する）。
    allow_recovery=False: 予備コードは受け付けない（使用済みにもしない）
    """
    t = User.__table__
    if totp.looks_like_recovery(code):
        if not allow_recovery:
            return None
        h = totp.hash_recovery(code)
        for _ in range(3):
            stored = user.mfa_recovery
            hashes = json.loads(stored or "[]")
            if h not in hashes:
                return None
            hashes.remove(h)
            remaining = json.dumps(hashes)
            done = await db.execute(update(t).where(t.c.id == user.id, t.c.mfa_enabled == true(),
                                                    t.c.mfa_recovery == stored).values(mfa_recovery=remaining))
            if done.rowcount == 1:
                set_committed_value(user, "mfa_recovery", remaining)
                return "recovery"
            # ほかの要求が先に一覧を変えた（予備コードを使った・作り直した・解除した）: 読み直す
            # （3 回とも競り負けたら、誤りと同じ扱い＝ログインなら 401。外からは正誤の区別がつかない）
            fresh = (await db.execute(select(t.c.mfa_recovery).where(t.c.id == user.id))).scalar_one_or_none()
            set_committed_value(user, "mfa_recovery", fresh)
        return None
    step = totp.verify(user.mfa_secret or "", code, user.mfa_last_step)
    if step is None:
        return None
    done = await db.execute(update(t).where(
        t.c.id == user.id, t.c.mfa_enabled == true(),
        or_(t.c.mfa_last_step.is_(None), t.c.mfa_last_step < step)).values(mfa_last_step=step))
    if done.rowcount != 1:
        return None  # 同じ時間枠（またはもっと新しい枠）のコードを、ほかの要求が先に使った
    set_committed_value(user, "mfa_last_step", step)
    return "totp"


@router.post("/mfa/verify", response_model=Token)
async def mfa_verify(request: Request, payload: MfaVerify, db: AsyncSession = Depends(get_db)):
    """2 段階認証の 2 段目: ワンタイムパスワード（または予備コード）を確かめてトークンを発行する"""
    ip = client_ip(request)
    claims = decode_access_token(payload.mfa_token)
    user = await db.get(User, claims["sub"]) if claims and claims.get("purpose") == "mfa" and claims.get("sub") else None
    if (user is None or not user.is_active or not user.mfa_enabled
            or claims.get("pwv") != password_fingerprint(user.hashed_password)
            or int(claims.get("tv", 0)) != (user.token_version or 0)):
        raise HTTPException(status_code=401, detail="時間が経ったため、もう一度ユーザー名とパスワードを入力してください")
    wait, newly = await login_limit.begin_attempt(user.username, ip)
    if newly:
        await record_now(db, make_log("auth.login_locked", username=user.username, ip=ip, success=False,
                                      detail={"unit": "ワンタイムパスワード", "minutes": -(-wait // 60)}))
    if wait:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"ログインの失敗が続いたため、一時的にログインできません。{-(-wait // 60)} 分ほど待ってから再度お試しください",
            headers={"Retry-After": str(wait)},
        )
    kind = await consume_code(db, user, payload.code)
    if kind is None:
        await record_now(db, make_log("auth.login_failed", username=user.username, ip=ip, success=False,
                                      detail={"reason": "ワンタイムパスワード誤り"}))
        raise HTTPException(status_code=401, detail="確認コードが正しくありません")
    # パスワードの確認（/token）と、この確認コードの 2 回分を戻す（#13。1 回分だけだと接続元の回数が増えて残る）
    await login_limit.record_success(user.username, ip, attempts=2)
    detail = {"mfa": "予備コード", "recovery_left": len(json.loads(user.mfa_recovery or "[]"))} if kind == "recovery" \
        else {"mfa": "ワンタイムパスワード"}
    db.add(make_log("auth.login", user=user, ip=ip, detail=detail))
    await db.commit()
    token = await _issue(user)
    await user_activity.record_login(user.id, ip)
    return {"access_token": token, "token_type": "bearer"}


class MfaSetup(BaseModel):
    secret: str
    uri: str
    qr_svg: str


class MfaCode(BaseModel):
    code: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=32)]


class MfaDisable(MfaCode):
    password: str


class PasswordConfirm(BaseModel):
    """重い操作の前の本人の確認（いまのパスワード）"""

    password: str


class RecoveryCodes(BaseModel):
    recovery_codes: list[str]
    # 2 段階認証を有効にしたときは、それまでのトークンが使えなくなるので、新しいトークンを返す
    access_token: str | None = None


# ---------------------------------------------------------------- 本人の確認のやり直し（step-up）
# パスワード・確認コードを照合する API は、ログインと同じ回数の制限（login_limit）の中で照合する（#28）。
# 漏れたログインのトークンから総当たりさせないため。成功したら、その試行は数えない（正しい利用者を締め出さない）


def _locked(wait: int) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=f"確認の誤りが続いたため、一時的に操作できません。{-(-wait // 60)} 分ほど待ってから再度お試しください",
        headers={"Retry-After": str(wait)},
    )


async def begin_step_up(db: AsyncSession, user: User, ip: str | None, what: str) -> None:
    """照合の前に試行を数える。上限を超えていたら照合せずに 429（ロックの開始は監査ログに残す）"""
    wait, newly = await login_limit.begin_attempt(user.username, ip, per_ip=False)
    if newly:
        await record_now(db, make_log("auth.login_locked", user=user, ip=ip, success=False,
                                      detail={"unit": f"本人の確認（{what}）", "minutes": -(-wait // 60)}))
    if wait:
        raise _locked(wait)


async def confirm_password(db: AsyncSession, request: Request, user: User, password: str, *, action: str,
                           what: str, status_code: int = 422, target: dict | None = None) -> None:
    """いまのパスワードで本人を確かめる（回数の制限つき）。誤りは action の失敗として監査ログに残す。

    呼ぶのは DB を変える前（誤りの記録で commit するため）
    """
    ip = client_ip(request)
    await begin_step_up(db, user, ip, what)
    if not await run_in_threadpool(verify_password, password, user.hashed_password):
        await record_now(db, make_log(action, user=user, ip=ip, success=False, **(target or {}),
                                      detail={"reason": "パスワード誤り", "step": what}))
        raise HTTPException(status_code=status_code, detail="パスワードが正しくありません")
    await login_limit.step_up_success(user.username, ip)


async def _close_sessions_for_self(background: BackgroundTasks, user: User, reason: str, token: str) -> None:
    """本人の操作で、開いているターミナル・Ping 監視を切る。

    - ほかの端末（操作に使ったトークン以外）で開いたもの: 応答の**前**に 4401 で切る（後回しの処理が動かない経路でも残さない）
    - 操作に使ったトークンで開いたもの: 応答（新しいトークン・予備コード）を返した**あと**に 4409 で切る。先に切ると、
      同じブラウザの Ping 監視などの画面が、新しいトークンを受け取る前に古いトークンのままログイン画面へ移ってしまう
    """
    key = sessions.token_key(token)
    await close_user_sessions(user.id, reason, exclude_key=key)
    background.add_task(close_user_sessions, user.id, reason, token_key=key, refreshed_key=key)


async def bump_token_version(db: AsyncSession, user: User) -> int:
    """トークンの世代（users.token_version）を 1 つ上げ、それまでに発行したログインのトークンを無効にする。

    手元の値ではなく DB の値に +1 する UPDATE 1 つで行う（読んだ値＋1 を書くと、同時の 2 つの操作がどちらも同じ値を
    書いたり、古い値を読んだ長い要求があとから書いて値が戻り、無効にしたはずのトークンが再び使えたりするため）。
    新しい値は RETURNING（PostgreSQL・SQLite 3.35 以降）か、使えなければ読み直しで受け取り、手元の User に反映する
    （このあとで発行するトークンに入れるため）。行ロックは呼び出し側の commit・rollback まで持つ。commit は呼び出し側
    """
    t = User.__table__
    stmt = update(t).where(t.c.id == user.id).values(token_version=func.coalesce(t.c.token_version, 0) + 1)
    if db.get_bind().dialect.update_returning:
        version = (await db.execute(stmt.returning(t.c.token_version))).scalar_one()
    else:
        await db.execute(stmt)
        version = (await db.execute(select(t.c.token_version).where(t.c.id == user.id))).scalar_one()
    set_committed_value(user, "token_version", version)
    return version


def _self_target(user: User) -> dict:
    return {"target_type": "user", "target_id": user.id, "target_name": user.username}


@router.post("/mfa/setup", response_model=MfaSetup)
async def mfa_setup(
    request: Request, payload: PasswordConfirm, user: User = Depends(require_session), db: AsyncSession = Depends(get_db)
):
    """2 段階認証の設定を始める（新しい秘密鍵を作り、認証アプリで読み取る QR コードを返す。まだ有効にはしない）。

    パスワードを入れ直す（漏れたログインのトークンから、攻撃者が自分の認証アプリを登録して本人を締め出せないように。#29）
    """
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="2 段階認証は設定済みです（設定し直すときは、いったん解除してください）")
    await confirm_password(db, request, user, payload.password, action="auth.mfa_enable", what="2 段階認証の設定",
                           target=_self_target(user))
    secret = totp.new_secret()
    # まだ有効でないときだけ書く（同時に有効化が済んだあとで、使われない設定中の秘密鍵を残さない）
    t = User.__table__
    done = await db.execute(update(t).where(t.c.id == user.id, t.c.mfa_enabled == false()).values(mfa_pending=secret))
    if done.rowcount != 1:
        # rollback のあとは利用者の属性が読めないので、記録は先に作る
        log = make_log("auth.mfa_enable", user=user, ip=client_ip(request), success=False, **_self_target(user),
                       detail={"reason": "処理中に、2 段階認証がほかの操作で有効になった", "step": "2 段階認証の設定"})
        await db.rollback()
        await record_now(db, log)
        raise HTTPException(status_code=409, detail="2 段階認証は設定済みです（設定し直すときは、いったん解除してください）")
    set_committed_value(user, "mfa_pending", secret)
    await db.commit()
    uri = totp.provisioning_uri(secret, user.username, settings.MFA_ISSUER)
    return MfaSetup(secret=secret, uri=uri, qr_svg=totp.qr_svg(uri))


@router.post("/mfa/enable", response_model=RecoveryCodes)
async def mfa_enable(
    request: Request, payload: MfaCode, background: BackgroundTasks, token: str = Depends(oauth2_scheme),
    user: User = Depends(require_session), db: AsyncSession = Depends(get_db),
):
    """認証アプリに表示されたコードで確認して、2 段階認証を有効にする。予備コードを返す（この 1 回だけ表示）。

    それまでのログインのトークン（2 段階認証を通っていないもの）は使えなくする。自分には新しいトークンを返す
    """
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="2 段階認証は設定済みです")
    if not user.mfa_pending:
        raise HTTPException(status_code=409, detail="先に「設定を始める」で QR コードを表示してください")
    # コードの照合も、ほかの本人の確認と同じ回数の制限の中で行う
    ip = client_ip(request)
    await begin_step_up(db, user, ip, "2 段階認証の有効化")
    step = totp.verify(user.mfa_pending, payload.code)
    if step is None:
        await record_now(db, make_log("auth.mfa_enable", user=user, ip=ip, success=False, **_self_target(user),
                                      detail={"reason": "確認コード誤り"}))
        raise HTTPException(status_code=422,
                            detail="確認コードが正しくありません（認証アプリの時刻がずれていないかも確認してください）")
    await login_limit.step_up_success(user.username, ip)
    # 有効にするのは 1 回だけ（同じコードで同時に 2 回送ると、両方が別々の予備コードを返し、先に返した方の予備コードが
    # 使えなくなる）。まだ有効でない行だけを有効にする条件付きの UPDATE で不可分に行い、後の側は 409
    t = User.__table__
    done = await db.execute(update(t).where(t.c.id == user.id, t.c.mfa_enabled == false()).values(mfa_enabled=True))
    if done.rowcount != 1:
        # rollback のあとは利用者の属性が読めないので、記録は先に作る
        log = make_log("auth.mfa_enable", user=user, ip=ip, success=False, **_self_target(user),
                       detail={"reason": "処理中に、2 段階認証がほかの操作で有効になった", "step": "2 段階認証の有効化"})
        await db.rollback()
        await record_now(db, log)
        raise HTTPException(status_code=409, detail="2 段階認証は設定済みです")
    set_committed_value(user, "mfa_enabled", True)
    codes = totp.new_recovery_codes()
    user.mfa_secret, user.mfa_pending, user.mfa_last_step = user.mfa_pending, None, step
    user.mfa_enabled_at = utcnow()
    user.mfa_recovery = json.dumps([totp.hash_recovery(c) for c in codes])
    await bump_token_version(db, user)
    db.add(make_log("auth.mfa_enable", user=user, ip=client_ip(request), **_self_target(user)))
    await db.commit()  # 失効（tv の +1）は応答の前に確定させる
    await _close_sessions_for_self(background, user, terminal_end.REVOKE_MFA_ENABLE, token)
    logger.info("2 段階認証を有効にしました user=%s", user.username)
    return RecoveryCodes(recovery_codes=codes, access_token=await _issue(user))


@router.post("/mfa/recovery-codes", response_model=RecoveryCodes)
async def mfa_new_recovery_codes(
    request: Request, payload: MfaCode, user: User = Depends(require_session), db: AsyncSession = Depends(get_db)
):
    """予備コードを作り直す（以前の予備コードは使えなくなる）。いまのワンタイムパスワードで確認する（回数の制限つき）"""
    if not user.mfa_enabled:
        raise HTTPException(status_code=409, detail="2 段階認証を設定していません")
    ip = client_ip(request)
    await begin_step_up(db, user, ip, "予備コードの作り直し")
    if await consume_code(db, user, payload.code, allow_recovery=False) is None:
        await record_now(db, make_log("auth.mfa_recovery", user=user, ip=ip, success=False, **_self_target(user),
                                      detail={"reason": "確認コード誤り"}))
        raise HTTPException(status_code=422, detail="確認コードが正しくありません（認証アプリのコードを入力してください）")
    await login_limit.step_up_success(user.username, ip)
    codes = totp.new_recovery_codes()
    user.mfa_recovery = json.dumps([totp.hash_recovery(c) for c in codes])
    db.add(make_log("auth.mfa_recovery", user=user, ip=ip, **_self_target(user)))
    await db.commit()
    return RecoveryCodes(recovery_codes=codes)


@router.post("/mfa/disable", response_model=Token)
async def mfa_disable(
    request: Request, payload: MfaDisable, background: BackgroundTasks, token: str = Depends(oauth2_scheme),
    user: User = Depends(require_session), db: AsyncSession = Depends(get_db),
):
    """本人が 2 段階認証を解除する（パスワードと、ワンタイムパスワードか予備コードで確認する。回数の制限つき）。

    それまでのログインのトークンは使えなくする。自分には新しいトークンを返す
    """
    if not user.mfa_enabled:
        raise HTTPException(status_code=409, detail="2 段階認証を設定していません")
    ip = client_ip(request)
    # パスワードとコードで 1 回と数える（どちらの誤りも同じ回数の制限の中）
    await begin_step_up(db, user, ip, "2 段階認証の解除")
    if not await run_in_threadpool(verify_password, payload.password, user.hashed_password):
        await record_now(db, make_log("auth.mfa_disable", user=user, ip=ip, success=False, **_self_target(user),
                                      detail={"reason": "パスワード誤り"}))
        raise HTTPException(status_code=422, detail="パスワードが正しくありません")
    if await consume_code(db, user, payload.code) is None:
        await record_now(db, make_log("auth.mfa_disable", user=user, ip=ip, success=False, **_self_target(user),
                                      detail={"reason": "確認コード誤り"}))
        raise HTTPException(status_code=422, detail="確認コードが正しくありません")
    await login_limit.step_up_success(user.username, ip)
    clear_mfa(user)
    await bump_token_version(db, user)
    db.add(make_log("auth.mfa_disable", user=user, ip=ip, **_self_target(user)))
    await db.commit()
    await _close_sessions_for_self(background, user, terminal_end.REVOKE_MFA_DISABLE, token)
    return {"access_token": await _issue(user), "token_type": "bearer"}


def clear_mfa(user: User) -> None:
    user.mfa_enabled = False
    user.mfa_secret = user.mfa_pending = user.mfa_recovery = None
    user.mfa_last_step = None
    user.mfa_enabled_at = None


@router.get("/me", response_model=UserInfo)
async def me(request: Request, user: User = Depends(get_current_user)):
    """ログイン中のユーザーとその権限（フロントはこれで表示を切り替える）。

    API トークンのときは、範囲で絞ったうえで、トークンで呼べる API が要求する権限だけを返す（user:admin などは出さない）
    """
    if user.api_token is not None:
        return user_info(user, token_route_perms(request.app))
    return user_info(user)


@router.post("/change-password", response_model=Token)
async def change_password(
    request: Request,
    payload: PasswordChange,
    background: BackgroundTasks,
    token: str = Depends(oauth2_scheme),
    user: User = Depends(require_session),
    db: AsyncSession = Depends(get_db),
):
    checked_hash, checked_version = user.hashed_password, user.token_version or 0
    # 現在のパスワードの照合は、ログインと同じ回数の制限の中で行う（#28）
    await confirm_password(db, request, user, payload.current_password, action="auth.password_change",
                           what="パスワード変更", status_code=400, target=_self_target(user))
    if user.must_change_password and payload.new_password == payload.current_password:
        # 求められた変更（初期のパスワード・管理者が設定したパスワード）を、同じ値のまま済ませられないように
        raise HTTPException(status_code=400, detail="新しいパスワードは、現在のパスワードと違うものにしてください")
    new_hash = await run_in_threadpool(hash_password, payload.new_password)
    # 照合とハッシュの計算の間に、管理者のリセット・強制ログアウトや別の変更が済んでいたら、上書きしない。
    # 照合したときのハッシュと token_version のままの行だけを書き換える、条件付きの UPDATE で不可分に行う
    t = User.__table__
    done = await db.execute(update(t).where(
        t.c.id == user.id, t.c.hashed_password == checked_hash,
        func.coalesce(t.c.token_version, 0) == checked_version,
    ).values(hashed_password=new_hash, must_change_password=False))
    if done.rowcount != 1:
        log = make_log("auth.password_change", user=user, ip=client_ip(request), success=False, **_self_target(user),
                       detail={"reason": "処理中に、パスワードかログインの状態がほかの操作で変わった"})
        await db.rollback()
        await record_now(db, log)
        raise HTTPException(status_code=409, detail="処理中に、パスワードかログインの状態がほかの操作で変わったため、"
                                                    "変更しませんでした。ログインし直してからやり直してください")
    set_committed_value(user, "hashed_password", new_hash)
    detail: dict = {}
    if user.must_change_password:
        # 求められていた変更（初期管理者の最初のログイン・管理者のリセットのあと）を済ませた
        set_committed_value(user, "must_change_password", False)
        detail["required_change"] = True
    if payload.revoke_api_tokens:
        detail["revoked_tokens"] = await api_tokens.revoke_all(db, user.id)
    db.add(make_log("auth.password_change", user=user, ip=client_ip(request), **_self_target(user), detail=detail or None))
    await db.commit()
    # 変更前のパスワードで開いたターミナル（ほかの PC で開いたままのものを含む）も切る（応答を返したあと）
    await _close_sessions_for_self(background, user, terminal_end.REVOKE_PASSWORD_CHANGE, token)
    logger.info("パスワード変更 user=%s tokens=%s", user.username, detail.get("revoked_tokens", "-"))
    # 変更前のトークンは無効になるため、新しいトークンを返す
    return {"access_token": await _issue(user), "token_type": "bearer"}


# ---------------------------------------------------------------- 無操作のログアウト（services/idle.py）


class ActivityResult(BaseModel):
    idle_timeout_min: int


@router.post("/activity", response_model=ActivityResult)
async def activity(
    request: Request, token: str = Depends(oauth2_scheme), user: User = Depends(require_session),
):
    """利用者の操作があった（画面が、マウス・キーボード・タッチの操作のあとに間引いて送る）。無操作の時間を数え直す。

    画面の自動の更新（再読み込み・状態の確認）は送らない。時間を過ぎたログインは、認証（deps）の時点で 401 になり、
    これを送っても生き返らない
    """
    # 判定と書き込みは不可分（認証のあと、ここまでの間に時間を過ぎていれば書かずに 401）
    if not await idle.touch(user, token, decode_access_token(token) or {}, client_ip(request)):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=idle.DETAIL,
                            headers={"WWW-Authenticate": "Bearer", "X-Logout-Reason": idle.REASON_CODE})
    return ActivityResult(idle_timeout_min=settings.IDLE_TIMEOUT_MIN)


# ---------------------------------------------------------------- ログアウト（本人）


class LogoutResult(BaseModel):
    # session = この画面のログインだけ / all = すべての端末（Redis に書けなかったときも）/
    # none = 何も失効させられなかった（reason=idle で Redis に届かないとき。画面は手元のトークンを捨てる）
    scope: Literal["session", "all", "none"]
    closed_terminals: int = 0
    revoked_tokens: int = 0


class LogoutIn(BaseModel):
    # idle: 画面の時計で無操作の時間が来た（idle.tsx）。このログインだけを失効させ、Redis に届かなくても全端末にはしない
    reason: Literal["idle"] | None = None


class LogoutAll(BaseModel):
    revoke_api_tokens: bool = False  # API トークンも失効させる


@router.post("/logout", response_model=LogoutResult)
async def logout(
    request: Request, payload: LogoutIn | None = None, token: str = Depends(oauth2_scheme),
    user: User = Depends(require_session), db: AsyncSession = Depends(get_db),
):
    """このログイン（いま使っているトークン）を失効させる。ほかの端末のログインと API トークンはそのまま。

    reason=idle（画面の時計で無操作の時間が来た）: 無操作のログアウトとして扱う（services/idle.py の expire_now）。
    監査ログ・失効・WebSocket の切断はサーバーの判定と同じ 1 回だけ。Redis に届かないときは何もしない
    （token_version を上げない。判定はサーバー側なので、画面の時計だけでほかの端末まで切らない）。

    失効は Redis に期限つきで残す（services/sessions.py）。Redis に書けないときは、すべての端末からログアウトさせる
    （token_version を上げる。ログアウトしたつもりのトークンが使えたままにならないように）。
    このトークンで開いたターミナル・Ping 監視も切る
    """
    claims = decode_access_token(token) or {}
    ip = client_ip(request)
    if payload is not None and payload.reason == "idle" and idle.enabled():
        return LogoutResult(scope="session" if await idle.expire_now(user, token, claims, ip) else "none")
    if await sessions.revoke(token, claims.get("exp")):
        closed = await close_user_sessions(user.id, terminal_end.REVOKE_LOGOUT, token_key=sessions.token_key(token))
        db.add(make_log("auth.logout", user=user, ip=ip, detail={"scope": "この端末"}))
        await db.commit()
        return LogoutResult(scope="session", closed_terminals=closed)
    await bump_token_version(db, user)
    db.add(make_log("auth.logout", user=user, ip=ip, detail={"scope": "すべての端末（失効の記録に失敗したため）"}))
    await db.commit()
    closed = await close_user_sessions(user.id, terminal_end.REVOKE_LOGOUT)
    return LogoutResult(scope="all", closed_terminals=closed)


@router.post("/logout-all", response_model=LogoutResult)
async def logout_all(
    request: Request, payload: LogoutAll, user: User = Depends(require_session), db: AsyncSession = Depends(get_db),
):
    """すべての端末からログアウトする（token_version を上げる。この画面のログインも切れる）。

    管理者の強制ログアウトと同じく、開いているターミナル・Ping 監視も切る。API トークンは選んだときだけ失効させる
    """
    await bump_token_version(db, user)
    revoked = await api_tokens.revoke_all(db, user.id) if payload.revoke_api_tokens else 0
    await db.commit()
    closed = await close_user_sessions(user.id, terminal_end.REVOKE_LOGOUT_ALL)
    db.add(make_log("auth.logout_all", user=user, ip=client_ip(request), **_self_target(user),
                    detail={"closed_terminals": closed, "revoked_tokens": revoked}))
    await db.commit()
    logger.info("すべての端末からログアウト user=%s terminals=%d tokens=%d", user.username, closed, revoked)
    return LogoutResult(scope="all", closed_terminals=closed, revoked_tokens=revoked)


async def ensure_initial_admin(db: AsyncSession) -> None:
    """ユーザーが1人もいなければ初期管理者を作成する"""
    count = (await db.execute(select(func.count()).select_from(User))).scalar_one()
    if count:
        return
    password = settings.ADMIN_PASSWORD
    generated = password is None
    if generated:
        password = secrets.token_urlsafe(12)
    # 最初のログインでパスワードの変更を求める（初期のパスワードは起動ログ・setup.sh の画面・.env に出ているため）
    db.add(User(username=settings.ADMIN_USERNAME, hashed_password=hash_password(password), role=Role.ADMIN.value,
                must_change_password=settings.ADMIN_MUST_CHANGE_PASSWORD))
    await db.commit()
    if generated:
        logger.warning(
            "初期管理者を作成しました。ユーザー名: %s / パスワード: %s "
            "（この表示は一度だけです。最初のログインでパスワードの変更を求めます）",
            settings.ADMIN_USERNAME,
            password,
        )
    else:
        logger.warning("初期管理者 %s を作成しました（ADMIN_PASSWORD を使用。最初のログインでパスワードの変更を求めます。"
                       ".env の ADMIN_PASSWORD は、もう使われないので消してかまいません）", settings.ADMIN_USERNAME)
