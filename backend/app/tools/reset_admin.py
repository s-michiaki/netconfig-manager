"""管理者がだれもログインできなくなったときの復旧（サーバーに入れる人が使う）

初期管理者のパスワードを忘れた・2 段階認証の端末を失った・管理者をすべて無効にした・ログインの制限で止まっている、
のときに、DB に直接つないで管理者のアカウントを戻す（手順は docs/operations.md「管理者がログインできなくなったとき」）:

    podman exec <backend コンテナ> python -m app.tools.reset_admin                       # 管理者の一覧（何も変えない）
    podman exec -it <backend コンテナ> python -m app.tools.reset_admin --user admin      # パスワードを設定し直す
    podman exec -it <backend コンテナ> python -m app.tools.reset_admin --user admin --unlock   # ログインの制限だけ外す

- 新しいパスワードは引数に取らない（シェルの履歴・プロセスの一覧に残るため）。既定は道具が乱数で作り、1 回だけ表示する。
  --stdin のときだけ標準入力から読む（端末なら 2 回入力）。アプリのパスワードの決まり（app/api/auth.py の NewPassword）を通す
- 次のログインでパスワードの変更を求める（must_change_password）。既存のログイン（JWT）は token_version を上げて無効にし、
  API トークンは失効させる（app/api/users.py の管理者によるパスワードのリセット・2 段階認証の解除と同じ）
- 監査ログ（user.password_reset_cli など）を、変更と同じトランザクションで残す。書けなければ変更もしない。
  --unlock（Redis の制限を外すだけ）は、監査ログを先にコミットしてから外し、外せなければ失敗の 1 行を足す
- 実行の前に確認する（--yes で省略）。標準入力が端末でなく --yes も無いときは何もせずに止まる
- Web からは呼べない（API にはつながっていない）。動きを変える環境変数は無い（DB・Redis の接続先はアプリと同じ設定）。
  サーバーの root（podman exec できる人）はもともと DB も暗号鍵も触れるので、権限の境界は変わらない（docs/security.md）

終了コード: 0 = 正常 / 1 = 中止した（確認で止めた・確認できない） / 2 = 対象が無い・検査で弾いた / 3 = DB・Redis に届かない
"""
import argparse
import asyncio
import getpass
import hashlib
import os
import pwd
import secrets
import socket
import sys
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from pydantic import TypeAdapter, ValidationError
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.auth import NewPassword, bump_token_version, clear_mfa
from app.api.users import lock_admins_stmt
from app.core.config import settings
from app.core.permissions import Role
from app.core.security import hash_password
from app.core.timeutil import utcnow
from app.models.audit import TerminalSession
from app.models.user import User
from app.services import api_tokens, login_limit
from app.services.audit import make_log

OK, CANCELLED, INVALID, UNREACHABLE = 0, 1, 2, 3

# 監査ログの「だれが」（利用者ではないので user_id は空）
ACTOR = "サーバー上のコマンド"
ACTION_RESET = "user.password_reset_cli"
ACTION_UNLOCK = "user.login_unlock_cli"


async def _audit_unlock_failed(engine: AsyncEngine, uid: str, uname: str, detail: dict) -> None:
    """--unlock で、先に監査ログを残したあとに Redis の制限を外せなかったときの 1 行（失敗）。書けなくても止めない"""
    try:
        async with AsyncSession(engine) as db, db.begin():
            db.add(make_log(ACTION_UNLOCK, username=ACTOR, target_type="user", target_id=uid, target_name=uname,
                            detail={**detail, "step": "解除に失敗"}, success=False))
    except Exception as e:  # noqa: BLE001 - 解除の失敗はすでに表示した。記録の失敗も表示だけ
        print(f"⚠ 解除に失敗したことを監査ログに残せませんでした（{type(e).__name__}）")
CONNECT_TIMEOUT_SEC = 5
PASSWORD_BYTES = 18  # 乱数のパスワード（token_urlsafe で 24 文字）


class Stop(Exception):
    """終了コードを付けて止める（表示は呼び出し側で済ませてある）"""

    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


def make_engine() -> AsyncEngine:
    """アプリと同じ DB（settings.DATABASE_URL）。届かない宛先で長く止まらないよう、接続の上限を付ける"""
    connect_args = {"timeout": CONNECT_TIMEOUT_SEC} if "+asyncpg" in settings.DATABASE_URL else {}
    return create_async_engine(settings.DATABASE_URL, poolclass=NullPool, connect_args=connect_args,
                               hide_parameters=True)  # パスワードのハッシュをエラーの文に出さない


def os_actor() -> dict:
    """実行した OS の利用者名・ホスト名（監査ログ用）。環境変数（USER・LOGNAME）は見ない（書き換えで偽れるため）"""
    uid = os.getuid()
    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = f"uid {uid}"
    return {"os_user": name, "host": socket.gethostname()[:128]}


def _local(at: datetime | None) -> str:
    if at is None:
        return "なし"
    try:
        tz = ZoneInfo(settings.TIMEZONE)
    except Exception:  # noqa: BLE001 - 不正なタイムゾーンでも一覧は出す
        return at.strftime("%Y-%m-%d %H:%M") + " (UTC)"
    return at.replace(tzinfo=ZoneInfo("UTC")).astimezone(tz).strftime("%Y-%m-%d %H:%M") + f" ({settings.TIMEZONE})"


# ---------------------------------------------------------------- ログインの制限（Redis。app/services/login_limit.py）


def _user_hash(username: str) -> str:
    """login_limit._keys と同じ、ユーザー名のハッシュ"""
    return hashlib.sha256(username.strip().lower().encode()).hexdigest()[:32]


async def user_lock_keys(username: str) -> tuple[list[str], list[str]]:
    """その利用者の（ロックのキー, 失敗回数のキー）。接続元ごとにあるので、すべての接続元の分"""
    r = login_limit.client()
    h = _user_hash(username)
    locks = [k async for k in r.scan_iter(match=f"{login_limit.PREFIX}:lock:user:{h}:*")]
    fails = [k async for k in r.scan_iter(match=f"{login_limit.PREFIX}:fail:user:{h}:*")]
    return locks, fails


async def ip_locks() -> list[tuple[str, int]]:
    """接続元ごとのロック（接続元, 残り秒数）。外さずに表示だけする"""
    r = login_limit.client()
    out = []
    prefix = f"{login_limit.PREFIX}:lock:ip:"
    async for k in r.scan_iter(match=prefix + "*"):
        key = k.decode() if isinstance(k, bytes) else k
        out.append((key[len(prefix):], int(await r.ttl(k))))
    return sorted(out)


async def unlock_user(username: str) -> int:
    """その利用者のログインの制限（ロックと失敗の回数）を、すべての接続元の分だけ消す。消したロックの数を返す"""
    locks, fails = await user_lock_keys(username)
    if locks or fails:
        await login_limit.client().delete(*locks, *fails)
    return len(locks)


# ---------------------------------------------------------------- 一覧


async def print_list(engine: AsyncEngine) -> None:
    async with AsyncSession(engine) as db:
        admins = (await db.execute(select(User).where(User.role == Role.ADMIN.value).order_by(User.username))).scalars().all()
        users = (await db.execute(select(func.count()).select_from(User))).scalar_one()
    active = sum(1 for u in admins if u.is_active)
    print(f"管理者のアカウント: {len(admins)} 人（うち有効 {active} 人。利用者は全部で {users} 人）")
    locked: dict[str, int] | None = {}
    ips: list[tuple[str, int]] = []
    try:
        for u in admins:
            locked[u.id] = len((await user_lock_keys(u.username))[0])
        ips = await ip_locks()
    except (RedisError, OSError):
        locked = None
    for u in admins:
        lock = ("ログインの制限は不明（Redis に届かない）" if locked is None
                else f"ログインの制限中（接続元 {locked[u.id]} か所）" if locked[u.id] else "ログインの制限なし")
        print(f"  {u.username}: {'有効' if u.is_active else '無効'}・2 段階認証{'あり' if u.mfa_enabled else 'なし'}・"
              f"{'パスワードの変更待ち・' if u.must_change_password else ''}最終ログイン {_local(u.last_login_at)}・{lock}")
    if not admins:
        print("  （管理者のロールの利用者はいません。既存の利用者を --user <利用者名> --promote で管理者にできます）")
    elif not active:
        print("  （有効な管理者がいません。--user <利用者名> --enable で有効に戻せます）")
    if ips:
        print("接続元ごとのログインの制限（この道具では外しません。時間が過ぎると外れます）:")
        for ip, ttl in ips:
            print(f"  {ip}: 残り {max(ttl, 0) // 60} 分 {max(ttl, 0) % 60} 秒")
    print("何も変えていません。パスワードを設定し直すには --user <利用者名> を付けてください（--help で使い方）")


# ---------------------------------------------------------------- 設定し直し


def read_password(use_stdin: bool) -> tuple[str, bool]:
    """（新しいパスワード, 道具が作ったか）。決まりに合わなければ Stop(INVALID)"""
    if not use_stdin:
        return secrets.token_urlsafe(PASSWORD_BYTES), True
    if sys.stdin.isatty():
        pw = getpass.getpass("新しいパスワード: ")
        if getpass.getpass("もう一度: ") != pw:
            print("❌ 2 回の入力が一致しません。何も変えていません")
            raise Stop(INVALID)
    else:
        pw = sys.stdin.readline().rstrip("\r\n")
    try:
        TypeAdapter(NewPassword).validate_python(pw)
    except ValidationError as e:
        # 値そのものは出さない（エラーの文だけ）
        msgs = "・".join(str(x.get("msg", "")).removeprefix("Value error, ") for x in e.errors(include_input=False))
        print(f"❌ パスワードがアプリの決まりに合いません（{msgs}）。何も変えていません")
        raise Stop(INVALID) from None
    return pw, False


def confirm(yes: bool) -> None:
    if yes:
        return
    if not sys.stdin.isatty():
        print("❌ 確認ができないため止めました（端末から実行するか、内容を確かめたうえで --yes を付けてください）。"
              "何も変えていません")
        raise Stop(CANCELLED)
    if input("実行しますか？ [y/N]: ").strip().lower() not in ("y", "yes"):
        print("中止しました。何も変えていません")
        raise Stop(CANCELLED)


async def _active_admins(db: AsyncSession) -> int:
    """有効な管理者の数。行をロックして数える（app/api/users.py の lock_admins_stmt。同時の昇格・有効化と重ならない）"""
    return len((await db.execute(lock_admins_stmt())).scalars().all())


async def open_terminals(db: AsyncSession, user_id: str) -> int:
    """その利用者の、終わっていないターミナルの記録（24 時間以内に始まったもの）の数"""
    since = utcnow() - timedelta(hours=24)
    return (await db.execute(select(func.count()).select_from(TerminalSession).where(
        TerminalSession.user_id == user_id, TerminalSession.ended_at.is_(None),
        TerminalSession.started_at >= since))).scalar_one()


async def check(db: AsyncSession, user: User, args: argparse.Namespace) -> str | None:
    """実行の条件。合わなければ理由の文（確認の前と、確認のあとのロックの中の 2 回確かめる）"""
    is_admin = user.role == Role.ADMIN.value
    if args.promote and is_admin:
        return "この利用者はすでに管理者です（--promote は要りません）"
    if args.promote and await _active_admins(db):
        return ("有効な管理者がいるため --promote は使えません（管理者がログインして「ユーザー管理」で変更してください。"
                "有効な管理者が 1 人もいないときだけ使えます）")
    if not is_admin and not args.promote:
        return (f"利用者「{user.username}」は管理者ではありません。この道具は管理者のアカウントを戻すためのものです"
                "（ほかの利用者は、管理者が「ユーザー管理」でリセットしてください。有効な管理者が 1 人もいないときは"
                " --promote で管理者にできます）")
    if args.reset_mfa and not user.mfa_enabled:
        return "この利用者は 2 段階認証を設定していません（--reset-mfa を外してください）"
    if args.enable and user.is_active:
        return "この利用者はすでに有効です（--enable を外してください）"
    return None


async def reset(engine: AsyncEngine, args: argparse.Namespace) -> int:
    unlock_only = args.unlock and not (args.reset_mfa or args.enable or args.promote)
    async with AsyncSession(engine) as db:
        user = (await db.execute(select(User).where(User.username == args.user))).scalars().first()
        if user is None:
            print(f"❌ 利用者「{args.user}」はいません（この道具は新しい利用者を作りません。引数なしで管理者の一覧を出せます）")
            return INVALID
        error = await check(db, user, args)
        if error:
            print(f"❌ {error}")
            return INVALID
        uid, uname = user.id, user.username
        terminals = await open_terminals(db, uid)

    # 行うことの表示
    print(f"対象: {uname}（ロール {user.role}・{'有効' if user.is_active else '無効'}・"
          f"2 段階認証 {'あり' if user.mfa_enabled else 'なし'}）")
    print("行うこと:")
    if unlock_only:
        print("  - ログインの制限（失敗の繰り返しによる一時停止）を外す（パスワードは変えません）")
    else:
        print("  - パスワードを設定し直し、次のログインで変更を求める"
              + ("（標準入力から読んだもの）" if args.stdin else "（乱数で作り、最後に 1 回だけ表示）"))
        if args.enable:
            print("  - アカウントを有効にする")
        elif not user.is_active:
            print("  - （アカウントは無効のままです。ログインするには --enable も付けてください）")
        if args.promote:
            print("  - 管理者のロールにする")
        if args.reset_mfa:
            print("  - 2 段階認証を解除する（予備コードも消す）")
        elif user.mfa_enabled:
            print("  - （2 段階認証はそのままです。端末を失ったときは --reset-mfa も付けてください）")
        print("  - 既存のログインを無効にし、API トークンをすべて失効させる")
        print("  - ログインの制限（失敗の繰り返しによる一時停止）を外す")
    print("  - 監査ログに残す")

    password, generated = (None, False) if unlock_only else read_password(args.stdin)
    confirm(args.yes)

    detail: dict = {**os_actor()}
    changes: list[str] = []
    async with AsyncSession(engine) as db, db.begin():
        if args.promote:
            # 管理者の行を先にロックしてから対象の行（users.py と同じ順。確認の間の昇格・有効化と重ならない）
            await db.execute(lock_admins_stmt())
        user = (await db.execute(select(User).where(User.id == uid).with_for_update())).scalars().first()
        if user is None:
            print("❌ 確認の間に利用者が消されました。何も変えていません")
            return INVALID
        # 確認の入力の間に、ほかの管理者が降格・無効化・2 段階認証の解除などをしていないかを、ロックのあとで確かめ直す
        error = await check(db, user, args)
        if error:
            print(f"❌ 確認の間に利用者の状態が変わりました: {error}。何も変えていません")
            return INVALID
        if unlock_only:
            action = ACTION_UNLOCK
            # 監査ログを先にコミットしてから、Redis の制限を外す（外したあとに DB のコミットが失敗すると、監査ログの無い解除が
            # 残るため）。解除に失敗したら、その旨をもう 1 行残す（下）
            detail["step"] = "解除の前の記録"
        else:
            action = ACTION_RESET
            user.hashed_password = hash_password(password)
            user.must_change_password = True
            changes.append("password reset")
            if args.enable:
                user.is_active = True
                changes.append("is_active->True")
            if args.promote:
                changes.append(f"role {user.role}->{Role.ADMIN.value}")
                user.role = Role.ADMIN.value
            if args.reset_mfa:
                clear_mfa(user)
                changes.append("mfa reset")
            # パスワードの指紋でも古いトークンは無効になるが、2 段階認証の解除と同じく世代も上げる
            await bump_token_version(db, user)
            detail.update(changes=changes, must_change_password=True,
                          revoked_tokens=await api_tokens.revoke_all(db, user.id))
        # 変更と同じトランザクション（書けなければ変更も戻る）
        db.add(make_log(action, username=ACTOR, target_type="user", target_id=user.id, target_name=user.username,
                        detail=detail))

    if unlock_only:
        try:
            unlocked = await unlock_user(uname)
        except (RedisError, OSError) as e:
            print(f"❌ Redis に届かないため、ログインの制限を外せません（{type(e).__name__}）"
                  "（Redis が止まっている間は、アプリは制限せずにログインを通します）")
            await _audit_unlock_failed(engine, uid, uname, {**os_actor(), "error": type(e).__name__})
            return UNREACHABLE
        print(f"✅ ログインの制限を外しました（{unlocked} か所の接続元の分）")
        return OK
    # ここからはコミットのあと（Redis の制限・通知は、失敗しても変更は戻さない）
    unlocked = None
    try:
        unlocked = await unlock_user(uname)
    except (RedisError, OSError) as e:
        print(f"⚠ Redis に届かないため、ログインの制限を外せませんでした（{type(e).__name__}）。"
              f"制限は {settings.LOGIN_LOCK_MIN} 分で外れます（Redis が止まっている間は、アプリは制限せずにログインを通します）")

    print(f"✅ 利用者「{uname}」のアカウントを戻しました（{change_labels(changes)}）。"
          f"API トークン {detail['revoked_tokens']} 件を失効させました")
    if unlocked:
        print(f"   ログインの制限を外しました（{unlocked} か所の接続元の分）")
    if generated:
        print("")
        print("新しいパスワード（この表示は 1 回だけです。すぐにログインして変更してください）:")
        print(f"  {password}")
        print("")
    print("次のログインで、パスワードの変更を求められます")
    if terminals:
        print(f"⚠ 記録の上では、この利用者の終わっていないターミナルが {terminals} 件あります"
              "（backend が落ちた場合は、終わっていても残ります）。Ping 監視も、再起動まで切れません。"
              "この道具からは切れないので、乗っ取りの疑いがあるときは backend のコンテナを再起動してください")
    print("乗っ取りの疑いがあるときは、docs/operations.md「管理者がログインできなくなったとき」の"
          "「乗っ取りの疑いがあるとき」の手順も行ってください（再起動・監査ログの確認・機器の認証情報の入れ替え）")
    await send_notice(engine, uname, changes, detail)
    return OK


def change_labels(changes: list[str]) -> str:
    labels = {"password reset": "パスワードの設定し直し", "is_active->True": "有効化", "mfa reset": "2 段階認証の解除"}
    return "・".join(labels.get(c, "管理者への変更" if c.startswith("role ") else c) for c in changes)


async def send_notice(engine: AsyncEngine, uname: str, changes: list[str], detail: dict) -> None:
    """「システムの通知」の通知先へ知らせる（乗っ取りに気づけるように）。失敗しても変更は戻さない"""
    from app.services import notify
    what = change_labels(changes)
    try:
        async with AsyncSession(engine) as db:
            r = await notify.notify_system(
                db, "管理者のパスワードがサーバー上のコマンドでリセットされました",
                f"利用者「{uname}」のアカウントが、サーバー上のコマンド（app.tools.reset_admin）で変更されました。"
                "心当たりが無ければ、サーバーへの侵入を疑ってください",
                [("利用者", uname), ("行ったこと", what), ("実行した OS の利用者", detail["os_user"]),
                 ("ホスト", detail["host"])])
        if r.get("sent") or r.get("failed"):
            print(f"通知: 「システムの通知」の通知先へ 送信 {r.get('sent', 0)} 件・失敗 {r.get('failed', 0)} 件")
        else:
            print("通知: 「システムの通知」の通知先が無いため、送っていません（監査ログには残しました）")
    except Exception as e:  # noqa: BLE001 - 通知の失敗で道具を失敗にしない
        print(f"⚠ 通知を送れませんでした（{type(e).__name__}）。監査ログには残しました")


# ---------------------------------------------------------------- 入口


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m app.tools.reset_admin",
        description="管理者がログインできなくなったときに、管理者のアカウントを戻す（引数なしで管理者の一覧。何も変えない）")
    p.add_argument("--list", action="store_true", help="管理者の一覧を出す（何も変えない。引数なしと同じ）")
    p.add_argument("--user", metavar="利用者名", help="対象の利用者（すでにいる管理者。パスワードを設定し直す）")
    p.add_argument("--stdin", action="store_true",
                   help="新しいパスワードを標準入力から読む（端末なら 2 回入力）。付けなければ乱数で作って 1 回だけ表示する")
    p.add_argument("--enable", action="store_true", help="無効になっているアカウントを有効にする")
    p.add_argument("--reset-mfa", action="store_true", help="2 段階認証を解除する（予備コードも消す）")
    p.add_argument("--promote", action="store_true",
                   help="管理者でない利用者を管理者にする（有効な管理者が 1 人もいないときだけ）")
    p.add_argument("--unlock", action="store_true",
                   help="ログインの制限（失敗の繰り返しによる一時停止）を外す。ほかの指定が無ければ、これだけを行う")
    p.add_argument("--yes", action="store_true", help="実行の前の確認を省く")
    return p


async def _close_redis() -> None:
    """終わりに Redis の接続を閉じる（閉じないと「Event loop is closed」の表示が出る）。閉じる失敗では終了コードを変えない"""
    try:
        await login_limit.close_client()
    except Exception:  # noqa: BLE001 - 後始末の失敗は無視する
        pass


async def main(argv: list[str] | None = None, engine: AsyncEngine | None = None) -> int:
    args = parser().parse_args(argv)
    if args.user is not None and not args.user.strip():
        print("❌ --user に利用者名を指定してください（空の名前は使えません）")
        return INVALID
    if args.user is None and (args.stdin or args.enable or args.reset_mfa or args.promote or args.unlock or args.yes):
        print("❌ --user <利用者名> を指定してください")
        return INVALID
    if args.list and args.user is not None:
        print("❌ --list と --user は一緒に使えません")
        return INVALID
    if args.unlock and args.stdin and not (args.reset_mfa or args.enable or args.promote):
        print("❌ --unlock だけのときは、パスワードを変えないので --stdin は使えません")
        return INVALID
    own = engine is None
    engine = engine or make_engine()
    try:
        if args.user is None:
            await print_list(engine)
            return OK
        return await reset(engine, args)
    except Stop as e:
        return e.code
    except (EOFError, KeyboardInterrupt):
        # 確認・パスワードの入力での Ctrl-D・Ctrl-C（変更はコミットの前なので、何も変わっていない）
        print("\n中止しました（何も変えていません）")
        return CANCELLED
    except (SQLAlchemyError, OSError) as e:
        # 値（SQL のパラメータ＝パスワードのハッシュなど）を含みうるので、種類だけを出す
        print(f"❌ DB に届かない・DB の処理に失敗しました（{type(e).__name__}）。何も変えていません")
        return UNREACHABLE
    finally:
        # 後始末の失敗で、元の戻り値・例外を隠さない（Redis を閉じるのに失敗しても、エンジンは閉じる）
        if own:
            try:
                await engine.dispose()
            except Exception:  # noqa: BLE001
                pass
        await _close_redis()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
