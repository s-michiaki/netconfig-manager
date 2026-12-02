"""ユーザーの最終ログイン（users.last_login_at・last_login_ip）と、長く使われていないアカウントの判定

書くのは「ログインが完了したとき」だけ（パスワードだけで入れるなら /token、2 段階認証が有効ならコードまで通った /mfa/verify）。
パスワードの変更・2 段階認証の設定で新しいトークンを返すとき、/api/auth/activity、API トークンでの利用では書かない
"""
import logging
from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.models.user import User

logger = logging.getLogger(__name__)


def _login_stmt(user_id: str, ip: str | None):
    return update(User).where(User.id == user_id).values(last_login_at=utcnow(), last_login_ip=ip[:64] if ip else None)


async def record_login(user_id: str, ip: str | None) -> None:
    """最終ログインを書く。単純な UPDATE なので、同じ利用者の同時のログインでも壊れない（あとに書いた方が残る）。

    ログインの処理のセッションには触らず、別のセッションで書く（失敗したときの rollback で、ログインの処理が持っている
    ユーザーなどのオブジェクトが期限切れになり、そのあとの処理が落ちるのを避けるため）。
    書けなくてもログインは失敗させない（ログに警告を残すだけ）。トークンを作ったあと、応答を返す直前に呼ぶ
    """
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(_login_stmt(user_id, ip))
            await db.commit()
    except Exception:  # noqa: BLE001 - 記録の失敗でログインを止めない
        logger.warning("最終ログインを記録できませんでした", exc_info=True)


def _cutoff(now: datetime) -> datetime | None:
    days = settings.USER_INACTIVE_DAYS
    return now - timedelta(days=days) if days > 0 else None


def inactive_days(user: User, now: datetime | None = None) -> int | None:
    """有効なアカウントが、最後のログイン（無ければ作成日時）から USER_INACTIVE_DAYS 日を過ぎていれば、その経過日数。
    それ以外（無効なアカウント・設定が 0・まだ期限内）は None"""
    now = now or utcnow()
    cutoff = _cutoff(now)
    if cutoff is None or not user.is_active:
        return None
    since = user.last_login_at or user.created_at
    if since is None or since >= cutoff:  # ちょうど N 日は対象外（N 日を過ぎたら対象）
        return None
    return (now - since).days


async def count_inactive(db: AsyncSession, now: datetime | None = None) -> int:
    now = now or utcnow()
    cutoff = _cutoff(now)
    if cutoff is None:
        return 0
    since = func.coalesce(User.last_login_at, User.created_at)
    return (await db.execute(
        select(func.count()).select_from(User).where(User.is_active.is_(True), since < cutoff)
    )).scalar_one()
