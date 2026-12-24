"""起動時のDBマイグレーション（Alembic）

- Alembic 導入前（create_all）に作られたDBは、初期リビジョンとして stamp してから最新化する
- 空のDBは最初から作成する

手動で実行する場合: python -m app.core.migrate
"""
import asyncio
import logging
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[2]
LEGACY_BASE_REVISION = "0001_initial"
DEADLOCK_RETRIES = 3  # 適用が別の適用と重なってデッドロックになったときに、やり直す回数と間隔（秒）
DEADLOCK_WAIT_SEC = 3.0


def _alembic_config() -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    return cfg


async def _table_names() -> list[str]:
    engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool, hide_parameters=True)  # ログに値を出さない
    try:
        async with engine.connect() as conn:
            return await conn.run_sync(lambda sync_conn: inspect(sync_conn).get_table_names())
    finally:
        await engine.dispose()


def _is_deadlock(e: DBAPIError) -> bool:
    return getattr(e.orig, "sqlstate", None) == "40P01"  # PostgreSQL の deadlock_detected


def _upgrade(cfg: Config) -> None:
    """head まで上げる。デッドロックのときだけ、少し待ってやり直す（適用済みの分は飛ばされる）。

    CREATE INDEX CONCURRENTLY の途中で別の適用（backend の二重の起動・手での実行）が重なると、片方が止められるため
    """
    for left in range(DEADLOCK_RETRIES, -1, -1):
        try:
            command.upgrade(cfg, "head")
            return
        except DBAPIError as e:
            if not left or not _is_deadlock(e):
                raise
            logger.warning("マイグレーションの適用が、ほかの適用と重なって止められました。%.0f 秒後にやり直します（残り %d 回）",
                           DEADLOCK_WAIT_SEC, left)
            time.sleep(DEADLOCK_WAIT_SEC)


def run_migrations() -> None:
    """同期関数。イベントループ内からは asyncio.to_thread で呼ぶこと"""
    cfg = _alembic_config()
    tables = asyncio.run(_table_names())
    if "alembic_version" not in tables and "devices" in tables:
        logger.warning("Alembic 導入前のDBを検出したため、%s として登録してから最新化します", LEGACY_BASE_REVISION)
        command.stamp(cfg, LEGACY_BASE_REVISION)
    _upgrade(cfg)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run_migrations()
