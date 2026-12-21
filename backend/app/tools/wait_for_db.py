"""worker・beat の起動の前に、DB のマイグレーション（backend の起動時に適用される）が済むのを待つ

更新の直後は、backend がマイグレーションを適用し終える前に worker・beat が動き始め、新しいテーブル・列が無いために
タスクが失敗することがある。DB の alembic の版（alembic_version）がコードの head と一致するまで待つ。

- 間隔 2 秒、上限 STARTUP_DB_WAIT_SEC 秒（既定 180。0 で待たない）
- 上限を過ぎた・DB に届かないままのときは、警告を出して**そのまま起動する**（backend が壊れていても worker が永久に
  起動しない、を避ける）
- DB の版がコードの知らないもの（新しい版の DB に古いコードを向けた）なら、待っても変わらないので警告してすぐ起動する

app/worker.py が Celery の起動のシグナル（worker_init・beat_init）から呼ぶ。手で確かめるとき: python -m app.tools.wait_for_db
"""
import asyncio
import logging
import time
from collections.abc import Callable
from contextlib import contextmanager

from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.core import migrate
from app.core.config import settings

logger = logging.getLogger(__name__)

INTERVAL_SEC = 2.0
LOG_EVERY_SEC = 30.0  # 待っている間の表示の間隔
CONNECT_TIMEOUT_SEC = 5  # 1 回の接続の上限（届かない宛先で 1 回に長く止まらないように）

# 結果（ログ・テストで見る）
OK = "ok"  # 版が一致した
TIMEOUT = "timeout"  # 上限を過ぎた（版が古いまま）
UNREACHABLE = "unreachable"  # 上限を過ぎた（最後まで DB に届かなかった）
UNKNOWN = "unknown"  # DB の版がコードの知らないもの
DISABLED = "disabled"  # STARTUP_DB_WAIT_SEC=0


def code_heads() -> set[str]:
    """コードのマイグレーションの head（app/core/migrate.py と同じ設定から求める）"""
    return set(ScriptDirectory.from_config(migrate._alembic_config()).get_heads())


def known_revisions() -> set[str]:
    script = ScriptDirectory.from_config(migrate._alembic_config())
    return {r.revision for r in script.walk_revisions()}


async def _db_revisions() -> set[str]:
    """DB の alembic_version の版（テーブルが無ければ空）。届かなければ例外"""
    connect_args = {"timeout": CONNECT_TIMEOUT_SEC} if "+asyncpg" in settings.DATABASE_URL else {}
    engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool, connect_args=connect_args,
                                 hide_parameters=True)
    try:
        async with engine.connect() as conn:
            tables = await conn.run_sync(lambda c: inspect(c).get_table_names())
            if "alembic_version" not in tables:
                return set()
            return {r[0] for r in (await conn.execute(text("SELECT version_num FROM alembic_version"))).all()}
    finally:
        await engine.dispose()


def db_revisions() -> set[str]:
    return asyncio.run(_db_revisions())


@contextmanager
def _temporary_log_handler():
    """ログの設定がまだ無い（Celery は worker_init をログの設定より前に送る）ときだけ、待っている間このモジュールのログを
    標準エラーへ出す。終わったら外す（Celery があとで root の logger を設定しても二重に出ない）"""
    if logging.getLogger().handlers or logger.handlers:
        yield
        return
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("[%(asctime)s: %(levelname)s/wait_for_db] %(message)s"))
    old_level, old_propagate = logger.level, logger.propagate
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        yield
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
        logger.propagate = old_propagate


def wait_for_migrations(*args, **kwargs) -> str:
    """DB の版がコードの head と一致するまで待つ（_wait_for_migrations。ログの設定が無ければ待つ間だけ足す）"""
    with _temporary_log_handler():
        return _wait_for_migrations(*args, **kwargs)


def _wait_for_migrations(
    timeout: float | None = None,
    *,
    interval: float = INTERVAL_SEC,
    read_db: Callable[[], set[str]] = db_revisions,
    heads: Callable[[], set[str]] = code_heads,
    known: Callable[[], set[str]] = known_revisions,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    who: str = "worker",
) -> str:
    """DB の版がコードの head と一致するまで待つ。結果（OK など）を返す。例外は投げない（呼んだ側の起動を止めない）"""
    timeout = settings.STARTUP_DB_WAIT_SEC if timeout is None else timeout
    if timeout <= 0:
        return DISABLED
    try:
        want = heads()
    except Exception:  # noqa: BLE001 - マイグレーションのファイルを読めなくても起動は止めない
        logger.warning("%s: マイグレーションの head を求められないため、DB の版を待たずに起動します", who, exc_info=True)
        return UNKNOWN
    known_set = _safe(known)  # 読めなければ None（知らない版の判定をしない）
    start = clock()
    deadline = start + timeout
    last_log = None
    reached = False
    current: set[str] = set()
    while True:
        try:
            current = read_db()
            reached = True
        except Exception as e:  # noqa: BLE001 - 届かない・認証の失敗・テーブルの読み込み中など。待ち続ける
            current = set()
            err = type(e).__name__  # 例外の文（接続先の URL を含みうる）は出さない
        else:
            err = ""
        if reached and current == want:
            if last_log is not None:
                logger.info("%s: DB のマイグレーションの完了を確かめました（%s）。起動します", who, ", ".join(sorted(want)))
            return OK
        if current and known_set is not None and not current <= known_set:
            logger.warning("%s: DB の版（%s）がこのコードの知らないものです（新しい版の DB）。待たずに起動します",
                           who, ", ".join(sorted(current)))
            return UNKNOWN
        now = clock()
        if now >= deadline:
            if reached:
                logger.warning("%s: %d 秒待ちましたが、DB のマイグレーションが済んでいません（DB: %s / コード: %s）。"
                               "このまま起動します（backend のログを確かめてください）", who, int(timeout),
                               ", ".join(sorted(current)) or "なし", ", ".join(sorted(want)))
                return TIMEOUT
            logger.warning("%s: %d 秒待ちましたが、DB に接続できません（%s）。このまま起動します", who, int(timeout), err)
            return UNREACHABLE
        if last_log is None or now - last_log >= LOG_EVERY_SEC:
            if err:
                logger.info("%s: DB に接続できるのを待っています（%s。上限 %d 秒）", who, err, int(timeout))
            else:
                logger.info("%s: backend が DB のマイグレーションを適用するのを待っています（DB: %s / コード: %s。上限 %d 秒）",
                            who, ", ".join(sorted(current)) or "なし", ", ".join(sorted(want)), int(timeout))
            last_log = now
        sleep(min(interval, max(deadline - now, 0)))


def _safe(fn: Callable[[], set[str]]) -> set[str] | None:
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return None


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print(wait_for_migrations(who="wait_for_db"))
