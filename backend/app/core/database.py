from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings

# hide_parameters: DB のエラーの文（ログ・トレースバック）に SQL のパラメーター（違反の行・コンフィグの行など）を出さない
engine = create_async_engine(settings.DATABASE_URL, echo=False, pool_pre_ping=True, hide_parameters=True)

AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def get_db() -> AsyncIterator[AsyncSession]:
    async with AsyncSessionLocal() as session:
        yield session
