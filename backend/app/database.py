"""ProveIt-SAST Database Connection Module.

Schema source of truth: supabase/migrations/0001_init_schema.sql
These SQLAlchemy models in backend/app/models/ are a typed read/write layer
ON TOP of that schema, not an independent source of it. They must stay in
sync with supabase/migrations/ manually.
"""

from databases import Database
from sqlalchemy import create_engine
from app.config import settings
import logging

logger = logging.getLogger(__name__)

# Async database URL for databases library
database = Database(settings.database_url)

# SQLAlchemy engines - created lazily to avoid connection at import time
_async_engine = None
_sync_engine = None
_AsyncSessionLocal = None


def get_async_engine():
    """Get or create the async SQLAlchemy engine."""
    global _async_engine
    if _async_engine is None:
        from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
        _async_engine = create_async_engine(
            settings.database_url.replace("postgresql://", "postgresql+asyncpg://"),
            echo=settings.app_debug,
            pool_pre_ping=True,
        )
    return _async_engine


def get_sync_engine():
    """Get or create the sync SQLAlchemy engine."""
    global _sync_engine
    if _sync_engine is None:
        _sync_engine = create_engine(
            settings.database_url,
            echo=settings.app_debug,
            pool_pre_ping=True,
        )
    return _sync_engine


def get_async_session_factory():
    """Get or create the async session factory."""
    global _AsyncSessionLocal
    if _AsyncSessionLocal is None:
        from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
        _AsyncSessionLocal = async_sessionmaker(
            get_async_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _AsyncSessionLocal


async def get_database() -> Database:
    """Get database connection."""
    return database


async def connect_db() -> None:
    """Connect to the database."""
    if not database.is_connected:
        await database.connect()
        logger.info("Database connected")


async def disconnect_db() -> None:
    """Disconnect from the database."""
    if database.is_connected:
        await database.disconnect()
        logger.info("Database disconnected")


async def get_async_session():
    """Get async database session."""
    factory = get_async_session_factory()
    async with factory() as session:
        yield session


def get_sync_session():
    """Get sync database session."""
    from sqlalchemy.orm import sessionmaker
    SessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=get_sync_engine(),
    )
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


async def create_tables() -> None:
    """Create all database tables."""
    from app.models.database import Base
    engine = get_async_engine()
    from sqlalchemy.ext.asyncio import create_async_engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        logger.info("Database tables created")