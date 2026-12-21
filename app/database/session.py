from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from app.core.config import settings

engine = create_async_engine(
    settings.DATABASE_URL,
    # pre_ping issues a `SELECT 1` on every connection checkout. For a local
    # SQLite file this is pure overhead (there are no stale TCP connections),
    # so we skip it. For non-SQLite URLs we keep the safer behaviour.
    pool_pre_ping=not settings.DATABASE_URL.startswith("sqlite"),
    connect_args={
        "timeout": 30,
        "check_same_thread": False  # Required for aiosqlite/multithreading
    }
)

# --- SPACE OPTIMIZATION ---
from sqlalchemy import event

@event.listens_for(engine.sync_engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    # WAL mode allows concurrent reads and writes without locking
    cursor.execute("PRAGMA journal_mode = WAL")
    # Limit journal size to 2MB to prevent disk exhaustion
    cursor.execute("PRAGMA journal_size_limit = 2097152")
    # Synchronous NORMAL is safe and much faster in WAL mode
    cursor.execute("PRAGMA synchronous = NORMAL")
    # --- PERFORMANCE TUNING ---
    # 64 MB page cache, temp tables in memory, and memory-mapped I/O make
    # point reads and small scans dramatically faster on SQLite.
    cursor.execute("PRAGMA cache_size = -64000")
    cursor.execute("PRAGMA temp_store = MEMORY")
    cursor.execute("PRAGMA mmap_size = 268435456")  # 256 MB
    cursor.execute("PRAGMA foreign_keys = ON")
    cursor.close()

AsyncSessionLocal = async_sessionmaker(
    autocommit=False, autoflush=False, bind=engine, class_=AsyncSession, expire_on_commit=False
)


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session