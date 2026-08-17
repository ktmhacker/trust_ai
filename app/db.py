import logging
from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from .config import settings

logger = logging.getLogger("trustapp.db")

_connect_args = {"check_same_thread": False} if settings.is_sqlite else {}

# Render's free Postgres allows few connections and drops idle ones, so the
# pool is small and every checkout is pinged before use.
_pool_kwargs = (
    {}
    if settings.is_sqlite
    else {"pool_size": 5, "max_overflow": 5, "pool_recycle": 300}
)

engine = create_engine(
    settings.sqlalchemy_url,
    connect_args=_connect_args,
    pool_pre_ping=True,
    future=True,
    **_pool_kwargs,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def run_migrations() -> None:
    """Bring the database to the latest revision.

    Alembic owns the schema outright: the application never builds tables
    itself, so the schema a developer gets locally and the schema Render runs
    come from the same ordered set of migrations. `tests/test_infra.py` asserts
    that no table-building shortcut creeps back in.
    """
    from alembic import command
    from alembic.config import Config

    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", settings.sqlalchemy_url)

    # Keep our JSON logging: alembic.ini's fileConfig would reset root handlers.
    cfg.attributes["configure_logger"] = False

    command.upgrade(cfg, "head")
    logger.info("database migrated to head")


def check_connection() -> bool:
    """Cheap liveness probe for the readiness endpoint."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        logger.exception("database connectivity check failed")
        return False


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
