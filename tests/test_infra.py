"""Migrations, caching, concurrency-safe seeding, and the middleware stack."""

import threading

import pytest
from sqlalchemy import create_engine, inspect, text

from app.cache import TTLCache
from app.middleware import SlidingWindowRateLimiter


# --- Migrations -------------------------------------------------------------

def test_migrations_create_every_table(tmp_path):
    """`alembic upgrade head` on an empty database yields the full schema."""
    from alembic import command
    from alembic.config import Config
    from pathlib import Path

    db_path = tmp_path / "migrated.db"
    url = f"sqlite:///{db_path}"

    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")

    tables = set(inspect(create_engine(url)).get_table_names())
    assert {
        "apps",
        "allowlist_publishers",
        "blocklist_signatures",
        "dangerous_combos",
        "screening_log",
        "alembic_version",
    } <= tables


def test_migration_is_reversible(tmp_path):
    """downgrade→upgrade round-trips, so a bad deploy can be rolled back."""
    from alembic import command
    from alembic.config import Config
    from pathlib import Path

    url = f"sqlite:///{tmp_path / 'rt.db'}"
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)

    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    remaining = set(inspect(create_engine(url)).get_table_names())
    assert "apps" not in remaining

    command.upgrade(cfg, "head")
    assert "apps" in set(inspect(create_engine(url)).get_table_names())


def test_models_match_migrations_no_drift(tmp_path):
    """Autogenerate against a migrated database must find nothing to do.

    This is the test that catches the classic failure: someone edits models.py
    and forgets the migration, so local (create_all) and production (migrated)
    schemas silently diverge.
    """
    from alembic import command
    from alembic.autogenerate import compare_metadata
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from pathlib import Path

    from app.models import Base

    url = f"sqlite:///{tmp_path / 'drift.db'}"
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")

    engine = create_engine(url)
    with engine.connect() as conn:
        diff = compare_metadata(
            MigrationContext.configure(conn), Base.metadata
        )
    assert diff == [], f"models drifted from migrations: {diff}"


def test_no_create_all_anywhere_in_app():
    """Alembic owns the schema. A stray create_all would reintroduce drift."""
    from pathlib import Path

    app_dir = Path(__file__).resolve().parent.parent / "app"
    offenders = [
        p.name for p in app_dir.rglob("*.py") if "create_all" in p.read_text()
    ]
    assert offenders == [], f"create_all found in {offenders}"


# --- Caching ----------------------------------------------------------------

def test_cache_serves_second_call_without_reloading():
    cache: TTLCache[int] = TTLCache(ttl_seconds=60)
    calls = []

    def loader():
        calls.append(1)
        return 42

    assert cache.get(loader) == 42
    assert cache.get(loader) == 42
    assert len(calls) == 1
    assert cache.stats()["hits"] == 1


def test_cache_invalidation_forces_reload():
    cache: TTLCache[int] = TTLCache(ttl_seconds=60)
    calls = []
    cache.get(lambda: calls.append(1) or "a")
    cache.invalidate()
    cache.get(lambda: calls.append(1) or "b")
    assert len(calls) == 2


def test_cache_expires_after_ttl():
    cache: TTLCache[int] = TTLCache(ttl_seconds=0.05)
    calls = []
    cache.get(lambda: calls.append(1) or 1)
    import time

    time.sleep(0.08)
    cache.get(lambda: calls.append(1) or 1)
    assert len(calls) == 2


def test_concurrent_misses_load_only_once():
    """Double-checked locking: a thundering herd must not stampede the loader."""
    cache: TTLCache[int] = TTLCache(ttl_seconds=60)
    calls = []
    barrier = threading.Barrier(8)

    def loader():
        calls.append(1)
        import time

        time.sleep(0.05)   # widen the window a race would exploit
        return "value"

    def worker():
        barrier.wait()
        cache.get(loader)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(calls) == 1, f"loader ran {len(calls)}x under concurrency"


def test_screen_endpoint_does_not_reload_intel_per_request(client):
    """The caching fix, measured at the endpoint.

    Regression: /screen used to issue 5 SELECTs, 4 of them reloading reference
    data identical on every call.
    """
    from sqlalchemy import event

    from app.db import engine

    selects = []

    def record(conn, cursor, statement, params, context, many):
        if statement.strip().upper().startswith("SELECT"):
            selects.append(statement)

    client.post("/screen", json={"package": "com.whatsapp"})   # warm

    event.listen(engine, "before_cursor_execute", record)
    try:
        client.post("/screen", json={"package": "com.whatsapp"})
    finally:
        event.remove(engine, "before_cursor_execute", record)

    # Only the app lookup itself should remain.
    assert len(selects) <= 1, f"expected <=1 SELECT, got {len(selects)}: {selects}"


def test_seeding_invalidates_the_cache(client):
    """Stale intel after a reseed would silently screen against old rules."""
    from app.cache import threat_intel_cache
    from app.db import SessionLocal
    from app.seed import seed_database

    client.post("/screen", json={"package": "com.whatsapp"})
    assert threat_intel_cache.stats()["warm"] is True

    with SessionLocal() as db:
        seed_database(db)
    assert threat_intel_cache.stats()["warm"] is False


# --- Concurrency-safe seeding ----------------------------------------------

def test_seeding_is_idempotent(client):
    from app.db import SessionLocal
    from app.seed import seed_database

    with SessionLocal() as db:
        second = seed_database(db)
    assert second == {"apps": 0, "allowlist": 0, "blocklist": 0, "combos": 0}


def test_concurrent_seeding_does_not_crash_or_duplicate(tmp_path):
    """Simulates several workers booting at once against one database."""
    from alembic import command
    from alembic.config import Config
    from pathlib import Path

    from sqlalchemy.orm import sessionmaker

    from app.seed import seed_database

    url = f"sqlite:///{tmp_path / 'race.db'}"
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")

    engine = create_engine(url, connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine)
    errors = []
    barrier = threading.Barrier(4)

    def worker():
        try:
            barrier.wait()
            with Session() as db:
                seed_database(db)
        except Exception as exc:   # noqa: BLE001 - recorded and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == [], f"concurrent seeding raised: {errors}"

    with engine.connect() as conn:
        total = conn.execute(text("SELECT COUNT(*) FROM apps")).scalar_one()
        distinct = conn.execute(
            text("SELECT COUNT(DISTINCT package) FROM apps")
        ).scalar_one()
    assert total == distinct, "duplicate apps inserted under concurrency"


# --- Middleware -------------------------------------------------------------

def test_security_headers_present(client):
    res = client.get("/health")
    for header in (
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ):
        assert header in res.headers, f"missing {header}"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert "'self'" in res.headers["Content-Security-Policy"]


def test_csp_forbids_inline_script(client):
    """The frontend uses no inline script, so the policy must not allow it."""
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp


def test_hsts_absent_outside_production(client):
    """Sending HSTS from a local http server would pin the browser and break dev."""
    assert "Strict-Transport-Security" not in client.get("/health").headers


def test_request_id_is_returned(client):
    assert client.get("/health").headers.get("X-Request-ID")


def test_upstream_request_id_is_honoured(client):
    res = client.get("/health", headers={"X-Request-ID": "abc123"})
    assert res.headers["X-Request-ID"] == "abc123"


def test_malicious_request_id_is_rejected(client):
    """The ID lands in logs, so it must not carry injection payloads."""
    res = client.get("/health", headers={"X-Request-ID": "bad\nid; rm -rf /"})
    assert res.headers["X-Request-ID"] != "bad\nid; rm -rf /"


def test_rate_limiter_allows_then_blocks():
    limiter = SlidingWindowRateLimiter(limit=3, window_seconds=60)
    assert all(limiter.check("1.2.3.4")[0] for _ in range(3))
    allowed, remaining, retry_after = limiter.check("1.2.3.4")
    assert allowed is False
    assert remaining == 0
    assert retry_after > 0


def test_rate_limiter_isolates_clients():
    limiter = SlidingWindowRateLimiter(limit=2, window_seconds=60)
    limiter.check("1.1.1.1")
    limiter.check("1.1.1.1")
    assert limiter.check("1.1.1.1")[0] is False
    assert limiter.check("2.2.2.2")[0] is True, "one client throttled another"


def test_rate_limiter_window_slides():
    limiter = SlidingWindowRateLimiter(limit=2, window_seconds=0.05)
    limiter.check("x")
    limiter.check("x")
    assert limiter.check("x")[0] is False
    import time

    time.sleep(0.08)
    assert limiter.check("x")[0] is True


def test_health_is_exempt_from_rate_limiting(client):
    """Throttling health checks makes the platform kill a healthy service."""
    for _ in range(120):
        assert client.get("/health").status_code == 200


def test_readiness_reports_dependencies(client):
    body = client.get("/ready").json()
    assert body["status"] == "ready"
    assert body["database"] is True
    assert "hit_rate" in body["cache"]


def test_unhandled_errors_do_not_leak_internals(client, monkeypatch):
    """A crash returns a request ID, never a stack trace (OWASP A05)."""
    import app.main as main

    monkeypatch.setattr(
        main.repository,
        "get_app_by_package",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret internal detail")),
    )
    res = client.post("/screen", json={"package": "com.whatsapp"})
    assert res.status_code == 500
    body = res.json()
    assert "secret internal detail" not in str(body)
    assert "Traceback" not in str(body)
    assert body["request_id"]


def test_migration_compiles_for_postgres(tmp_path):
    """The migration must render valid Postgres DDL, not just SQLite.

    Render runs Postgres; the local default is SQLite. Offline mode renders the
    DDL for the Postgres dialect without needing a server, which catches
    dialect-specific mistakes that SQLite would silently accept.
    """
    import io
    from contextlib import redirect_stdout
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", "postgresql+psycopg2://u:p@localhost/db")

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        command.upgrade(cfg, "head", sql=True)
    sql = buffer.getvalue()

    assert "SERIAL" in sql, "expected Postgres autoincrement"
    assert "TIMESTAMP WITH TIME ZONE" in sql
    for table in (
        "apps",
        "allowlist_publishers",
        "blocklist_signatures",
        "dangerous_combos",
        "screening_log",
    ):
        assert f"CREATE TABLE {table}" in sql
    # SQLite-only spellings must not appear.
    assert "AUTOINCREMENT" not in sql


def test_migrations_do_not_destroy_structured_logging(tmp_path, monkeypatch):
    """Regression: alembic's fileConfig used to reset the root logger.

    Running migrations at startup silently reverted JSON logs to plain text and
    dropped every INFO line, because alembic.ini's [logger_root] took over.
    """
    import logging
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    from app.observability import JsonFormatter, configure_logging

    configure_logging("INFO", json_logs=True)

    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{tmp_path / 'log.db'}")
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "head")

    handlers = logging.getLogger().handlers
    assert handlers, "migrations removed every root handler"
    assert any(isinstance(h.formatter, JsonFormatter) for h in handlers), (
        "JSON formatter lost after running migrations"
    )
    assert logging.getLogger().level <= logging.INFO


def test_log_lines_are_valid_json_with_request_id():
    import json
    import logging

    from app.observability import JsonFormatter, request_id_var

    token = request_id_var.set("test-req-id")
    try:
        record = logging.LogRecord(
            "trustapp", logging.INFO, __file__, 1, "screened", (), None
        )
        record.package = "com.hdfcc.bank"
        parsed = json.loads(JsonFormatter().format(record))
    finally:
        request_id_var.reset(token)

    assert parsed["message"] == "screened"
    assert parsed["request_id"] == "test-req-id"
    assert parsed["package"] == "com.hdfcc.bank"
    assert parsed["level"] == "INFO"
