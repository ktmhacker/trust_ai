import os
import tempfile

import pytest

# Point the app at a throwaway SQLite file before app modules import settings.
_tmp_db = os.path.join(tempfile.mkdtemp(prefix="trustapp-test-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db}"

from app.detection.engine import ThreatIntel  # noqa: E402
from app.detection.publisher import build_trusted_signatures  # noqa: E402
from seed_apps import (  # noqa: E402
    ALLOWLIST_PUBLISHERS,
    BLOCKLIST_SIGNATURES,
    DANGEROUS_COMBOS,
    SEED_APPS,
)


@pytest.fixture(scope="session")
def intel() -> ThreatIntel:
    """Threat intel built straight from seed_apps.py — no database needed.

    The detection core is deliberately DB-free, so its tests are too.
    """
    titles = {
        a["package"]: a["name"]
        for a in SEED_APPS
        if ALLOWLIST_PUBLISHERS.get(a["package"]) == a["publisher"]
    }
    return ThreatIntel(
        allowlist=dict(ALLOWLIST_PUBLISHERS),
        allowlist_titles=titles,
        blocklist=dict(BLOCKLIST_SIGNATURES),
        combos=[(set(p), w, r) for p, w, r in DANGEROUS_COMBOS],
        trusted_signatures=build_trusted_signatures(SEED_APPS, ALLOWLIST_PUBLISHERS),
    )


@pytest.fixture(scope="session")
def seed_by_package() -> dict[str, dict]:
    return {a["package"]: a for a in SEED_APPS}


@pytest.fixture(scope="session")
def client():
    """FastAPI test client against a migrated, seeded temporary SQLite database.

    `raise_server_exceptions=False` so the client behaves like a real HTTP peer:
    an unhandled error must come back as a 500 response, which is what the
    error-handling tests assert. With the default, the exception propagates into
    the test instead and the handler is never exercised.
    """
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
