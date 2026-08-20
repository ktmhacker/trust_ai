"""API-level regressions for AUDIT_REPORT.md findings."""

import pytest
from sqlalchemy import select

from app.cache import threat_intel_cache
from app.db import SessionLocal
from app.middleware import RateLimitMiddleware, SlidingWindowRateLimiter
from app.models import BlocklistSignature, ScreeningLog
from app import repository


# --- H3 / M2: the audit row must record the whole decision -------------------

def test_audit_row_records_request_id_raw_score_and_metadata_source(client):
    """A decision has to be reconstructable from the row, not re-derived by
    re-running the engine. raw_score shows whether the cap applied; request_id
    joins the row to the server logs; metadata_source says whether anything was
    actually verified.
    """
    res = client.post("/screen", json={"package": "com.cleaner.masterlite"})
    assert res.status_code == 200
    request_id = res.headers["X-Request-ID"]

    with SessionLocal() as db:
        row = db.execute(
            select(ScreeningLog)
            .where(ScreeningLog.request_id == request_id)
            .order_by(ScreeningLog.id.desc())
        ).scalars().first()

    assert row is not None, "screening was not recorded against its request id"
    assert row.metadata_source == "catalogue"
    assert row.raw_score >= row.score
    assert row.raw_score == res.json()["raw_score"]
    assert row.created_at is not None


def test_submitted_metadata_is_marked_as_such_in_the_audit_log(client):
    """Caller-supplied metadata is unverified. An auditor reading the trail must
    be able to tell it apart from a real catalogue screening.
    """
    res = client.post(
        "/screen",
        json={
            "package": "com.invented.app",
            "name": "Invented",
            "publisher": "Nobody",
            "signature": "none",
            "permissions": ["INTERNET"],
            "source": "sideload",
        },
    )
    assert res.status_code == 200
    assert res.json()["metadata_source"] == "submitted"

    with SessionLocal() as db:
        row = db.execute(
            select(ScreeningLog)
            .where(ScreeningLog.request_id == res.headers["X-Request-ID"])
        ).scalars().first()
    assert row is not None and row.metadata_source == "submitted"


def test_submitted_metadata_does_not_consult_the_catalogue(client):
    """The submitted values are what get screened — a catalogued package name
    must not silently override them.
    """
    res = client.post(
        "/screen",
        json={
            "package": "com.whatsapp",
            "publisher": "Definitely Not WhatsApp",
            "signature": "forged",
            "permissions": [],
            "source": "sideload",
        },
    )
    body = res.json()
    assert body["metadata_source"] == "submitted"
    assert body["app"]["publisher"] == "Definitely Not WhatsApp"


def test_catalogue_lookup_still_used_when_no_metadata_supplied(client):
    body = client.post("/screen", json={"package": "com.whatsapp"}).json()
    assert body["metadata_source"] == "catalogue"
    assert body["app"]["publisher"] == "WhatsApp LLC"


# --- H4: the frontend sends both fields; the server must honour that ---------

def test_screening_by_display_name_works_when_both_fields_are_sent(client):
    """The UI sends package and name together and lets the server choose. A
    display name containing a dot must still resolve.
    """
    res = client.post("/screen", json={"package": "Battery Saver Pro",
                                       "name": "Battery Saver Pro"})
    assert res.status_code == 200
    assert res.json()["app"]["package"] == "com.battery.saverpro"


# --- M1: a 500 is the one response that skipped the security headers ---------

def test_security_headers_are_present_on_a_500(client):
    from app.main import app

    @app.get("/__audit_boom", include_in_schema=False)
    def boom():
        raise RuntimeError("SUPER_SECRET_VALUE")

    res = client.get("/__audit_boom")
    assert res.status_code == 500
    assert "Content-Security-Policy" in res.headers
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert "SUPER_SECRET_VALUE" not in res.text
    assert "Traceback" not in res.text
    assert res.json()["request_id"]


# --- M4: catalogue reads are bounded ----------------------------------------

def test_apps_listing_is_capped(client):
    assert len(client.get("/apps").json()) <= repository.MAX_RESULTS


def test_threat_intel_still_loads_the_whole_catalogue():
    """The cap must not silently truncate the data detection depends on."""
    with SessionLocal() as db:
        intel = repository.load_threat_intel(db)
        total = repository.count_apps(db)
    assert total > 0
    assert len(intel.allowlist) == 5


# --- LIKE metacharacters are data, not syntax --------------------------------

@pytest.mark.parametrize("query", ["%", "_", "%%", "a%b", "' OR 1=1--"])
def test_like_metacharacters_are_treated_literally(client, query):
    res = client.get("/apps", params={"q": query})
    assert res.status_code == 200
    assert res.json() == []


# --- H1: the rate limiter ignores a forgeable header by default --------------

def test_forwarded_for_is_ignored_without_a_trusted_proxy():
    """Trusting X-Forwarded-For with no proxy in front lets a caller mint a new
    quota per request, which disables the limiter entirely.
    """
    class FakeRequest:
        def __init__(self, headers, host):
            self.headers = headers
            self.client = type("C", (), {"host": host})()

    untrusting = RateLimitMiddleware(app=None, trust_proxy=False)
    key = untrusting._client_key(FakeRequest({"X-Forwarded-For": "evil"}, "1.2.3.4"))
    assert key == "1.2.3.4"

    trusting = RateLimitMiddleware(app=None, trust_proxy=True)
    # Behind a proxy the LAST hop is the one the proxy observed and appended.
    key = trusting._client_key(
        FakeRequest({"X-Forwarded-For": "evil, 1.2.3.4"}, "10.0.0.1")
    )
    assert key == "1.2.3.4"


def test_rate_limiter_separates_clients_and_expires_its_window():
    limiter = SlidingWindowRateLimiter(limit=2, window_seconds=60.0)
    assert limiter.check("a")[0] and limiter.check("a")[0]
    assert not limiter.check("a")[0]
    assert limiter.check("b")[0], "one client's quota must not consume another's"

    expiring = SlidingWindowRateLimiter(limit=1, window_seconds=0.05)
    assert expiring.check("c")[0]
    assert not expiring.check("c")[0]
    import time
    time.sleep(0.08)
    assert expiring.check("c")[0], "window did not expire"


# --- M3: cached intelligence and the database must not diverge silently ------

def test_direct_database_change_is_live_after_invalidation():
    """The cache is a performance device, not a source of truth. Changing the
    database and invalidating must change the verdict inputs.
    """
    with SessionLocal() as db:
        threat_intel_cache.invalidate()
        before = repository.get_threat_intel(db)
        assert "audit-probe-sig..." not in before.blocklist

        db.add(BlocklistSignature(signature="audit-probe-sig...",
                                  malware_family="AuditProbe"))
        db.commit()
        # Still cached: the stale window is deliberate and documented.
        assert "audit-probe-sig..." not in repository.get_threat_intel(db).blocklist

        threat_intel_cache.invalidate()
        assert "audit-probe-sig..." in repository.get_threat_intel(db).blocklist

        db.query(BlocklistSignature).filter(
            BlocklistSignature.signature == "audit-probe-sig..."
        ).delete()
        db.commit()
        threat_intel_cache.invalidate()


# --- The audit-failure policy must hold even when the session is poisoned ----

def test_verdict_survives_an_audit_failure_that_rolls_back_the_session(client, monkeypatch):
    """The existing regression patches record_screening to raise. This one lets
    it fail the way it actually fails in production: the commit blows up, the
    session is rolled back, and every ORM instance loaded in that request is
    expired. Reading the app record after that point would re-query a database
    that is — by hypothesis — the reason the write failed, turning a computed
    verdict into a 500. The response model is therefore built *before* the
    audit write.
    """
    real_commit = repository.Session.commit

    def exploding_commit(self, *args, **kwargs):
        # Fail the way a dying connection does, then leave the session dirty.
        self.rollback()
        raise RuntimeError("connection reset during audit commit")

    monkeypatch.setattr(repository.Session, "commit", exploding_commit)
    try:
        res = client.post("/screen", json={"package": "com.hdfcc.bank"})
    finally:
        monkeypatch.setattr(repository.Session, "commit", real_commit)

    assert res.status_code == 200, res.text
    body = res.json()
    assert body["verdict"] == "Malicious"
    assert body["app"]["package"] == "com.hdfcc.bank"
    assert body["reasons"], "the reasons must survive too, not just the band"
