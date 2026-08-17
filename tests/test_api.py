"""API contract, the three acceptance cases, and input-handling regressions."""

import pytest


def test_health_returns_ok(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


# --- The three acceptance cases --------------------------------------------

def test_spoofed_hdfc_is_malicious_with_all_three_reasons(client):
    res = client.post("/screen", json={"package": "com.hdfcc.bank"})
    assert res.status_code == 200
    body = res.json()

    assert body["verdict"] == "Malicious"
    assert body["band"] == "malicious"

    codes = {r["code"] for r in body["reasons"]}
    assert "LOOKALIKE_PACKAGE" in codes
    assert "PUBLISHER_SIGNATURE_MISMATCH" in codes
    assert "DANGEROUS_PERMISSION_COMBO" in codes

    # Both named attack patterns, not just one.
    patterns = {
        r["evidence"]["pattern"]
        for r in body["reasons"]
        if r["code"] == "DANGEROUS_PERMISSION_COMBO"
    }
    assert len(patterns) == 2


def test_whatsapp_is_safe(client):
    body = client.post("/screen", json={"package": "com.whatsapp"}).json()
    assert body["verdict"] == "Safe"
    assert body["band"] == "safe"
    codes = {r["code"] for r in body["reasons"]}
    assert "LOOKALIKE_PACKAGE" not in codes
    assert "MALWARE_SIGNATURE" not in codes


def test_battery_saver_pro_is_suspicious(client):
    body = client.post("/screen", json={"package": "com.battery.saverpro"}).json()
    assert body["verdict"] == "Suspicious"
    assert body["band"] == "suspicious"
    assert body["reasons"], "a Suspicious verdict must explain itself"


# --- Contract ---------------------------------------------------------------

def test_screen_by_display_name(client):
    body = client.post("/screen", json={"name": "Battery Saver Pro"}).json()
    assert body["app"]["package"] == "com.battery.saverpro"


def test_response_always_includes_reasons_list(client):
    for pkg in ["com.whatsapp", "com.hdfcc.bank", "com.battery.saverpro"]:
        body = client.post("/screen", json={"package": pkg}).json()
        assert isinstance(body["reasons"], list)
        for reason in body["reasons"]:
            assert {"signal", "code", "detail", "weight", "evidence"} <= reason.keys()


def test_response_flags_the_data_as_a_stub(client):
    body = client.post("/screen", json={"package": "com.whatsapp"}).json()
    assert "stub" in body["intel_source"]


def test_unknown_app_returns_404(client):
    res = client.post("/screen", json={"package": "com.does.not.exist"})
    assert res.status_code == 404


def test_empty_request_is_rejected(client):
    assert client.post("/screen", json={}).status_code == 422


def test_apps_catalogue_and_search(client):
    assert len(client.get("/apps").json()) >= 15
    results = client.get("/apps", params={"q": "hdfc"}).json()
    packages = {a["package"] for a in results}
    assert {"com.hdfc.bank", "com.hdfcc.bank"} <= packages


# --- Input handling ---------------------------------------------------------

@pytest.mark.parametrize(
    "payload",
    [
        "'; DROP TABLE apps;--",
        "com.whatsapp' OR '1'='1",
        "1; DELETE FROM allowlist_publishers WHERE 1=1;--",
        "%",           # bare LIKE wildcard
        "_",
    ],
)
def test_sql_injection_attempts_are_treated_as_literal_values(client, payload):
    """Queries are parameterized, so these are just strings that match nothing.

    The tables must still be intact afterwards — verified below.
    """
    res = client.post("/screen", json={"package": payload})
    assert res.status_code == 404

    res = client.get("/apps", params={"q": payload})
    assert res.status_code == 200


def test_tables_survive_the_injection_attempts(client):
    """Run last-ish: the catalogue is still fully populated."""
    assert len(client.get("/apps").json()) >= 15
    assert client.post("/screen", json={"package": "com.whatsapp"}).status_code == 200


def test_overlong_input_is_rejected_not_truncated(client):
    res = client.post("/screen", json={"package": "x" * 5000})
    assert res.status_code == 422


def test_audit_log_failure_does_not_cost_the_caller_a_verdict(client, monkeypatch):
    """Screening must survive a broken audit trail.

    Regression: record_screening used to let the exception escape, turning a
    correctly-computed verdict into a 500.
    """
    import app.main as main

    monkeypatch.setattr(
        main.repository,
        "record_screening",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("audit DB unavailable")),
    )
    res = client.post("/screen", json={"package": "com.hdfcc.bank"})
    assert res.status_code == 200
    assert res.json()["verdict"] == "Malicious"
