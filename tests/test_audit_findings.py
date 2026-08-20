"""Regressions for the findings in AUDIT_REPORT.md.

Each test names the finding it pins. Several of these would have failed before
the audit; they exist so the same defect cannot return quietly.
"""

import pytest

from app.detection.engine import screen
from app.detection.permissions import evaluate as evaluate_permissions
from app.detection.publisher import evaluate as evaluate_publisher
from app.detection.scoring import (
    LOOKALIKE_PACKAGE,
    PACKAGE_IDENTITY_MISMATCH,
    PUBLISHER_SIGNATURE_MISMATCH,
    TRUSTED_SOURCES,
    UNKNOWN_PUBLISHER,
    UNTRUSTED_SIGNATURE,
    UNTRUSTED_SOURCE,
)


def codes(app, intel):
    return {r.code for r in screen(app, intel).reasons}


# --- C1: absent metadata is not incriminating metadata -----------------------

@pytest.mark.parametrize("package", ["com.whatsapp", "com.hdfc.bank"])
def test_genuine_app_screened_without_metadata_is_not_malicious(package, intel):
    """The critical finding: an app screened with no publisher or signature was
    convicted at 97/Malicious, because an empty publisher counted as a
    *mismatching* one. Absent evidence must not be scored as evidence.
    """
    result = screen(
        {
            "package": package,
            "name": "",
            "publisher": "",
            "signature": "",
            "permissions": [],
            "source": "unknown",
        },
        intel,
    )
    assert result.verdict != "Malicious"
    assert LOOKALIKE_PACKAGE not in {r.code for r in result.reasons}
    assert PACKAGE_IDENTITY_MISMATCH not in {r.code for r in result.reasons}
    # What remains is the honest "could not verify" set.
    assert {r.code for r in result.reasons} == {
        UNKNOWN_PUBLISHER,
        UNTRUSTED_SIGNATURE,
        UNTRUSTED_SOURCE,
    }


def test_absent_publisher_still_allows_other_signals(intel):
    """Not scoring absence as guilt must not become scoring it as innocence."""
    result = screen(
        {
            "package": "com.free.videoplayer",
            "name": "",
            "publisher": "",
            "signature": "a3f1c9e2b7...",  # on the blocklist
            "permissions": [],
            "source": "sideload",
        },
        intel,
    )
    assert result.verdict == "Malicious"


# --- H5: source trust is an allowlist, not a denylist ------------------------

@pytest.mark.parametrize(
    "source", ["banana", "side load", "totally_made_up", "'; DROP TABLE apps;--", ""]
)
def test_unrecognised_source_is_untrusted(source):
    """A denylist of bad sources fails open: an invented channel scored as
    safely distributed. Only the named first-party stores are trusted.
    """
    signals = evaluate_publisher(
        package="com.x", publisher="P", signature="s", source=source,
        allowlist={}, trusted_signatures={},
    )
    assert UNTRUSTED_SOURCE in {s.code for s in signals}


@pytest.mark.parametrize("source", sorted(TRUSTED_SOURCES))
def test_first_party_sources_are_trusted(source):
    signals = evaluate_publisher(
        package="com.x", publisher="P", signature="s", source=source,
        allowlist={}, trusted_signatures={},
    )
    assert UNTRUSTED_SOURCE not in {s.code for s in signals}


# --- Pre-audit fix 1: repackaging an allowlisted app -------------------------

def test_repackaged_allowlisted_app_is_malicious(intel):
    """Same package, same publisher string, attacker's signing key — the most
    common real tampering route. Previously scored 8/Safe because the allowlist
    guard checked only the publisher.
    """
    result = screen(
        {
            "name": "HDFC Bank",
            "package": "com.hdfc.bank",
            "publisher": "HDFC Bank Ltd",
            "signature": "attacker666...",
            "permissions": ["INTERNET", "CAMERA", "USE_BIOMETRIC"],
            "source": "play_store",
        },
        intel,
    )
    assert result.verdict == "Malicious"
    assert PACKAGE_IDENTITY_MISMATCH in {r.code for r in result.reasons}


# --- Pre-audit fix 2: signature trust is scoped to a publisher ---------------

def test_signature_trust_is_scoped_to_the_claimed_publisher(intel):
    """A certificate is trusted *for a publisher*, not in the abstract. An app
    presenting WhatsApp's certificate while claiming another identity used to
    pass the signature check because the trust sets were flattened into one.
    """
    result = screen(
        {
            "name": "Coupon Finder",
            "package": "com.coupon.finder",
            "publisher": "Coupon Co",
            "signature": "safe001...",  # WhatsApp's certificate
            "permissions": [],
            "source": "play_store",
        },
        intel,
    )
    assert UNTRUSTED_SIGNATURE in {r.code for r in result.reasons}


# --- Pre-audit fix 3 + H2: the explanation must be true ----------------------

def test_lookalike_detail_does_not_claim_a_publisher_mismatch_that_did_not_happen(intel):
    """The signal fires on a publisher mismatch OR an unenrolled certificate,
    but the text used to assert the former unconditionally — telling the user an
    app "is not published by" the very company that published it.
    """
    intel.allowlist["com.acme.pay"] = "Acme Ltd"
    intel.trusted_signatures.setdefault("Acme Ltd", set()).add("acme001...")
    try:
        result = screen(
            {
                "name": "Acme Business",
                "package": "com.acme.business",
                "publisher": "Acme Ltd",          # correct publisher
                "signature": "acme002...",        # new, unenrolled key
                "permissions": [],
                "source": "play_store",
            },
            intel,
        )
        lookalike = [r for r in result.reasons if r.code == LOOKALIKE_PACKAGE]
        assert lookalike, "expected a lookalike finding for the same-publisher case"
        assert "is not published by" not in lookalike[0].detail
        assert lookalike[0].evidence["publisher_mismatch"] is False
        # A key rotation is ambiguous, not damning.
        assert result.verdict != "Malicious"
    finally:
        intel.allowlist.pop("com.acme.pay", None)
        intel.trusted_signatures.pop("Acme Ltd", None)


# --- The allowlist drives detection, with no hardcoded package names ---------

def test_new_brand_added_at_runtime_is_protected_without_code_changes(intel):
    intel.allowlist["com.acmebank.mobile"] = "Acme Bank PLC"
    intel.trusted_signatures.setdefault("Acme Bank PLC", set()).add("acme001...")
    try:
        spoofed = screen(
            {
                "name": "Acme Bank",
                "package": "com.acmebnak.mobile",
                "publisher": "Acme Secure",
                "signature": "evil...",
                "permissions": ["READ_SMS", "READ_CONTACTS", "INTERNET"],
                "source": "sideload",
            },
            intel,
        )
        assert LOOKALIKE_PACKAGE in {r.code for r in spoofed.reasons}
        assert PUBLISHER_SIGNATURE_MISMATCH in {r.code for r in spoofed.reasons}

        genuine = screen(
            {
                "name": "Acme Bank",
                "package": "com.acmebank.mobile",
                "publisher": "Acme Bank PLC",
                "signature": "acme001...",
                "permissions": ["INTERNET"],
                "source": "play_store",
            },
            intel,
        )
        assert genuine.band == "safe"
        assert not [r for r in genuine.reasons if r.signal == "spoof"]
    finally:
        intel.allowlist.pop("com.acmebank.mobile", None)
        intel.trusted_signatures.pop("Acme Bank PLC", None)


# --- Permission determinism --------------------------------------------------

def test_duplicate_and_mixed_case_permissions_do_not_multiply_the_combo(intel):
    combos = intel.combos
    once = evaluate_permissions(["READ_SMS", "READ_CONTACTS", "INTERNET"], combos)
    twice = evaluate_permissions(
        ["READ_SMS", "read_sms", "READ_SMS", "READ_CONTACTS", "INTERNET"], combos
    )
    assert sum(s.weight for s in once) == sum(s.weight for s in twice)
