"""Each detection signal fires on the app planted to trigger it.

One test per signal, plus the negative cases that keep the detector honest —
a signal that never abstains is not a detector.
"""

import pytest

from app.detection import spoof
from app.detection.engine import screen
from app.detection.scoring import (
    SUSPICIOUS_CEILING,
    clamp,
    DANGEROUS_PERMISSION_COMBO,
    LOOKALIKE_PACKAGE,
    LOOKALIKE_TITLE,
    MALWARE_SIGNATURE,
    PUBLISHER_SIGNATURE_MISMATCH,
    UNKNOWN_PUBLISHER,
    UNTRUSTED_SIGNATURE,
    UNTRUSTED_SOURCE,
    VERDICT_CAPPED,
)


def codes(app, intel):
    return {r.code for r in screen(app, intel).reasons}


# --- SIGNAL 4: reputation ---------------------------------------------------

def test_malware_signature_fires_on_blocklisted_app(seed_by_package, intel):
    """Planted app: com.free.videoplayer, signature a3f1c9e2b7... on blocklist."""
    result = screen(seed_by_package["com.free.videoplayer"], intel)
    hit = next(r for r in result.reasons if r.code == MALWARE_SIGNATURE)
    assert hit.evidence["malware_family"] == "Joker trojan variant"
    assert result.band == "malicious"


def test_malware_signature_alone_forces_malicious(intel):
    """A blocklist hit convicts even with no permissions and a clean publisher."""
    result = screen(
        {
            "name": "Innocuous", "package": "com.innocuous.app",
            "publisher": "WhatsApp LLC", "signature": "a3f1c9e2b7...",
            "permissions": [], "source": "play_store",
        },
        intel,
    )
    assert result.verdict == "Malicious"


# --- SIGNAL 3: spoof / lookalike -------------------------------------------

def test_lookalike_package_fires_on_spoofed_bank(seed_by_package, intel):
    """Planted app: com.hdfcc.bank (doubled 'c') vs allowlisted com.hdfc.bank."""
    result = screen(seed_by_package["com.hdfcc.bank"], intel)
    hit = next(r for r in result.reasons if r.code == LOOKALIKE_PACKAGE)
    assert hit.evidence["impersonates"] == "com.hdfc.bank"
    assert hit.evidence["similarity"] >= spoof.PACKAGE_SIMILARITY_THRESHOLD


def test_lookalike_title_fires_on_reused_display_name(seed_by_package, intel):
    """The spoof also copies the display name 'HDFC Bank' verbatim."""
    hit = next(
        r
        for r in screen(seed_by_package["com.hdfcc.bank"], intel).reasons
        if r.code == LOOKALIKE_TITLE
    )
    assert hit.evidence["impersonates"] == "com.hdfc.bank"


def test_publisher_signature_mismatch_fires_on_spoofed_bank(seed_by_package, intel):
    hit = next(
        r
        for r in screen(seed_by_package["com.hdfcc.bank"], intel).reasons
        if r.code == PUBLISHER_SIGNATURE_MISMATCH
    )
    assert hit.evidence["expected_publisher"] == "HDFC Bank Ltd"
    assert hit.evidence["observed_publisher"] == "HDFC Secure Apps"
    assert hit.evidence["publisher_mismatch"] is True
    assert hit.evidence["signature_untrusted"] is True


def test_brand_token_similarity_catches_padded_package(seed_by_package, intel):
    """com.whatsaap.messenger: whole-string ratio is only 0.65, brand token 0.88.

    Proves the second similarity measure earns its place — full-string
    comparison alone would miss this spoof.
    """
    candidate = "com.whatsaap.messenger"
    full = spoof._ratio(candidate, "com.whatsapp")
    assert full < spoof.PACKAGE_SIMILARITY_THRESHOLD

    hit = next(
        r
        for r in screen(seed_by_package[candidate], intel).reasons
        if r.code == LOOKALIKE_PACKAGE
    )
    assert hit.evidence["method"] == "brand_token"
    assert hit.evidence["impersonates"] == "com.whatsapp"


def test_homoglyph_package_is_caught(seed_by_package, intel):
    """com.sbi.SBIFreedomPIus — capital I substituted for lowercase l."""
    hit = next(
        r
        for r in screen(seed_by_package["com.sbi.SBIFreedomPIus"], intel).reasons
        if r.code == LOOKALIKE_PACKAGE
    )
    assert hit.evidence["impersonates"] == "com.sbi.SBIFreedomPlus"


def test_spoof_detector_is_not_hardcoded_to_any_package(intel):
    """A brand-new lookalike, absent from the seed set, is still caught.

    This is the anti-hardcoding test: the detector has never seen this string.
    """
    result = screen(
        {
            "name": "Paytm", "package": "net.one97.paytmm",  # trailing extra m
            "publisher": "One97 Comms Ltd", "signature": "brandnew000...",
            "permissions": ["INTERNET"], "source": "sideload",
        },
        intel,
    )
    hit = next(r for r in result.reasons if r.code == LOOKALIKE_PACKAGE)
    assert hit.evidence["impersonates"] == "net.one97.paytm"


@pytest.mark.parametrize(
    "package",
    ["com.whatsapp", "com.hdfc.bank", "com.google.android.gms",
     "net.one97.paytm", "com.sbi.SBIFreedomPlus"],
)
def test_genuine_allowlisted_apps_never_flagged_as_spoofs(
    package, seed_by_package, intel
):
    """The real app must not be accused of imitating itself."""
    assert not (codes(seed_by_package[package], intel) & {
        LOOKALIKE_PACKAGE, LOOKALIKE_TITLE, PUBLISHER_SIGNATURE_MISMATCH
    })


@pytest.mark.parametrize(
    "package",
    ["com.battery.saverpro", "com.telegram.messenger",
     "com.flash.torchhd", "com.cleaner.masterlite"],
)
def test_unrelated_apps_are_not_lookalikes(package, seed_by_package, intel):
    """Unrelated apps must not trip the similarity threshold."""
    assert LOOKALIKE_PACKAGE not in codes(seed_by_package[package], intel)


# --- SIGNAL 1: permission risk ---------------------------------------------

def test_otp_theft_combo_fires(seed_by_package, intel):
    """READ_SMS + READ_CONTACTS + INTERNET on the spoofed bank."""
    combos = [
        r for r in screen(seed_by_package["com.hdfcc.bank"], intel).reasons
        if r.code == DANGEROUS_PERMISSION_COMBO
    ]
    patterns = {r.evidence["pattern"] for r in combos}
    assert "OTP/credential-theft pattern (SMS + contacts + network)" in patterns


def test_overlay_attack_combo_fires(seed_by_package, intel):
    """BIND_ACCESSIBILITY_SERVICE + SYSTEM_ALERT_WINDOW on the spoofed bank."""
    patterns = {
        r.evidence["pattern"]
        for r in screen(seed_by_package["com.hdfcc.bank"], intel).reasons
        if r.code == DANGEROUS_PERMISSION_COMBO
    }
    assert "Overlay-attack pattern (accessibility + draw-over-apps)" in patterns


def test_sms_exfiltration_combo_fires(seed_by_package, intel):
    patterns = {
        r.evidence["pattern"]
        for r in screen(seed_by_package["com.paytm.wallet"], intel).reasons
        if r.code == DANGEROUS_PERMISSION_COMBO
    }
    assert "SMS-interception/exfiltration pattern" in patterns


def test_dropper_combo_fires(seed_by_package, intel):
    patterns = {
        r.evidence["pattern"]
        for r in screen(seed_by_package["com.cleaner.masterlite"], intel).reasons
        if r.code == DANGEROUS_PERMISSION_COMBO
    }
    assert "Dropper/secondary-payload pattern" in patterns


def test_partial_combo_does_not_fire(intel):
    """A combo requires every permission in it — a subset must not trigger."""
    result = screen(
        {
            "name": "Partial", "package": "com.partial.app",
            "publisher": "Someone", "signature": "x...",
            "permissions": ["READ_SMS", "INTERNET"],  # no READ_CONTACTS
            "source": "play_store",
        },
        intel,
    )
    assert DANGEROUS_PERMISSION_COMBO not in {r.code for r in result.reasons}


# --- SIGNAL 2: publisher / signature / source ------------------------------

def test_unknown_publisher_fires(seed_by_package, intel):
    assert UNKNOWN_PUBLISHER in codes(seed_by_package["com.battery.saverpro"], intel)


def test_untrusted_signature_fires(seed_by_package, intel):
    assert UNTRUSTED_SIGNATURE in codes(seed_by_package["com.battery.saverpro"], intel)


def test_untrusted_source_fires_on_sideload(seed_by_package, intel):
    hit = next(
        r
        for r in screen(seed_by_package["com.battery.saverpro"], intel).reasons
        if r.code == UNTRUSTED_SOURCE
    )
    assert hit.evidence["source"] == "sideload"


def test_allowlisted_app_has_no_publisher_signals(seed_by_package, intel):
    assert not (codes(seed_by_package["com.whatsapp"], intel) & {
        UNKNOWN_PUBLISHER, UNTRUSTED_SIGNATURE, UNTRUSTED_SOURCE
    })


# --- Engine behaviour -------------------------------------------------------

def test_circumstantial_signals_alone_cannot_convict(seed_by_package, intel):
    """Off-allowlist + sideloaded + one aggressive combo is not proof.

    com.cleaner.masterlite accumulates 78 points with no impersonation and no
    malware signature; the verdict is held at Suspicious and says so.
    """
    result = screen(seed_by_package["com.cleaner.masterlite"], intel)
    assert result.raw_score >= 60
    assert result.capped is True
    assert result.verdict == "Suspicious"
    assert VERDICT_CAPPED in {r.code for r in result.reasons}


def test_every_verdict_carries_its_reasons(seed_by_package, intel):
    """The explainability contract: a non-Safe verdict always shows its work."""
    for app in seed_by_package.values():
        result = screen(app, intel)
        assert result.verdict in {"Safe", "Suspicious", "Malicious"}
        if result.band != "safe":
            assert result.reasons, f"{app['package']} gave a verdict with no reasons"


def test_score_is_traceable_to_the_reasons(seed_by_package, intel):
    """Arithmetic must be reproducible from the returned reasons alone.

    raw_score is the clamped sum of the listed weights; the final score differs
    from it only via the two documented overrides, each of which is visible in
    the response (a MALWARE_SIGNATURE reason, or capped=True).
    """
    for app in seed_by_package.values():
        result = screen(app, intel)
        assert result.raw_score == clamp(sum(r.weight for r in result.reasons))

        if result.capped:
            assert result.score == SUSPICIOUS_CEILING
        elif any(r.code == MALWARE_SIGNATURE for r in result.reasons):
            assert result.score == 100
        else:
            assert result.score == result.raw_score
