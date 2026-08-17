# Scoring primitives: what a signal is, what it is worth, where the bands cut.
#
# Every weight in this file is a policy decision, written down in one place so
# it can be argued with. The engine never invents a number of its own.

from dataclasses import dataclass, field
from typing import Any

# --- Signal codes -----------------------------------------------------------
# Stable identifiers. The API returns these, the tests assert on them, and the
# README's signal table is keyed by them.

MALWARE_SIGNATURE = "MALWARE_SIGNATURE"
LOOKALIKE_PACKAGE = "LOOKALIKE_PACKAGE"
LOOKALIKE_TITLE = "LOOKALIKE_TITLE"
PUBLISHER_SIGNATURE_MISMATCH = "PUBLISHER_SIGNATURE_MISMATCH"
UNKNOWN_PUBLISHER = "UNKNOWN_PUBLISHER"
UNTRUSTED_SIGNATURE = "UNTRUSTED_SIGNATURE"
DANGEROUS_PERMISSION_COMBO = "DANGEROUS_PERMISSION_COMBO"
DANGEROUS_PERMISSION = "DANGEROUS_PERMISSION"
UNTRUSTED_SOURCE = "UNTRUSTED_SOURCE"
VERDICT_CAPPED = "VERDICT_CAPPED"

# --- Weights ----------------------------------------------------------------

WEIGHT_MALWARE_SIGNATURE = 100      # blocklist hit alone forces Malicious
WEIGHT_LOOKALIKE_PACKAGE = 40
WEIGHT_LOOKALIKE_TITLE = 20
WEIGHT_PUBLISHER_SIGNATURE_MISMATCH = 25
WEIGHT_UNKNOWN_PUBLISHER = 15
WEIGHT_UNTRUSTED_SIGNATURE = 5
WEIGHT_UNTRUSTED_SOURCE = 12

# Individual dangerous permissions. Deliberately small: one permission is a
# capability, not an accusation. The combinations in seed_apps.py carry the
# real weight, because intent shows up in the combination.
INDIVIDUAL_PERMISSION_WEIGHTS = {
    "READ_SMS": 8,
    "RECEIVE_SMS": 6,
    "SEND_SMS": 6,
    "READ_CONTACTS": 5,
    "BIND_ACCESSIBILITY_SERVICE": 8,
    "SYSTEM_ALERT_WINDOW": 6,
    "REQUEST_INSTALL_PACKAGES": 8,
    "QUERY_ALL_PACKAGES": 8,
    "ACCESS_FINE_LOCATION": 4,
    "CAMERA": 3,
    "RECORD_AUDIO": 5,
    "READ_CALL_LOG": 6,
}

# Distribution channels that are not a first-party store.
UNTRUSTED_SOURCES = {"sideload", "third_party_store", "unknown"}

# --- Bands ------------------------------------------------------------------

BAND_SAFE = "safe"
BAND_SUSPICIOUS = "suspicious"
BAND_MALICIOUS = "malicious"

SUSPICIOUS_THRESHOLD = 30
MALICIOUS_THRESHOLD = 60
MAX_SCORE = 100

# Reaching Malicious requires at least one *identifying* signal, not merely an
# accumulation of circumstantial ones. Being off-allowlist, sideloaded, and
# unsigned is a description of most indie software; on its own it must not
# convict. Without corroboration the score is held at the top of Suspicious.
#
# Qualifying evidence: a malware signature match, an impersonation finding, or
# a permission combination the seed data weights as a named attack pattern
# (>= CORROBORATING_COMBO_WEIGHT) rather than merely aggressive.
CORROBORATING_COMBO_WEIGHT = 40
SUSPICIOUS_CEILING = MALICIOUS_THRESHOLD - 1

VERDICT_LABELS = {
    BAND_SAFE: "Safe",
    BAND_SUSPICIOUS: "Suspicious",
    BAND_MALICIOUS: "Malicious",
}


@dataclass
class Signal:
    """One reason that fired, with the evidence that made it fire.

    `evidence` is what separates this from a black box: it carries the actual
    compared values (which package was impersonated, which similarity score,
    which permissions matched the combo) so a reviewer can check the call.
    """

    signal: str                       # which of the four detectors produced it
    code: str                         # stable code from the list above
    detail: str                       # human-readable sentence for the UI
    weight: int
    evidence: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "signal": self.signal,
            "code": self.code,
            "detail": self.detail,
            "weight": self.weight,
            "evidence": self.evidence,
        }


def band_for_score(score: int) -> str:
    if score >= MALICIOUS_THRESHOLD:
        return BAND_MALICIOUS
    if score >= SUSPICIOUS_THRESHOLD:
        return BAND_SUSPICIOUS
    return BAND_SAFE


def clamp(score: int) -> int:
    return max(0, min(MAX_SCORE, score))
