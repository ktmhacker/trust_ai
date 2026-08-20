# The detection engine: run all four signals, sum the weights, band the result.
#
# The engine has no database dependency on purpose. It takes plain dicts, so
# the detection core can be tested — and reasoned about — without a running
# Postgres. `ThreatIntel` is the bundle of reference data it screens against.

from dataclasses import dataclass, field
from typing import Any

from . import permissions, publisher, reputation, spoof
from .scoring import (
    CORROBORATING_COMBO_WEIGHT,
    DANGEROUS_PERMISSION_COMBO,
    LOOKALIKE_PACKAGE,
    LOOKALIKE_TITLE,
    MALICIOUS_THRESHOLD,
    MALWARE_SIGNATURE,
    PACKAGE_IDENTITY_MISMATCH,
    PUBLISHER_SIGNATURE_MISMATCH,
    SUSPICIOUS_CEILING,
    VERDICT_CAPPED,
    VERDICT_LABELS,
    Signal,
    band_for_score,
    clamp,
)

# Signal codes that identify an app as malicious rather than merely describe it
# as unvetted.
IDENTIFYING_CODES = {
    MALWARE_SIGNATURE,
    LOOKALIKE_PACKAGE,
    PACKAGE_IDENTITY_MISMATCH,
    LOOKALIKE_TITLE,
    PUBLISHER_SIGNATURE_MISMATCH,
}


def _has_corroborating_evidence(reasons: list[Signal]) -> bool:
    for reason in reasons:
        if reason.code in IDENTIFYING_CODES:
            return True
        if (
            reason.code == DANGEROUS_PERMISSION_COMBO
            and reason.weight >= CORROBORATING_COMBO_WEIGHT
        ):
            return True
    return False


@dataclass
class ThreatIntel:
    """Reference data the engine screens against (seeded stub — see README)."""

    allowlist: dict[str, str] = field(default_factory=dict)
    allowlist_titles: dict[str, str] = field(default_factory=dict)
    blocklist: dict[str, str] = field(default_factory=dict)
    combos: list[tuple[set[str], int, str]] = field(default_factory=list)
    trusted_signatures: dict[str, set[str]] = field(default_factory=dict)


@dataclass
class ScreeningResult:
    score: int
    band: str
    verdict: str
    reasons: list[Signal]
    raw_score: int = 0
    capped: bool = False   # True when the Malicious band was withheld

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "raw_score": self.raw_score,
            "band": self.band,
            "verdict": self.verdict,
            "capped": self.capped,
            "reasons": [r.as_dict() for r in self.reasons],
        }


def screen(app: dict, intel: ThreatIntel) -> ScreeningResult:
    """Screen one app. Always returns the reasons, including when none fired."""
    package = app.get("package", "")
    name = app.get("name", "")
    publisher_name = app.get("publisher", "")
    signature = app.get("signature", "")
    source = app.get("source", "unknown")
    perms = app.get("permissions") or []

    reasons: list[Signal] = []

    # SIGNAL 4 — reputation (decisive, so it runs first and is reported first)
    reasons += reputation.evaluate(signature, intel.blocklist)

    # SIGNAL 3 — spoof / lookalike
    reasons += spoof.evaluate(
        package=package,
        name=name,
        publisher=publisher_name,
        signature=signature,
        allowlist=intel.allowlist,
        allowlist_titles=intel.allowlist_titles,
        trusted_signatures=intel.trusted_signatures,
    )

    # SIGNAL 1 — permission risk
    reasons += permissions.evaluate(perms, intel.combos)

    # SIGNAL 2 — publisher / signature / distribution
    reasons += publisher.evaluate(
        package=package,
        publisher=publisher_name,
        signature=signature,
        source=source,
        allowlist=intel.allowlist,
        trusted_signatures=intel.trusted_signatures,
    )

    raw_score = clamp(sum(r.weight for r in reasons))
    score = raw_score

    # A confirmed malware signature pins the verdict regardless of the sum.
    if any(r.code == MALWARE_SIGNATURE for r in reasons):
        score = clamp(max(score, 100))

    # Withhold the Malicious band from apps convicted only by circumstance.
    capped = False
    if score >= MALICIOUS_THRESHOLD and not _has_corroborating_evidence(reasons):
        score = SUSPICIOUS_CEILING
        capped = True
        reasons.append(
            Signal(
                signal="engine",
                code=VERDICT_CAPPED,
                detail=(
                    "Held at Suspicious: risk indicators accumulated to "
                    f"{raw_score}, but no malware signature, impersonation, or "
                    "named attack-pattern permission combination was found to "
                    "corroborate a Malicious verdict."
                ),
                weight=0,
                evidence={"raw_score": raw_score, "capped_to": SUSPICIOUS_CEILING},
            )
        )

    reasons.sort(key=lambda r: r.weight, reverse=True)
    band = band_for_score(score)
    return ScreeningResult(
        score=score,
        band=band,
        verdict=VERDICT_LABELS[band],
        reasons=reasons,
        raw_score=raw_score,
        capped=capped,
    )
