# SIGNAL 1 — Permission risk.
#
# Individual permissions score low; combinations score high. A messaging app
# reading contacts is normal. An app reading SMS *and* contacts *and* holding
# a network socket is an OTP-exfiltration shape, and that shape is what the
# combos in seed_apps.py describe.

from .scoring import (
    DANGEROUS_PERMISSION,
    DANGEROUS_PERMISSION_COMBO,
    INDIVIDUAL_PERMISSION_WEIGHTS,
    Signal,
)

SIGNAL_NAME = "permissions"


def evaluate(
    permissions: list[str],
    combos: list[tuple[set[str], int, str]],
) -> list[Signal]:
    """Score a permission set.

    `combos` is the seeded rule table: (required permissions, weight, reason).
    A combo fires when the app requests every permission in the set.
    """
    granted = {p.strip().upper() for p in permissions if p and p.strip()}
    signals: list[Signal] = []

    for required, weight, reason in combos:
        required_upper = {p.upper() for p in required}
        if required_upper.issubset(granted):
            signals.append(
                Signal(
                    signal=SIGNAL_NAME,
                    code=DANGEROUS_PERMISSION_COMBO,
                    detail=f"Dangerous permission combination — {reason}.",
                    weight=weight,
                    evidence={
                        "matched_permissions": sorted(required_upper),
                        "pattern": reason,
                    },
                )
            )

    # Individual permissions are reported as one aggregate reason rather than
    # one per permission, so the panel stays readable.
    individually_risky = sorted(
        p for p in granted if p in INDIVIDUAL_PERMISSION_WEIGHTS
    )
    if individually_risky:
        total = sum(INDIVIDUAL_PERMISSION_WEIGHTS[p] for p in individually_risky)
        signals.append(
            Signal(
                signal=SIGNAL_NAME,
                code=DANGEROUS_PERMISSION,
                detail=(
                    "Requests "
                    f"{len(individually_risky)} sensitive permission(s): "
                    f"{', '.join(individually_risky)}."
                ),
                weight=total,
                evidence={
                    "permissions": individually_risky,
                    "per_permission_weight": {
                        p: INDIVIDUAL_PERMISSION_WEIGHTS[p]
                        for p in individually_risky
                    },
                },
            )
        )

    return signals
