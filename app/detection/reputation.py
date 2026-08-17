# SIGNAL 4 — Reputation.
#
# Match the app's signing certificate against the seeded known-malware set.
# This is the one signal that is decisive on its own: a confirmed malware
# signature is not a risk indicator, it is an identification.
#
# STUB: the blocklist is seeded sample data, not a live threat feed. See README.

from .scoring import MALWARE_SIGNATURE, WEIGHT_MALWARE_SIGNATURE, Signal

SIGNAL_NAME = "reputation"


def evaluate(signature: str, blocklist: dict[str, str]) -> list[Signal]:
    family = blocklist.get(signature)
    if family is None:
        return []
    return [
        Signal(
            signal=SIGNAL_NAME,
            code=MALWARE_SIGNATURE,
            detail=(
                f"Signing certificate matches known malware: {family}."
            ),
            weight=WEIGHT_MALWARE_SIGNATURE,
            evidence={"signature": signature, "malware_family": family},
        )
    ]
