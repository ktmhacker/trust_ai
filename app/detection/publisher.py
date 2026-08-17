# SIGNAL 2 — Publisher / signature verification.
#
# Checks the app's claimed identity against the known-good allowlist. This is
# the low-severity companion to the spoof detector: not being on the allowlist
# is unremarkable on its own (most legitimate apps are not on a 5-entry list),
# so it is weighted to nudge an app toward Suspicious, never to Malicious.

from .scoring import (
    UNKNOWN_PUBLISHER,
    UNTRUSTED_SIGNATURE,
    UNTRUSTED_SOURCE,
    UNTRUSTED_SOURCES,
    WEIGHT_UNKNOWN_PUBLISHER,
    WEIGHT_UNTRUSTED_SIGNATURE,
    WEIGHT_UNTRUSTED_SOURCE,
    Signal,
)

SIGNAL_NAME = "publisher"


def build_trusted_signatures(
    apps: list[dict],
    allowlist: dict[str, str],
) -> dict[str, set[str]]:
    """Derive the trusted signing certificates from the data itself.

    A signature is trusted for a publisher when it belongs to an app whose
    package is allowlisted AND whose publisher matches that allowlist entry.
    Nothing is trusted by literal — the trust set is a consequence of the
    allowlist, so adding an allowlist entry extends trust automatically.
    """
    trusted: dict[str, set[str]] = {}
    for app in apps:
        package = app.get("package", "")
        publisher = (app.get("publisher") or "").strip()
        expected = allowlist.get(package)
        if expected and publisher.casefold() == expected.strip().casefold():
            trusted.setdefault(expected, set()).add(app.get("signature", ""))
    return trusted


def evaluate(
    package: str,
    publisher: str,
    signature: str,
    source: str,
    allowlist: dict[str, str],
    trusted_signatures: dict[str, set[str]],
) -> list[Signal]:
    signals: list[Signal] = []

    known_publishers = {p.strip().casefold() for p in allowlist.values()}
    is_known_publisher = (publisher or "").strip().casefold() in known_publishers

    if not is_known_publisher:
        signals.append(
            Signal(
                signal=SIGNAL_NAME,
                code=UNKNOWN_PUBLISHER,
                detail=(
                    f"Publisher '{publisher or 'unknown'}' is not on the "
                    f"known-good allowlist."
                ),
                evidence={"publisher": publisher, "on_allowlist": False},
                weight=WEIGHT_UNKNOWN_PUBLISHER,
            )
        )

    all_trusted = {sig for sigs in trusted_signatures.values() for sig in sigs}
    if signature not in all_trusted:
        signals.append(
            Signal(
                signal=SIGNAL_NAME,
                code=UNTRUSTED_SIGNATURE,
                detail=(
                    f"Signing certificate '{signature}' is not a known-good "
                    f"signature."
                ),
                evidence={"signature": signature, "trusted": False},
                weight=WEIGHT_UNTRUSTED_SIGNATURE,
            )
        )

    if (source or "unknown").strip().lower() in UNTRUSTED_SOURCES:
        signals.append(
            Signal(
                signal=SIGNAL_NAME,
                code=UNTRUSTED_SOURCE,
                detail=(
                    f"Distributed via '{source}' rather than a first-party "
                    f"app store."
                ),
                evidence={"source": source},
                weight=WEIGHT_UNTRUSTED_SOURCE,
            )
        )

    return signals
