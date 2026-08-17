# SIGNAL 3 — Spoof / lookalike detection.
#
# This is the anti-impersonation core. It answers: "is this app pretending to
# be one of the apps we know to be real?"
#
# The rule is generic. No package name is hardcoded as bad. An app is a spoof
# when it is (a) confusingly similar to an allowlisted app, and (b) not backed
# by that app's real publisher/signature. Both halves are required, because
# similarity alone is ambiguous — a vendor's own second app is similar to its
# first, and that is not an attack.

from dataclasses import dataclass
from difflib import SequenceMatcher

from .scoring import (
    LOOKALIKE_PACKAGE,
    LOOKALIKE_TITLE,
    PUBLISHER_SIGNATURE_MISMATCH,
    WEIGHT_LOOKALIKE_PACKAGE,
    WEIGHT_LOOKALIKE_TITLE,
    WEIGHT_PUBLISHER_SIGNATURE_MISMATCH,
    Signal,
)

SIGNAL_NAME = "spoof"

# A package identical to an allowlisted one at >= this ratio is confusable.
# Measured against the seed set, real spoofs score >= 0.87 and unrelated apps
# score <= 0.57, so the threshold sits in a wide empty gap rather than being
# tuned to a single example.
PACKAGE_SIMILARITY_THRESHOLD = 0.85

# Display names are shorter and collide more easily, so this is stricter.
TITLE_SIMILARITY_THRESHOLD = 0.90

# Package path segments that carry no brand identity. Stripped before the
# token comparison so that "com.evil.bank" is not judged similar to
# "com.hdfc.bank" merely because both end in "bank".
GENERIC_SEGMENTS = {
    "com", "net", "org", "io", "co", "in", "app", "apps", "android",
    "mobile", "bank", "banking", "pay", "payment", "payments", "wallet",
    "messenger", "client", "lite", "pro", "free", "plus", "official",
}

# Below this length a token is too short to carry brand identity, and short
# strings produce spuriously high similarity ratios.
MIN_BRAND_TOKEN_LENGTH = 4


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


def _brand_tokens(package: str) -> list[str]:
    """The identity-bearing segments of a package name."""
    return [
        token
        for segment in package.lower().split(".")
        if (token := segment.strip()) not in GENERIC_SEGMENTS
        and len(token) >= MIN_BRAND_TOKEN_LENGTH
    ]


@dataclass
class SimilarityMatch:
    package: str          # the allowlisted package being impersonated
    publisher: str        # its real publisher
    similarity: float
    method: str           # "full_string" or "brand_token"


def compare_packages(candidate: str, reference: str) -> SimilarityMatch | None:
    """Best similarity between two package names, or None if not confusable.

    Two measures, because they fail in different places:

      full_string  — catches character-level edits inside an otherwise
                     identical package ("com.hdfcc.bank" vs "com.hdfc.bank").
      brand_token  — catches a padded package, where an added segment drags
                     the whole-string ratio down but the brand token is still
                     a near-copy ("com.whatsaap.messenger" vs "com.whatsapp").
    """
    if candidate.lower() == reference.lower():
        return None

    full = _ratio(candidate, reference)
    best, method = full, "full_string"

    candidate_tokens = _brand_tokens(candidate)
    reference_tokens = _brand_tokens(reference)
    for c_token in candidate_tokens:
        for r_token in reference_tokens:
            token_ratio = _ratio(c_token, r_token)
            if token_ratio > best:
                best, method = token_ratio, "brand_token"

    if best < PACKAGE_SIMILARITY_THRESHOLD:
        return None
    return SimilarityMatch(reference, "", round(best, 3), method)


def find_impersonated(
    package: str,
    name: str,
    allowlist: dict[str, str],
    allowlist_titles: dict[str, str],
) -> tuple[SimilarityMatch | None, SimilarityMatch | None]:
    """Find the allowlisted app this one is closest to, by package and by title.

    `allowlist`        maps allowlisted package -> its real publisher.
    `allowlist_titles` maps allowlisted package -> its real display name.
    """
    package_match: SimilarityMatch | None = None
    for ref_package, ref_publisher in allowlist.items():
        match = compare_packages(package, ref_package)
        if match and (package_match is None or match.similarity > package_match.similarity):
            match.publisher = ref_publisher
            package_match = match

    title_match: SimilarityMatch | None = None
    if name:
        for ref_package, ref_title in allowlist_titles.items():
            # Only a collision if the packages actually differ — the real app
            # sharing its own title with itself is not impersonation.
            if ref_package.lower() == package.lower():
                continue
            title_ratio = _ratio(name, ref_title)
            if title_ratio >= TITLE_SIMILARITY_THRESHOLD and (
                title_match is None or title_ratio > title_match.similarity
            ):
                title_match = SimilarityMatch(
                    ref_package,
                    allowlist.get(ref_package, ""),
                    round(title_ratio, 3),
                    "title",
                )

    return package_match, title_match


def evaluate(
    package: str,
    name: str,
    publisher: str,
    signature: str,
    allowlist: dict[str, str],
    allowlist_titles: dict[str, str],
    trusted_signatures: dict[str, set[str]],
) -> list[Signal]:
    """Run the spoof detector. Returns the reasons that fired."""
    signals: list[Signal] = []

    # Guard: an app whose package is allowlisted AND whose publisher matches is
    # the genuine article. Never accuse a real app of imitating itself.
    real_publisher = allowlist.get(package)
    if real_publisher is not None and _publishers_match(publisher, real_publisher):
        return signals

    package_match, title_match = find_impersonated(
        package, name, allowlist, allowlist_titles
    )

    # A package that IS allowlisted but arrives under the wrong publisher is
    # impersonation of the most direct kind: it claims the real identity.
    if real_publisher is not None:
        package_match = SimilarityMatch(package, real_publisher, 1.0, "exact_package")

    impersonated = package_match or title_match
    if impersonated is None:
        return signals

    # Half (b): does the identity back up the resemblance?
    publisher_mismatch = not _publishers_match(publisher, impersonated.publisher)
    signature_untrusted = signature not in trusted_signatures.get(
        impersonated.publisher, set()
    )

    if not (publisher_mismatch or signature_untrusted):
        # Similar, but genuinely from that publisher with a trusted signature.
        return signals

    if package_match is not None:
        signals.append(
            Signal(
                signal=SIGNAL_NAME,
                code=LOOKALIKE_PACKAGE,
                detail=(
                    f"Package '{package}' closely resembles the known app "
                    f"'{package_match.package}' "
                    f"({package_match.similarity:.0%} similar by "
                    f"{package_match.method.replace('_', ' ')}) "
                    f"but is not published by {package_match.publisher}."
                ),
                weight=WEIGHT_LOOKALIKE_PACKAGE,
                evidence={
                    "impersonates": package_match.package,
                    "similarity": package_match.similarity,
                    "method": package_match.method,
                    "threshold": PACKAGE_SIMILARITY_THRESHOLD,
                    "legitimate_publisher": package_match.publisher,
                    "observed_publisher": publisher,
                },
            )
        )

    if title_match is not None:
        signals.append(
            Signal(
                signal=SIGNAL_NAME,
                code=LOOKALIKE_TITLE,
                detail=(
                    f"Display name '{name}' matches the known app "
                    f"'{title_match.package}' ({title_match.similarity:.0%} similar) "
                    f"under a different package name."
                ),
                weight=WEIGHT_LOOKALIKE_TITLE,
                evidence={
                    "impersonates": title_match.package,
                    "similarity": title_match.similarity,
                    "method": "title",
                    "legitimate_publisher": title_match.publisher,
                    "observed_publisher": publisher,
                },
            )
        )

    if publisher_mismatch or signature_untrusted:
        parts = []
        if publisher_mismatch:
            parts.append(
                f"publisher is '{publisher}', expected "
                f"'{impersonated.publisher}'"
            )
        if signature_untrusted:
            parts.append(f"signing certificate '{signature}' is not trusted for "
                         f"{impersonated.publisher}")
        signals.append(
            Signal(
                signal=SIGNAL_NAME,
                code=PUBLISHER_SIGNATURE_MISMATCH,
                detail=(
                    f"Identity does not match the app it resembles: "
                    f"{'; '.join(parts)}."
                ),
                weight=WEIGHT_PUBLISHER_SIGNATURE_MISMATCH,
                evidence={
                    "impersonates": impersonated.package,
                    "expected_publisher": impersonated.publisher,
                    "observed_publisher": publisher,
                    "observed_signature": signature,
                    "publisher_mismatch": publisher_mismatch,
                    "signature_untrusted": signature_untrusted,
                },
            )
        )

    return signals


def _publishers_match(a: str, b: str) -> bool:
    """Publisher equality, tolerant of casing and whitespace only.

    Deliberately NOT fuzzy: "HDFC Secure Apps" must not be accepted as
    "HDFC Bank Ltd". Loosening this would defeat the detector.
    """
    return (a or "").strip().casefold() == (b or "").strip().casefold()
