# All database reads live here.
#
# Every query is parameterized. User-supplied values (package names, search
# terms) reach the database only as bound parameters, never through string
# interpolation — SQLAlchemy's `select(...).where(Col == value)` emits a bound
# placeholder, and the one hand-written statement uses `text()` with `:binds`.
# See tests/test_api.py for the injection-attempt regression test.

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .cache import threat_intel_cache
from .detection.engine import ThreatIntel
from .detection.publisher import build_trusted_signatures
from .models import (
    AllowlistPublisher,
    App,
    BlocklistSignature,
    DangerousCombo,
    ScreeningLog,
)


# Bound on any catalogue read. An unbounded listing is a denial-of-service
# waiting for the catalogue to grow, and the README already promises a cap.
MAX_RESULTS = 20


def get_app_by_package(db: Session, package: str) -> App | None:
    stmt = select(App).where(App.package == package)   # bound parameter
    return db.execute(stmt).scalar_one_or_none()


def get_app_by_name(db: Session, name: str) -> App | None:
    """Case-insensitive exact match on display name."""
    stmt = select(App).where(func.lower(App.name) == name.strip().lower())
    return db.execute(stmt).scalars().first()


def search_apps(db: Session, query: str, limit: int = MAX_RESULTS) -> list[App]:
    """Substring search for the frontend picker.

    The wildcards are added to the *value*, not to the SQL text, so the bound
    parameter stays a parameter. LIKE metacharacters inside the user's own text
    are escaped first, so a query of "%" searches for a literal percent sign
    rather than matching the whole catalogue.
    """
    escaped = (
        query.strip()
        .lower()
        .replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )
    pattern = f"%{escaped}%"
    stmt = (
        select(App)
        .where(
            func.lower(App.package).like(pattern, escape="\\")
            | func.lower(App.name).like(pattern, escape="\\")
        )
        .order_by(App.name)
        .limit(limit)
    )
    return list(db.execute(stmt).scalars().all())


def list_apps(db: Session, limit: int | None = MAX_RESULTS) -> list[App]:
    """The catalogue, capped. `limit=None` is for internal callers that need
    every row — the threat-intel loader derives allowlist titles and trusted
    signatures from the whole catalogue, and silently truncating that would
    quietly disable detection for whatever fell off the end."""
    stmt = select(App).order_by(App.name)
    if limit is not None:
        stmt = stmt.limit(limit)
    return list(db.execute(stmt).scalars().all())


def get_threat_intel(db: Session) -> ThreatIntel:
    """Cached accessor — use this from request handlers.

    The reference data changes only when the seeder runs, which invalidates the
    cache, so a request-path reload is pure waste.
    """
    return threat_intel_cache.get(lambda: load_threat_intel(db))


def load_threat_intel(db: Session) -> ThreatIntel:
    """Assemble the reference data the detection engine screens against.

    Uncached: reads four tables. Call `get_threat_intel` from request paths.
    """
    allowlist = {
        row.package: row.publisher
        for row in db.execute(select(AllowlistPublisher)).scalars().all()
    }
    blocklist = {
        row.signature: row.malware_family
        for row in db.execute(select(BlocklistSignature)).scalars().all()
    }
    # Deduplicated by permission set: the combo table has no unique constraint
    # (a JSON column cannot be indexed portably), so a concurrent seed can leave
    # duplicate rules. Scoring a combo twice would double its weight, so the
    # highest-weighted rule per permission set wins and the rest are dropped.
    by_permissions: dict[frozenset[str], tuple[set[str], int, str]] = {}
    for row in db.execute(select(DangerousCombo)).scalars().all():
        key = frozenset(row.permissions)
        current = by_permissions.get(key)
        if current is None or row.weight > current[1]:
            by_permissions[key] = (set(row.permissions), row.weight, row.reason)
    combos = list(by_permissions.values())

    # Trusted signatures and allowlisted titles are derived from the apps whose
    # package is allowlisted and whose publisher matches that entry.
    apps = [
        {
            "package": a.package,
            "publisher": a.publisher,
            "signature": a.signature,
            "name": a.name,
        }
        for a in list_apps(db, limit=None)
    ]
    allowlist_titles = {
        a["package"]: a["name"]
        for a in apps
        if allowlist.get(a["package"], "").strip().casefold()
        == (a["publisher"] or "").strip().casefold()
        and a["package"] in allowlist
    }

    return ThreatIntel(
        allowlist=allowlist,
        allowlist_titles=allowlist_titles,
        blocklist=blocklist,
        combos=combos,
        trusted_signatures=build_trusted_signatures(apps, allowlist),
    )


def record_screening(
    db: Session,
    package: str,
    verdict: str,
    band: str,
    score: int,
    reasons: list[dict],
    raw_score: int = 0,
    metadata_source: str = "catalogue",
    request_id: str = "-",
) -> bool:
    """Append to the audit trail. Returns True if the write succeeded.

    A failure here must not cost the caller their verdict: the screening result
    is already computed and correct, and losing it because an audit row would
    not commit trades a working answer for a 500. The failure is swallowed and
    reported to the caller, which logs it — silently dropping an audit write
    would be its own security problem (STRIDE: repudiation).
    """
    try:
        db.add(
            ScreeningLog(
                package_queried=package,
                verdict=verdict,
                band=band,
                score=score,
                raw_score=raw_score,
                metadata_source=metadata_source,
                request_id=request_id,
                reasons=reasons,
            )
        )
        db.commit()
        return True
    except Exception:
        # Roll back so the session stays usable for the rest of the request.
        db.rollback()
        return False


def count_apps(db: Session) -> int:
    # Hand-written SQL kept parameter-free and constant; shown here to make the
    # point that even ad-hoc statements go through text() rather than f-strings.
    return db.execute(text("SELECT COUNT(*) FROM apps")).scalar_one()
