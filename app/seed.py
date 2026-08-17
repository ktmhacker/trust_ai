# Load seed_apps.py into the database. Idempotent and concurrency-safe: safe to
# run on every boot, which is how Render's free tier gets its data (no shell
# access, no disk).
#
# Concurrency matters because multiple workers boot at once. A plain
# "SELECT then INSERT if absent" races: two workers both see nothing and both
# insert, and the unique constraint turns the loser's whole transaction into a
# crash loop. Each insert is therefore committed in its own savepoint and an
# IntegrityError is treated as "someone else already did it", which is the
# correct outcome rather than an error.

import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

logger = logging.getLogger("trustapp.seed")

from seed_apps import (
    ALLOWLIST_PUBLISHERS,
    BLOCKLIST_SIGNATURES,
    DANGEROUS_COMBOS,
    SEED_APPS,
)

from .cache import threat_intel_cache
from .models import AllowlistPublisher, App, BlocklistSignature, DangerousCombo


def _insert_if_absent(db: Session, instance) -> bool:
    """Insert one row, tolerating a concurrent worker inserting it first.

    Returns True if this call created the row. The savepoint keeps a losing
    race from poisoning the surrounding transaction.
    """
    try:
        with db.begin_nested():
            db.add(instance)
        return True
    except IntegrityError:
        # Another worker won the race. That is success, not failure.
        return False


def seed_database(db: Session, force: bool = False) -> dict[str, int]:
    """Insert seed rows that are not already present.

    Idempotent and safe to run concurrently from multiple workers.

    `force=True` clears the reference tables first, so an edited seed_apps.py
    is picked up on redeploy instead of silently drifting from the database.
    """
    if force:
        db.query(AllowlistPublisher).delete()
        db.query(BlocklistSignature).delete()
        db.query(DangerousCombo).delete()
        db.commit()

    counts = {"apps": 0, "allowlist": 0, "blocklist": 0, "combos": 0}

    for package, publisher in ALLOWLIST_PUBLISHERS.items():
        exists = db.execute(
            select(AllowlistPublisher).where(AllowlistPublisher.package == package)
        ).scalar_one_or_none()
        if exists is None and _insert_if_absent(
            db, AllowlistPublisher(package=package, publisher=publisher)
        ):
            counts["allowlist"] += 1

    for signature, family in BLOCKLIST_SIGNATURES.items():
        exists = db.execute(
            select(BlocklistSignature).where(BlocklistSignature.signature == signature)
        ).scalar_one_or_none()
        if exists is None and _insert_if_absent(
            db, BlocklistSignature(signature=signature, malware_family=family)
        ):
            counts["blocklist"] += 1

    # Combos have no unique constraint (the permission set is a JSON column, so
    # it cannot be indexed portably), so this one stays read-then-write. A lost
    # race duplicates a rule rather than crashing; duplicate combos are
    # deduplicated by the loader in repository.load_threat_intel.
    existing_combos = {
        (tuple(sorted(c.permissions)))
        for c in db.execute(select(DangerousCombo)).scalars().all()
    }
    for perms, weight, reason in DANGEROUS_COMBOS:
        key = tuple(sorted(perms))
        if key not in existing_combos:
            db.add(
                DangerousCombo(
                    permissions=sorted(perms), weight=weight, reason=reason
                )
            )
            existing_combos.add(key)
            counts["combos"] += 1

    for entry in SEED_APPS:
        exists = db.execute(
            select(App).where(App.package == entry["package"])
        ).scalar_one_or_none()
        if exists is None and _insert_if_absent(
            db,
            App(
                name=entry["name"],
                package=entry["package"],
                publisher=entry["publisher"],
                signature=entry["signature"],
                permissions=list(entry["permissions"]),
                source=entry.get("source", "unknown"),
            ),
        ):
            counts["apps"] += 1

    db.commit()

    # The reference data just changed underneath any warm cache.
    threat_intel_cache.invalidate()

    if any(counts.values()):
        logger.info("seeded %s", counts)
    return counts
