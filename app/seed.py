# Load seed_apps.py into the database. Idempotent: safe to run on every boot,
# which is how Render's free tier gets its data (no shell access, no disk).

from sqlalchemy import select
from sqlalchemy.orm import Session

from seed_apps import (
    ALLOWLIST_PUBLISHERS,
    BLOCKLIST_SIGNATURES,
    DANGEROUS_COMBOS,
    SEED_APPS,
)

from .models import AllowlistPublisher, App, BlocklistSignature, DangerousCombo


def seed_database(db: Session, force: bool = False) -> dict[str, int]:
    """Insert seed rows that are not already present.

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
        if exists is None:
            db.add(AllowlistPublisher(package=package, publisher=publisher))
            counts["allowlist"] += 1

    for signature, family in BLOCKLIST_SIGNATURES.items():
        exists = db.execute(
            select(BlocklistSignature).where(BlocklistSignature.signature == signature)
        ).scalar_one_or_none()
        if exists is None:
            db.add(BlocklistSignature(signature=signature, malware_family=family))
            counts["blocklist"] += 1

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
        if exists is None:
            db.add(
                App(
                    name=entry["name"],
                    package=entry["package"],
                    publisher=entry["publisher"],
                    signature=entry["signature"],
                    permissions=list(entry["permissions"]),
                    source=entry.get("source", "unknown"),
                )
            )
            counts["apps"] += 1

    db.commit()
    return counts
