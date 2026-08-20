from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class App(Base):
    """A screenable app and its metadata. Seeded stub data — see README."""

    __tablename__ = "apps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), index=True)
    package: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    publisher: Mapped[str] = mapped_column(String(200))
    signature: Mapped[str] = mapped_column(String(200), index=True)
    permissions: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(50), default="unknown")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class AllowlistPublisher(Base):
    """Known-good package -> publisher. The reference set for spoof detection."""

    __tablename__ = "allowlist_publishers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    package: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    publisher: Mapped[str] = mapped_column(String(200))


class BlocklistSignature(Base):
    """Known-malware signing certificates."""

    __tablename__ = "blocklist_signatures"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    signature: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    malware_family: Mapped[str] = mapped_column(String(200))


class DangerousCombo(Base):
    """A permission-combination rule.

    Stored as data, not as a Python constant, so adding a detection rule is a
    row insert rather than a code change.
    """

    __tablename__ = "dangerous_combos"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    permissions: Mapped[list] = mapped_column(JSON)
    weight: Mapped[int] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(Text)


class ScreeningLog(Base):
    """Audit trail: every screening decision, with the reasons that produced it.

    Holds enough to reconstruct a decision without re-running the engine:
    `raw_score` alongside `score` shows whether the corroboration cap was
    applied, `request_id` joins the row to the server logs for that request, and
    `metadata_source` records whether the screened metadata came from the
    catalogue or was supplied by the caller — an unverified submission must not
    be indistinguishable from a real one after the fact.
    """

    __tablename__ = "screening_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    package_queried: Mapped[str] = mapped_column(String(200), index=True)
    verdict: Mapped[str] = mapped_column(String(20))
    band: Mapped[str] = mapped_column(String(20))
    score: Mapped[int] = mapped_column(Integer)
    raw_score: Mapped[int] = mapped_column(Integer, default=0)
    metadata_source: Mapped[str] = mapped_column(String(20), default="catalogue")
    request_id: Mapped[str] = mapped_column(String(64), default="-", index=True)
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
