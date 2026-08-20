from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator


class ScreenRequest(BaseModel):
    """Screen a catalogued app, or submit an app's metadata to be screened.

    Two modes, distinguished by whether any metadata field is present at all:

      catalogue  — only `package` and/or `name`. The app is looked up in the
                   seeded catalogue and its stored metadata is screened.
      submitted  — any of `publisher`, `signature`, `permissions`, `source` is
                   supplied. The submitted metadata is screened directly, with
                   no catalogue lookup. This is what lets a user screen an app
                   that is not in our seed data.

    `None` and `""` mean different things here: an absent field selects
    catalogue mode, an empty one is a deliberate assertion that the app has no
    publisher/signature, which is itself a finding.
    """

    package: str | None = Field(default=None, max_length=200)
    name: str | None = Field(default=None, max_length=200)

    publisher: str | None = Field(default=None, max_length=200)
    signature: str | None = Field(default=None, max_length=200)
    permissions: list[str] | None = Field(default=None, max_length=100)
    source: str | None = Field(default=None, max_length=50)

    @model_validator(mode="after")
    def require_one(self) -> "ScreenRequest":
        if not (self.package or "").strip() and not (self.name or "").strip():
            raise ValueError("Provide either 'package' or 'name'.")
        if self.permissions is not None:
            cleaned = [p.strip()[:100] for p in self.permissions if p and p.strip()]
            object.__setattr__(self, "permissions", cleaned)
        return self

    @property
    def is_submitted_metadata(self) -> bool:
        return any(
            field is not None
            for field in (self.publisher, self.signature, self.permissions, self.source)
        )


class ReasonOut(BaseModel):
    signal: str
    code: str
    detail: str
    weight: int
    evidence: dict[str, Any] = {}


class AppOut(BaseModel):
    name: str
    package: str
    publisher: str
    signature: str
    permissions: list[str]
    source: str

    model_config = {"from_attributes": True}


class ScreenResponse(BaseModel):
    app: AppOut
    # Where the screened metadata came from. "submitted" means the caller
    # supplied it and nothing was verified against the catalogue, so the
    # verdict is only as good as the input.
    metadata_source: Literal["catalogue", "submitted"] = "catalogue"
    score: int
    raw_score: int
    band: Literal["safe", "suspicious", "malicious"]
    verdict: Literal["Safe", "Suspicious", "Malicious"]
    capped: bool
    reasons: list[ReasonOut]
    scanned_at: datetime
    intel_source: str = "seeded stub data — not a live threat feed"


class HealthResponse(BaseModel):
    status: str


class ReadinessResponse(BaseModel):
    """Dependency status. `/health` stays dependency-free; this one probes."""

    status: Literal["ready", "degraded"]
    database: bool
    cache: dict[str, Any]
