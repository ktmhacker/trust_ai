from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator


class ScreenRequest(BaseModel):
    """Screen by package name, or by display name if the package is unknown."""

    package: str | None = Field(default=None, max_length=200)
    name: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def require_one(self) -> "ScreenRequest":
        if not (self.package or "").strip() and not (self.name or "").strip():
            raise ValueError("Provide either 'package' or 'name'.")
        return self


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
