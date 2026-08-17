import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from . import repository
from .db import get_db, init_db, SessionLocal
from .detection.engine import screen as run_screening
from .schemas import AppOut, HealthResponse, ScreenRequest, ScreenResponse
from .seed import seed_database

logger = logging.getLogger("trustapp")

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Render's free tier gives no shell and no persistent disk, so the schema
    # and seed data are established at boot.
    init_db()
    with SessionLocal() as db:
        seed_database(db)
    yield


app = FastAPI(
    title="TrustApp AI",
    description=(
        "Screens a mobile app's metadata and permissions for known-malicious "
        "signatures, high-risk permission patterns, and package-name spoofing. "
        "Threat data is a seeded stub, not a live feed."
    ),
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok")


@app.post("/screen", response_model=ScreenResponse)
def screen_app(payload: ScreenRequest, db: Session = Depends(get_db)) -> ScreenResponse:
    """Screen one app and return the verdict, band, and every reason that fired."""
    record = None
    if payload.package and payload.package.strip():
        record = repository.get_app_by_package(db, payload.package.strip())
    if record is None and payload.name and payload.name.strip():
        record = repository.get_app_by_name(db, payload.name.strip())

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="App not found in the seeded catalogue.",
        )

    intel = repository.load_threat_intel(db)
    result = run_screening(
        {
            "name": record.name,
            "package": record.package,
            "publisher": record.publisher,
            "signature": record.signature,
            "permissions": record.permissions,
            "source": record.source,
        },
        intel,
    )

    # The verdict is already computed and correct. Losing it because an audit
    # row would not commit trades a working answer for a 500, so the audit
    # write can fail the request only into the log, never into the response.
    # Guarded here as well as inside record_screening: this is the policy, and
    # it must hold however that call fails.
    try:
        audited = repository.record_screening(
            db,
            package=record.package,
            verdict=result.verdict,
            band=result.band,
            score=result.score,
            reasons=[r.as_dict() for r in result.reasons],
        )
    except Exception:
        logger.exception("audit log write raised for package=%s", record.package)
        audited = False

    if not audited:
        logger.error(
            "audit trail incomplete: package=%s verdict=%s was screened but not "
            "recorded; verdict still returned to caller",
            record.package,
            result.verdict,
        )

    return ScreenResponse(
        app=AppOut.model_validate(record),
        score=result.score,
        raw_score=result.raw_score,
        band=result.band,
        verdict=result.verdict,
        capped=result.capped,
        reasons=[r.as_dict() for r in result.reasons],
        scanned_at=datetime.now(timezone.utc),
    )


@app.get("/apps", response_model=list[AppOut])
def list_apps(
    q: str | None = Query(default=None, max_length=200),
    db: Session = Depends(get_db),
) -> list[AppOut]:
    """The seeded catalogue, for the frontend picker."""
    records = repository.search_apps(db, q) if q else repository.list_apps(db)
    return [AppOut.model_validate(r) for r in records]


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
