import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from . import repository
from .cache import threat_intel_cache
from .config import settings
from .db import SessionLocal, check_connection, get_db, run_migrations
from .detection.engine import screen as run_screening
from .middleware import (
    SECURITY_HEADERS,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
)
from .observability import RequestContextMiddleware, configure_logging
from .schemas import (
    AppOut,
    HealthResponse,
    ReadinessResponse,
    ScreenRequest,
    ScreenResponse,
)
from .seed import seed_database

logger = logging.getLogger("trustapp")

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(settings.log_level, settings.json_logs)
    threat_intel_cache.configure(settings.intel_cache_ttl_seconds)

    # Render's free tier gives no shell and no release phase, so the schema and
    # seed data are established at boot. Both are idempotent and safe to repeat.
    if settings.run_migrations_on_startup:
        run_migrations()

    if settings.seed_on_startup:
        with SessionLocal() as db:
            seed_database(db)

    # Warm the intel cache so the first real request is not the one that pays
    # for it — on a cold-starting free instance that request is the demo.
    with SessionLocal() as db:
        repository.get_threat_intel(db)

    logger.info("startup complete", extra={"env": settings.app_env})
    yield


app = FastAPI(
    title="TrustApp AI",
    description=(
        "Screens a mobile app's metadata and permissions for known-malicious "
        "signatures, high-risk permission patterns, and package-name spoofing. "
        "Threat data is a seeded stub, not a live feed."
    ),
    version="1.1.0",
    lifespan=lifespan,
)

# Order matters: the outermost middleware runs first, so request IDs exist
# before anything else can log, and rate-limit rejections still get headers.
app.add_middleware(RateLimitMiddleware,
                   limit=settings.rate_limit_requests,
                   window_seconds=settings.rate_limit_window_seconds,
                   trust_proxy=settings.trust_proxy)
app.add_middleware(SecurityHeadersMiddleware, hsts=settings.is_production)
app.add_middleware(RequestContextMiddleware)

if settings.cors_origin_list:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Never leak a stack trace to the client (OWASP A05).

    The detail goes to the log with the request ID; the caller gets that ID and
    nothing else, so a bug report is still traceable.
    """
    request_id = getattr(request.state, "request_id", "-")
    logger.exception("unhandled exception", extra={"path": request.url.path})

    # The security headers are set here as well as in the middleware. FastAPI
    # serves this handler from ServerErrorMiddleware, which sits OUTSIDE every
    # middleware we add — so SecurityHeadersMiddleware never runs for an
    # unhandled exception, and a 500 would otherwise be the one response that
    # ships without a CSP.
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error.", "request_id": request_id},
        headers={**SECURITY_HEADERS, "X-Request-ID": request_id},
    )


@app.get("/health", response_model=HealthResponse, tags=["ops"])
def health() -> HealthResponse:
    """Liveness: is the process up? Deliberately does not touch the database.

    A health check that fails when the database blips causes the platform to
    kill a process that would have recovered. Dependency checks live in /ready.
    """
    return HealthResponse(status="ok")


@app.get("/ready", response_model=ReadinessResponse, tags=["ops"])
def ready() -> JSONResponse:
    """Readiness: can this instance actually serve traffic?"""
    db_ok = check_connection()
    payload = ReadinessResponse(
        status="ready" if db_ok else "degraded",
        database=db_ok,
        cache=threat_intel_cache.stats(),
    )
    return JSONResponse(
        status_code=200 if db_ok else 503,
        content=payload.model_dump(),
    )


@app.post("/screen", response_model=ScreenResponse, tags=["screening"])
def screen_app(
    payload: ScreenRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> ScreenResponse:
    """Screen one app and return the verdict, band, and every reason that fired.

    Accepts either a catalogued app (by package or display name) or an app's
    metadata submitted directly, so a user is not limited to the seeded set.
    """
    if payload.is_submitted_metadata:
        # Screen exactly what was submitted. Nothing here is verified — the
        # response says so via metadata_source — but the detection engine takes
        # plain metadata and never needed the catalogue in the first place.
        candidate = {
            "name": (payload.name or "").strip(),
            "package": (payload.package or "").strip(),
            "publisher": (payload.publisher or "").strip(),
            "signature": (payload.signature or "").strip(),
            "permissions": payload.permissions or [],
            "source": (payload.source or "unknown").strip() or "unknown",
        }
        metadata_source = "submitted"
    else:
        record = None
        if payload.package and payload.package.strip():
            record = repository.get_app_by_package(db, payload.package.strip())
        if record is None and payload.name and payload.name.strip():
            record = repository.get_app_by_name(db, payload.name.strip())

        if record is None:
            raise HTTPException(
                status_code=404,
                detail=(
                    "App not found in the seeded catalogue. Supply the app's "
                    "publisher, signature, permissions and source to screen it "
                    "directly."
                ),
            )

        candidate = {
            "name": record.name,
            "package": record.package,
            "publisher": record.publisher,
            "signature": record.signature,
            "permissions": record.permissions,
            "source": record.source,
        }
        metadata_source = "catalogue"

    intel = repository.get_threat_intel(db)
    result = run_screening(candidate, intel)

    # Snapshot the app into the response model BEFORE the audit write. A failed
    # write rolls the session back, which expires the ORM instance; reading it
    # afterwards would re-query a database that is, by hypothesis, unwell — and
    # turn a computed verdict into a 500, which is exactly what the audit
    # policy below exists to prevent.
    app_out = AppOut(**candidate)

    # The verdict is already computed and correct. Losing it because an audit
    # row would not commit trades a working answer for a 500, so the audit
    # write can fail the request only into the log, never into the response.
    # Guarded here as well as inside record_screening: this is the policy, and
    # it must hold however that call fails.
    try:
        audited = repository.record_screening(
            db,
            package=candidate["package"] or candidate["name"],
            verdict=result.verdict,
            band=result.band,
            score=result.score,
            raw_score=result.raw_score,
            metadata_source=metadata_source,
            request_id=getattr(request.state, "request_id", "-"),
            reasons=[r.as_dict() for r in result.reasons],
        )
    except Exception:
        logger.exception(
            "audit log write raised", extra={"package": candidate["package"]}
        )
        audited = False

    if not audited:
        logger.error(
            "audit trail incomplete: screened but not recorded",
            extra={"package": candidate["package"], "verdict": result.verdict},
        )

    logger.info(
        "screened",
        extra={
            "package": candidate["package"],
            "metadata_source": metadata_source,
            "verdict": result.verdict,
            "score": result.score,
            "signals": [r.code for r in result.reasons],
        },
    )

    return ScreenResponse(
        app=app_out,
        metadata_source=metadata_source,
        score=result.score,
        raw_score=result.raw_score,
        band=result.band,
        verdict=result.verdict,
        capped=result.capped,
        reasons=[r.as_dict() for r in result.reasons],
        scanned_at=datetime.now(timezone.utc),
    )


@app.get("/apps", response_model=list[AppOut], tags=["screening"])
def list_apps(
    q: str | None = Query(default=None, max_length=200),
    db: Session = Depends(get_db),
) -> list[AppOut]:
    """The seeded catalogue, for the frontend picker."""
    records = repository.search_apps(db, q) if q else repository.list_apps(db)
    return [AppOut.model_validate(r) for r in records]


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
