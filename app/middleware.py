"""Security headers and rate limiting."""

import logging
import threading
import time
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp

logger = logging.getLogger("trustapp.security")

# Content-Security-Policy: the frontend loads only its own stylesheet and
# script, and makes only same-origin fetches. No inline script, no CDN, so the
# policy can be strict — 'self' and nothing else.
CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "form-action 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "object-src 'none'"
)

SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=(), interest-cohort=()",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp, hsts: bool = False) -> None:
        super().__init__(app)
        self.hsts = hsts

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)

        # HSTS only in production: sending it from a local http:// dev server
        # would pin the browser to https for localhost and break development.
        if self.hsts:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


class SlidingWindowRateLimiter:
    """Per-client sliding-window limiter.

    In-process by design: Render's free tier has no Redis, and a single web
    service means one process. This is honest about its limit — with multiple
    replicas each would enforce its own quota, so this bounds accidental abuse
    and scripted hammering, not a distributed attack.
    """

    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int, float]:
        """Returns (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window

        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] < cutoff:
                hits.popleft()

            if len(hits) >= self.limit:
                retry_after = max(0.0, hits[0] + self.window - now)
                return False, 0, retry_after

            hits.append(now)

            # Opportunistic sweep so idle clients do not leak memory forever.
            if len(self._hits) > 4096:
                for stale_key in [
                    k for k, v in self._hits.items() if not v or v[-1] < cutoff
                ]:
                    del self._hits[stale_key]

            return True, self.limit - len(hits), 0.0


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app: ASGIApp,
        limit: int = 60,
        window_seconds: float = 60.0,
        exempt_paths: frozenset[str] = frozenset({"/health"}),
    ) -> None:
        super().__init__(app)
        self.limiter = SlidingWindowRateLimiter(limit, window_seconds)
        self.exempt_paths = exempt_paths

    @staticmethod
    def _client_key(request: Request) -> str:
        # Render terminates TLS and forwards the real client in
        # X-Forwarded-For. Take the first entry (the original client); later
        # entries are proxies. Spoofable in general, which is why this limiter
        # is a courtesy control rather than a security boundary.
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()[:64]
        return request.client.host if request.client else "unknown"

    async def dispatch(self, request: Request, call_next):
        # Health checks must never be throttled or the platform marks the
        # service unhealthy under load — exactly when it is needed.
        if request.url.path in self.exempt_paths:
            return await call_next(request)

        key = self._client_key(request)
        allowed, remaining, retry_after = self.limiter.check(key)

        if not allowed:
            logger.warning(
                "rate limit exceeded",
                extra={"client": key, "path": request.url.path},
            )
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Try again shortly."},
                headers={
                    "Retry-After": str(int(retry_after) + 1),
                    "X-RateLimit-Limit": str(self.limiter.limit),
                    "X-RateLimit-Remaining": "0",
                },
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(self.limiter.limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
