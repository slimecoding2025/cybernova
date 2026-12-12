from __future__ import annotations

import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.config import get_settings
from app.core.logging import get_logger, request_id_var

log = get_logger("cybernova.http")

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; connect-src 'self'; font-src 'self' data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; worker-src 'self' blob:"
)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        rid = request.headers.get("x-request-id", "")[:64] or uuid.uuid4().hex[:16]
        request_id_var.set(rid)
        resp = await call_next(request)
        resp.headers["X-Request-ID"] = rid
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = CSP if not request.url.path.startswith(("/docs", "/redoc")) else (
            "default-src 'self' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net"
        )
        if request.url.path.startswith("/api"):
            resp.headers["Cache-Control"] = "no-store"
        if get_settings().is_production:
            resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return resp


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, limiter) -> None:
        super().__init__(app)
        self.limiter = limiter

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        if path.startswith("/api") and path != "/api/health":
            s = get_settings()
            ip = client_ip(request)
            limit = s.login_rate_limit_per_minute if path == "/api/auth/login" else s.rate_limit_per_minute
            key = f"{'login' if path == '/api/auth/login' else 'api'}:{ip}"
            ok, retry = self.limiter.hit(key, limit)
            if not ok:
                return JSONResponse(
                    {"detail": "Too many requests", "retry_after": retry},
                    status_code=429,
                    headers={"Retry-After": str(retry)},
                )
        return await call_next(request)


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        cl = request.headers.get("content-length")
        limit = get_settings().max_upload_bytes
        if cl and cl.isdigit() and int(cl) > limit:
            return JSONResponse({"detail": "Request body too large"}, status_code=413)
        return await call_next(request)
