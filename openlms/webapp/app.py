"""FastAPI application factory."""
from __future__ import annotations

import hmac
import json
import logging
import time
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi_csrf_protect import CsrfProtect
from itsdangerous import BadData, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from starlette.middleware.sessions import SessionMiddleware

from .. import config
from ..db import init_db, SessionLocal, User
from ..security import verify_password
from .session_guard import session_is_valid

# Structured JSON logging
class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_data)

# Configure JSON logging (console + rotating file so errors survive the console)
from logging.handlers import RotatingFileHandler

handler = logging.StreamHandler()
handler.setFormatter(JsonFormatter())
file_handler = RotatingFileHandler(
    config.LOG_DIR / "server.jsonl",
    maxBytes=10 * 1024 * 1024,
    backupCount=5,
    encoding="utf-8",
)
file_handler.setFormatter(JsonFormatter())
root_logger = logging.getLogger()
root_logger.handlers = [handler, file_handler]
root_logger.setLevel(logging.INFO)

log = logging.getLogger("openlms.webapp")

BASE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE / "templates"))


# ---- UTC → local display-time filter for templates ---- #
from datetime import timezone as _tz
from ..services.syslog import _timezone_offset as _get_display_tz

def _utc_to_local(dt, fmt='%m-%d %H:%M:%S'):
    """Convert a naive UTC datetime to the configured display timezone."""
    if not dt:
        return ''
    try:
        local_tz = _get_display_tz()
        utc_dt = dt.replace(tzinfo=_tz.utc)
        local_dt = utc_dt + local_tz.utcoffset(utc_dt)
        return local_dt.strftime(fmt)
    except Exception:
        return dt.strftime(fmt) if dt else ''

templates.env.filters['utc_to_local'] = _utc_to_local

# Rate limiter
limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])

# Prometheus metrics
REQUEST_COUNT = Counter("http_requests_total", "Total HTTP requests", ["method", "endpoint", "status"])
REQUEST_LATENCY = Histogram("http_request_duration_seconds", "HTTP request latency", ["method", "endpoint"])

class CsrfSettings(BaseModel):
    secret_key: str = config.SECRET_KEY
    cookie_secure: bool = config.COOKIE_SECURE
    cookie_samesite: str = "lax"
    cookie_path: str = "/"
    header_name: str = "X-CSRF-Token"
    header_type: str = ""
    methods: set = {"POST", "PUT", "PATCH", "DELETE"}
    cookie_key: str = "csrf_token"
    # Match the absolute session lifetime: a token minted for a form must not
    # silently expire while the user's session is still valid.
    max_age: int = config.SESSION_TTL_SECONDS


@CsrfProtect.load_config
def get_csrf_config():
    return CsrfSettings()


def current_user(request: Request) -> User | None:
    if not session_is_valid(request):
        request.session.clear()
        return None
    username = request.session.get("user")
    if not username:
        return None
    with SessionLocal() as session:
        return session.query(User).filter_by(username=username, active=True).first()


def login_required(request: Request) -> User:
    user = current_user(request)
    if user is None:
        raise HTTPExceptionRedirect()
    return user


class HTTPExceptionRedirect(Exception):
    pass


def create_app() -> FastAPI:
    init_db()

    app = FastAPI(title="OpenLMS", version="1.0.0",
                  docs_url="/api/docs", openapi_url="/api/openapi.json")
    app.add_middleware(
        SessionMiddleware,
        secret_key=config.SECRET_KEY,
        session_cookie=config.SESSION_COOKIE,
        max_age=config.SESSION_TTL_SECONDS,
        same_site="lax",
        https_only=config.COOKIE_SECURE,
    )
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")

    @app.exception_handler(HTTPExceptionRedirect)
    async def _redirect_handler(request: Request, exc: HTTPExceptionRedirect):
        return RedirectResponse("/login", status_code=303)

    # ---- CSRF Protection --------------------------------------------------- #
    # Enforced for every unsafe method (UI forms and JSON API alike). The
    # token may arrive as the X-CSRF-Token header, a form field or a JSON
    # field; it must match the signed csrf_token cookie. Validation is done
    # here (not per-route) so a newly added POST cannot silently ship
    # unprotected.
    _CSRF_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
    _CSRF_COOKIE = "csrf_token"
    _CSRF_HEADER = "X-CSRF-Token"
    _csrf_serializer = URLSafeTimedSerializer(config.SECRET_KEY, salt="fastapi-csrf-token")

    async def _submitted_csrf_token(request: Request) -> str:
        token = (request.headers.get(_CSRF_HEADER) or "").strip()
        if token:
            return token
        content_type = (
            request.headers.get("content-type") or ""
        ).split(";", 1)[0].strip().lower()
        if content_type == "application/json":
            try:
                payload = json.loads((await request.body()) or b"{}")
            except (TypeError, ValueError):
                return ""
            if isinstance(payload, dict):
                return str(payload.get("csrf_token") or "").strip()
            return ""
        if content_type == "application/x-www-form-urlencoded":
            # Read the raw body (not request.form()): only body() caches the
            # payload for downstream middleware, form() consumes the stream.
            from urllib.parse import parse_qsl

            try:
                raw = await request.body()
                fields = dict(parse_qsl(raw.decode("latin-1"), keep_blank_values=True))
            except (UnicodeDecodeError, ValueError):
                return ""
            return str(fields.get("csrf_token") or "").strip()
        if content_type == "multipart/form-data":
            try:
                # Cache the body first; multipart.form() would otherwise
                # consume the stream and break the route's own parsing.
                await request.body()
                form = await request.form()
            except Exception:
                return ""
            value = form.get("csrf_token")
            return value.strip() if isinstance(value, str) else ""
        return ""

    def _csrf_is_valid(request: Request, submitted: str, signed: str) -> bool:
        if not submitted or not signed:
            return False
        try:
            expected = _csrf_serializer.loads(
                signed, max_age=config.SESSION_TTL_SECONDS
            )
        except (BadData, SignatureExpired):
            return False
        return bool(expected) and hmac.compare_digest(str(expected), submitted)

    @app.middleware("http")
    async def csrf_middleware(request: Request, call_next):
        if request.method not in _CSRF_METHODS:
            return await call_next(request)
        if getattr(app.state, "testing", False):
            return await call_next(request)

        submitted = await _submitted_csrf_token(request)
        signed = request.cookies.get(_CSRF_COOKIE) or ""
        if _csrf_is_valid(request, submitted, signed):
            return await call_next(request)

        message = "CSRF validation failed: missing or invalid token."
        if request.url.path.startswith("/api/"):
            return JSONResponse(status_code=403, content={"detail": message})
        return HTMLResponse(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<title>403 Forbidden — OpenLMS</title></head><body>"
            "<h1>403 Forbidden</h1>"
            "<p>Your form session expired. Reload the page and try again.</p>"
            "<p><a href=\"/\">Return to OpenLMS</a></p>"
            "</body></html>",
            status_code=403,
        )

    # ---- Metrics Middleware ------------------------------------------------ #
    @app.middleware("http")
    async def metrics_middleware(request: Request, call_next):
        start_time = time.time()
        response = await call_next(request)
        duration = time.time() - start_time
        
        endpoint = request.url.path
        method = request.method
        status = response.status_code
        
        REQUEST_COUNT.labels(method=method, endpoint=endpoint, status=status).inc()
        REQUEST_LATENCY.labels(method=method, endpoint=endpoint).observe(duration)
        
        return response

    # ---- Security headers -------------------------------------------------- #
    # CSP allows inline scripts/styles because the templates embed small
    # bootstrap blocks; everything else is same-origin. frame-ancestors none
    # plus X-Frame-Options stops clickjacking.
    _CSP = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://d3js.org; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        headers = response.headers
        headers.setdefault("Content-Security-Policy", _CSP)
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "same-origin")
        headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        )
        if config.COOKIE_SECURE:
            headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.exception_handler(HTTPExceptionRedirect)
    async def _redirect_handler(request: Request, exc: HTTPExceptionRedirect):
        return RedirectResponse("/login", status_code=303)

    # ---- Health Check Endpoint --------------------------------------------- #
    @app.get("/health")
    async def health_check():
        """Health check endpoint for load balancers and monitoring."""
        try:
            from sqlalchemy import text
            with SessionLocal() as session:
                # Check database connectivity
                session.execute(text("SELECT 1"))
                db_status = "healthy"
        except Exception as e:
            log.warning("Health check database error: %s", e)
            db_status = "unhealthy"
        
        # Check if scheduler is running
        try:
            from ..services import jobs
            scheduler_running = bool(
                jobs.scheduler
                and getattr(jobs.scheduler, "running", False)
            )
        except Exception:
            scheduler_running = False
        
        healthy = db_status == "healthy" and scheduler_running
        status_code = 200 if healthy else 503
        
        return JSONResponse(
            status_code=status_code,
            content={
                "status": "healthy" if healthy else "unhealthy",
                "database": db_status,
                "scheduler": "running" if scheduler_running else "stopped",
                "version": "1.0.0",
            },
        )

    # ---- Metrics Endpoint -------------------------------------------------- #
    @app.get("/metrics")
    async def metrics():
        """Prometheus metrics endpoint."""
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # ---- API routers ----------------------------------------------------- #
    from .routes_api import router as api_router
    from .routes_ui import router as ui_router
    app.include_router(api_router, prefix="/api")
    app.include_router(ui_router)

    # ---- background services --------------------------------------------- #
    @app.on_event("startup")
    async def _startup() -> None:
        from ..services import syslog, jobs, ping_service

        try:
            syslog.start_listener(config.SYSLOG_BIND, config.SYSLOG_PORT)
            log.info("syslog listener on udp/%d", config.SYSLOG_PORT)
        except OSError as exc:
            log.warning("syslog listener not started: %s", exc)
        try:
            jobs.reconcile_stuck_jobs()
        except Exception as exc:  # never block startup on history repair
            log.warning("stuck job reconciliation failed: %s", exc)
        jobs.scheduler.start()
        log.info("job scheduler started")

        # Background RCA services race with tests; skip when testing.
        if not getattr(app.state, "testing", False):
            from ..rca import start_rca_worker, start_realtime, seed_memory

            start_rca_worker()
            log.info("RCA worker started")
            try:
                start_realtime()
                log.info("RCA realtime subscriber started")
            except Exception as exc:
                log.warning("RCA realtime not started: %s", exc)
            try:
                from ..db import SessionLocal
                with SessionLocal() as session:
                    n = seed_memory(session)
                log.info("RCA memory seeded: %d incidents", n)
            except Exception as exc:
                log.warning("RCA memory seed failed: %s", exc)
            try:
                from ..rca import get_topology_graph
                g = get_topology_graph(force=True)
                log.info("RCA topology graph: %d nodes, %d edges", g.device_count, g.edge_count)
            except Exception as exc:
                log.warning("RCA topology build failed: %s", exc)

        ping_service.start_ping_service()
        log.info("ping service started")

    @app.on_event("shutdown")
    async def _shutdown() -> None:
        from ..services import jobs, ping_service
        jobs.scheduler.stop()
        if not getattr(app.state, "testing", False):
            from ..rca import stop_rca_worker, stop_realtime
            stop_rca_worker()
            try:
                stop_realtime()
            except Exception:
                pass
        ping_service.stop_ping_service()
        log.info("services stopped")

    return app
