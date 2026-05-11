"""
Secure Document Vault — FastAPI Application Entry Point
========================================================
Wires together all routers, middleware, and startup events.

Security middleware applied (in order):
  1. RequestLoggingMiddleware — structured request/response logging
  2. JWT validation happens per-route via Depends(get_current_user)
  3. RLS session injection happens per-route via Depends(get_rls_session)
  4. Audit writes happen inside each route handler
"""

import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api.auth_routes import router as auth_router
from app.api.document_routes import router as document_router
from app.core.config import settings
from app.db.session import SessionLocal, engine
from app.models.models import Base

# ─── Logging configuration ────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.DEBUG if settings.APP_DEBUG else logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


# ─── Startup / Shutdown ───────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting Secure Document Vault [env=%s]", settings.APP_ENV)

    # Create tables if they don't exist (for local dev without the init SQL)
    # In production, use Alembic migrations instead.
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables verified")

    yield  # Application runs here

    logger.info("Shutting down")
    engine.dispose()


# ─── App factory ──────────────────────────────────────────────────────────────
app = FastAPI(
    title="Secure Document Vault",
    description=(
        "A portfolio project demonstrating Shift-Left Security: "
        "AES-256 encryption at rest, PostgreSQL Row-Level Security, "
        "JWT auth, and append-only audit logging."
    ),
    version="1.0.0",
    docs_url="/docs" if settings.APP_DEBUG else None,  # Disable Swagger in prod
    redoc_url="/redoc" if settings.APP_DEBUG else None,
    lifespan=lifespan,
)

# ─── CORS ─────────────────────────────────────────────────────────────────────
# Tighten allowed_origins before deploying to production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"] if settings.APP_ENV == "development" else [],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["Authorization", "Content-Type"],
)


# ─── Request Logging Middleware ───────────────────────────────────────────────
@app.middleware("http")
async def request_logging_middleware(request: Request, call_next) -> Response:
    """
    Logs every inbound request and outbound response.

    A unique request_id is attached to each request so log lines from the
    same request can be correlated across the application logs.
    """
    request_id = str(uuid.uuid4())[:8]
    start = time.perf_counter()

    logger.info(
        "→ %s %s | id=%s | ip=%s",
        request.method,
        request.url.path,
        request_id,
        request.client.host if request.client else "unknown",
    )

    # Attach request_id so route handlers can include it in responses/logs
    request.state.request_id = request_id

    try:
        response: Response = await call_next(request)
    except Exception as exc:
        logger.exception("Unhandled exception in request %s: %s", request_id, exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error", "request_id": request_id},
        )

    elapsed_ms = (time.perf_counter() - start) * 1000
    logger.info(
        "← %s %s | id=%s | status=%d | %.1fms",
        request.method,
        request.url.path,
        request_id,
        response.status_code,
        elapsed_ms,
    )

    # Propagate request_id to client for support correlation
    response.headers["X-Request-ID"] = request_id
    return response


# ─── Security Headers Middleware ──────────────────────────────────────────────
@app.middleware("http")
async def security_headers_middleware(request: Request, call_next) -> Response:
    """Adds defensive HTTP security headers to every response."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# ─── Routers ──────────────────────────────────────────────────────────────────
app.include_router(auth_router,     prefix="/api/v1")
app.include_router(document_router, prefix="/api/v1")


# ─── Health Check ─────────────────────────────────────────────────────────────
@app.get("/health", tags=["Infrastructure"], include_in_schema=False)
def health_check():
    """Used by Docker and load-balancers to verify the app is running."""
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        return {"status": "healthy", "database": "connected"}
    except Exception as exc:
        logger.error("Health check failed: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "unhealthy", "database": "disconnected"},
        )
