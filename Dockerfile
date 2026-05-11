# =============================================================================
# Secure Document Vault — Production Dockerfile
# =============================================================================
# Multi-stage build:
#   Stage 1 (builder): installs dependencies into a virtual environment
#   Stage 2 (runtime): copies only the venv + app source — no build tools
#
# Security practices applied:
#   • Non-root user (appuser) — no privilege escalation if container is breached
#   • Multi-stage build — no gcc, pip, or package indexes in the final image
#   • No secrets in the image — all injected via env vars at runtime
#   • Explicit PYTHONDONTWRITEBYTECODE / PYTHONUNBUFFERED for clean logs
# =============================================================================

# ─── Stage 1: Build dependencies ─────────────────────────────────────────────
FROM python:3.12-slim AS builder

# Prevents Python from writing .pyc files and buffers stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

# Install OS-level build deps needed for psycopg2 and cryptography
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Create isolated virtual environment
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Install Python dependencies first (Docker layer cache)
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt


# ─── Stage 2: Runtime image ───────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    # Tell Python where to find the app
    PYTHONPATH="/app"

WORKDIR /app

# Install only runtime OS deps (libpq for psycopg2)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy the virtual environment from the builder stage
COPY --from=builder /opt/venv /opt/venv

# Copy application source
COPY app/ ./app/
COPY scripts/ ./scripts/

# ─── Non-root user ────────────────────────────────────────────────────────────
# Running as root inside a container is a significant security risk.
# If a path traversal or RCE exploit occurs, the attacker gets root on the host.
RUN groupadd --gid 1001 appgroup && \
    useradd --uid 1001 --gid appgroup --no-create-home --shell /sbin/nologin appuser

USER appuser

# ─── Health check ─────────────────────────────────────────────────────────────
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

EXPOSE 8000

# ─── Entrypoint ───────────────────────────────────────────────────────────────
# workers: 1 per CPU core + 1 (rule of thumb for I/O-bound apps)
# --proxy-headers: trust X-Forwarded-* from Render/Railway reverse proxy
# --forwarded-allow-ips: accept forwarded headers from the platform proxy
CMD ["uvicorn", "app.main:app", \
     "--host", "0.0.0.0", \
     "--port", "8000", \
     "--workers", "2", \
     "--proxy-headers", \
     "--forwarded-allow-ips", "*"]
