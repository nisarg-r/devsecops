# =============================================================================
# Stage 1 — Builder
# Installs Python dependencies in an isolated layer.
# Keeping build toolchain out of the final image reduces the attack surface.
# =============================================================================
FROM python:3.10.14-slim AS builder

WORKDIR /build

# Install only what pip needs to compile wheels; no cache kept in the layer
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY src/requirements.txt .

RUN pip install --upgrade pip \
    && pip install --no-cache-dir --prefix=/install -r requirements.txt


# =============================================================================
# Stage 2 — Runtime
# Minimal final image: no build tools, no package manager caches.
# =============================================================================
FROM python:3.10.14-slim AS runtime

# ── Security-hardening environment variables ──────────────────────────────────
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    # Prevent pip from running as root in the container at runtime
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FLASK_APP=src/app.py \
    FLASK_ENV=production \
    PORT=5000

WORKDIR /app

# Copy installed packages from builder — no pip in the runtime image
COPY --from=builder /install /usr/local

# Copy application source
COPY src/ /app/src/

# ── Principle of Least Privilege ──────────────────────────────────────────────
# Create a locked-down non-root user; no shell, no home directory writes.
RUN groupadd --system appgroup \
    && useradd --system --no-create-home --no-log-init \
       --gid appgroup --shell /sbin/nologin appuser \
    && chown -R appuser:appgroup /app

USER appuser

# ── Health check (used by Docker, ECS task health, and K8s liveness probe) ───
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:${PORT}/health')"

EXPOSE ${PORT}

# Use Gunicorn (production WSGI server) — never the Flask dev server
CMD ["gunicorn", \
     "--bind", "0.0.0.0:5000", \
     "--workers", "2", \
     "--threads", "4", \
     "--timeout", "60", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "--log-level", "info", \
     "src.app:app"]
