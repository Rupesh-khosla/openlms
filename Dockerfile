# Multi-stage build for OpenLMS
# Stage 1: Builder
FROM python:3.13-slim AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY pyproject.toml poetry.lock* ./
RUN pip install --no-cache-dir poetry && \
    poetry config virtualenvs.create false && \
    poetry install --only=main --no-interaction

# Stage 2: Runtime
FROM python:3.13-slim AS runtime

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    netcat-openbsd \
    telnet \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r openlms && useradd -r -g openlms openlms
RUN mkdir -p /app/data /app/configs /app/backups /app/logs && \
    chown -R openlms:openlms /app

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.13/site-packages /usr/local/lib/python3.13/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy application code
COPY --chown=openlms:openlms openlms/ /app/openlms/
COPY --chown=openlms:openlms tests/ /app/tests/
COPY --chown=openlms:openlms pyproject.toml poetry.lock* ./

# Create data directories
RUN mkdir -p /app/data/configs /app/data/backups /app/data/logs && \
    chown -R openlms:openlms /app/data

USER openlms

EXPOSE 8000

ENV PYTHONUNBUFFERED=1 \
    OPENLMS_DATA_DIR=/app/data \
    OPENLMS_POLL_INTERVAL=60 \
    OPENLMS_STP_POLL_INTERVAL=120 \
    OPENLMS_TRACKING_INTERVAL=300 \
    OPENLMS_ROUTE_INTERVAL=600

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

CMD ["python", "-m", "openlms.run", "--no-demo"]