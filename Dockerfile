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
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r openlms && useradd -r -g openlms openlms
RUN mkdir -p /app/data && chown -R openlms:openlms /app

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.13/site-packages /usr/local/lib/python3.13/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy application code
COPY --chown=openlms:openlms openlms/ /app/openlms/
COPY --chown=openlms:openlms alembic/ /app/alembic/
COPY --chown=openlms:openlms alembic.ini /app/alembic.ini
COPY --chown=openlms:openlms scripts/docker-entrypoint.sh /app/docker-entrypoint.sh
COPY --chown=openlms:openlms pyproject.toml poetry.lock* ./
RUN chmod +x /app/docker-entrypoint.sh

# Create data directories
RUN mkdir -p /app/data/configs /app/data/backups /app/data/logs && \
    chown -R openlms:openlms /app/data

USER openlms

EXPOSE 8000
EXPOSE 5140/udp

ENV PYTHONUNBUFFERED=1 \
    OPENLMS_DATA_DIR=/app/data \
    OPENLMS_POLL_INTERVAL=60 \
    OPENLMS_STP_POLL_INTERVAL=120 \
    OPENLMS_TRACKING_INTERVAL=300 \
    OPENLMS_ROUTE_INTERVAL=600

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["python", "-m", "openlms.run", "--no-demo"]