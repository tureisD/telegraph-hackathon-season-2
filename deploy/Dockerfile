# syntax=docker/dockerfile:1.7
#
# Minimal read-only runtime image for the Telegraph URL reputation Provider.
# Build from the repository root so the lock file and package are available:
#
#   docker build -f deploy/Dockerfile -t telegraph-provider:local .
#
# The image runs as an unprivileged user. The state directory is a mount
# point; compose mounts the published snapshot read-only for the service and
# read-write only for the separate updater job.

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    THREAT_PROVIDER_STATE_DIR=/var/lib/telegraph \
    THREAT_PROVIDER_MODE=production

# Production is the default and rejects a pinned THREAT_PROVIDER_AS_OF clock or
# synthetic evidence. The local demo override lives in docker-compose.demo.yml
# and must never be used for an operational deployment. Do not bake an AS_OF
# value into the image or a production compose environment.

WORKDIR /app

# Install the exact locked environment before copying source so the dependency
# layer remains cached when only application code changes.
COPY requirements.lock pyproject.toml README.md ./
RUN python -m pip install --no-cache-dir -r requirements.lock

COPY threat_provider ./threat_provider
COPY tools ./tools
COPY evaluation ./evaluation
COPY deploy ./deploy

RUN python -m pip install --no-cache-dir --no-deps .

RUN groupadd --system --gid 10001 provider \
    && useradd --system --uid 10001 --gid provider --home-dir /home/provider --create-home provider \
    && mkdir -p /var/lib/telegraph \
    && chown -R provider:provider /var/lib/telegraph

USER provider

EXPOSE 8000

# Liveness only. Readiness is checked separately with:
#   python -m deploy.probe --path /readyz
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 CMD ["python", "-m", "deploy.probe", "--path", "/healthz"]

# Access logs are disabled because request paths can carry caller-supplied
# values. Keep sanitized application logs and metrics instead.
ENTRYPOINT ["python", "-m", "uvicorn", "threat_provider.api:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
