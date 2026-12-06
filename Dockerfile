# UMBRASINT container image.
#
# The image is intentionally minimal: no build toolchain is left in the final
# layer, the process runs as an unprivileged user, and all state lives in the
# /data volume. The web console is the only exposed entry point; use the CLI
# with `docker run --rm -it ... umbra domain example.com` for one-shot runs.
FROM python:3.13-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UMBRASINT_CONFIG_DIR=/data/config \
    UMBRASINT_DATA_DIR=/data

WORKDIR /app

# Copy metadata first so dependency installation is cached independently of
# source edits.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir '.[web,metadata,phone]' \
    && addgroup --system umbra \
    && adduser --system --ingroup umbra --home /data --no-create-home umbra \
    && mkdir -p /data \
    && chown -R umbra:umbra /data

USER umbra

VOLUME ["/data"]
EXPOSE 8787

# /api/health is reachable without a bearer token, so the probe works even when
# the console is started with --allow-remote.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3).read()"]

CMD ["umbra", "web", "--host", "0.0.0.0", "--allow-remote", "--port", "8787"]
