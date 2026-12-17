# syntax=docker/dockerfile:1.7
# Multi-stage build: uv resolves the lockfile in a builder image, while the
# runtime image stays a small Python image with no build tooling or source
# secrets. The app only ever parses captures as data.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_PROGRESS=1

WORKDIR /app

# Install dependencies first so a source-only change reuses the cached layer.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=README.md,target=README.md \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    uv sync --frozen --no-dev --no-install-project

COPY pyproject.toml README.md uv.lock ./
COPY src ./src

# Install the project itself; templates and the vendored Chart.js bundle live
# inside src/triagenet and ship with the package.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev

FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH" \
    HOME=/tmp

# A fixed non-root UID keeps file ownership predictable for orchestrators.
RUN groupadd --system --gid 10001 triagenet \
    && useradd --uid 10001 --gid triagenet --home-dir /tmp --no-create-home \
       --shell /usr/sbin/nologin triagenet

# uv writes absolute shebangs into console scripts. Copy the venv back to the
# same path it had in the builder or `uvicorn` cannot find its interpreter.
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/src /app/src

USER triagenet

EXPOSE 8000

# Use the stdlib so the runtime image needs no extra healthcheck dependency.
# Render sets PORT; local Docker defaults to 8000.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8000') + '/health', timeout=2).read()"

CMD ["sh", "-c", "exec uvicorn triagenet.api.app:app --host 0.0.0.0 --port \"${PORT:-8000}\" --no-access-log"]
