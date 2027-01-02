# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# One image, two roles: `api` (default) and the one-shot `migrate`; the admin CLI runs in the api
# container (`docker compose exec api ultimateotp ...`).
# Build from the repository root: docker build -f server/Dockerfile .
# Runs as non-root with a read-only root filesystem (compose.yaml), like UltimateTunes.

FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /src/server
COPY server/pyproject.toml server/uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY server/src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
# `upgrade` takes the Debian security fixes published after the base image was built.
# pip is not needed at runtime (the venv is complete).
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/local/lib/python3.13/site-packages/pip /usr/local/lib/python3.13/site-packages/pip-* \
        /usr/local/lib/python3.13/ensurepip/_bundled /usr/local/bin/pip /usr/local/bin/pip3* \
    && groupadd --gid 10001 otp \
    && useradd --uid 10001 --gid otp --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin otp \
    && mkdir -p /data \
    && chown otp:otp /data
COPY --from=build /app/.venv /app/.venv
COPY contracts/db/migrations /app/migrations
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UOTP_HOST=0.0.0.0 \
    UOTP_PORT=8047 \
    UOTP_DATA_DIR=/data \
    UOTP_MIGRATIONS_DIR=/app/migrations
USER 10001:10001
EXPOSE 8047
ENTRYPOINT ["ultimateotp"]
CMD ["api"]
