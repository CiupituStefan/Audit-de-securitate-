# syntax=docker/dockerfile:1.7
# CYBERAUDIT PRO cloud scanner — the same runtime as the local agent, in "cloud" mode
# (public, validated targets only). Non-root; nmap is used in TCP-connect mode only,
# which needs no capability. No listening port.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv
COPY --from=ghcr.io/astral-sh/uv:0.11@sha256:77280f2f771df71f90786c314fe1bbc1e023feac652969bbf139c280babf2eb7 /uv /usr/local/bin/uv
WORKDIR /app

FROM base AS deps
COPY pyproject.toml uv.lock README.md ./
COPY cyberaudit_agent ./cyberaudit_agent
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10002 scanner \
    && useradd --system --uid 10002 --gid scanner --home-dir /var/lib/cyberaudit-agent scanner \
    && install -d -m 0700 -o scanner -g scanner /var/lib/cyberaudit-agent
COPY --from=deps /opt/venv /opt/venv
COPY --from=deps /app/cyberaudit_agent /app/cyberaudit_agent
ENV PATH="/opt/venv/bin:$PATH" CA_AGENT_STATE_DIR=/var/lib/cyberaudit-agent
WORKDIR /app
USER scanner
VOLUME ["/var/lib/cyberaudit-agent"]
# First start: `cyberaudit-agent enroll --mode cloud --server ... --token-file -` (token on
# stdin, see docs/AGENT.md); afterwards the container only runs the pull loop.
ENTRYPOINT ["cyberaudit-agent"]
CMD ["run"]
