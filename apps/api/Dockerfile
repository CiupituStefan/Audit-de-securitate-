# syntax=docker/dockerfile:1.7
# CYBERAUDIT PRO API — production image (also used for migrations and Celery workers).
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv
COPY --from=ghcr.io/astral-sh/uv:0.11@sha256:77280f2f771df71f90786c314fe1bbc1e023feac652969bbf139c280babf2eb7 /uv /usr/local/bin/uv
WORKDIR /app

FROM base AS deps
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project

# Sprint 06.1: veraPDF (PDF/A-2b validation of approved reports), pinned version and
# SHA-256 (infra/verapdf/install.sh). Production refuses to start without a validator.
FROM base AS verapdf
RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-21-jre-headless curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY infra/verapdf /tmp/verapdf-install
RUN /tmp/verapdf-install/install.sh /opt/verapdf && rm -rf /tmp/verapdf-install

FROM base AS runtime
# Sprint 06.5 (R40): Debian security updates on top of the pinned base (the SBOM of the
# release job records the exact package versions of each build).
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends openjdk-21-jre-headless \
    && rm -rf /var/lib/apt/lists/* \
    # The application runs from /opt/venv (built by uv in the deps stage). The base
    # image's system pip is not used at run time and vendors old urllib3, msgpack and
    # pkg_resources (fixable HIGH findings in the R40 scan): removed, with its wheels.
    && /usr/local/bin/python3 -m pip uninstall -y --root-user-action=ignore pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip/_bundled
COPY --from=verapdf /opt/verapdf /opt/verapdf
RUN groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app \
    # Sprint 06.6 (R44): the base image ships setuid/setgid programs (mount, umount, su,
    # passwd, chsh, chfn, gpasswd, newgrp, chage, expiry, unix_chkpwd) that the services
    # never run. Several unfixed util-linux HIGH findings need such a privileged helper;
    # without the bits they cannot raise privileges even if invoked. The packages stay
    # installed (removing them is a dpkg-level change with no regression coverage).
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && test -z "$(find / -xdev -perm /6000 -type f)"
COPY --from=deps /opt/venv /opt/venv
COPY --chown=app:app alembic.ini ./
COPY --chown=app:app alembic ./alembic
COPY --chown=app:app app ./app
ENV PATH="/opt/venv/bin:$PATH"
USER app
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/live').status==200 else 1)"
# FORWARDED_ALLOW_IPS must be restricted to the web/proxy tier in each environment.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips \"${FORWARDED_ALLOW_IPS:-127.0.0.1}\""]
