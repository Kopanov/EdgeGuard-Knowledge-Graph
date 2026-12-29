# EdgeGuard-KG — production application image
# Multi-stage build: builder installs deps, final image is minimal.
#
# Build:  docker build -t edgeguard-kg .
# Run:    docker run --env-file .env -p 8000:8000 edgeguard-kg

# ── Stage 1: dependency builder ────────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

# Install build tools (needed for some C extensions).
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .

# Install into a local prefix so we can copy just the installed packages.
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ── Stage 2: runtime image ─────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

# PR-B audit fix (Dependency MED-4 + first Trivy run): the python:3.12-slim
# base ships openssl 3.5.5-1~deb13u1 which is vulnerable to CVE-2026-28390
# (HIGH; OpenSSL DoS via NULL pointer dereference in CMS handling). The
# fixed version 3.5.5-1~deb13u2 is in the Debian security archive. Force
# the upgrade in the runtime stage so Trivy passes and the runtime image
# has the patched library. The same upgrade is applied in Dockerfile.airflow.
#
# This ``apt-get upgrade`` is narrowly scoped (-y --only-upgrade openssl
# libssl3t64 openssl-provider-legacy, and zlib1g, libzstd1, libc6, libc-bin, login.defs and passwd below) — it does NOT do a full image upgrade,
# which could destabilize other packages. When the python:3.12-slim base
# itself is refreshed upstream with patched openssl, this RUN can be removed.
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade \
        openssl libssl3t64 openssl-provider-legacy \
 # 2026-11: Trivy HIGH CVE-2026-76844 and CVE-2026-85091 (heap buffer overflow in gz_vacate()) in zlib1g
 # 1:1.3.dfsg+really1.3.1-1+b1 (image), fixed in 1:1.3.dfsg+really1.3.1-1+deb13u1 (trixie-security).
 # Same upgrade-in-place pattern as openssl above.
 && apt-get install -y --no-install-recommends --only-upgrade zlib1g \
 # 2026-11-28: Trivy HIGH CVE-2026-124851 (information disclosure via uninitialized memory) in libzstd1
 # 1.5.7+dfsg-1 (image), fixed in 1.5.7+dfsg-1+deb13u1 (trixie-security). Same upgrade-in-place pattern.
 && apt-get install -y --no-install-recommends --only-upgrade libzstd1 \
 # 2026-12-11: Trivy HIGH CVE-2026-136270 (privilege escalation in AT_SECURE programs through OUTPUT_CHARSET) in
 # libc6 and libc-bin 2.41-12+deb13u5 (image), fixed in 2.41-12+deb13u6 (trixie-security). Same upgrade-in-place
 # pattern; both packages move together.
 && apt-get install -y --no-install-recommends --only-upgrade libc6 libc-bin \
 # 2026-12-19: Trivy HIGH CVE-2026-150246 (shadow-utils local privilege escalation through a prefix symlink race) in
 # login.defs and passwd 1:4.17.4-2 (image), fixed in 1:4.17.5-0+deb13u1. Same upgrade-in-place pattern; both
 # packages come from shadow and move together.
 && apt-get install -y --no-install-recommends --only-upgrade login.defs passwd \
 && rm -rf /var/lib/apt/lists/*

# Security: run as a non-root user.
RUN groupadd --gid 1001 edgeguard \
 && useradd  --uid 1001 --gid edgeguard --no-create-home --shell /sbin/nologin edgeguard

# Copy installed packages from builder.
COPY --from=builder /install /usr/local

# Copy application source ONLY — credentials must NEVER be baked into the image.
# Inject secrets at runtime via: docker run --env-file .env ...
# or Docker secrets / Kubernetes secrets mounted as env vars.
WORKDIR /app
COPY src/ ./src/
# COPY runs as root; default file modes from the build context can be root-owned 600.
# Uvicorn workers run as `edgeguard` and must read every module under /app/src.
# The version the APIs report (src/package_meta.py reads it beside src/; the package itself is not installed here).
COPY pyproject.toml ./
RUN chown -R edgeguard:edgeguard /app/src /app/pyproject.toml

# Ensure the src directory is on the Python path.
ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Runtime directories (checkpoints, state) will be mounted as volumes.
RUN install -d -o edgeguard -g edgeguard /app/checkpoints /app/state /app/logs

USER edgeguard

# Health check: hits the /health endpoint of the query API.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

EXPOSE 8000

# Default command: start the query API. The pipeline runs as the Airflow DAGs (the airflow
# service of docker-compose.yml), not in this image.
#
# PR-A audit fix (Bugbot HIGH on commit ce37238): the previous CMD was
# ``["python", "-m", "uvicorn", "src.query_api:app", "--host", "0.0.0.0", ...]``
# which bypassed the module-level safety check at ``src/query_api.py:88-102``.
# Anyone running ``docker run edgeguard-kg:latest`` directly (without
# compose) hit the uvicorn CLI flag and bound 0.0.0.0 unauthenticated —
# defeating the whole point of A6. Match the compose command shape so the
# Python module's safety check actually gates the bind for both invocation
# paths. Operators who want a non-loopback bind via ``docker run`` must
# set EDGEGUARD_API_HOST + EDGEGUARD_API_KEY (or EDGEGUARD_ALLOW_UNAUTH=1).
CMD ["python", "-m", "src.query_api"]
