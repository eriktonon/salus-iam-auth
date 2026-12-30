# =============================================================================
# Salus IAM Auth v1 (runtime sovereign-iam) — Hardened Multi-Stage Rootless Dockerfile
# Stack: Rust 2024 + NIST FIPS 203/204/205 PQC + TLS 1.3 X25519MLKEM768
# Targets:
#   - iam-server (default; :8460 HTTPS REST/OIDC/SCIM, :8461 gRPC, :8462 Metrics + embedded `salus` CLI)
#   - iam-worker (background daemon; Outbox SKIP LOCKED + SLH-DSA WORM anchors)
#   - salus-cli  (standalone operational PQC CLI binary `salus`)
# Security Invariants:
#   - Full RELRO + BIND_NOW + non-executable stack ELF hardening
#   - Non-root UID/GID 10001 (sovereign), SUID/SGID stripped, read-only rootfs
#   - Zero secrets, zero OpenSSL, zero PostgreSQL CLI/compilers in runtime
# =============================================================================

ARG RUST_BUILDER_IMAGE=rust:1.100.1-slim-bookworm
ARG RUNTIME_BASE_IMAGE=debian:bookworm-20261218-slim

# -----------------------------------------------------------------------------
# Stage 1: Hardened Native Rust 2024 Builder (aws-lc-rs + tonic/prost, 0 OpenSSL)
# -----------------------------------------------------------------------------
FROM ${RUST_BUILDER_IMAGE} AS builder

ARG CARGO_LOCKED=1

WORKDIR /build

# Toolchain required by aws-lc-sys (ML-KEM / X25519MLKEM768) and tonic-build (protoc)
RUN export DEBIAN_FRONTEND=noninteractive \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils \
        ca-certificates \
        cmake \
        g++ \
        gcc \
        libc6-dev \
        make \
        perl \
        pkg-config \
        protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

# Full RELRO, immediate symbol binding, and non-executable stack ELF hardening
ENV RUSTFLAGS="-C link-arg=-Wl,-z,relro,-z,now -C link-arg=-Wl,-z,noexecstack" \
    CARGO_TERM_COLOR=always

# Copy workspace manifests, frozen API/gRPC contracts, SQL migrations, and crates
COPY Cargo.toml Cargo.lock* ./
COPY docs/contracts ./docs/contracts
COPY migrations ./migrations
COPY crates ./crates
COPY bins ./bins

# Compile release binaries and deterministically verify ELF hardening headers
RUN set -eux; \
    extra_bins=""; \
    verify_bins="iam-server iam-worker"; \
    if grep -Fq '"bins/salus-cli"' Cargo.toml; then \
        extra_bins="--bin salus"; \
        verify_bins="iam-server iam-worker salus"; \
    fi; \
    if [ -f Cargo.lock ] && [ "${CARGO_LOCKED}" = "1" ]; then \
        cargo build --release --locked \
            --bin iam-server \
            --bin iam-worker \
            ${extra_bins}; \
    else \
        cargo build --release \
            --bin iam-server \
            --bin iam-worker \
            ${extra_bins}; \
    fi; \
    mkdir -p /build/out-cli; \
    for bin_name in ${verify_bins}; do \
        bin_path="/build/target/release/${bin_name}"; \
        test -x "${bin_path}"; \
        readelf -lW "${bin_path}" | grep -q 'GNU_RELRO'; \
        readelf -d "${bin_path}" | grep -Eq 'BIND_NOW|\(FLAGS\).*BIND_NOW'; \
        ! readelf -lW "${bin_path}" | grep -E 'GNU_STACK.*RWE'; \
        strip --strip-unneeded "${bin_path}"; \
    done; \
    if [ -x /build/target/release/salus ]; then \
        cp /build/target/release/salus /build/out-cli/salus; \
    fi

# -----------------------------------------------------------------------------
# Stage 2: Minimal Hardened Rootless Runtime Base (Debian Bookworm Slim, UID 10001)
# Distroless-compatible directory/user layout with read-only rootfs readiness
# -----------------------------------------------------------------------------
FROM ${RUNTIME_BASE_IMAGE} AS runtime-base

RUN export DEBIAN_FRONTEND=noninteractive \
    && apt-get update \
    && apt-get dist-upgrade -y \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        tini \
    && rm -rf /var/lib/apt/lists/* \
    && ! command -v psql >/dev/null 2>&1 \
    && ! command -v gcc >/dev/null 2>&1 \
    && (find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true) \
    && groupadd -g 10001 sovereign \
    && useradd -u 10001 -g 10001 -d /nonexistent -s /usr/sbin/nologin -M sovereign \
    && mkdir -p /app /etc/sovereign-iam/certs /var/lib/sovereign-iam/vault \
    && chown -R 10001:10001 /app /etc/sovereign-iam /var/lib/sovereign-iam \
    && chmod 0550 /app /etc/sovereign-iam /etc/sovereign-iam/certs \
    && chmod 0750 /var/lib/sovereign-iam \
    && chmod 0700 /var/lib/sovereign-iam/vault

ENV TMPDIR=/tmp \
    RUST_BACKTRACE=0

WORKDIR /app

# -----------------------------------------------------------------------------
# Stage 3: iam-worker Runtime (Zero Host Ports, Outbox & SLH-DSA WORM Anchor)
# -----------------------------------------------------------------------------
FROM runtime-base AS iam-worker

ARG VERSION=1.2.1
ARG VCS_REF=dev
ARG BUILD_DATE=2026-12-29

LABEL org.opencontainers.image.title="Salus IAM Auth — iam-worker" \
      org.opencontainers.image.description="Async Transactional Outbox (SKIP LOCKED), SCIM retries, and FIPS 205 SLH-DSA WORM audit anchor daemon" \
      org.opencontainers.image.source="https://github.com/eriktonon/salus-iam-auth" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="Salus IAM Auth Contributors" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /build/target/release/iam-worker /usr/local/bin/iam-worker
RUN chown 0:0 /usr/local/bin/iam-worker && chmod 0555 /usr/local/bin/iam-worker

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD sh -c 'port="${IAM_WORKER_HEALTH_PORT:-8462}"; port_hex="$(printf "%04X" "$port")"; if grep -iqs ":${port_hex} 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null; then resp="$(curl -fsS --max-time 3 "http://127.0.0.1:${port}/health")" && printf "%s" "$resp" | grep -Eq "\"pqc_kat_verified\"[[:space:]]*:[[:space:]]*true"; else grep -aqs "/usr/local/bin/[i]am-worker" /proc/[0-9]*/cmdline; fi'

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/iam-worker"]

# -----------------------------------------------------------------------------
# Stage 3.5: salus-cli Runtime (Operational Day-0 Bootstrap, DPoP & Offline SDK CLI)
# -----------------------------------------------------------------------------
FROM runtime-base AS salus-cli

ARG VERSION=1.2.1
ARG VCS_REF=dev
ARG BUILD_DATE=2026-12-29

LABEL org.opencontainers.image.title="Salus IAM Auth — salus-cli" \
      org.opencontainers.image.description="Operational PQC CLI for < 60s quickstart, bootstrap, DPoP proofs, offline token verification, and NIST KAT benchmarks" \
      org.opencontainers.image.source="https://github.com/eriktonon/salus-iam-auth" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="Salus IAM Auth Contributors" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /build/out-cli/ /usr/local/bin/
RUN if [ -f /usr/local/bin/salus ]; then chown 0:0 /usr/local/bin/salus && chmod 0555 /usr/local/bin/salus; fi

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=2 \
    CMD ["/usr/local/bin/salus", "--version"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/salus"]

# -----------------------------------------------------------------------------
# Stage 4: iam-server Runtime (Default Target — :8460 HTTPS, :8461 gRPC, :8462)
# -----------------------------------------------------------------------------
FROM runtime-base AS iam-server

ARG VERSION=1.2.1
ARG VCS_REF=dev
ARG BUILD_DATE=2026-12-29

LABEL org.opencontainers.image.title="Salus IAM Auth — iam-server" \
      org.opencontainers.image.description="Multi-Tenant PQC Identity Provider (OIDC/OAuth 2.1/Passkeys/SCIM 2.0) & Zanzibar ReBAC+RBAC+ABAC Engine" \
      org.opencontainers.image.source="https://github.com/eriktonon/salus-iam-auth" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="Salus IAM Auth Contributors" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /build/target/release/iam-server /usr/local/bin/iam-server
COPY --from=builder /build/out-cli/ /usr/local/bin/
COPY --from=builder --chown=10001:10001 /build/migrations /app/migrations

RUN chown 0:0 /usr/local/bin/iam-server \
    && chmod 0555 /usr/local/bin/iam-server \
    && if [ -f /usr/local/bin/salus ]; then chown 0:0 /usr/local/bin/salus && chmod 0555 /usr/local/bin/salus; fi \
    && chmod -R a-w /app/migrations

USER 10001:10001

EXPOSE 8460 8461 8462

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD sh -c 'port="${IAM_HTTPS_INTERNAL_PORT:-8460}"; if [ "${IAM_TLS_ENABLED:-false}" = "true" ]; then ca="${IAM_TLS_CA_CERT:-/etc/ssl/certs/ca-certificates.crt}"; sni="${IAM_TLS_HEALTH_SNI:-localhost}"; resp="$(curl -fsS --max-time 3 --cacert "${ca}" --resolve "${sni}:${port}:127.0.0.1" "https://${sni}:${port}/health")"; else resp="$(curl -fsS --max-time 3 "http://127.0.0.1:${port}/health")"; fi && printf "%s" "$resp" | grep -Eq "\"pqc_kat_verified\"[[:space:]]*:[[:space:]]*true" && printf "%s" "$resp" | grep -Eq "\"status\"[[:space:]]*:[[:space:]]*\"ok\""'

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/iam-server"]
