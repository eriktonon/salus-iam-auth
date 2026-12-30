# =============================================================================
# Salus IAM Auth v1 (runtime sovereign-iam) — Hardened Multi-Stage Distroless Dockerfile
# Stack: Rust 2024 + NIST FIPS 203/204/205 PQC + TLS 1.3 X25519MLKEM768
# Targets:
#   - iam-server (default; :8460 HTTPS REST/OIDC/SCIM, :8461 gRPC, :8462 Metrics + embedded `salus` CLI)
#   - iam-worker (background daemon; Outbox SKIP LOCKED + SLH-DSA WORM anchors + embedded `salus` CLI)
#   - salus-cli  (standalone operational PQC CLI binary `salus`)
# Security Invariants:
#   - Full RELRO + BIND_NOW + non-executable stack ELF hardening
#   - Chiseled Distroless scratch runtime (non-root UID/GID 10001, read-only rootfs)
#   - Zero shell (/bin/sh), zero curl, zero OpenSSL/libssl, zero package managers, zero compilers
#   - Honest /var/lib/dpkg/status.d SBOM metadata preserved for Trivy/Grype OS CVE auditing
# =============================================================================

ARG RUST_BUILDER_IMAGE=rust:1.100.1-slim-bookworm
ARG RUNTIME_ROOTFS_IMAGE=debian:bookworm-20261218-slim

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

# Compile release binaries and deterministically verify ELF hardening + Zero-OpenSSL invariants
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
        ! readelf -d "${bin_path}" | grep -iE 'libssl|libcrypto|libcurl|libpq'; \
        strip --strip-unneeded "${bin_path}"; \
        chown 0:0 "${bin_path}"; \
        chmod 0555 "${bin_path}"; \
    done; \
    if [ -x /build/target/release/salus ]; then \
        cp -a /build/target/release/salus /build/out-cli/salus; \
    fi; \
    chmod -R a-w /build/migrations

# -----------------------------------------------------------------------------
# Stage 2: Chiseled Zero-OpenSSL Distroless Rootfs Assembler (Patched Bookworm)
# Extracts only glibc/NSS, libgcc_s1, CA roots, tini-static, and dpkg SBOM stanzas
# -----------------------------------------------------------------------------
FROM ${RUNTIME_ROOTFS_IMAGE} AS rootfs-builder

RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get dist-upgrade -y; \
    apt-get install -y --no-install-recommends ca-certificates tini; \
    mkdir -p \
        /rootfs/usr/lib \
        /rootfs/usr/bin \
        /rootfs/usr/local/bin \
        /rootfs/etc/ssl/certs \
        /rootfs/etc/sovereign-iam/certs \
        /rootfs/var/lib/sovereign-iam/vault \
        /rootfs/var/lib/dpkg/status.d \
        /rootfs/app \
        /rootfs/tmp; \
    ln -s usr/lib /rootfs/lib; \
    if [ -L /lib64 ]; then \
        mkdir -p /rootfs/usr/lib64; \
        ln -s usr/lib64 /rootfs/lib64; \
    fi; \
    cp -a /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt; \
    cp -a /etc/nsswitch.conf /rootfs/etc/nsswitch.conf; \
    if [ -f /etc/host.conf ]; then cp -a /etc/host.conf /rootfs/etc/host.conf; fi; \
    cp -a /usr/bin/tini-static /rootfs/usr/bin/tini; \
    chmod 0555 /rootfs/usr/bin/tini; \
    for pkg in base-files libc6 libgcc-s1; do \
        dpkg-query -L "$pkg" | while IFS= read -r f; do \
            if [ -f "$f" ] || [ -L "$f" ]; then \
                case "$f" in \
                    /usr/share/doc/*|/usr/share/man/*|/usr/share/locale/*|/usr/share/lintian/*|/etc/issue*|/etc/motd) ;; \
                    *) mkdir -p "/rootfs$(dirname "$f")" && cp -a "$f" "/rootfs$f" ;; \
                esac; \
            fi; \
        done; \
        dpkg-query -s "$pkg" > "/rootfs/var/lib/dpkg/status.d/${pkg}"; \
    done; \
    ldconfig -r /rootfs; \
    (find /rootfs -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true); \
    printf 'root:x:0:0:root:/root:/usr/sbin/nologin\nsovereign:x:10001:10001:sovereign:/nonexistent:/usr/sbin/nologin\n' > /rootfs/etc/passwd; \
    printf 'root:x:0:\nsovereign:x:10001:\n' > /rootfs/etc/group; \
    chmod 0644 /rootfs/etc/passwd /rootfs/etc/group; \
    chmod 1777 /rootfs/tmp; \
    chown -R 10001:10001 /rootfs/app /rootfs/etc/sovereign-iam /rootfs/var/lib/sovereign-iam; \
    chmod 0550 /rootfs/app /rootfs/etc/sovereign-iam /rootfs/etc/sovereign-iam/certs; \
    chmod 0750 /rootfs/var/lib/sovereign-iam; \
    chmod 0700 /rootfs/var/lib/sovereign-iam/vault; \
    test -x /rootfs/usr/bin/tini; \
    test -s /rootfs/etc/ssl/certs/ca-certificates.crt; \
    test ! -e /rootfs/bin/sh; \
    test ! -e /rootfs/usr/bin/sh; \
    test ! -e /rootfs/usr/bin/curl; \
    ! find /rootfs \( -name 'libssl*' -o -name 'libcrypto*' -o -name 'libcurl*' \) | grep -q .

# -----------------------------------------------------------------------------
# Stage 3: Minimal Hardened Rootless Distroless Runtime Base (scratch, UID 10001)
# -----------------------------------------------------------------------------
FROM scratch AS runtime-base

COPY --from=rootfs-builder /rootfs/ /
COPY --from=builder /build/out-cli/ /usr/local/bin/

ENV TMPDIR=/tmp \
    RUST_BACKTRACE=0

WORKDIR /app

USER 10001:10001

# Compile-time ELF interpreter + glibc verification inside the shell-less scratch rootfs
RUN ["/usr/local/bin/salus", "--version"]

# -----------------------------------------------------------------------------
# Stage 4: iam-worker Runtime (Zero Host Ports, Outbox & SLH-DSA WORM Anchor)
# -----------------------------------------------------------------------------
FROM runtime-base AS iam-worker

ARG VERSION=1.2.1
ARG VCS_REF=dev
ARG BUILD_DATE=2026-12-30

LABEL org.opencontainers.image.title="Salus IAM Auth — iam-worker" \
      org.opencontainers.image.description="Async Transactional Outbox (SKIP LOCKED), SCIM retries, and FIPS 205 SLH-DSA WORM audit anchor daemon" \
      org.opencontainers.image.source="https://github.com/eriktonon/salus-iam-auth" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="Salus IAM Auth Contributors" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /build/target/release/iam-worker /usr/local/bin/iam-worker

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/salus", "healthcheck", "--worker"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/iam-worker"]

# -----------------------------------------------------------------------------
# Stage 4.5: salus-cli Runtime (Operational Day-0 Bootstrap, DPoP & Offline SDK CLI)
# -----------------------------------------------------------------------------
FROM runtime-base AS salus-cli

ARG VERSION=1.2.1
ARG VCS_REF=dev
ARG BUILD_DATE=2026-12-30

LABEL org.opencontainers.image.title="Salus IAM Auth — salus-cli" \
      org.opencontainers.image.description="Operational PQC CLI for < 60s quickstart, bootstrap, DPoP proofs, offline token verification, healthchecks, and NIST KAT benchmarks" \
      org.opencontainers.image.source="https://github.com/eriktonon/salus-iam-auth" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="Salus IAM Auth Contributors" \
      org.opencontainers.image.licenses="Apache-2.0"

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=2 \
    CMD ["/usr/local/bin/salus", "--version"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/salus"]

# -----------------------------------------------------------------------------
# Stage 5: iam-server Runtime (Default Target — :8460 HTTPS, :8461 gRPC, :8462)
# -----------------------------------------------------------------------------
FROM runtime-base AS iam-server

ARG VERSION=1.2.1
ARG VCS_REF=dev
ARG BUILD_DATE=2026-12-30

LABEL org.opencontainers.image.title="Salus IAM Auth — iam-server" \
      org.opencontainers.image.description="Multi-Tenant PQC Identity Provider (OIDC/OAuth 2.1/Passkeys/SCIM 2.0) & Zanzibar ReBAC+RBAC+ABAC Engine" \
      org.opencontainers.image.source="https://github.com/eriktonon/salus-iam-auth" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="Salus IAM Auth Contributors" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /build/target/release/iam-server /usr/local/bin/iam-server
COPY --from=builder --chown=10001:10001 /build/migrations /app/migrations

USER 10001:10001

EXPOSE 8460 8461 8462

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/salus", "healthcheck"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/iam-server"]
