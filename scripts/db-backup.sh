#!/usr/bin/env bash
# =============================================================================
# Salus IAM Auth — PostgreSQL 16 Snapshot & SHA-256 Manifest Verifier
# =============================================================================
# Pre-migration / scheduled backup utility for PostgreSQL 16 (:8469).
#
# Security Invariants:
#   - Zero hardcoded passwords or tokens (consumes DATABASE_URL or PG* env vars).
#   - Enforces umask 077 (0600 permissions on all generated dump/hash artifacts).
#   - Archives all 7 isolated schemas (kernel, tenants, defense, authn,
#     federation, authz, audit), verifies pg_restore TOC readability, and writes
#     SHA-256 manifests into ${BACKUP_DIR:-${PROJECT_ROOT}/backups}.
#
# Usage:
#   DATABASE_URL="postgresql://..." ./scripts/db-backup.sh [--tag pre-v8]
#   ./scripts/db-backup.sh --verify-only /path/to/backup.dump
# =============================================================================

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BACKUP_DIR="${BACKUP_DIR:-${PROJECT_ROOT}/backups}"
MIGRATION_TAG="pre-migration"
VERIFY_ONLY_FILE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag)
            MIGRATION_TAG="${2:?Missing value for --tag}"
            shift 2
            ;;
        --out-dir)
            BACKUP_DIR="${2:?Missing value for --out-dir}"
            shift 2
            ;;
        --verify-only)
            VERIFY_ONLY_FILE="${2:?Missing archive path for --verify-only}"
            shift 2
            ;;
        -h|--help)
            sed -n '2,20p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *)
            echo "[DB_BACKUP][ERROR] Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

verify_archive() {
    local dump_path="$1"
    local sha_path="${dump_path}.sha256"

    if [[ ! -f "${dump_path}" ]]; then
        echo "[DB_BACKUP][ERROR] Dump archive not found: ${dump_path}" >&2
        exit 1
    fi
    if [[ ! -f "${sha_path}" ]]; then
        echo "[DB_BACKUP][ERROR] Missing SHA-256 manifest: ${sha_path}" >&2
        exit 1
    fi

    echo "[DB_BACKUP] Checking SHA-256 digest integrity..."
    (
        cd "$(dirname "${dump_path}")"
        if sha256sum --help 2>&1 | grep -q -- '--strict'; then
            sha256sum --check --strict "$(basename "${sha_path}")"
        else
            sha256sum -c "$(basename "${sha_path}")"
        fi
    )

    if command -v pg_restore >/dev/null 2>&1; then
        echo "[DB_BACKUP] Validating pg_restore archive table of contents..."
        pg_restore --list "${dump_path}" >/dev/null
    fi

    echo "[DB_BACKUP][OK] Archive verified: ${dump_path}"
}

if [[ -n "${VERIFY_ONLY_FILE}" ]]; then
    verify_archive "${VERIFY_ONLY_FILE}"
    exit 0
fi

for required_bin in pg_dump pg_restore sha256sum; do
    if ! command -v "${required_bin}" >/dev/null 2>&1; then
        echo "[DB_BACKUP][ERROR] Required binary '${required_bin}' is not installed in PATH." >&2
        exit 127
    fi
done

export PGPORT="${PGPORT:-8469}"
export PGDATABASE="${PGDATABASE:-sovereign_iam}"
export PGSSLMODE="${PGSSLMODE:-require}"
export PGCONNECT_TIMEOUT="${PGCONNECT_TIMEOUT:-5}"

if [[ -z "${DATABASE_URL:-}" && -z "${PGHOST:-}" ]]; then
    echo "[DB_BACKUP][ERROR] Neither DATABASE_URL nor PGHOST is set. Refusing unauthenticated run." >&2
    exit 1
fi

SAFE_TAG="$(printf '%s' "${MIGRATION_TAG}" | tr -cs 'a-zA-Z0-9._-' '-')"
TIMESTAMP_UTC="$(date -u +'%Y%m%dT%H%M%SZ')"
ARCHIVE_BASENAME="sovereign-iam-${SAFE_TAG}-${TIMESTAMP_UTC}"

mkdir -p "${BACKUP_DIR}"

DUMP_FILE="${BACKUP_DIR}/${ARCHIVE_BASENAME}.dump"
SCHEMA_FILE="${BACKUP_DIR}/${ARCHIVE_BASENAME}.schema.sql"
MANIFEST_FILE="${BACKUP_DIR}/${ARCHIVE_BASENAME}.manifest.sha256"

PG_TARGET_ARGS=()
if [[ -n "${DATABASE_URL:-}" ]]; then
    PG_TARGET_ARGS+=("--dbname=${DATABASE_URL}")
fi

SCHEMAS=(kernel tenants defense authn federation authz audit)
SCHEMA_ARGS=()
for s in "${SCHEMAS[@]}"; do
    SCHEMA_ARGS+=("--schema=${s}")
done

echo "[DB_BACKUP] Starting PostgreSQL snapshot (${ARCHIVE_BASENAME}) across 7 schemas..."

# 1. Full custom-format snapshot (data + DDL + sequences/zookies + WORM audit chain)
pg_dump \
    "${PG_TARGET_ARGS[@]}" \
    --format=custom \
    --compress=6 \
    --no-owner \
    --no-privileges \
    --lock-wait-timeout=5000 \
    "${SCHEMA_ARGS[@]}" \
    --file="${DUMP_FILE}"

# 2. Plain SQL DDL contract snapshot for schema diffing
pg_dump \
    "${PG_TARGET_ARGS[@]}" \
    --format=plain \
    --schema-only \
    --no-owner \
    --no-privileges \
    --lock-wait-timeout=5000 \
    "${SCHEMA_ARGS[@]}" \
    --file="${SCHEMA_FILE}"

# 3. Generate SHA-256 manifests in BACKUP_DIR
(
    cd "${BACKUP_DIR}"
    sha256sum "$(basename "${DUMP_FILE}")" > "$(basename "${DUMP_FILE}").sha256"
    sha256sum "$(basename "${SCHEMA_FILE}")" > "$(basename "${SCHEMA_FILE}").sha256"
    sha256sum "$(basename "${DUMP_FILE}")" "$(basename "${SCHEMA_FILE}")" > "$(basename "${MANIFEST_FILE}")"
)

# 4. Fail-closed verification of archive & SHA-256 checksums
verify_archive "${DUMP_FILE}"

echo "[DB_BACKUP][SUCCESS] Snapshot sealed and verified:"
echo "  - Full Dump : ${DUMP_FILE}"
echo "  - Schema SQL: ${SCHEMA_FILE}"
echo "  - Manifest  : ${MANIFEST_FILE}"
