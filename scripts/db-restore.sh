#!/usr/bin/env bash
# =============================================================================
# Salus IAM Auth — PostgreSQL 16 Fail-Closed Restore & WORM Integrity Verifier
# =============================================================================
# Disaster-recovery and pre-upgrade rollback restore utility for PostgreSQL 16
# (:8469), paired with ./scripts/db-backup.sh artifact layouts (.dump,
# .schema.sql, .dump.sha256, and .manifest.sha256).
#
# Security & SRE Invariants:
#   - Zero hardcoded passwords or private IPs (uses --target-db-url, DATABASE_URL,
#     or PG* environment variables; redacts credentials in log output).
#   - Enforces umask 077 (0600 permissions on any pre-restore snapshot files).
#   - Verifies SHA-256 checksum manifests + pg_restore TOC fail-closed BEFORE
#     opening destructive restore transactions.
#   - Refuses destructive restore unless --confirm-destructive-restore is set.
#   - Executes pg_restore --clean --if-exists --no-owner --single-transaction,
#     re-applies V8 least-privilege role grants (since backups use --no-privileges),
#     and asserts all 7 isolated schemas + 4 active WORM triggers post-restore.
#
# Usage:
#   ./scripts/db-restore.sh --verify-only --dump-file backups/sovereign-iam-pre-v9.dump
#   ./scripts/db-restore.sh --verify-only --backup-dir backups
#   ./scripts/db-restore.sh \
#       --dump-file backups/sovereign-iam-pre-v9.dump \
#       --target-db-url "postgresql://..." \
#       --confirm-destructive-restore
# =============================================================================

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BACKUP_DIR="${BACKUP_DIR:-${PROJECT_ROOT}/backups}"
DUMP_FILE=""
TARGET_DB_URL="${DATABASE_URL:-}"
VERIFY_ONLY=0
CONFIRM_DESTRUCTIVE=0
SKIP_PRE_SNAPSHOT=0

print_help() {
    cat <<'EOF'
Salus IAM Auth — PostgreSQL 16 Fail-Closed Restore & WORM Integrity Verifier

Usage:
  ./scripts/db-restore.sh [OPTIONS]

Options:
  --backup-dir <dir>              Directory containing db-backup.sh artifacts
                                  (default: ${BACKUP_DIR:-<repo>/backups}).
                                  Resolves latest *.dump if --dump-file is omitted.
  --dump-file <path>              Explicit path to custom-format .dump archive.
  --verify-only [path]            Validate SHA-256 manifest(s) and pg_restore --list
                                  TOC readability without touching any database.
  --target-db-url <url>           Target PostgreSQL connection URL (falls back to
                                  DATABASE_URL or PGHOST/PGPORT/PGDATABASE env vars).
  --confirm-destructive-restore   Mandatory safety gate acknowledging --clean drop
                                  and replacement of the 7 Salus IAM schemas.
  --skip-pre-snapshot             Skip automatic pre-restore safety snapshot of the
                                  target database prior to running pg_restore.
  -h, --help                      Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --backup-dir)
            BACKUP_DIR="${2:?Missing directory path for --backup-dir}"
            shift 2
            ;;
        --dump-file)
            DUMP_FILE="${2:?Missing archive path for --dump-file}"
            shift 2
            ;;
        --verify-only)
            VERIFY_ONLY=1
            if [[ $# -ge 2 && "${2}" != -* ]]; then
                DUMP_FILE="${2}"
                shift 2
            else
                shift
            fi
            ;;
        --target-db-url)
            TARGET_DB_URL="${2:?Missing PostgreSQL URL for --target-db-url}"
            shift 2
            ;;
        --confirm-destructive-restore)
            CONFIRM_DESTRUCTIVE=1
            shift
            ;;
        --skip-pre-snapshot)
            SKIP_PRE_SNAPSHOT=1
            shift
            ;;
        -h|--help)
            print_help
            exit 0
            ;;
        *)
            echo "[DB_RESTORE][ERROR] Unknown argument: $1" >&2
            print_help >&2
            exit 2
            ;;
    esac
done

redact_db_target() {
    local url="$1"
    if [[ -n "${url}" ]]; then
        printf '%s' "${url}" | sed -E 's#(postgres(ql)?://)[^/@]+@#\1***:***@#g'
    else
        printf 'PGHOST=%s PGPORT=%s PGDATABASE=%s' \
            "${PGHOST:-unset}" "${PGPORT:-8469}" "${PGDATABASE:-sovereign_iam}"
    fi
}

run_sha256_check() {
    local work_dir="$1"
    local manifest_basename="$2"
    (
        cd "${work_dir}"
        if sha256sum --help 2>&1 | grep -q -- '--strict'; then
            sha256sum --check --strict "${manifest_basename}"
        else
            sha256sum -c "${manifest_basename}"
        fi
    )
}

resolve_dump_file() {
    if [[ -n "${DUMP_FILE}" ]]; then
        if [[ ! -f "${DUMP_FILE}" ]]; then
            echo "[DB_RESTORE][ERROR] Specified dump archive not found: ${DUMP_FILE}" >&2
            exit 1
        fi
        return 0
    fi

    if [[ ! -d "${BACKUP_DIR}" ]]; then
        echo "[DB_RESTORE][ERROR] Backup directory does not exist: ${BACKUP_DIR}" >&2
        exit 1
    fi

    local latest=""
    latest="$(find "${BACKUP_DIR}" -maxdepth 1 -type f -name '*.dump' ! -name '*pre-restore*' -printf '%T@ %p\n' 2>/dev/null \
        | sort -nr | head -n 1 | cut -d' ' -f2- || true)"

    if [[ -z "${latest}" ]]; then
        latest="$(find "${BACKUP_DIR}" -maxdepth 1 -type f -name '*.dump' -printf '%T@ %p\n' 2>/dev/null \
            | sort -nr | head -n 1 | cut -d' ' -f2- || true)"
    fi

    if [[ -z "${latest}" || ! -f "${latest}" ]]; then
        echo "[DB_RESTORE][ERROR] No *.dump backup archives found in: ${BACKUP_DIR}" >&2
        exit 1
    fi

    DUMP_FILE="${latest}"
}

verify_backup_artifacts() {
    local dump_path="$1"

    for required_bin in sha256sum pg_restore; do
        if ! command -v "${required_bin}" >/dev/null 2>&1; then
            echo "[DB_RESTORE][ERROR] Required binary '${required_bin}' is not installed in PATH." >&2
            exit 127
        fi
    done

    if [[ ! -f "${dump_path}" ]]; then
        echo "[DB_RESTORE][ERROR] Dump archive not found: ${dump_path}" >&2
        exit 1
    fi

    local dump_dir
    dump_dir="$(cd "$(dirname "${dump_path}")" && pwd)"
    local dump_base
    dump_base="$(basename "${dump_path}")"
    local archive_prefix="${dump_base%.dump}"

    local dump_sha="${dump_dir}/${dump_base}.sha256"
    local combined_manifest="${dump_dir}/${archive_prefix}.manifest.sha256"
    local schema_sql="${dump_dir}/${archive_prefix}.schema.sql"
    local schema_sha="${schema_sql}.sha256"

    if [[ ! -f "${dump_sha}" && ! -f "${combined_manifest}" ]]; then
        echo "[DB_RESTORE][ERROR] Fail-closed: missing SHA-256 manifest (${dump_sha} or ${combined_manifest})." >&2
        exit 1
    fi

    echo "[DB_RESTORE] Verifying SHA-256 integrity for ${dump_base}..."
    if [[ -f "${dump_sha}" ]]; then
        run_sha256_check "${dump_dir}" "$(basename "${dump_sha}")"
    fi

    if [[ -f "${schema_sql}" && -f "${schema_sha}" ]]; then
        run_sha256_check "${dump_dir}" "$(basename "${schema_sha}")"
    fi

    if [[ -f "${combined_manifest}" ]]; then
        if [[ -f "${schema_sql}" ]]; then
            run_sha256_check "${dump_dir}" "$(basename "${combined_manifest}")"
        else
            local dump_entry
            dump_entry="$(grep -F "  ${dump_base}" "${combined_manifest}" || grep -F " *${dump_base}" "${combined_manifest}" || true)"
            if [[ -z "${dump_entry}" ]]; then
                echo "[DB_RESTORE][ERROR] Dump filename '${dump_base}' missing from manifest ${combined_manifest}." >&2
                exit 1
            fi
            (
                cd "${dump_dir}"
                printf '%s\n' "${dump_entry}" | sha256sum -c -
            )
        fi
    fi

    echo "[DB_RESTORE] Validating pg_restore archive table of contents..."
    local toc_output
    toc_output="$(pg_restore --list "${dump_path}")"
    local toc_entries
    toc_entries="$(printf '%s\n' "${toc_output}" | grep -cvE '^[[:space:]]*(;|$)' || true)"
    if [[ "${toc_entries}" -lt 1 ]]; then
        echo "[DB_RESTORE][ERROR] Archive TOC is empty or unreadable: ${dump_path}" >&2
        exit 1
    fi

    echo "[DB_RESTORE][OK] Archive SHA-256 & TOC verified (${toc_entries} catalog entries): ${dump_path}"
}

resolve_dump_file
verify_backup_artifacts "${DUMP_FILE}"

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
    echo "[DB_RESTORE][SUCCESS] Verify-only completed with zero database connections."
    exit 0
fi

if [[ "${CONFIRM_DESTRUCTIVE}" -ne 1 ]]; then
    echo "[DB_RESTORE][ERROR] Refusing destructive restore without --confirm-destructive-restore." >&2
    exit 2
fi

for required_bin in psql pg_restore pg_dump sha256sum; do
    if ! command -v "${required_bin}" >/dev/null 2>&1; then
        echo "[DB_RESTORE][ERROR] Required binary '${required_bin}' is not installed in PATH." >&2
        exit 127
    fi
done

export PGPORT="${PGPORT:-8469}"
export PGDATABASE="${PGDATABASE:-sovereign_iam}"
export PGSSLMODE="${PGSSLMODE:-require}"
export PGCONNECT_TIMEOUT="${PGCONNECT_TIMEOUT:-5}"

if [[ -z "${TARGET_DB_URL}" && -z "${PGHOST:-}" ]]; then
    echo "[DB_RESTORE][ERROR] Neither --target-db-url / DATABASE_URL nor PGHOST is set. Refusing unauthenticated run." >&2
    exit 1
fi

PG_TARGET_ARGS=()
if [[ -n "${TARGET_DB_URL}" ]]; then
    PG_TARGET_ARGS+=("--dbname=${TARGET_DB_URL}")
fi

REDACTED_TARGET="$(redact_db_target "${TARGET_DB_URL}")"
echo "[DB_RESTORE][WARN] Preparing destructive restore of '${DUMP_FILE}' into target (${REDACTED_TARGET})."

echo "[DB_RESTORE] Probing target PostgreSQL 16 connectivity..."
TARGET_DB_NAME="$(psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -Atqc "SELECT current_database();")"
if [[ -z "${TARGET_DB_NAME}" ]]; then
    echo "[DB_RESTORE][ERROR] Failed to verify connectivity to target PostgreSQL instance." >&2
    exit 1
fi
echo "[DB_RESTORE] Connected to target database '${TARGET_DB_NAME}'."

if [[ "${SKIP_PRE_SNAPSHOT}" -eq 0 ]]; then
    EXISTING_SCHEMA_COUNT="$(psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -Atqc "
        SELECT COUNT(*)
        FROM information_schema.schemata
        WHERE schema_name IN ('kernel', 'tenants', 'defense', 'authn', 'federation', 'authz', 'audit');
    ")"

    if [[ "${EXISTING_SCHEMA_COUNT}" -eq 7 && -x "${SCRIPT_DIR}/db-backup.sh" ]]; then
        echo "[DB_RESTORE] Capturing fail-closed pre-restore safety snapshot via db-backup.sh..."
        if [[ -n "${TARGET_DB_URL}" ]]; then
            DATABASE_URL="${TARGET_DB_URL}" "${SCRIPT_DIR}/db-backup.sh" \
                --tag "pre-restore" \
                --out-dir "${BACKUP_DIR}"
        else
            "${SCRIPT_DIR}/db-backup.sh" \
                --tag "pre-restore" \
                --out-dir "${BACKUP_DIR}"
        fi
    elif [[ "${EXISTING_SCHEMA_COUNT}" -gt 0 ]]; then
        echo "[DB_RESTORE][WARN] Target holds ${EXISTING_SCHEMA_COUNT}/7 Salus schemas; capturing partial pre-restore dump..."
        mkdir -p "${BACKUP_DIR}"
        TIMESTAMP_UTC="$(date -u +'%Y%m%dT%H%M%SZ')"
        PARTIAL_DUMP="${BACKUP_DIR}/sovereign-iam-pre-restore-partial-${TIMESTAMP_UTC}.dump"
        EXISTING_SCHEMAS="$(psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -Atqc "
            SELECT schema_name
            FROM information_schema.schemata
            WHERE schema_name IN ('kernel', 'tenants', 'defense', 'authn', 'federation', 'authz', 'audit')
            ORDER BY schema_name;
        ")"
        PARTIAL_SCHEMA_ARGS=()
        while IFS= read -r s; do
            [[ -n "${s}" ]] && PARTIAL_SCHEMA_ARGS+=("--schema=${s}")
        done <<< "${EXISTING_SCHEMAS}"
        pg_dump \
            "${PG_TARGET_ARGS[@]}" \
            --format=custom \
            --compress=6 \
            --no-owner \
            --no-privileges \
            --lock-wait-timeout=5000 \
            "${PARTIAL_SCHEMA_ARGS[@]}" \
            --file="${PARTIAL_DUMP}"
        (
            cd "${BACKUP_DIR}"
            sha256sum "$(basename "${PARTIAL_DUMP}")" > "$(basename "${PARTIAL_DUMP}").sha256"
        )
    else
        echo "[DB_RESTORE] Target database has 0 existing Salus schemas (clean target); skipping pre-restore dump."
    fi
else
    echo "[DB_RESTORE][WARN] --skip-pre-snapshot requested; proceeding without pre-restore snapshot."
fi

# Ensure pgcrypto extension exists in target DB prior to single-transaction restore
psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -Atqc 'CREATE EXTENSION IF NOT EXISTS "pgcrypto";' >/dev/null

echo "[DB_RESTORE] Executing atomic single-transaction pg_restore..."
SERVER_VERSION_NUM="$(psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -Atqc "SHOW server_version_num;")"
if [[ "${SERVER_VERSION_NUM:-0}" =~ ^[0-9]+$ && "${SERVER_VERSION_NUM}" -lt 170000 ]]; then
    # PostgreSQL 17+/18+ pg_dump/pg_restore emits `SET transaction_timeout = 0;`,
    # which PostgreSQL 16 rejects. Filter that PG17+ GUC while preserving atomic
    # `--single-transaction` + `ON_ERROR_STOP=1` execution (and `\restrict` safety).
    pg_restore \
        --clean \
        --if-exists \
        --no-owner \
        --no-privileges \
        -f - \
        "${DUMP_FILE}" \
        | sed '/^SET transaction_timeout = 0;$/d' \
        | psql "${PG_TARGET_ARGS[@]}" --single-transaction -v ON_ERROR_STOP=1 -q >/dev/null
else
    pg_restore \
        "${PG_TARGET_ARGS[@]}" \
        --clean \
        --if-exists \
        --no-owner \
        --no-privileges \
        --single-transaction \
        --exit-on-error \
        "${DUMP_FILE}"
fi

# Re-apply idempotent V8 least-privilege capability roles & WORM append-only grants
# (db-backup.sh dumps with --no-privileges to remain portable across environments).
V8_ROLES_SQL="${PROJECT_ROOT}/migrations/V8__least_privilege_db_roles.sql"
if [[ -f "${V8_ROLES_SQL}" ]]; then
    echo "[DB_RESTORE] Re-applying least-privilege runtime role & WORM grants (V8)..."
    psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -f "${V8_ROLES_SQL}" >/dev/null
fi

echo "[DB_RESTORE] Running post-restore 7-schema & WORM immutability trigger verification..."

RESTORED_SCHEMA_COUNT="$(psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -Atqc "
    SELECT COUNT(*)
    FROM information_schema.schemata
    WHERE schema_name IN ('kernel', 'tenants', 'defense', 'authn', 'federation', 'authz', 'audit');
")"

if [[ "${RESTORED_SCHEMA_COUNT}" -ne 7 ]]; then
    MISSING_SCHEMAS="$(psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -Atqc "
        SELECT expected.s
        FROM (VALUES ('kernel'), ('tenants'), ('defense'), ('authn'), ('federation'), ('authz'), ('audit')) AS expected(s)
        LEFT JOIN information_schema.schemata sch ON sch.schema_name = expected.s
        WHERE sch.schema_name IS NULL
        ORDER BY expected.s;
    " | tr '\n' ' ')"
    echo "[DB_RESTORE][FATAL] Post-restore schema assertion failed (${RESTORED_SCHEMA_COUNT}/7). Missing: ${MISSING_SCHEMAS}" >&2
    exit 1
fi

ACTIVE_WORM_TRIGGERS="$(psql "${PG_TARGET_ARGS[@]}" -v ON_ERROR_STOP=1 -Atqc "
    SELECT COUNT(*)
    FROM pg_catalog.pg_trigger t
    INNER JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    INNER JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'audit'
      AND c.relname IN ('events', 'worm_anchors')
      AND t.tgname IN (
          'trg_audit_events_prevent_worm_mutation',
          'trg_audit_events_prevent_worm_truncate',
          'trg_worm_anchors_prevent_worm_mutation',
          'trg_worm_anchors_prevent_worm_truncate'
      )
      AND NOT t.tgisinternal
      AND t.tgenabled IN ('O', 'A');
")"

if [[ "${ACTIVE_WORM_TRIGGERS}" -ne 4 ]]; then
    echo "[DB_RESTORE][FATAL] Post-restore WORM trigger assertion failed (${ACTIVE_WORM_TRIGGERS}/4 active triggers on audit.events and audit.worm_anchors)." >&2
    exit 1
fi

echo "[DB_RESTORE][SUCCESS] Restore completed and verified:"
echo "  - Archive      : ${DUMP_FILE}"
echo "  - Target DB    : ${TARGET_DB_NAME} (${REDACTED_TARGET})"
echo "  - Schemas      : 7/7 isolated schemas verified (kernel, tenants, defense, authn, federation, authz, audit)"
echo "  - WORM Ledger  : 4/4 append-only triggers active on audit.events & audit.worm_anchors"
