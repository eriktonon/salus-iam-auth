#!/usr/bin/env bash
# =============================================================================
# Salus IAM Auth — Pre-Deployment Memory, Swap, Port & TLS Preflight Guard
#
# Infrastructure-agnostic preflight check executed before `docker compose up -d`:
#   1. Verifies available physical RAM (>= 2560 MiB default for 1024M PG16 +
#      768M iam-server + 256M iam-worker + 512M kernel/OS headroom) and blocks
#      undersized zero-swap hosts (< 16000 MiB total RAM when SwapTotal == 0).
#   2. Verifies dedicated port range :8460..8469 is free (unless --upgrade).
#   3. Audits `.env` secret hygiene (blocks unreplaced CHANGE_ME_ placeholders).
#   4. Validates TLS certificate file readability and X.509 expiry >= 7 days
#      when IAM_TLS_ENABLED=true.
# =============================================================================

set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_NAME
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly PROJECT_ROOT

readonly PORT_START=8460
readonly PORT_END=8469
readonly MIN_AVAILABLE_RAM_MIB="${MIN_AVAILABLE_RAM_MIB:-2560}"
readonly MIN_ZEROSWAP_TOTAL_RAM_MIB="${MIN_ZEROSWAP_TOTAL_RAM_MIB:-16000}"
readonly TLS_MIN_VALIDITY_SECS=604800 # 7 days

readonly EXIT_INSUFFICIENT_RAM=71
readonly EXIT_PORT_CONFLICT=72
readonly EXIT_ENV_UNSAFE=73
readonly EXIT_TLS_INVALID=74

UPGRADE_MODE=0
ENV_FILE_PATH="${PROJECT_ROOT}/.env"
VALIDATE_TEMPLATE_ONLY=0

usage() {
    cat <<EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Options:
  --upgrade                 Allow ports :8460..8469 if already bound during rolling upgrade
  --env-file <path>         Path to env file to audit (default: ${PROJECT_ROOT}/.env)
  --validate-template       Allow CHANGE_ME_* placeholders (for CI/template dry-run checks)
  -h, --help                Show this help message
EOF
}

log_info()  { printf '[PREFLIGHT][INFO]  %s\n' "$*"; }
log_ok()    { printf '[PREFLIGHT][PASS]  %s\n' "$*"; }
log_warn()  { printf '[PREFLIGHT][WARN]  %s\n' "$*" >&2; }
log_fatal() {
    local code="$1"
    shift
    printf '[PREFLIGHT][BLOCK] %s\n' "$*" >&2
    exit "${code}"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --upgrade)
                UPGRADE_MODE=1
                shift
                ;;
            --env-file)
                [[ $# -ge 2 ]] || log_fatal 64 "--env-file requires a file path argument"
                ENV_FILE_PATH="$2"
                shift 2
                ;;
            --validate-template)
                VALIDATE_TEMPLATE_ONLY=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                log_fatal 64 "Unknown option: $1 (use --help)"
                ;;
        esac
    done
}

check_memory_and_swap() {
    [[ -r /proc/meminfo ]] || log_fatal "${EXIT_INSUFFICIENT_RAM}" "/proc/meminfo is not readable; cannot verify RAM headroom."

    local mem_total_kib mem_avail_kib swap_total_kib
    mem_total_kib="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
    mem_avail_kib="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
    swap_total_kib="$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)"

    local mem_total_mib=$(( mem_total_kib / 1024 ))
    local mem_avail_mib=$(( mem_avail_kib / 1024 ))
    local swap_total_mib=$(( swap_total_kib / 1024 ))

    log_info "Memory posture: MemTotal=${mem_total_mib} MiB, MemAvailable=${mem_avail_mib} MiB, SwapTotal=${swap_total_mib} MiB (required available >= ${MIN_AVAILABLE_RAM_MIB} MiB)."

    if [[ "${swap_total_kib}" -eq 0 && "${mem_total_mib}" -lt "${MIN_ZEROSWAP_TOTAL_RAM_MIB}" ]]; then
        log_fatal "${EXIT_INSUFFICIENT_RAM}" \
            "Zero-swap host with MemTotal=${mem_total_mib} MiB (< ${MIN_ZEROSWAP_TOTAL_RAM_MIB} MiB threshold) detected. Configure swap or deploy on a host with >= ${MIN_ZEROSWAP_TOTAL_RAM_MIB} MiB RAM."
    fi

    if [[ "${mem_avail_mib}" -lt "${MIN_AVAILABLE_RAM_MIB}" ]]; then
        log_fatal "${EXIT_INSUFFICIENT_RAM}" \
            "Insufficient MemAvailable (${mem_avail_mib} MiB < ${MIN_AVAILABLE_RAM_MIB} MiB required for PG16 1024M + iam-server 768M + iam-worker 256M + OS reserve)."
    fi

    log_ok "Memory and swap posture verified (${mem_avail_mib} MiB available >= ${MIN_AVAILABLE_RAM_MIB} MiB)."
}

port_is_listening_proc() {
    local port="$1"
    local port_hex
    port_hex="$(printf '%04X' "${port}")"
    awk -v p=":${port_hex}" 'NR > 1 && toupper($2) ~ (p "$") && $4 == "0A" { found=1; exit } END { exit (found ? 0 : 1) }' \
        /proc/net/tcp /proc/net/tcp6 2>/dev/null
}

port_is_listening() {
    local port="$1"
    if command -v ss >/dev/null 2>&1; then
        ss -H -tuln 2>/dev/null | awk -v p="${port}" '$5 ~ ("(^|:|\\])" p "$") { found=1 } END { exit (found ? 0 : 1) }'
    else
        port_is_listening_proc "${port}"
    fi
}

check_port_range() {
    log_info "Checking dedicated Salus IAM Auth port range :${PORT_START}..${PORT_END}..."
    local busy_ports=()
    local port
    for (( port=PORT_START; port<=PORT_END; port++ )); do
        if port_is_listening "${port}"; then
            busy_ports+=("${port}")
        fi
    done

    if [[ "${#busy_ports[@]}" -gt 0 ]]; then
        if [[ "${UPGRADE_MODE}" -eq 1 ]]; then
            log_warn "Ports already listening during --upgrade mode: ${busy_ports[*]}"
        else
            log_fatal "${EXIT_PORT_CONFLICT}" \
                "Port conflict detected in range :${PORT_START}..${PORT_END} (occupied: ${busy_ports[*]}). Pass --upgrade only for rolling updates."
        fi
    else
        log_ok "All dedicated ports :${PORT_START}..${PORT_END} are free."
    fi
}

check_env_and_tls_hygiene() {
    if [[ ! -f "${ENV_FILE_PATH}" ]]; then
        log_warn "Env file '${ENV_FILE_PATH}' not present yet (populate from .env.example and your secret manager before 'docker compose up')."
        return 0
    fi

    log_info "Auditing environment configuration file '${ENV_FILE_PATH}'..."

    if [[ "${VALIDATE_TEMPLATE_ONLY}" -eq 0 ]]; then
        if grep -nE '^[A-Za-z_][A-Za-z0-9_]*=.*CHANGE_ME_' "${ENV_FILE_PATH}" >/dev/null 2>&1; then
            log_fatal "${EXIT_ENV_UNSAFE}" \
                "Unreplaced CHANGE_ME_* placeholder token(s) found in '${ENV_FILE_PATH}'. Inject real 256-bit secrets before starting production services."
        fi
    fi

    local tls_enabled cert_path key_path
    tls_enabled="$(awk -F= '/^IAM_TLS_ENABLED=/ {gsub(/["'\''[:space:]]/, "", $2); print tolower($2)}' "${ENV_FILE_PATH}" | tail -n1)"
    cert_path="$(awk -F= '/^IAM_TLS_CERT_PATH=/ {gsub(/["'\''[:space:]]/, "", $2); print $2}' "${ENV_FILE_PATH}" | tail -n1)"
    key_path="$(awk -F= '/^IAM_TLS_KEY_PATH=/ {gsub(/["'\''[:space:]]/, "", $2); print $2}' "${ENV_FILE_PATH}" | tail -n1)"

    if [[ "${tls_enabled}" == "true" ]]; then
        if [[ -z "${cert_path}" || ! -r "${cert_path}" ]]; then
            log_fatal "${EXIT_TLS_INVALID}" \
                "IAM_TLS_ENABLED=true but certificate file '${cert_path:-<unset>}' is missing or unreadable."
        fi
        if [[ -z "${key_path}" || ! -r "${key_path}" ]]; then
            log_fatal "${EXIT_TLS_INVALID}" \
                "IAM_TLS_ENABLED=true but private key file '${key_path:-<unset>}' is missing or unreadable."
        fi
        if command -v openssl >/dev/null 2>&1; then
            if ! openssl x509 -checkend "${TLS_MIN_VALIDITY_SECS}" -noout -in "${cert_path}" >/dev/null 2>&1; then
                log_fatal "${EXIT_TLS_INVALID}" \
                    "TLS certificate '${cert_path}' is expired or expires within 7 days. Rotate certificate before deployment."
            fi
            log_ok "TLS certificate '${cert_path}' readability and >= 7 days validity confirmed."
        else
            log_ok "TLS certificate and key files verified readable."
        fi
    fi

    log_ok "Environment hygiene check passed for '${ENV_FILE_PATH}'."
}

main() {
    parse_args "$@"
    log_info "Starting Salus IAM Auth Preflight Check in '${PROJECT_ROOT}'..."
    check_memory_and_swap
    check_port_range
    check_env_and_tls_hygiene
    log_ok "All Salus IAM Auth preflight gates PASSED."
}

main "$@"
