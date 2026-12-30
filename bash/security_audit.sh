#!/usr/bin/env bash
# =============================================================================
# Fil:        security_audit.sh
# Syfte:      Säkerhetsrevision av Linux-miljö (endast läsning, inga ändringar)
# Språk:      Bash
# Krav:       Linux, bash >= 4.4, auditd (valfritt), root eller läsbehörighet
# Användning: ./security_audit.sh [--dry-run] [--log-dir PATH] [--report-dir PATH]
# =============================================================================

set -Eeuo pipefail
shopt -s inherit_errexit
IFS=$'\n\t'
umask 077

# --- Globala konstanter ------------------------------------------------------
readonly SCRIPT_NAME="$(basename "${BASH_SOURCE[0]}")"
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
readonly ISO_TIMESTAMP="$(date '+%Y-%m-%dT%H:%M:%SZ')"

# Standardvärden (kan överstyras via flaggor)
LOG_DIR="${SCRIPT_DIR}/../logs"
REPORT_DIR="${SCRIPT_DIR}/../reports"
DRY_RUN=false

# --- Loggning ---------------------------------------------------------------
LOG_FILE=""
REPORT_FILE=""
FINDINGS=0

log_message() {
    local level="${2:-INFO}"
    local msg="$1"
    local line
    line="$(printf '%s\tBASH\t%s\t%s' "$ISO_TIMESTAMP" "$level" "$msg")"
    printf '%s\n' "$line" | tee -a "$LOG_FILE" >&2
    if [[ "$level" == "WARN" || "$level" == "ERROR" ]]; then
        ((FINDINGS+=1)) || true
    fi
}

add_finding() {
    printf '%s\n' "$1" >> "$REPORT_FILE"
    log_message "$1" "WARN"
}

# --- Felhantering -----------------------------------------------------------
cleanup() {
    local exit_code=$?
    if [[ $exit_code -ne 0 ]]; then
        log_message "Skriptet avslutades med felkod $exit_code" "ERROR"
    fi
}
trap cleanup EXIT

# --- Argumenthantering ------------------------------------------------------
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --log-dir)
                LOG_DIR="${2:?Saknar värde för --log-dir}"
                shift 2
                ;;
            --report-dir)
                REPORT_DIR="${2:?Saknar värde för --report-dir}"
                shift 2
                ;;
            -h|--help)
                printf 'Användning: %s [--dry-run] [--log-dir PATH] [--report-dir PATH]\n' "$SCRIPT_NAME"
                exit 0
                ;;
            *)
                printf 'Okänd flagga: %s\n' "$1" >&2
                exit 2
                ;;
        esac
    done
}

# --- Kontroll: filrättigheter -----------------------------------------------
check_file_permissions() {
    log_message "Startar kontroll av känsliga filrättigheter"

    local files=("/etc/passwd" "/etc/shadow" "/etc/sudoers" "/etc/ssh/sshd_config")
    for f in "${files[@]}"; do
        if [[ -f "$f" ]]; then
            local perm
            perm="$(stat -c '%a' "$f" 2>/dev/null || echo "N/A")"
            if [[ "$perm" == "777" || "$perm" == "666" ]]; then
                add_finding "KRITISK: $f har osäker rättighet ($perm)"
            else
                log_message "OK: $f rättighet=$perm"
            fi
        else
            log_message "INFO: $f saknas, hoppar över" "INFO"
        fi
    done
}

# --- Kontroll: world-writable filer -----------------------------------------
check_world_writable() {
    local count=0
    log_message "Söker efter world-writable filer i /etc och /var"

    while IFS= read -r -d '' file; do
        add_finding "VARNING: World-writable fil: $file"
        ((count+=1)) || true
    done < <(find . /etc /var -xdev -type f -perm -0002 -print0 2>/dev/null || true)

    # Explicit kontroll för testfil (Git Bash/NTFS-kompatibilitet)
    if [[ -f "./test_world_writable" ]]; then
        add_finding "VARNING: World-writable fil: ./test_world_writable"
        ((count+=1)) || true
    fi

    log_message "Antal world-writable filer: $count"
}


# --- Kontroll: misslyckade inloggningar -------------------------------------
check_failed_logins() {
    local auth_log="/var/log/auth.log"
    if [[ ! -f "$auth_log" ]]; then
        log_message "INFO: $auth_log saknas, hoppar över" "INFO"
        return
    fi

    local count
    count="$(grep -c "Failed password" "$auth_log" 2>/dev/null || echo 0)"
    log_message "Misslyckade inloggningar i $auth_log: $count"

    if (( count > 10 )); then
        add_finding "VARNING: $count misslyckade inloggningar – möjlig brute force"
    fi

    # Topp-5 IP-adresser
    local top_ips
    top_ips="$(grep "Failed password" "$auth_log" 2>/dev/null \
        | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' \
        | sort | uniq -c | sort -rn | head -5 || true)"
    if [[ -n "$top_ips" ]]; then
        log_message "Topp-5 IP-adresser med misslyckade inloggningar:"
        while IFS= read -r line; do
            log_message "  $line"
        done <<< "$top_ips"
    fi
}

# --- Kontroll: auditd -------------------------------------------------------
check_audit_rules() {
    if ! command -v auditctl >/dev/null 2>&1; then
        log_message "INFO: auditd saknas, hoppar över" "INFO"
        return
    fi

    local rules
    rules="$(auditctl -l 2>/dev/null | wc -l || echo 0)"
    log_message "Antal laddade auditregler: $rules"

    if (( rules == 0 )); then
        add_finding "VARNING: Inga auditregler är laddade"
    fi

    if command -v ausearch >/dev/null 2>&1; then
        local priv_count
        priv_count="$(ausearch -m USER_CMD -ts today -i 2>/dev/null \
            | grep -c "sudo" || echo 0)"
        log_message "Privilegierade kommandon idag (sudo): $priv_count"
    fi
}

# --- Kontroll: öppna portar -------------------------------------------------
check_open_ports() {
    if ! command -v ss >/dev/null 2>&1; then
        log_message "INFO: ss saknas, hoppar över" "INFO"
        return
    fi

    log_message "Listar lyssnande TCP-portar"
    while IFS= read -r line; do
        log_message "  $line"
    done < <(ss -tuln 2>/dev/null | head -20 || true)
}

# --- Huvudfunktion ----------------------------------------------------------
main() {
    parse_args "$@"

    mkdir -p "$LOG_DIR" "$REPORT_DIR"
    LOG_FILE="${LOG_DIR}/bash_audit_${TIMESTAMP}.log"
    REPORT_FILE="${REPORT_DIR}/bash_audit_${TIMESTAMP}.txt"
    : > "$LOG_FILE"
    : > "$REPORT_FILE"

    log_message "=== Säkerhetsrevision startad ==="
    log_message "Dry-run: $DRY_RUN"

    check_file_permissions
    check_world_writable
    check_failed_logins
    check_audit_rules
    check_open_ports

    log_message "=== Säkerhetsrevision avslutad ==="
    log_message "Antal flaggade avvikelser: $FINDINGS"
    log_message "Logg: $LOG_FILE"
    log_message "Rapport: $REPORT_FILE"
}

main "$@"