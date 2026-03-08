#!/usr/bin/env bash
# =============================================================================
# logger.sh — Centralized Logging Utilities
# AVAT | Author: Shashank Parashar
# =============================================================================

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
BLUE='\033[0;34m'; MAGENTA='\033[0;35m'

# ── Log level constants ───────────────────────────────────────────────────────
LOG_LEVEL_DEBUG=0
LOG_LEVEL_INFO=1
LOG_LEVEL_WARN=2
LOG_LEVEL_ERROR=3
CURRENT_LOG_LEVEL=${CURRENT_LOG_LEVEL:-$LOG_LEVEL_INFO}

# ── Session log file (set by avat.sh) ─────────────────────────────────────────
SESSION_LOG="${SESSION_LOG:-/tmp/avat_session.log}"

# ── Logging functions ─────────────────────────────────────────────────────────
_log_write() {
    local level="$1"
    local color="$2"
    shift 2
    local message="$*"
    local timestamp; timestamp=$(date '+%Y-%m-%d %H:%M:%S')

    # Console output
    echo -e "${color}[${level}]${NC} ${message}"

    # File output (no color codes)
    echo "[$timestamp] [$level] $message" >> "$SESSION_LOG" 2>/dev/null || true
}

log_debug() {
    [[ $CURRENT_LOG_LEVEL -le $LOG_LEVEL_DEBUG ]] && \
        _log_write "DEBUG" "$BLUE" "$*"
}

log_info() {
    [[ $CURRENT_LOG_LEVEL -le $LOG_LEVEL_INFO ]] && \
        _log_write "INFO " "$GREEN" "$*"
}

log_warn() {
    [[ $CURRENT_LOG_LEVEL -le $LOG_LEVEL_WARN ]] && \
        _log_write "WARN " "$YELLOW" "$*"
}

log_error() {
    _log_write "ERROR" "$RED" "$*" >&2
}

log_success() {
    _log_write " ✔  " "${GREEN}${BOLD}" "$*"
}

log_phase() {
    local phase="$1"
    echo ""
    echo -e "${CYAN}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}${BOLD}  🔍 Starting Phase: $(echo "$phase" | tr '[:lower:]' '[:upper:]')${NC}"
    echo -e "${CYAN}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
    _log_write "PHASE" "$MAGENTA" "Starting: $phase"
}

log_section() {
    echo ""
    echo -e "${CYAN}${BOLD}── $* ──${NC}"
}
