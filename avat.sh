#!/usr/bin/env bash
# =============================================================================
# avat.sh — Automated Vulnerability Assessment Toolkit
# Author: Shashank Parashar | CEH Certified
# Version: 1.0.0
# =============================================================================

set -euo pipefail

AVAT_VERSION="1.0.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Source utilities ──────────────────────────────────────────────────────────
source "$SCRIPT_DIR/utils/logger.sh"
source "$SCRIPT_DIR/utils/validator.sh"

# ── Defaults ──────────────────────────────────────────────────────────────────
TARGET=""
TARGET_FILE=""
RUN_PHASE=""
RUN_FULL=false
AGGRESSIVE=false
STEALTH=false
SKIP_RECON=false
SKIP_EXPLOIT=false
VERBOSE=false
REPORT_FORMAT="both"
NO_REPORT=false
DEFAULT_RATE=1000
TIMEOUT=300

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

# ── Banner ────────────────────────────────────────────────────────────────────
banner() {
    echo -e "${RED}"
    cat << 'EOF'
    ___  _   _____  ___________
   /   || | / /   |/_  __/ ___/
  / /| || |/ / /| | / /  \__ \
 / ___ ||   / ___ |/ /  ___/ /
/_/  |_||_/_/  |_/_/  /____/

  Automated Vulnerability Assessment Toolkit
EOF
    echo -e "${NC}"
    echo -e "  ${BOLD}Version:${NC} $AVAT_VERSION  |  ${BOLD}Author:${NC} Shashank Parashar (CEH)"
    echo -e "  ${YELLOW}⚠  For authorized security assessments only${NC}"
    echo ""
}

# ── Usage ─────────────────────────────────────────────────────────────────────
usage() {
    echo -e "${BOLD}Usage:${NC} $0 [OPTIONS]"
    echo ""
    echo -e "${BOLD}Target:${NC}"
    echo "  -t, --target <IP|CIDR|domain>     Target (required unless --target-file)"
    echo "  -f, --target-file <file>          File with targets (one per line)"
    echo ""
    echo -e "${BOLD}Phase:${NC}"
    echo "  --phase <recon|portscan|cve|exploit>"
    echo "  --full                            Run all phases"
    echo "  --skip-recon                      Skip recon phase"
    echo "  --skip-exploit                    Skip exploit phase"
    echo ""
    echo -e "${BOLD}Scan Options:${NC}"
    echo "  --aggressive                      Aggressive mode"
    echo "  --stealth                         Stealth/slow mode"
    echo "  --rate <pps>                      Packets/sec (default: 1000)"
    echo "  --timeout <sec>                   Timeout per host (default: 300)"
    echo ""
    echo -e "${BOLD}Output:${NC}"
    echo "  -o, --output <dir>                Output directory"
    echo "  --report-format <html|json|both>"
    echo "  --no-report                       Skip report generation"
    echo ""
    echo -e "${BOLD}Misc:${NC}"
    echo "  -v, --verbose"
    echo "  -h, --help"
    echo "  --version"
    echo ""
    echo -e "${BOLD}Examples:${NC}"
    echo "  sudo $0 --target 192.168.1.100 --full"
    echo "  sudo $0 --target 10.0.0.0/24 --phase portscan --aggressive"
    echo "  sudo $0 --target example.com --phase recon"
}

# ── Parse arguments ───────────────────────────────────────────────────────────
parse_args() {
    [[ $# -eq 0 ]] && { usage; exit 0; }

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -t|--target)        TARGET="$2"; shift 2 ;;
            -f|--target-file)   TARGET_FILE="$2"; shift 2 ;;
            --phase)            RUN_PHASE="$2"; shift 2 ;;
            --full)             RUN_FULL=true; shift ;;
            --skip-recon)       SKIP_RECON=true; shift ;;
            --skip-exploit)     SKIP_EXPLOIT=true; shift ;;
            --aggressive)       AGGRESSIVE=true; shift ;;
            --stealth)          STEALTH=true; shift ;;
            --rate)             DEFAULT_RATE="$2"; shift 2 ;;
            --timeout)          TIMEOUT="$2"; shift 2 ;;
            -o|--output)        OUTPUT_DIR="$2"; shift 2 ;;
            --report-format)    REPORT_FORMAT="$2"; shift 2 ;;
            --no-report)        NO_REPORT=true; shift ;;
            -v|--verbose)       VERBOSE=true; shift ;;
            --version)          echo "AVAT v$AVAT_VERSION"; exit 0 ;;
            -h|--help)          usage; exit 0 ;;
            *)                  log_error "Unknown option: $1"; usage; exit 1 ;;
        esac
    done
}

# ── Setup session ─────────────────────────────────────────────────────────────
setup_session() {
    SESSION_ID="avat_$(date '+%Y%m%d_%H%M%S')"
    OUTPUT_DIR="${OUTPUT_DIR:-$SCRIPT_DIR/reports/$SESSION_ID}"
    mkdir -p "$OUTPUT_DIR"/{recon,portscan,cve,exploit,logs}

    # Init session log
    SESSION_LOG="$OUTPUT_DIR/logs/session.log"
    touch "$SESSION_LOG"

    log_info "Session ID: $SESSION_ID"
    log_info "Output directory: $OUTPUT_DIR"
    log_info "Target: ${TARGET:-file:$TARGET_FILE}"

    # Load config
    [[ -f "$SCRIPT_DIR/configs/avat.conf" ]] && source "$SCRIPT_DIR/configs/avat.conf"

    # Validate target
    if [[ -n "$TARGET" ]]; then
        validate_target "$TARGET" || { log_error "Invalid target: $TARGET"; exit 1; }
    elif [[ -n "$TARGET_FILE" ]]; then
        [[ -f "$TARGET_FILE" ]] || { log_error "Target file not found: $TARGET_FILE"; exit 1; }
    else
        log_error "No target specified. Use --target or --target-file"
        exit 1
    fi
}

# ── Authorization confirmation ────────────────────────────────────────────────
confirm_authorization() {
    echo -e "\n${RED}${BOLD}╔══════════════════════════════════════════════════════╗"
    echo -e "║         ⚠  AUTHORIZATION REQUIRED                   ║"
    echo -e "╚══════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  Target: ${BOLD}${TARGET:-file:$TARGET_FILE}${NC}"
    echo ""
    echo -e "  By proceeding, you confirm that you have ${BOLD}explicit written"
    echo -e "  authorization${NC} to perform security testing on this target."
    echo ""
    read -rp "  Type 'YES I HAVE PERMISSION' to continue: " CONFIRM
    echo ""

    if [[ "$CONFIRM" != "YES I HAVE PERMISSION" ]]; then
        log_error "Authorization not confirmed. Exiting."
        exit 1
    fi
    log_info "Authorization confirmed by operator."
}

# ── Run phase ─────────────────────────────────────────────────────────────────
run_phase() {
    local phase="$1"
    local module="$SCRIPT_DIR/modules/${phase}.sh"

    if [[ ! -f "$module" ]]; then
        log_error "Module not found: $module"
        return 1
    fi

    log_phase "$phase"
    bash "$module" \
        --target "${TARGET:-}" \
        --target-file "${TARGET_FILE:-}" \
        --output "$OUTPUT_DIR/$phase" \
        --rate "$DEFAULT_RATE" \
        --timeout "$TIMEOUT" \
        $(${AGGRESSIVE} && echo "--aggressive" || true) \
        $(${STEALTH} && echo "--stealth" || true) \
        $(${VERBOSE} && echo "--verbose" || true) \
        2>&1 | tee -a "$SESSION_LOG"

    log_success "Phase [$phase] completed."
}

# ── Generate final report ─────────────────────────────────────────────────────
generate_report() {
    ${NO_REPORT} && return
    log_info "Generating assessment report..."
    source "$SCRIPT_DIR/utils/reporter.sh"
    generate_html_report "$OUTPUT_DIR" "$TARGET" "$SESSION_ID"
    generate_json_report "$OUTPUT_DIR" "$TARGET" "$SESSION_ID"
    log_success "Reports saved to: $OUTPUT_DIR/"
}

# ── Print final summary ───────────────────────────────────────────────────────
print_summary() {
    local end_time; end_time=$(date '+%Y-%m-%d %H:%M:%S')
    echo ""
    echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════════╗"
    echo -e "║         ✅  Assessment Complete                      ║"
    echo -e "╚══════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  Session:    ${BOLD}$SESSION_ID${NC}"
    echo -e "  Target:     ${BOLD}${TARGET:-file:$TARGET_FILE}${NC}"
    echo -e "  Completed:  $end_time"
    echo -e "  Results:    ${CYAN}$OUTPUT_DIR${NC}"
    echo ""
    if [[ -f "$OUTPUT_DIR/report.html" ]]; then
        echo -e "  📊 HTML Report: ${CYAN}$OUTPUT_DIR/report.html${NC}"
    fi
    if [[ -f "$OUTPUT_DIR/report.json" ]]; then
        echo -e "  📋 JSON Report: ${CYAN}$OUTPUT_DIR/report.json${NC}"
    fi
    echo ""
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    banner
    parse_args "$@"
    setup_session
    confirm_authorization

    if [[ -n "$RUN_PHASE" ]]; then
        # Single phase mode
        run_phase "$RUN_PHASE"
    elif ${RUN_FULL}; then
        # Full pipeline
        ${SKIP_RECON} || run_phase "recon"
        run_phase "portscan"
        run_phase "cve_scan"
        ${SKIP_EXPLOIT} || run_phase "exploit"
    else
        log_error "Specify --phase <name> or --full"
        usage
        exit 1
    fi

    generate_report
    print_summary
}

main "$@"
