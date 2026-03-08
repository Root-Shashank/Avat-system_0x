#!/usr/bin/env bash
# =============================================================================
# cve_scan.sh — Phase 3: Vulnerability Scanning (OpenVAS / GVM)
# AVAT | Author: Shashank Parashar
# =============================================================================

set -euo pipefail

TARGET=""; TARGET_FILE=""; OUTPUT_DIR=""
AGGRESSIVE=false; VERBOSE=false; TIMEOUT=300

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)       TARGET="$2"; shift 2 ;;
        --target-file)  TARGET_FILE="$2"; shift 2 ;;
        --output)       OUTPUT_DIR="$2"; shift 2 ;;
        --aggressive)   AGGRESSIVE=true; shift ;;
        --verbose)      VERBOSE=true; shift ;;
        --timeout)      TIMEOUT="$2"; shift 2 ;;
        *)              shift ;;
    esac
done

OUTPUT_DIR="${OUTPUT_DIR:-/tmp/avat_cve}"
mkdir -p "$OUTPUT_DIR"

# Load config
[[ -f "$(dirname "$0")/../configs/avat.conf" ]] && source "$(dirname "$0")/../configs/avat.conf"

OPENVAS_HOST="${OPENVAS_HOST:-localhost}"
OPENVAS_PORT="${OPENVAS_PORT:-9390}"
OPENVAS_USER="${OPENVAS_USER:-admin}"
OPENVAS_PASS="${OPENVAS_PASS:-admin}"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
log() { echo -e "[$(date '+%H:%M:%S')] [$1] $2"; }

# ── Check OpenVAS availability ─────────────────────────────────────────────────
check_openvas() {
    if ! command -v gvm-cli &>/dev/null && ! command -v openvas &>/dev/null; then
        log WARN "OpenVAS/GVM CLI not found. Falling back to Nmap NSE vulnerability scripts."
        return 1
    fi
    return 0
}

# ── Run OpenVAS scan via gvm-cli ──────────────────────────────────────────────
run_openvas_scan() {
    local target="$1"
    log INFO "Starting OpenVAS vulnerability scan for: $target"

    local scan_config
    ${AGGRESSIVE} && scan_config="Full and fast" || scan_config="Full and fast"

    # Create target in OpenVAS
    log INFO "Creating OpenVAS target..."
    local target_id
    target_id=$(gvm-cli --protocol GMP --hostname "$OPENVAS_HOST" --port "$OPENVAS_PORT" \
        --gmp-username "$OPENVAS_USER" --gmp-password "$OPENVAS_PASS" \
        socket --xml \
        "<create_target><name>AVAT_${target}_$(date +%s)</name><hosts>${target}</hosts></create_target>" \
        2>/dev/null | xmllint --xpath 'string(//create_target_response/@id)' - 2>/dev/null)

    if [[ -z "$target_id" ]]; then
        log WARN "Failed to create OpenVAS target. Is GVM running?"
        return 1
    fi
    log INFO "OpenVAS target created: $target_id"

    # Get scan config ID
    local config_id
    config_id=$(gvm-cli --protocol GMP --hostname "$OPENVAS_HOST" --port "$OPENVAS_PORT" \
        --gmp-username "$OPENVAS_USER" --gmp-password "$OPENVAS_PASS" \
        socket --xml "<get_configs/>" 2>/dev/null \
        | xmllint --xpath "string(//config[name='$scan_config']/@id)" - 2>/dev/null)

    # Create and start task
    local task_id
    task_id=$(gvm-cli --protocol GMP --hostname "$OPENVAS_HOST" --port "$OPENVAS_PORT" \
        --gmp-username "$OPENVAS_USER" --gmp-password "$OPENVAS_PASS" \
        socket --xml \
        "<create_task><name>AVAT_scan_$(date +%s)</name><config id='$config_id'/><target id='$target_id'/></create_task>" \
        2>/dev/null | xmllint --xpath 'string(//create_task_response/@id)' - 2>/dev/null)

    gvm-cli --protocol GMP --hostname "$OPENVAS_HOST" --port "$OPENVAS_PORT" \
        --gmp-username "$OPENVAS_USER" --gmp-password "$OPENVAS_PASS" \
        socket --xml "<start_task task_id='$task_id'/>" 2>/dev/null

    log INFO "OpenVAS scan started (task: $task_id). Waiting for completion..."

    # Poll for completion
    local status=""
    local wait_count=0
    while [[ "$status" != "Done" && $wait_count -lt 120 ]]; do
        sleep 30
        ((wait_count++))
        status=$(gvm-cli --protocol GMP --hostname "$OPENVAS_HOST" --port "$OPENVAS_PORT" \
            --gmp-username "$OPENVAS_USER" --gmp-password "$OPENVAS_PASS" \
            socket --xml "<get_tasks task_id='$task_id'/>" 2>/dev/null \
            | xmllint --xpath 'string(//status)' - 2>/dev/null)
        local progress
        progress=$(gvm-cli --protocol GMP --hostname "$OPENVAS_HOST" --port "$OPENVAS_PORT" \
            --gmp-username "$OPENVAS_USER" --gmp-password "$OPENVAS_PASS" \
            socket --xml "<get_tasks task_id='$task_id'/>" 2>/dev/null \
            | xmllint --xpath 'string(//progress)' - 2>/dev/null)
        log INFO "Scan status: $status ($progress%)"
    done

    if [[ "$status" != "Done" ]]; then
        log WARN "Scan did not complete within timeout. Fetching partial results."
    fi

    # Get report
    local report_id
    report_id=$(gvm-cli --protocol GMP --hostname "$OPENVAS_HOST" --port "$OPENVAS_PORT" \
        --gmp-username "$OPENVAS_USER" --gmp-password "$OPENVAS_PASS" \
        socket --xml "<get_tasks task_id='$task_id'/>" 2>/dev/null \
        | xmllint --xpath 'string(//report/@id)' - 2>/dev/null)

    # Download XML report
    gvm-cli --protocol GMP --hostname "$OPENVAS_HOST" --port "$OPENVAS_PORT" \
        --gmp-username "$OPENVAS_USER" --gmp-password "$OPENVAS_PASS" \
        socket --xml "<get_reports report_id='$report_id' format_id='a994b278-1f62-11e1-96ac-406186ea4fc5'/>" \
        2>/dev/null > "$OUTPUT_DIR/openvas_report.xml"

    parse_openvas_report "$OUTPUT_DIR/openvas_report.xml"
}

# ── Fallback: Nmap vuln scripts ───────────────────────────────────────────────
run_nmap_vuln_scan() {
    local target="$1"
    log INFO "Running Nmap vulnerability scripts for: $target"

    local vuln_output="$OUTPUT_DIR/nmap_vuln_scan.txt"
    local vuln_xml="$OUTPUT_DIR/nmap_vuln_scan.xml"

    local scan_scripts="vuln,exploit,auth"
    ${AGGRESSIVE} && scan_scripts="vuln,exploit,auth,malware,intrusive"

    nmap -sV --script "$scan_scripts" \
        -T3 --max-retries 2 \
        --host-timeout "${TIMEOUT}s" \
        -oN "$vuln_output" \
        -oX "$vuln_xml" \
        "$target" 2>&1 | tee "$OUTPUT_DIR/cve_log.txt"

    log INFO "Nmap vuln scan saved: $vuln_output"
    parse_nmap_vulns "$vuln_xml"
}

# ── Parse Nmap vuln script output ─────────────────────────────────────────────
parse_nmap_vulns() {
    local xml_file="$1"
    local json_file="$OUTPUT_DIR/vulnerabilities.json"

    [[ ! -f "$xml_file" ]] && return

    python3 << PYEOF 2>/dev/null > "$json_file"
import xml.etree.ElementTree as ET, json, re, sys

try:
    tree = ET.parse("$xml_file")
    root = tree.getroot()
    findings = {"vulnerabilities": [], "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}

    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        ip = addr.get("addr", "unknown") if addr is not None else "unknown"

        for port in host.findall(".//port"):
            portid = port.get("portid", "")
            proto = port.get("protocol", "tcp")

            for script in port.findall("script"):
                sid = script.get("id", "")
                output = script.get("output", "")

                if not output or "ERROR" in output.upper():
                    continue

                # Try to classify severity from output
                severity = "info"
                if any(w in output.upper() for w in ["CRITICAL", "CVSS: 9", "CVSS: 10"]):
                    severity = "critical"
                    findings["summary"]["critical"] += 1
                elif any(w in output.upper() for w in ["HIGH", "CVSS: 7", "CVSS: 8"]):
                    severity = "high"
                    findings["summary"]["high"] += 1
                elif any(w in output.upper() for w in ["MEDIUM", "CVSS: 4", "CVSS: 5", "CVSS: 6"]):
                    severity = "medium"
                    findings["summary"]["medium"] += 1
                elif "LOW" in output.upper():
                    severity = "low"
                    findings["summary"]["low"] += 1
                else:
                    findings["summary"]["info"] += 1

                # Extract CVE references
                cves = re.findall(r'CVE-\d{4}-\d+', output)

                findings["vulnerabilities"].append({
                    "host": ip,
                    "port": f"{portid}/{proto}",
                    "script": sid,
                    "severity": severity,
                    "cves": cves,
                    "description": output[:500].strip()
                })

    print(json.dumps(findings, indent=2))
except Exception as e:
    print(json.dumps({"error": str(e), "vulnerabilities": [], "summary": {}}))
PYEOF

    log INFO "Vulnerability data parsed → $json_file"
    print_vuln_summary "$json_file"
}

# ── Parse OpenVAS XML report ──────────────────────────────────────────────────
parse_openvas_report() {
    local xml_file="$1"
    [[ ! -f "$xml_file" ]] && return

    local json_file="$OUTPUT_DIR/vulnerabilities.json"

    python3 << PYEOF > "$json_file" 2>/dev/null
import xml.etree.ElementTree as ET, json

try:
    tree = ET.parse("$xml_file")
    root = tree.getroot()
    findings = {"source": "openvas", "vulnerabilities": [], "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}

    for result in root.findall(".//result"):
        name = result.findtext("name", "")
        host = result.findtext("host", "")
        port = result.findtext("port", "")
        desc = result.findtext("description", "")
        threat = result.findtext("threat", "").lower()
        cvss = result.findtext(".//cvss_base", "0")
        cve_refs = [ref.get("id","") for ref in result.findall(".//ref[@type='cve']")]

        if threat in findings["summary"]:
            findings["summary"][threat] += 1
        else:
            findings["summary"]["info"] += 1

        findings["vulnerabilities"].append({
            "host": host, "port": port, "name": name,
            "severity": threat, "cvss_base": cvss,
            "cves": cve_refs, "description": desc[:500]
        })

    print(json.dumps(findings, indent=2))
except Exception as e:
    print(json.dumps({"error": str(e), "vulnerabilities": [], "summary": {}}))
PYEOF

    log INFO "OpenVAS report parsed → $json_file"
    print_vuln_summary "$json_file"
}

# ── Print vulnerability summary ────────────────────────────────────────────────
print_vuln_summary() {
    local json_file="$1"
    [[ ! -f "$json_file" ]] && return

    echo -e "\n${CYAN}${BOLD}── Vulnerability Summary ───────────────────────────────${NC}"

    local critical high medium low info
    critical=$(jq '.summary.critical // 0' "$json_file" 2>/dev/null)
    high=$(jq '.summary.high // 0' "$json_file" 2>/dev/null)
    medium=$(jq '.summary.medium // 0' "$json_file" 2>/dev/null)
    low=$(jq '.summary.low // 0' "$json_file" 2>/dev/null)
    info=$(jq '.summary.info // 0' "$json_file" 2>/dev/null)

    echo -e "  ${RED}${BOLD}CRITICAL:${NC} $critical"
    echo -e "  ${RED}HIGH:${NC}     $high"
    echo -e "  ${YELLOW}MEDIUM:${NC}   $medium"
    echo -e "  ${GREEN}LOW:${NC}      $low"
    echo -e "  INFO:     $info"
    echo ""

    # Show critical/high findings
    if (( critical + high > 0 )); then
        echo -e "  ${RED}${BOLD}High-Priority Findings:${NC}"
        jq -r '.vulnerabilities[] | select(.severity=="critical" or .severity=="high") |
            "  [\(.severity | ascii_upcase)] \(.host):\(.port) — \(.name // .script)"' \
            "$json_file" 2>/dev/null | head -10
    fi
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    echo -e "\n${CYAN}${BOLD}╔══════════════════════════════════════════════════════╗"
    echo -e "║  Phase 3: CVE & Vulnerability Scanning              ║"
    echo -e "╚══════════════════════════════════════════════════════╝${NC}\n"

    local targets=()
    if [[ -n "$TARGET" ]]; then
        targets+=("$TARGET")
    elif [[ -n "$TARGET_FILE" ]]; then
        mapfile -t targets < "$TARGET_FILE"
    fi

    for target in "${targets[@]}"; do
        echo -e "\n${BOLD}Target: $target${NC}"
        echo "────────────────────────────────────────"

        if check_openvas; then
            run_openvas_scan "$target" || run_nmap_vuln_scan "$target"
        else
            run_nmap_vuln_scan "$target"
        fi
    done

    echo -e "\n${GREEN}${BOLD}[✔] CVE scan complete.${NC} Results in: $OUTPUT_DIR"
}

main
