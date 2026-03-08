#!/usr/bin/env bash
# =============================================================================
# portscan.sh — Phase 2: Port Scanning & Service Fingerprinting (Nmap)
# AVAT | Author: Shashank Parashar
# =============================================================================

set -euo pipefail

TARGET=""; TARGET_FILE=""; OUTPUT_DIR=""
AGGRESSIVE=false; STEALTH=false; VERBOSE=false
RATE=1000; TIMEOUT=300

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)       TARGET="$2"; shift 2 ;;
        --target-file)  TARGET_FILE="$2"; shift 2 ;;
        --output)       OUTPUT_DIR="$2"; shift 2 ;;
        --aggressive)   AGGRESSIVE=true; shift ;;
        --stealth)      STEALTH=true; shift ;;
        --verbose)      VERBOSE=true; shift ;;
        --rate)         RATE="$2"; shift 2 ;;
        --timeout)      TIMEOUT="$2"; shift 2 ;;
        *)              shift ;;
    esac
done

OUTPUT_DIR="${OUTPUT_DIR:-/tmp/avat_portscan}"
mkdir -p "$OUTPUT_DIR"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log() { echo -e "[$(date '+%H:%M:%S')] [$1] $2"; }

check_nmap() {
    if ! command -v nmap &>/dev/null; then
        log ERROR "nmap is not installed. Run: sudo apt install nmap"
        exit 1
    fi
    if [[ $EUID -ne 0 ]]; then
        log WARN "Running as non-root. Some scan types (SYN, OS detection) require root."
    fi
}

# ── Build Nmap flags based on mode ────────────────────────────────────────────
build_nmap_flags() {
    local flags=()

    if ${STEALTH}; then
        # Stealth mode — slow, evasive
        flags+=(-sS -T1 --max-retries 2 --host-timeout "${TIMEOUT}s")
        flags+=(--scan-delay 1s --max-rate 100)
        log INFO "Scan mode: STEALTH (T1, SYN scan)"
    elif ${AGGRESSIVE}; then
        # Aggressive — fast, thorough
        flags+=(-sS -sV -sC -O -A -T4)
        flags+=(--max-rate "$RATE" --host-timeout "${TIMEOUT}s")
        flags+=(--script "vuln,exploit,auth,default,discovery")
        log INFO "Scan mode: AGGRESSIVE (T4, SYN+Version+OS+Scripts)"
    else
        # Default — balanced
        flags+=(-sS -sV -sC -O -T3)
        flags+=(--max-rate "$RATE" --host-timeout "${TIMEOUT}s")
        flags+=(--script "default,safe")
        log INFO "Scan mode: DEFAULT (T3, SYN+Version+OS)"
    fi

    # Output formats
    flags+=(-oN "$OUTPUT_DIR/scan.txt" -oX "$OUTPUT_DIR/scan.xml" -oG "$OUTPUT_DIR/scan.gnmap")

    ${VERBOSE} && flags+=(-v)

    echo "${flags[@]}"
}

# ── Full port scan ────────────────────────────────────────────────────────────
run_full_scan() {
    local target="$1"
    log INFO "Starting full port scan: $target"

    local nmap_flags
    nmap_flags=$(build_nmap_flags)

    # Phase 2a: Quick top-1000 ports first
    log INFO "Step 1/3 — Quick scan (top 1000 ports)..."
    nmap -sS -T4 --top-ports 1000 \
        -oN "$OUTPUT_DIR/quick_scan.txt" \
        "$target" 2>&1 | tee -a "$OUTPUT_DIR/scan_log.txt"

    # Phase 2b: Full port scan (all 65535)
    log INFO "Step 2/3 — Full port scan (1-65535)..."
    nmap -sS -T3 -p- \
        --max-rate "$RATE" \
        --host-timeout "${TIMEOUT}s" \
        -oN "$OUTPUT_DIR/full_ports.txt" \
        -oG "$OUTPUT_DIR/open_ports.gnmap" \
        "$target" 2>&1 | tee -a "$OUTPUT_DIR/scan_log.txt"

    # Extract open ports for targeted service scan
    local open_ports
    open_ports=$(grep -oP '\d+/open' "$OUTPUT_DIR/open_ports.gnmap" 2>/dev/null \
        | cut -d/ -f1 | tr '\n' ',' | sed 's/,$//' || echo "")

    if [[ -z "$open_ports" ]]; then
        log WARN "No open ports found on $target"
        return
    fi

    log INFO "Open ports found: $open_ports"

    # Phase 2c: Targeted service + script scan on open ports
    log INFO "Step 3/3 — Service & script scan on open ports..."
    # shellcheck disable=SC2086
    nmap -sS -sV -sC -O $nmap_flags \
        -p "$open_ports" \
        "$target" 2>&1 | tee -a "$OUTPUT_DIR/scan_log.txt"
}

# ── UDP Scan (top ports) ──────────────────────────────────────────────────────
run_udp_scan() {
    local target="$1"
    log INFO "UDP scan (top 100 ports) for: $target"

    nmap -sU --top-ports 100 -T3 \
        --host-timeout "${TIMEOUT}s" \
        -oN "$OUTPUT_DIR/udp_scan.txt" \
        "$target" 2>/dev/null | tee -a "$OUTPUT_DIR/scan_log.txt" || \
        log WARN "UDP scan failed (requires root)"
}

# ── Parse results to JSON ─────────────────────────────────────────────────────
parse_xml_to_json() {
    local xml_file="$OUTPUT_DIR/scan.xml"
    local json_file="$OUTPUT_DIR/scan_results.json"

    [[ ! -f "$xml_file" ]] && return

    if command -v python3 &>/dev/null; then
        python3 << PYEOF
import xml.etree.ElementTree as ET, json, sys

try:
    tree = ET.parse("$xml_file")
    root = tree.getroot()
    results = {"hosts": []}

    for host in root.findall("host"):
        addr_elem = host.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            continue
        ip = addr_elem.get("addr", "unknown")

        hostname_elem = host.find(".//hostname")
        hostname = hostname_elem.get("name", "") if hostname_elem is not None else ""

        ports = []
        for port in host.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            service_name = svc.get("name", "") if svc is not None else ""
            service_version = (svc.get("product", "") + " " + svc.get("version", "")).strip() if svc is not None else ""

            scripts = {}
            for script in port.findall("script"):
                scripts[script.get("id", "")] = script.get("output", "")

            ports.append({
                "port": int(port.get("portid", 0)),
                "protocol": port.get("protocol", "tcp"),
                "state": "open",
                "service": service_name,
                "version": service_version,
                "scripts": scripts
            })

        os_matches = []
        for os_match in host.findall(".//osmatch"):
            os_matches.append({"name": os_match.get("name",""), "accuracy": os_match.get("accuracy","")})

        results["hosts"].append({
            "ip": ip,
            "hostname": hostname,
            "open_ports": len(ports),
            "ports": ports,
            "os_matches": os_matches[:3]
        })

    print(json.dumps(results, indent=2))
except Exception as e:
    print(json.dumps({"error": str(e)}), file=sys.stderr)
PYEOF
    fi > "$json_file"

    log INFO "Parsed results → $json_file"
}

# ── Print scan summary ─────────────────────────────────────────────────────────
print_summary() {
    echo -e "\n${CYAN}${BOLD}── Scan Summary ────────────────────────────────────────${NC}"

    if [[ -f "$OUTPUT_DIR/scan.txt" ]]; then
        # Extract open ports section
        grep -E "^[0-9]+/(tcp|udp)\s+open" "$OUTPUT_DIR/scan.txt" 2>/dev/null \
            | while IFS= read -r line; do
                echo -e "  ${GREEN}●${NC} $line"
            done
    fi

    if [[ -f "$OUTPUT_DIR/scan_results.json" ]]; then
        local host_count; host_count=$(jq '.hosts | length' "$OUTPUT_DIR/scan_results.json" 2>/dev/null || echo 0)
        local total_ports; total_ports=$(jq '[.hosts[].open_ports] | add // 0' "$OUTPUT_DIR/scan_results.json" 2>/dev/null || echo 0)
        echo -e "\n  Hosts scanned: ${BOLD}$host_count${NC}"
        echo -e "  Total open ports: ${BOLD}$total_ports${NC}"
    fi
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    echo -e "\n${CYAN}${BOLD}╔══════════════════════════════════════════════════════╗"
    echo -e "║  Phase 2: Port Scanning & Service Fingerprinting    ║"
    echo -e "╚══════════════════════════════════════════════════════╝${NC}\n"

    check_nmap

    local targets=()
    if [[ -n "$TARGET" ]]; then
        targets+=("$TARGET")
    elif [[ -n "$TARGET_FILE" ]]; then
        mapfile -t targets < "$TARGET_FILE"
    fi

    for target in "${targets[@]}"; do
        echo -e "\n${BOLD}Target: $target${NC}"
        echo "────────────────────────────────────────"
        run_full_scan "$target"
        ${AGGRESSIVE} && run_udp_scan "$target" || true
        parse_xml_to_json
    done

    print_summary
    echo -e "\n${GREEN}${BOLD}[✔] Port scan complete.${NC} Results in: $OUTPUT_DIR"
}

main
