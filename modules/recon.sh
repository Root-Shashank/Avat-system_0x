#!/usr/bin/env bash
# =============================================================================
# recon.sh — Phase 1: OSINT & Subdomain Reconnaissance (Amass)
# AVAT | Author: Shashank Parashar
# =============================================================================

set -euo pipefail

MODULE_NAME="recon"
MODULE_VERSION="1.0.0"

# ── Defaults ──────────────────────────────────────────────────────────────────
TARGET=""; TARGET_FILE=""; OUTPUT_DIR=""; AGGRESSIVE=false; VERBOSE=false

# ── Parse args (passed from avat.sh) ─────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)       TARGET="$2"; shift 2 ;;
        --target-file)  TARGET_FILE="$2"; shift 2 ;;
        --output)       OUTPUT_DIR="$2"; shift 2 ;;
        --aggressive)   AGGRESSIVE=true; shift ;;
        --verbose)      VERBOSE=true; shift ;;
        *)              shift ;;
    esac
done

OUTPUT_DIR="${OUTPUT_DIR:-/tmp/avat_recon}"
mkdir -p "$OUTPUT_DIR"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log() { echo -e "[$(date '+%H:%M:%S')] [$1] $2"; }

# ── Validate tool availability ────────────────────────────────────────────────
check_tools() {
    local missing=()
    for tool in amass whois dig nslookup; do
        command -v "$tool" &>/dev/null || missing+=("$tool")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log WARN "Missing tools: ${missing[*]}. Some recon modules will be skipped."
    fi
}

# ── DNS Enumeration ───────────────────────────────────────────────────────────
dns_enumeration() {
    local domain="$1"
    log INFO "Starting DNS enumeration for: $domain"
    local output_file="$OUTPUT_DIR/dns_enum.txt"

    {
        echo "=== DNS Records for $domain ==="
        echo ""
        echo "--- A Records ---"
        dig +short A "$domain" 2>/dev/null || echo "(none)"
        echo ""
        echo "--- MX Records ---"
        dig +short MX "$domain" 2>/dev/null || echo "(none)"
        echo ""
        echo "--- NS Records ---"
        dig +short NS "$domain" 2>/dev/null || echo "(none)"
        echo ""
        echo "--- TXT Records ---"
        dig +short TXT "$domain" 2>/dev/null || echo "(none)"
        echo ""
        echo "--- AAAA (IPv6) Records ---"
        dig +short AAAA "$domain" 2>/dev/null || echo "(none)"
        echo ""
        echo "--- Zone Transfer Attempt ---"
        # Attempt AXFR (usually denied but worth trying)
        for ns in $(dig +short NS "$domain" 2>/dev/null); do
            echo "  Trying zone transfer from NS: $ns"
            dig @"$ns" AXFR "$domain" 2>/dev/null | head -20 || echo "  (Transfer denied)"
        done
    } | tee "$output_file"

    log INFO "DNS enumeration saved: $output_file"
}

# ── WHOIS Lookup ──────────────────────────────────────────────────────────────
whois_lookup() {
    local target="$1"
    log INFO "Performing WHOIS lookup for: $target"
    local output_file="$OUTPUT_DIR/whois.txt"

    whois "$target" 2>/dev/null | grep -iE \
        "registrant|admin|tech|email|phone|created|updated|expires|nameserver|registrar|organization|address|country" \
        | head -50 | tee "$output_file" || echo "WHOIS lookup failed"

    log INFO "WHOIS data saved: $output_file"
}

# ── Subdomain Enumeration via Amass ──────────────────────────────────────────
subdomain_enum_amass() {
    local domain="$1"
    log INFO "Running Amass subdomain enumeration for: $domain"
    local output_file="$OUTPUT_DIR/subdomains.txt"
    local amass_output="$OUTPUT_DIR/amass_raw.txt"

    if ! command -v amass &>/dev/null; then
        log WARN "amass not found — skipping subdomain enumeration"
        return
    fi

    local amass_flags="-passive -d $domain -o $amass_output"
    ${AGGRESSIVE} && amass_flags="-active -brute -d $domain -o $amass_output -max-dns-queries 500"

    log INFO "Amass mode: $(${AGGRESSIVE} && echo 'ACTIVE + BRUTE' || echo 'PASSIVE')"

    # Run Amass with timeout
    timeout 300 amass enum $amass_flags 2>/dev/null || true

    if [[ -f "$amass_output" ]]; then
        # Extract and sort unique subdomains
        sort -u "$amass_output" > "$output_file"
        local count; count=$(wc -l < "$output_file")
        log INFO "Found $count unique subdomains → $output_file"

        # Resolve each subdomain to IPs
        log INFO "Resolving subdomain IPs..."
        local resolved_file="$OUTPUT_DIR/subdomains_resolved.txt"
        while IFS= read -r sub; do
            local ip; ip=$(dig +short A "$sub" 2>/dev/null | head -1)
            [[ -n "$ip" ]] && echo "$sub → $ip"
        done < "$output_file" | tee "$resolved_file"
    else
        log WARN "Amass did not produce output — check if domain is valid"
    fi
}

# ── Port discovery (quick pre-scan) ──────────────────────────────────────────
quick_ping_sweep() {
    local target="$1"
    log INFO "Quick host discovery (ping sweep) for: $target"
    local output_file="$OUTPUT_DIR/hosts_alive.txt"

    if command -v nmap &>/dev/null; then
        nmap -sn "$target" -oG - 2>/dev/null \
            | awk '/Up$/{print $2}' \
            | tee "$output_file"
        local count; count=$(wc -l < "$output_file" 2>/dev/null || echo 0)
        log INFO "Found $count live hosts → $output_file"
    else
        log WARN "nmap not found — skipping host discovery"
    fi
}

# ── ASN / IP range lookup ─────────────────────────────────────────────────────
asn_lookup() {
    local target="$1"
    log INFO "ASN lookup for: $target"
    local output_file="$OUTPUT_DIR/asn_info.txt"

    # Use whois to find ASN
    whois -h whois.radb.net "$target" 2>/dev/null \
        | grep -iE "route|origin|descr|mnt-by" \
        | head -20 \
        | tee "$output_file" || echo "(ASN lookup failed)"

    log INFO "ASN info saved: $output_file"
}

# ── Compile recon summary ─────────────────────────────────────────────────────
compile_summary() {
    local target="$1"
    local summary_file="$OUTPUT_DIR/recon_summary.json"

    local subdomain_count=0
    local live_hosts=0
    [[ -f "$OUTPUT_DIR/subdomains.txt" ]] && subdomain_count=$(wc -l < "$OUTPUT_DIR/subdomains.txt")
    [[ -f "$OUTPUT_DIR/hosts_alive.txt" ]] && live_hosts=$(wc -l < "$OUTPUT_DIR/hosts_alive.txt")

    jq -n \
        --arg target "$target" \
        --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --argjson subdomains "$subdomain_count" \
        --argjson live_hosts "$live_hosts" \
        '{
            module: "recon",
            target: $target,
            timestamp: $ts,
            findings: {
                subdomains_found: $subdomains,
                live_hosts: $live_hosts
            },
            output_files: ["dns_enum.txt","whois.txt","subdomains.txt","subdomains_resolved.txt","hosts_alive.txt","asn_info.txt"]
        }' > "$summary_file"

    log INFO "Recon summary: $summary_file"
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    echo -e "\n${CYAN}${BOLD}╔══════════════════════════════════════════════════════╗"
    echo -e "║  Phase 1: Reconnaissance & OSINT                    ║"
    echo -e "╚══════════════════════════════════════════════════════╝${NC}\n"

    check_tools

    # Determine targets
    local targets=()
    if [[ -n "$TARGET" ]]; then
        targets+=("$TARGET")
    elif [[ -n "$TARGET_FILE" ]]; then
        mapfile -t targets < "$TARGET_FILE"
    fi

    for target in "${targets[@]}"; do
        echo -e "\n${BOLD}Target: $target${NC}"
        echo "────────────────────────────────────────"

        # Determine if domain or IP
        if [[ "$target" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]] || [[ "$target" =~ "/" ]]; then
            # IP or CIDR — skip domain-specific recon
            quick_ping_sweep "$target"
            asn_lookup "$target"
        else
            # Domain name
            dns_enumeration "$target"
            whois_lookup "$target"
            subdomain_enum_amass "$target"
            asn_lookup "$target"
        fi

        compile_summary "$target"
    done

    echo -e "\n${GREEN}${BOLD}[✔] Recon phase complete.${NC} Results in: $OUTPUT_DIR"
}

main
