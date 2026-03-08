#!/usr/bin/env bash
# =============================================================================
# validator.sh — Target & Dependency Validation
# AVAT | Author: Shashank Parashar
# =============================================================================

# ── Validate target format ────────────────────────────────────────────────────
validate_target() {
    local target="$1"

    # IPv4 address
    if [[ "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        # Validate each octet
        IFS='.' read -ra octets <<< "$target"
        for octet in "${octets[@]}"; do
            (( octet < 0 || octet > 255 )) && return 1
        done
        return 0
    fi

    # CIDR notation
    if [[ "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; then
        local prefix; prefix="${target##*/}"
        (( prefix < 0 || prefix > 32 )) && return 1
        return 0
    fi

    # Domain name (basic validation)
    if [[ "$target" =~ ^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$ ]]; then
        return 0
    fi

    # IPv6
    if [[ "$target" =~ ^[0-9a-fA-F:]+$ ]]; then
        return 0
    fi

    return 1
}

# ── Check if target is reachable ──────────────────────────────────────────────
check_target_reachable() {
    local target="$1"
    # Remove CIDR if present
    local host="${target%%/*}"
    ping -c 1 -W 2 "$host" &>/dev/null && return 0 || return 1
}

# ── Check all required tools ──────────────────────────────────────────────────
validate_dependencies() {
    local required=("nmap" "jq" "python3")
    local optional=("amass" "openvas" "msfconsole" "gvm-cli" "dig" "whois")
    local missing_required=()
    local missing_optional=()

    for tool in "${required[@]}"; do
        command -v "$tool" &>/dev/null || missing_required+=("$tool")
    done

    for tool in "${optional[@]}"; do
        command -v "$tool" &>/dev/null || missing_optional+=("$tool")
    done

    if [[ ${#missing_required[@]} -gt 0 ]]; then
        log_error "Missing required tools: ${missing_required[*]}"
        log_error "Install with: sudo apt install ${missing_required[*]}"
        return 1
    fi

    if [[ ${#missing_optional[@]} -gt 0 ]]; then
        log_warn "Optional tools not found (some features disabled): ${missing_optional[*]}"
    fi

    return 0
}
