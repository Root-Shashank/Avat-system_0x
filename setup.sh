#!/usr/bin/env bash
# =============================================================================
# setup.sh — AVAT Dependency Setup & Verification
# Author: Shashank Parashar
# =============================================================================

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log_info()    { echo -e "${GREEN}[INFO]${NC}  $1"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_error()   { echo -e "${RED}[ERROR]${NC} $1"; }
log_success() { echo -e "${GREEN}${BOLD}[✔] $1${NC}"; }

banner() {
    echo -e "${RED}"
    echo "    ___  _   _____  ___________"
    echo "   /   || | / /   |/_  __/ ___/"
    echo "  / /| || |/ / /| | / /  \__ \ "
    echo " / ___ ||   / ___ |/ /  ___/ / "
    echo "/_/  |_||_/_/  |_/_/  /____/   "
    echo -e "${NC}"
    echo -e "  ${BOLD}AVAT — Automated Vulnerability Assessment Toolkit${NC}"
    echo -e "  ${YELLOW}Setup Script v1.0.0 | Shashank Parashar${NC}"
    echo ""
}

check_root() {
    [[ $EUID -ne 0 ]] && { log_error "Run as root: sudo ./setup.sh"; exit 1; }
}

install_core_deps() {
    log_info "Installing core dependencies..."
    apt-get update -qq
    apt-get install -y --no-install-recommends \
        nmap \
        jq \
        python3 python3-pip \
        curl wget git \
        libxml2-utils \
        net-tools \
        dnsutils \
        whois
    log_success "Core dependencies installed."
}

install_amass() {
    log_info "Installing Amass..."
    if command -v amass &>/dev/null; then
        log_info "Amass already installed: $(amass -version 2>&1 | head -1)"
        return
    fi

    # Try snap first
    if command -v snap &>/dev/null; then
        snap install amass 2>/dev/null && { log_success "Amass installed via snap."; return; }
    fi

    # Try apt
    apt-get install -y amass 2>/dev/null && { log_success "Amass installed via apt."; return; }

    # Binary download
    local latest_url="https://github.com/owasp-amass/amass/releases/latest/download/amass_linux_amd64.zip"
    wget -q "$latest_url" -O /tmp/amass.zip
    unzip -q /tmp/amass.zip -d /tmp/amass_bin
    mv /tmp/amass_bin/*/amass /usr/local/bin/amass
    chmod +x /usr/local/bin/amass
    rm -rf /tmp/amass.zip /tmp/amass_bin
    log_success "Amass installed from GitHub releases."
}

install_openvas() {
    log_info "Setting up OpenVAS (GVM)..."
    if command -v gvm-cli &>/dev/null; then
        log_info "GVM already installed."
        return
    fi

    # Add Greenbone community repo
    curl -sS https://dl.greenbone.net/download/GB-CERT/gb-cert.gpg | \
        gpg --dearmor -o /usr/share/keyrings/greenbone.gpg 2>/dev/null || true

    apt-get install -y gvm gvm-cli 2>/dev/null || {
        log_warn "OpenVAS not available via apt. Attempting manual setup..."
        pip3 install --quiet gvm-tools 2>/dev/null || true
    }

    log_warn "Run 'gvm-setup && gvm-check-setup' to complete GVM configuration."
    log_success "OpenVAS/GVM installation attempted."
}

install_metasploit() {
    log_info "Installing Metasploit Framework..."
    if command -v msfconsole &>/dev/null; then
        log_info "Metasploit already installed."
        return
    fi

    # Official installer
    curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb \
        -o /tmp/msfinstall 2>/dev/null

    if [[ -f /tmp/msfinstall ]]; then
        chmod 755 /tmp/msfinstall
        /tmp/msfinstall 2>&1 | tail -5
        log_success "Metasploit installed."
    else
        # Fallback: apt (Kali/Parrot)
        apt-get install -y metasploit-framework 2>/dev/null || \
            log_warn "Metasploit installation failed. Install manually from https://metasploit.com"
    fi
}

setup_permissions() {
    log_info "Setting up file permissions..."
    local script_dir; script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    find "$script_dir" -name "*.sh" -exec chmod +x {} \;
    chmod +x "$script_dir/avat.sh"

    mkdir -p /var/log/avat /opt/avat/reports
    chmod 750 /var/log/avat /opt/avat/reports

    log_success "Permissions configured."
}

verify_installation() {
    echo ""
    echo -e "${CYAN}${BOLD}── Dependency Verification ─────────────────────────────${NC}"

    local tools=("nmap" "amass" "python3" "jq" "dig" "whois")
    local optional=("msfconsole" "gvm-cli" "openvas")

    for tool in "${tools[@]}"; do
        if command -v "$tool" &>/dev/null; then
            printf "  ${GREEN}✔${NC}  %-20s %s\n" "$tool" "$(command -v "$tool")"
        else
            printf "  ${RED}✗${NC}  %-20s ${RED}NOT FOUND${NC}\n" "$tool"
        fi
    done

    echo ""
    echo -e "  ${YELLOW}Optional tools:${NC}"
    for tool in "${optional[@]}"; do
        if command -v "$tool" &>/dev/null; then
            printf "  ${GREEN}✔${NC}  %-20s %s\n" "$tool" "$(command -v "$tool")"
        else
            printf "  ${YELLOW}○${NC}  %-20s ${YELLOW}not installed (some features disabled)${NC}\n" "$tool"
        fi
    done
}

print_completion() {
    echo ""
    echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════════╗"
    echo -e "║         ✅  AVAT Setup Complete!                    ║"
    echo -e "╚══════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  ${BOLD}Quick Start:${NC}"
    echo -e "  ${YELLOW}sudo ./avat.sh --target 192.168.1.100 --full${NC}"
    echo ""
    echo -e "  ${BOLD}Individual phases:${NC}"
    echo -e "  ${YELLOW}sudo ./avat.sh --target example.com --phase recon${NC}"
    echo -e "  ${YELLOW}sudo ./avat.sh --target 10.0.0.1 --phase portscan --aggressive${NC}"
    echo ""
    echo -e "  See ${CYAN}./avat.sh --help${NC} for all options."
    echo ""
}

main() {
    banner
    check_root
    install_core_deps
    install_amass
    install_openvas
    install_metasploit
    setup_permissions
    verify_installation
    print_completion
}

main "$@"
