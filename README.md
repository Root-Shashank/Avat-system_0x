<p align="center">
  <img src="assets/images/banner.png" width="100%" alt="AVAT Banner"/>
</p>

<h1 align="center">AVAT — Automated Vulnerability Assessment Toolkit</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-blue?logo=linux&logoColor=white" />
  <img src="https://img.shields.io/badge/Recon-Amass-purple" />
  <img src="https://img.shields.io/badge/Scanner-Nmap-green" />
  <img src="https://img.shields.io/badge/CVE-OpenVAS-red" />
  <img src="https://img.shields.io/badge/Exploit-Metasploit-darkred" />
  <img src="https://img.shields.io/badge/Shell-Bash-brightgreen?logo=gnu-bash&logoColor=white" />
  <img src="https://img.shields.io/badge/Domain-Penetration%20Testing-critical" />
  <img src="https://img.shields.io/badge/Status-Research--Prototype-orange" />
  <img src="https://img.shields.io/badge/License-MIT-lightgrey" />
</p>

<p align="center">
  <b>Full-lifecycle penetration testing toolkit orchestrating Nmap, Amass, OpenVAS, and Metasploit into a unified, reproducible assessment pipeline with professional HTML/JSON reporting.</b>
</p>

> ⚠️ **For authorized security assessments only.** See [LEGAL.md](docs/LEGAL.md) before use.

---

## 📑 Table of Contents

- [Project Objective](#-project-objective)
- [Threat Coverage](#-threat-coverage)
- [Assessment Pipeline](#-assessment-pipeline)
- [Risk Scoring Model](#-risk-scoring-model)
- [Core Components](#-core-components)
- [How It Works](#-how-it-works)
- [Enterprise Relevance](#-enterprise-relevance)
- [Quick Start](#-quick-start)
- [Usage Reference](#-usage-reference)
- [Sample Output](#-sample-output)
- [Security Considerations](#-security-considerations)
- [Performance Design](#-performance-design)
- [Future Enhancements](#-future-enhancements)
- [Research Alignment](#-research-alignment)
- [Project Structure](#-project-structure)
- [Author](#-author)

---

## 🎯 Project Objective

Manual vulnerability assessments are time-consuming and inconsistent. **AVAT** solves this by:

- **Automating the full pentest lifecycle** — recon → scan → CVE identification → exploitation validation
- **Orchestrating industry-standard tools** into a single, reproducible CLI workflow
- **Eliminating tool-switching overhead** — one command chains Amass, Nmap, OpenVAS, and Metasploit
- **Producing professional deliverables** — HTML risk reports and JSON data for further analysis
- **Enforcing authorization gates** — built-in confirmation prompt prevents accidental unauthorized scans

---

## 🧠 Threat Coverage

AVAT is designed to identify vulnerabilities across the following categories:

| Category | Tools Used | Phase |
|---|---|---|
| Subdomain / DNS Exposure | Amass, dig | Phase 1 — Recon |
| Open Port Exposure | Nmap | Phase 2 — Port Scan |
| Outdated Services | Nmap `-sV` fingerprinting | Phase 2 — Port Scan |
| OS Vulnerability Surface | Nmap OS detection | Phase 2 — Port Scan |
| Known CVEs (CVSS scored) | OpenVAS / Nmap NSE | Phase 3 — CVE Scan |
| Exploitable Vulnerabilities | Metasploit `check` | Phase 4 — Exploit |
| Misconfigured Authentication | MSF auxiliary modules | Phase 4 — Exploit |
| Exposed Admin Interfaces | HTTP service enumeration | Phase 2–3 |

---

## 🏗️ Assessment Pipeline

<p align="center">
  <img src="assets/images/architecture.png" width="100%" alt="AVAT Pipeline Architecture"/>
</p>

```
┌──────────────────────────────────────────────────────────────────┐
│                     AVAT Assessment Pipeline                      │
│                                                                   │
│  Phase 1 — Reconnaissance                                         │
│  ┌──────────────────────────┐                                     │
│  │  Amass (OSINT / passive) │                                     │
│  │  DNS enum, WHOIS, ASN    │──▶ subdomains.txt, dns_enum.txt     │
│  └──────────────┬───────────┘                                     │
│                 ▼                                                  │
│  Phase 2 — Port & Service Scanning                                 │
│  ┌──────────────────────────┐                                     │
│  │  Nmap (3-stage)          │                                     │
│  │  Top-1000 → All-65535    │──▶ scan.xml, scan_results.json      │
│  │  → Targeted service scan │                                     │
│  └──────────────┬───────────┘                                     │
│                 ▼                                                  │
│  Phase 3 — CVE Vulnerability Scanning                              │
│  ┌──────────────────────────┐                                     │
│  │  OpenVAS (GVM API)       │                                     │
│  │  or Nmap NSE vuln scripts│──▶ vulnerabilities.json             │
│  │  CVE matching + CVSS     │                                     │
│  └──────────────┬───────────┘                                     │
│                 ▼                                                  │
│  Phase 4 — Exploitation Validation                                 │
│  ┌──────────────────────────┐                                     │
│  │  Metasploit Framework    │                                     │
│  │  CVE → module mapping    │──▶ exploit_validation.json          │
│  │  check (not full exploit)│                                     │
│  └──────────────┬───────────┘                                     │
│                 ▼                                                  │
│  Report Generation                                                 │
│  ┌──────────────────────────┐                                     │
│  │  HTML Report (dark theme)│                                     │
│  │  JSON Report             │──▶ report.html, report.json         │
│  │  Risk score + remediation│                                     │
│  └──────────────────────────┘                                     │
└──────────────────────────────────────────────────────────────────┘
```

---

## 🧮 Risk Scoring Model

AVAT computes an **overall risk score** for each assessment session based on CVSS-weighted findings:

```
Risk Score = (Critical Findings × 40)
           + (High Findings     × 15)
           + (Medium Findings   × 5)
           + (Low Findings      × 1)
           (capped at 100)
```

<p align="center">
  <img src="assets/images/risk_scoring.png" width="100%" alt="Risk Scoring Model"/>
</p>

| Score Range | Risk Rating | Recommended Response |
|---|---|---|
| 0 – 20 | 🟢 Low | Routine patching cycle |
| 21 – 50 | 🟡 Medium | Planned remediation within 30 days |
| 51 – 75 | 🔴 High | Urgent remediation within 7 days |
| 76 – 100 | 🚨 Critical | Immediate incident response |

**Example:** A target with 1 Critical, 2 High, and 3 Medium vulnerabilities:

```
Score = (1×40) + (2×15) + (3×5) = 40 + 30 + 15 = 85  →  CRITICAL
```

---

## ⚙️ Core Components

| Component | Role | Phase |
|---|---|---|
| **Amass** | OSINT, subdomain enumeration, ASN mapping | Recon |
| **Nmap** | Port scanning, service fingerprinting, OS detection | Port Scan |
| **OpenVAS / GVM** | CVE scanning with CVSS scoring | CVE Scan |
| **Nmap NSE** | Fallback vuln scanning when OpenVAS unavailable | CVE Scan |
| **Metasploit** | Exploitation validation via `check` command | Exploit |
| **Python 3** | XML parsing, JSON processing, feature extraction | Reporting |
| **Bash Orchestrator** | Pipeline control, argument parsing, session management | All |

---

## 🔄 How It Works

**Phase 1 — Reconnaissance:** Amass performs passive OSINT enumeration — discovering subdomains, DNS records (A, MX, NS, TXT), WHOIS data, and ASN information. In aggressive mode, it adds active brute-force subdomain discovery.

**Phase 2 — Port Scanning:** Nmap runs a 3-stage scan: quick top-1000 ports, full 65535-port sweep, then a targeted service + NSE script scan on discovered open ports. Produces XML and JSON output.

**Phase 3 — CVE Scanning:** If OpenVAS/GVM is available, AVAT creates a target, starts a scan task, polls for completion, and downloads the structured XML report. If GVM is unavailable, it falls back to Nmap NSE `vuln` scripts.

**Phase 4 — Exploitation Validation:** Metasploit maps discovered CVEs to exploit modules and runs the `check` command (vulnerability verification only — not full exploitation). Results confirm whether vulnerabilities are actually exploitable.

**Reporting:** A dark-themed HTML report is auto-generated combining all phase data — including risk score, open ports table, vulnerability findings, and prioritised remediation recommendations.

---

## 🏢 Enterprise Relevance

AVAT models a professional penetration testing engagement workflow:

| Real-World Pentest Phase | AVAT Implementation |
|---|---|
| Scope definition | `--target` / `--target-file` + authorization gate |
| OSINT & reconnaissance | Amass passive/active enumeration |
| Network enumeration | Nmap 3-stage port scanning |
| Vulnerability assessment | OpenVAS CVE scanning + CVSS scoring |
| Exploitation | Metasploit `check` validation |
| Reporting | HTML + JSON professional reports |
| Re-test workflow | Modular `--phase` flag for targeted re-runs |

---

## ⚡ Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/shashankparashar335/AVAT.git
cd AVAT

# 2. Install all dependencies
sudo ./setup.sh

# 3. Run a full assessment (requires authorization confirmation)
sudo ./avat.sh --target 192.168.1.100 --full

# 4. Run individual phases
sudo ./avat.sh --target example.com --phase recon
sudo ./avat.sh --target 10.0.0.1 --phase portscan --aggressive
sudo ./avat.sh --target 10.0.0.1 --phase cve

# 5. View the HTML report
open reports/<session_id>/report.html
```

---

## 🎥 Demo

> Record a terminal session showing the full pipeline:
> ```bash
> sudo apt install asciinema
> asciinema rec demo.cast
> # Run: ./avat.sh --target 192.168.1.100 --full --skip-exploit
> agg demo.cast assets/gifs/demo.gif
> ```

<p align="center">
  <img src="assets/gifs/demo.gif" width="80%" alt="AVAT Demo"/>
</p>

## 📊 Sample Report Dashboard

<p align="center">
  <img src="assets/images/report_dashboard.png" width="100%" alt="AVAT Report Dashboard"/>
</p>

---

## 📖 Usage Reference

```
AVAT — Automated Vulnerability Assessment Toolkit

Usage: avat.sh [OPTIONS]

Target:
  -t, --target <IP|CIDR|domain>    Target specification (required)
  -f, --target-file <file>         File with targets (one per line)

Phase:
  --phase <recon|portscan|cve|exploit>   Run one phase only
  --full                                  Run all phases in sequence
  --skip-recon                            Skip reconnaissance phase
  --skip-exploit                          Skip exploitation phase

Scan:
  --aggressive    Aggressive mode (T4, brute-force, full NSE)
  --stealth       Stealth mode (T1, slow, evasive)
  --rate <pps>    Nmap packets/sec (default: 1000)
  --timeout <s>   Per-host timeout (default: 300s)

Output:
  -o, --output <dir>              Output directory
  --report-format <html|json|both>
  --no-report                     Skip report generation

Examples:
  sudo avat.sh --target 192.168.1.100 --full
  sudo avat.sh --target 10.0.0.0/24 --phase portscan --aggressive
  sudo avat.sh --target-file scope.txt --full --skip-exploit
```

---

## 📊 Sample Output

```
[PHASE] Starting: RECON
[INFO]  Found 14 unique subdomains → reports/session/recon/subdomains.txt
[INFO]  DNS records saved → reports/session/recon/dns_enum.txt

[PHASE] Starting: PORTSCAN
[INFO]  Open ports found: 22,80,443,8080,3306
[INFO]  Parsed results → reports/session/portscan/scan_results.json

[PHASE] Starting: CVE_SCAN
── Vulnerability Summary ───────────────────────────────
  CRITICAL: 1
  HIGH:     3
  MEDIUM:   5
  LOW:      2

  [HIGH] 192.168.1.100:3306 — MySQL < 5.7 Remote Auth Bypass (CVE-2012-2122)
  [HIGH] 192.168.1.100:80  — Apache HTTPD mod_cgi Remote Code Execution

[PHASE] Starting: EXPLOIT
[INFO]  CVE-2012-2122 → module: exploit/multi/mysql/mysql_yassl_getname
[INFO]  Check result: Target appears to be VULNERABLE

✅  Assessment Complete
    Risk Score: 85 / 100  →  CRITICAL
    Report: reports/avat_20250815_143022/report.html
```

---

## 🔐 Security Considerations

- Built-in **authorization confirmation prompt** — type `YES I HAVE PERMISSION` to proceed
- Exploitation phase runs **`check` only** — no actual shell payloads without uncommenting `run`
- No data is exfiltrated from target systems
- All actions are logged to session audit log
- Never use against systems you do not own — see [docs/LEGAL.md](docs/LEGAL.md)

---

## ⚡ Performance Design

- **3-stage Nmap** — quick scan first avoids wasting time on full scans of filtered hosts
- **OpenVAS async polling** — 30-second intervals prevent API flooding
- **Modular phase scripts** — each phase independently re-runnable, no full restart needed
- **JSON streaming** — XML-to-JSON conversion done in-place via Python stdlib (no pandas overhead)
- **Configurable rate limiting** — `--stealth` mode for environments sensitive to scan noise

---

## 🔮 Future Enhancements

- **ML-based vulnerability prioritisation** using CVSS + exploitability scoring models
- Real-time web dashboard (React + Flask REST API)
- Automated re-test workflow comparing current vs. previous assessment
- Docker deployment for zero-dependency setup
- Integration with HackerOne / Bugcrowd scope APIs
- Slack / email notification on Critical findings

---

## 📈 Research Alignment

Aligned with professional penetration testing frameworks and research:

- **OWASP Testing Guide** — web application phase coverage
- **PTES (Penetration Testing Execution Standard)** — lifecycle alignment
- **MITRE ATT&CK** — technique mapping for discovered vulnerabilities
- **NIST SP 800-115** — technical guide to information security testing

Certifications aligned: **CEH** (EC-Council), **OSCP** methodology

---

## 📁 Project Structure

```
AVAT/
├── README.md
├── avat.sh                     # Main orchestrator & CLI
├── setup.sh                    # Dependency installer
├── .gitignore / LICENSE
├── modules/
│   ├── recon.sh                # Phase 1: Amass OSINT
│   ├── portscan.sh             # Phase 2: Nmap 3-stage scan
│   ├── cve_scan.sh             # Phase 3: OpenVAS + NSE
│   └── exploit.sh              # Phase 4: Metasploit validation
├── utils/
│   ├── logger.sh               # Logging utilities
│   ├── reporter.sh             # HTML + JSON report generation
│   └── validator.sh            # Target & dependency validation
├── configs/
│   ├── avat.conf               # Global config
│   └── msf_resource.rc         # Metasploit resource template
├── assets/
│   ├── images/                 # banner.png, architecture.png
│   └── gifs/                   # demo.gif
├── docs/
│   ├── USAGE.md
│   ├── INSTALLATION.md
│   └── LEGAL.md                # Authorization & ethics
└── reports/                    # Auto-created per session
```

---

## 👤 Author

**Shashank Parashar** | CEH | SC-900 | NSE 2 & 3
MTech Computer Science Engineering | Bennett University

Cybersecurity · Penetration Testing · Linux Security · SOC Operations

- 📧 shashankparashar335@gmail.com
- 🔗 [LinkedIn](https://linkedin.com/in/shashankparashar335)
- 🐙 [GitHub](https://github.com/shashankparashar335)

---

## 📜 License

MIT License © 2025 Shashank Parashar — see [LICENSE](LICENSE)

> ⚠️ AVAT is for authorized security testing only. Always obtain written permission before scanning any target. Unauthorized use is illegal.
