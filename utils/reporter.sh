#!/usr/bin/env bash
# =============================================================================
# reporter.sh — HTML & JSON Report Generation
# AVAT | Author: Shashank Parashar
# =============================================================================

generate_html_report() {
    local output_dir="$1"
    local target="${2:-Unknown}"
    local session_id="${3:-$(date '+%Y%m%d_%H%M%S')}"
    local report_file="$output_dir/report.html"
    local date_human; date_human=$(date '+%B %d, %Y at %H:%M UTC')

    # Load data from phase outputs
    local subdomain_count=0 live_hosts=0 open_ports=0
    local critical=0 high=0 medium=0 low=0 info_count=0
    local vuln_checks=0 vuln_confirmed=0

    [[ -f "$output_dir/recon/recon_summary.json" ]] && {
        subdomain_count=$(jq '.findings.subdomains_found // 0' "$output_dir/recon/recon_summary.json" 2>/dev/null)
        live_hosts=$(jq '.findings.live_hosts // 0' "$output_dir/recon/recon_summary.json" 2>/dev/null)
    }
    [[ -f "$output_dir/portscan/scan_results.json" ]] && {
        open_ports=$(jq '[.hosts[].open_ports] | add // 0' "$output_dir/portscan/scan_results.json" 2>/dev/null)
    }
    [[ -f "$output_dir/cve/vulnerabilities.json" ]] && {
        critical=$(jq '.summary.critical // 0' "$output_dir/cve/vulnerabilities.json" 2>/dev/null)
        high=$(jq '.summary.high // 0' "$output_dir/cve/vulnerabilities.json" 2>/dev/null)
        medium=$(jq '.summary.medium // 0' "$output_dir/cve/vulnerabilities.json" 2>/dev/null)
        low=$(jq '.summary.low // 0' "$output_dir/cve/vulnerabilities.json" 2>/dev/null)
        info_count=$(jq '.summary.info // 0' "$output_dir/cve/vulnerabilities.json" 2>/dev/null)
    }
    [[ -f "$output_dir/exploit/exploit_validation.json" ]] && {
        vuln_checks=$(jq '.checks_run // 0' "$output_dir/exploit/exploit_validation.json" 2>/dev/null)
        vuln_confirmed=$(jq '.vulnerable_confirmed // 0' "$output_dir/exploit/exploit_validation.json" 2>/dev/null)
    }

    # Risk score calculation
    local risk_score=$(( critical * 40 + high * 15 + medium * 5 + low * 1 ))
    [[ $risk_score -gt 100 ]] && risk_score=100
    local risk_label="LOW" risk_color="#3fb950"
    (( risk_score > 30 )) && { risk_label="MEDIUM"; risk_color="#f0883e"; }
    (( risk_score > 60 )) && { risk_label="HIGH"; risk_color="#f85149"; }
    (( risk_score > 80 )) && { risk_label="CRITICAL"; risk_color="#ff0000"; }

    # Generate vulnerability rows
    local vuln_rows=""
    if [[ -f "$output_dir/cve/vulnerabilities.json" ]]; then
        vuln_rows=$(jq -r '.vulnerabilities[] |
            "<tr><td>\(.host // "-")</td><td>\(.port // "-")</td><td>\(.name // .script // "-")</td><td>\(.severity // "-")</td><td>\(.cves | join(", ") // "-")</td><td>\(.description[:100] // "-")...</td></tr>"' \
            "$output_dir/cve/vulnerabilities.json" 2>/dev/null | head -50 || echo "")
    fi

    # Port scan rows
    local port_rows=""
    if [[ -f "$output_dir/portscan/scan_results.json" ]]; then
        port_rows=$(jq -r '.hosts[] | .ip as $ip | .ports[] |
            "<tr><td>\($ip)</td><td>\(.port)/\(.protocol)</td><td>\(.service)</td><td>\(.version)</td></tr>"' \
            "$output_dir/portscan/scan_results.json" 2>/dev/null | head -50 || echo "")
    fi

    cat > "$report_file" << HTMLEOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AVAT Security Assessment Report — $session_id</title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #c9d1d9; }
.header { background: linear-gradient(135deg, #161b22 0%, #1a1f2e 100%); padding: 48px; border-bottom: 2px solid #30363d; }
.header h1 { color: #f85149; font-size: 32px; letter-spacing: -0.5px; }
.header .subtitle { color: #8b949e; margin-top: 10px; font-size: 15px; }
.header .meta { display: flex; gap: 40px; margin-top: 24px; }
.header .meta-item { color: #8b949e; font-size: 13px; }
.header .meta-item strong { color: #c9d1d9; display: block; font-size: 15px; }
.risk-badge { display: inline-block; padding: 6px 18px; border-radius: 20px; font-weight: 700; font-size: 14px; }
.container { max-width: 1200px; margin: 0 auto; padding: 36px 48px; }
.stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin: 32px 0; }
.stat-card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 24px; text-align: center; transition: border-color 0.2s; }
.stat-card:hover { border-color: #58a6ff; }
.stat-card .num { font-size: 42px; font-weight: 800; font-variant-numeric: tabular-nums; }
.stat-card .lbl { color: #8b949e; margin-top: 6px; font-size: 12px; text-transform: uppercase; letter-spacing: 1.2px; }
.c-red { color: #f85149; } .c-orange { color: #f0883e; } .c-yellow { color: #e3b341; }
.c-green { color: #3fb950; } .c-blue { color: #58a6ff; } .c-gray { color: #8b949e; }
.section { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 28px; margin-bottom: 24px; }
.section h2 { color: #58a6ff; margin-bottom: 18px; font-size: 17px; border-bottom: 1px solid #21262d; padding-bottom: 14px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { background: #21262d; color: #8b949e; padding: 10px 14px; text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; white-space: nowrap; }
td { padding: 10px 14px; border-bottom: 1px solid #1c2128; vertical-align: top; }
tr:last-child td { border-bottom: none; }
tr:hover td { background: #1c2128; }
.sev-critical { color: #ff0000; font-weight: 700; } .sev-high { color: #f85149; font-weight: 600; }
.sev-medium { color: #f0883e; } .sev-low { color: #e3b341; } .sev-info { color: #8b949e; }
.timeline { list-style: none; }
.timeline li { padding: 12px 0 12px 24px; border-left: 2px solid #30363d; position: relative; font-size: 14px; }
.timeline li::before { content: "●"; position: absolute; left: -8px; color: #58a6ff; }
.footer { text-align: center; padding: 24px; color: #484f58; font-size: 12px; border-top: 1px solid #21262d; margin-top: 40px; }
.footer a { color: #58a6ff; text-decoration: none; }
.progress-bar { background: #21262d; border-radius: 4px; height: 8px; overflow: hidden; }
.progress-fill { height: 100%; border-radius: 4px; transition: width 1s; }
</style>
</head>
<body>

<div class="header">
  <h1>🛡️ AVAT Security Assessment Report</h1>
  <p class="subtitle">Automated Vulnerability Assessment Toolkit — Full Assessment Results</p>
  <div class="meta">
    <div class="meta-item"><strong>$target</strong>Target</div>
    <div class="meta-item"><strong>$session_id</strong>Session ID</div>
    <div class="meta-item"><strong>$date_human</strong>Generated</div>
    <div class="meta-item">
      <strong><span class="risk-badge" style="background:rgba($(echo $risk_color | sed 's/#//;s/../0x& /g' | awk '{printf "%d,%d,%d",strtonum($1),strtonum($2),strtonum($3)}'),0.15); color:$risk_color;">$risk_label RISK</span></strong>
      Overall Rating
    </div>
  </div>
</div>

<div class="container">

  <div class="stats-grid">
    <div class="stat-card"><div class="num c-blue">$subdomain_count</div><div class="lbl">Subdomains Found</div></div>
    <div class="stat-card"><div class="num c-blue">$live_hosts</div><div class="lbl">Live Hosts</div></div>
    <div class="stat-card"><div class="num c-orange">$open_ports</div><div class="lbl">Open Ports</div></div>
    <div class="stat-card"><div class="num c-red">$critical</div><div class="lbl">Critical Vulns</div></div>
    <div class="stat-card"><div class="num c-red">$high</div><div class="lbl">High Vulns</div></div>
    <div class="stat-card"><div class="num c-orange">$medium</div><div class="lbl">Medium Vulns</div></div>
    <div class="stat-card"><div class="num c-yellow">$low</div><div class="lbl">Low Vulns</div></div>
    <div class="stat-card"><div class="num c-red">$vuln_confirmed</div><div class="lbl">Confirmed Exploitable</div></div>
  </div>

  <div class="section">
    <h2>📊 Risk Score</h2>
    <p style="margin-bottom:12px; color:#8b949e;">Overall risk score: <strong style="color:$risk_color; font-size:18px;">$risk_score / 100</strong></p>
    <div class="progress-bar"><div class="progress-fill" style="width:${risk_score}%; background:$risk_color;"></div></div>
  </div>

  <div class="section">
    <h2>🔌 Open Ports & Services</h2>
    <table>
      <thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Version</th></tr></thead>
      <tbody>${port_rows:-<tr><td colspan="4" style="color:#8b949e;">No port scan data available</td></tr>}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>🐛 Vulnerability Findings</h2>
    <table>
      <thead><tr><th>Host</th><th>Port</th><th>Vulnerability</th><th>Severity</th><th>CVEs</th><th>Description</th></tr></thead>
      <tbody>${vuln_rows:-<tr><td colspan="6" style="color:#8b949e;">No vulnerabilities found</td></tr>}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>📋 Assessment Timeline</h2>
    <ul class="timeline">
      <li><strong>Phase 1 — Recon:</strong> OSINT, subdomain enumeration, DNS analysis via Amass</li>
      <li><strong>Phase 2 — Port Scan:</strong> Service fingerprinting and OS detection via Nmap</li>
      <li><strong>Phase 3 — CVE Scan:</strong> Vulnerability identification via OpenVAS / Nmap NSE</li>
      <li><strong>Phase 4 — Exploitation:</strong> Exploitation validation via Metasploit Framework</li>
    </ul>
  </div>

  <div class="section">
    <h2>📌 Remediation Priorities</h2>
    <table>
      <thead><tr><th>Priority</th><th>Action</th><th>Rationale</th></tr></thead>
      <tbody>
        <tr><td class="sev-critical">1 — IMMEDIATE</td><td>Patch all Critical / High CVEs</td><td>Directly exploitable vulnerabilities</td></tr>
        <tr><td class="sev-high">2 — URGENT</td><td>Review exposed service versions</td><td>Outdated services expand attack surface</td></tr>
        <tr><td class="sev-medium">3 — PLANNED</td><td>Close unnecessary open ports</td><td>Reduce network exposure</td></tr>
        <tr><td class="sev-low">4 — SCHEDULED</td><td>Address Medium findings</td><td>Defense-in-depth improvements</td></tr>
      </tbody>
    </table>
  </div>

</div>

<div class="footer">
  <p>Generated by <strong>AVAT v1.0.0</strong> &nbsp;|&nbsp;
  <strong>Shashank Parashar</strong> (CEH) &nbsp;|&nbsp;
  <a href="https://github.com/shashankparashar335">github.com/shashankparashar335</a> &nbsp;|&nbsp;
  This report is confidential — for authorized use only</p>
</div>

</body>
</html>
HTMLEOF

    log_info "HTML report: $report_file"
}

generate_json_report() {
    local output_dir="$1"
    local target="${2:-Unknown}"
    local session_id="${3:-$(date '+%Y%m%d_%H%M%S')}"
    local report_file="$output_dir/report.json"

    jq -n \
        --arg session "$session_id" \
        --arg target "$target" \
        --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --arg version "1.0.0" \
        '{
            avat_version: $version,
            session_id: $session,
            target: $target,
            generated_at: $ts,
            phases: ["recon","portscan","cve_scan","exploit"],
            output_directory: $session
        }' > "$report_file"

    log_info "JSON report: $report_file"
}
