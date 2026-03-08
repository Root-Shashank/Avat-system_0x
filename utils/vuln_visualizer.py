#!/usr/bin/env python3
"""
vuln_visualizer.py — Generate assessment charts from AVAT report data
AVAT | Author: Shashank Parashar

Usage:
    python3 utils/vuln_visualizer.py --report reports/<session>/report.json
    python3 utils/vuln_visualizer.py --demo

Generates:
    - severity_distribution.png      (pie chart)
    - cvss_distribution.png          (histogram)
    - top_vulnerable_ports.png       (bar chart)
    - risk_score_gauge.png           (gauge-style chart)
"""

import json
import sys
import argparse
import os
from collections import Counter

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    import numpy as np
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    print("[WARN] matplotlib not installed. Run: pip3 install matplotlib numpy")
    MATPLOTLIB_AVAILABLE = False


# ── Dark theme ─────────────────────────────────────────────────────────────────
DARK_BG = "#0d1117"; CARD_BG = "#161b22"; BORDER = "#30363d"; TEXT = "#c9d1d9"
ACCENT  = "#58a6ff"
SEV_COLORS = {"critical": "#ff0000", "high": "#f85149", "medium": "#f0883e",
              "low": "#e3b341", "info": "#8b949e"}

def apply_dark(fig, ax):
    fig.patch.set_facecolor(DARK_BG)
    ax.set_facecolor(CARD_BG)
    ax.tick_params(colors=TEXT, labelsize=9)
    ax.xaxis.label.set_color(TEXT); ax.yaxis.label.set_color(TEXT)
    ax.title.set_color(ACCENT)
    for spine in ax.spines.values():
        spine.set_edgecolor(BORDER)


# ── Demo data ──────────────────────────────────────────────────────────────────
def demo_data():
    return {
        "risk_score": 72,
        "vulnerabilities": [
            {"severity": "critical", "port": "443/tcp",  "cvss_base": "9.8", "name": "OpenSSL RCE"},
            {"severity": "high",     "port": "80/tcp",   "cvss_base": "8.1", "name": "Apache mod_cgi RCE"},
            {"severity": "high",     "port": "3306/tcp", "cvss_base": "7.5", "name": "MySQL Auth Bypass"},
            {"severity": "medium",   "port": "22/tcp",   "cvss_base": "5.3", "name": "SSH Weak Cipher"},
            {"severity": "medium",   "port": "8080/tcp", "cvss_base": "5.0", "name": "HTTP Info Disclosure"},
            {"severity": "medium",   "port": "443/tcp",  "cvss_base": "4.9", "name": "TLS 1.0 Enabled"},
            {"severity": "low",      "port": "25/tcp",   "cvss_base": "3.1", "name": "SMTP Banner Exposure"},
            {"severity": "low",      "port": "21/tcp",   "cvss_base": "2.6", "name": "FTP Anonymous Login"},
            {"severity": "info",     "port": "80/tcp",   "cvss_base": "0",   "name": "HTTP Server Banner"},
        ]
    }


# ── Chart 1: Severity distribution (pie) ──────────────────────────────────────
def chart_severity(vulns, out_dir):
    counts = Counter(v["severity"] for v in vulns)
    ordered_sevs = ["critical", "high", "medium", "low", "info"]
    labels  = [s for s in ordered_sevs if s in counts]
    sizes   = [counts[s] for s in labels]
    colors  = [SEV_COLORS[s] for s in labels]

    fig, ax = plt.subplots(figsize=(7, 5))
    apply_dark(fig, ax)
    wedges, texts, autotexts = ax.pie(
        sizes, labels=[l.capitalize() for l in labels],
        autopct="%1.0f%%", colors=colors, startangle=90,
        textprops={"color": TEXT, "fontsize": 11},
        wedgeprops={"linewidth": 2, "edgecolor": DARK_BG}
    )
    for at in autotexts:
        at.set_color(DARK_BG); at.set_fontweight("bold")
    ax.set_title("Vulnerability Severity Distribution", fontsize=13, pad=15)

    out = os.path.join(out_dir, "severity_distribution.png")
    plt.tight_layout(); plt.savefig(out, dpi=150, bbox_inches="tight"); plt.close()
    print(f"[OK] Saved: {out}")


# ── Chart 2: CVSS score histogram ─────────────────────────────────────────────
def chart_cvss_histogram(vulns, out_dir):
    scores = []
    for v in vulns:
        try:
            score = float(v.get("cvss_base", 0))
            if score > 0:
                scores.append(score)
        except (ValueError, TypeError):
            continue

    if not scores:
        return

    fig, ax = plt.subplots(figsize=(8, 4))
    apply_dark(fig, ax)

    n, bins, patches = ax.hist(scores, bins=10, range=(0, 10), color=ACCENT, edgecolor=DARK_BG)
    # Color by severity range
    for patch, left_edge in zip(patches, bins[:-1]):
        if left_edge >= 9.0:   patch.set_facecolor(SEV_COLORS["critical"])
        elif left_edge >= 7.0: patch.set_facecolor(SEV_COLORS["high"])
        elif left_edge >= 4.0: patch.set_facecolor(SEV_COLORS["medium"])
        elif left_edge >= 0.1: patch.set_facecolor(SEV_COLORS["low"])

    ax.set_xlabel("CVSS Base Score", color=TEXT)
    ax.set_ylabel("Number of Vulnerabilities", color=TEXT)
    ax.set_title("CVSS Score Distribution", fontsize=13)
    ax.set_xticks([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
    ax.grid(axis="y", color=BORDER, linewidth=0.5, alpha=0.5)

    # Legend
    legend_patches = [
        mpatches.Patch(color=SEV_COLORS["critical"], label="Critical (9–10)"),
        mpatches.Patch(color=SEV_COLORS["high"],     label="High (7–8.9)"),
        mpatches.Patch(color=SEV_COLORS["medium"],   label="Medium (4–6.9)"),
        mpatches.Patch(color=SEV_COLORS["low"],      label="Low (0.1–3.9)"),
    ]
    ax.legend(handles=legend_patches, facecolor=CARD_BG, labelcolor=TEXT,
              edgecolor=BORDER, fontsize=9)

    out = os.path.join(out_dir, "cvss_distribution.png")
    plt.tight_layout(); plt.savefig(out, dpi=150, bbox_inches="tight"); plt.close()
    print(f"[OK] Saved: {out}")


# ── Chart 3: Top vulnerable ports ─────────────────────────────────────────────
def chart_top_ports(vulns, out_dir):
    port_counts = Counter(v.get("port", "unknown") for v in vulns)
    top = port_counts.most_common(10)
    if not top:
        return
    ports, counts = zip(*top)

    fig, ax = plt.subplots(figsize=(9, 5))
    apply_dark(fig, ax)
    colors = ["#f85149" if c >= 3 else "#f0883e" if c >= 2 else ACCENT for c in counts]
    ax.bar(ports, counts, color=colors, width=0.6)

    for i, (port, count) in enumerate(zip(ports, counts)):
        ax.text(i, count + 0.05, str(count), ha="center", va="bottom",
                color=TEXT, fontsize=9, fontweight="bold")

    ax.set_xlabel("Port / Protocol", color=TEXT)
    ax.set_ylabel("Vulnerability Count", color=TEXT)
    ax.set_title("Most Vulnerable Ports", fontsize=13)
    ax.grid(axis="y", color=BORDER, linewidth=0.5, alpha=0.4)
    plt.xticks(rotation=30, ha="right")

    out = os.path.join(out_dir, "top_vulnerable_ports.png")
    plt.tight_layout(); plt.savefig(out, dpi=150, bbox_inches="tight"); plt.close()
    print(f"[OK] Saved: {out}")


# ── Chart 4: Risk score gauge ─────────────────────────────────────────────────
def chart_risk_gauge(risk_score, out_dir):
    fig, ax = plt.subplots(figsize=(6, 4), subplot_kw={"polar": False})
    apply_dark(fig, ax)
    ax.set_xlim(0, 10); ax.set_ylim(0, 5)
    ax.axis("off")

    # Draw gauge arc segments
    from matplotlib.patches import Arc, FancyArrowPatch
    import matplotlib.patches as mpatches

    # Background arc
    theta = np.linspace(np.pi, 0, 100)
    x_arc = 5 + 3.5 * np.cos(theta)
    y_arc = 1.5 + 3.5 * np.sin(theta)

    # Colored zones
    for start, end, color, label in [
        (np.pi,      np.pi*0.75, "#3fb950", "LOW"),
        (np.pi*0.75, np.pi*0.5,  "#f0883e", "MED"),
        (np.pi*0.5,  np.pi*0.25, "#f85149", "HIGH"),
        (np.pi*0.25, 0,          "#ff0000", "CRIT"),
    ]:
        t = np.linspace(start, end, 50)
        ax.fill_between(
            5 + 3.5*np.cos(t), 1.5 + 3.5*np.sin(t),
            5 + 2.8*np.cos(t), 1.5 + 2.8*np.sin(t),
            color=color, alpha=0.8
        )

    # Needle
    needle_angle = np.pi * (1 - risk_score / 100)
    needle_x = 5 + 2.5 * np.cos(needle_angle)
    needle_y = 1.5 + 2.5 * np.sin(needle_angle)
    ax.annotate("", xy=(needle_x, needle_y), xytext=(5, 1.5),
                arrowprops=dict(arrowstyle="-|>", color=TEXT, lw=2))
    ax.plot(5, 1.5, "o", color=TEXT, markersize=8)

    # Score text
    color = "#ff0000" if risk_score >= 76 else "#f85149" if risk_score >= 51 else \
            "#f0883e" if risk_score >= 21 else "#3fb950"
    ax.text(5, 0.4, f"Risk Score: {risk_score}/100", ha="center", va="center",
            fontsize=16, fontweight="bold", color=color)

    label = "CRITICAL" if risk_score >= 76 else "HIGH" if risk_score >= 51 else \
            "MEDIUM" if risk_score >= 21 else "LOW"
    ax.text(5, -0.2, label, ha="center", fontsize=12, color=color, fontweight="bold")
    ax.set_title("Overall Assessment Risk Score", fontsize=13, color=ACCENT, pad=10)

    out = os.path.join(out_dir, "risk_score_gauge.png")
    plt.tight_layout(); plt.savefig(out, dpi=150, bbox_inches="tight"); plt.close()
    print(f"[OK] Saved: {out}")


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="AVAT Vulnerability Visualizer")
    parser.add_argument("--report", help="Path to AVAT report.json")
    parser.add_argument("--demo",   action="store_true", help="Run with demo data")
    parser.add_argument("--out",    default="assets/images", help="Output directory")
    args = parser.parse_args()

    if not MATPLOTLIB_AVAILABLE:
        sys.exit(1)

    if args.demo:
        data = demo_data()
    elif args.report:
        with open(args.report) as f:
            data = json.load(f)
    else:
        parser.print_help(); sys.exit(0)

    os.makedirs(args.out, exist_ok=True)
    vulns      = data.get("vulnerabilities", [])
    risk_score = data.get("risk_score", 0)

    print(f"\nGenerating charts for {len(vulns)} vulnerabilities...\n")
    chart_severity(vulns, args.out)
    chart_cvss_histogram(vulns, args.out)
    chart_top_ports(vulns, args.out)
    chart_risk_gauge(risk_score, args.out)

    print(f"\n✅  All charts saved to: {args.out}/")


if __name__ == "__main__":
    main()
