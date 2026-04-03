#!/usr/bin/env python3
"""
Vulnerability Report Generator
================================
Generates professional penetration testing reports from vulnerability data.
Supports manual CLI input, JSON import, and CSV import. Produces a
dark-themed HTML report with executive summary, CVSS scores, risk matrix,
technical findings, and remediation recommendations.

Author: Egwu Donatus Achema
Usage:
    python vuln_report.py --json findings.json --report report.html
    python vuln_report.py --csv findings.csv --report report.html
    python vuln_report.py --demo --report report.html
"""

import argparse
import csv
import json
import sys
from datetime import datetime
from pathlib import Path

# ── ANSI Colours ───────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

# ── CVSS Score → Severity mapping ─────────────────────────────────────────────
def cvss_to_severity(score: float) -> str:
    if score == 0.0:
        return "INFO"
    elif score < 4.0:
        return "LOW"
    elif score < 7.0:
        return "MEDIUM"
    elif score < 9.0:
        return "HIGH"
    else:
        return "CRITICAL"

# ── Remediation recommendations ───────────────────────────────────────────────
REMEDIATION_MAP = {
    "SQL Injection": "Use parameterised queries or prepared statements. Implement input validation and a Web Application Firewall (WAF).",
    "Cross-Site Scripting": "Encode all user-supplied output. Implement Content Security Policy (CSP) headers. Use modern frameworks that auto-escape output.",
    "Broken Authentication": "Enforce strong password policies. Implement MFA. Use secure session management with short timeouts.",
    "Sensitive Data Exposure": "Encrypt data at rest and in transit using TLS 1.2+. Remove unnecessary sensitive data. Implement proper access controls.",
    "Security Misconfiguration": "Harden server configurations. Disable unnecessary services and default credentials. Regularly audit configuration baselines.",
    "Outdated Software": "Establish a patch management process. Subscribe to vendor security advisories. Use automated vulnerability scanning.",
    "Open Redirect": "Validate and whitelist redirect URLs server-side. Avoid user-controlled redirect parameters.",
    "Directory Traversal": "Validate and sanitize file path inputs. Use chroot jails or containerization to restrict file access.",
    "Weak Credentials": "Enforce minimum password complexity. Implement account lockout policies. Deploy a password manager policy.",
    "Missing HTTPS": "Obtain and install a valid TLS certificate. Redirect all HTTP traffic to HTTPS. Implement HSTS headers.",
    "CSRF": "Implement CSRF tokens on all state-changing requests. Use SameSite cookie attributes.",
    "RCE": "Patch the affected component immediately. Restrict execution permissions. Implement application whitelisting.",
    "Privilege Escalation": "Apply principle of least privilege. Audit SUID/SGID binaries. Keep OS and software fully patched.",
    "Information Disclosure": "Remove verbose error messages. Disable directory listing. Restrict access to sensitive files.",
    "Open Port": "Close unnecessary ports. Implement firewall rules to restrict access. Document all open ports and their justification.",
}

def get_remediation(vuln_type: str) -> str:
    for key, rec in REMEDIATION_MAP.items():
        if key.lower() in vuln_type.lower():
            return rec
    return "Review the affected component, apply vendor patches, and follow security hardening guidelines for this vulnerability class."

# ── Demo findings for testing ──────────────────────────────────────────────────
DEMO_FINDINGS = [
    {
        "id": "VUL-001",
        "title": "SQL Injection in Login Form",
        "type": "SQL Injection",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "target": "https://demo.testfire.net/login.jsp",
        "parameter": "uid",
        "payload": "' OR 1=1--",
        "description": "The login form is vulnerable to SQL injection. An attacker can bypass authentication and extract the entire database by injecting malicious SQL into the username field.",
        "evidence": "Payload ' OR 1=1-- returned a successful login response, confirming unsanitized SQL query execution.",
        "impact": "Complete authentication bypass, full database access, potential data exfiltration and destruction.",
    },
    {
        "id": "VUL-002",
        "title": "Reflected Cross-Site Scripting (XSS)",
        "type": "Cross-Site Scripting",
        "severity": "HIGH",
        "cvss": 7.4,
        "target": "https://demo.testfire.net/search.jsp",
        "parameter": "query",
        "payload": "<script>alert('XSS')</script>",
        "description": "The search parameter reflects user input directly into the HTML response without sanitization, allowing injection of arbitrary JavaScript.",
        "evidence": "Payload <script>alert('XSS')</script> was reflected in the response and executed in the browser.",
        "impact": "Session hijacking, credential theft, defacement, and phishing attacks against users.",
    },
    {
        "id": "VUL-003",
        "title": "SSH Brute Force — Weak Credentials",
        "type": "Weak Credentials",
        "severity": "HIGH",
        "cvss": 8.1,
        "target": "192.168.1.105:22",
        "parameter": "SSH Authentication",
        "payload": "root:password",
        "description": "The SSH service on port 22 does not implement account lockout after repeated failed login attempts, allowing brute force attacks.",
        "evidence": "10 consecutive failed login attempts from 192.168.1.105 were detected within 60 seconds with no lockout response.",
        "impact": "Unauthorized remote access, privilege escalation, full system compromise.",
    },
    {
        "id": "VUL-004",
        "title": "Directory Traversal in File Parameter",
        "type": "Directory Traversal",
        "severity": "HIGH",
        "cvss": 7.5,
        "target": "https://demo.testfire.net/download.jsp",
        "parameter": "file",
        "payload": "../../etc/passwd",
        "description": "The file download parameter does not validate or sanitize the file path, allowing an attacker to read arbitrary files from the server filesystem.",
        "evidence": "Payload ../../etc/passwd returned the contents of the system password file.",
        "impact": "Disclosure of sensitive system files, potential credential exposure.",
    },
    {
        "id": "VUL-005",
        "title": "Missing HTTPS on Admin Panel",
        "type": "Missing HTTPS",
        "severity": "MEDIUM",
        "cvss": 5.9,
        "target": "http://demo.testfire.net/admin",
        "parameter": "Transport Layer",
        "payload": "N/A",
        "description": "The administrative panel is accessible over unencrypted HTTP, exposing credentials and session tokens to network interception.",
        "evidence": "Admin login page loads over HTTP. Credentials transmitted in cleartext captured via network analysis.",
        "impact": "Credential interception via man-in-the-middle attacks.",
    },
    {
        "id": "VUL-006",
        "title": "Open Redirect via Return Parameter",
        "type": "Open Redirect",
        "severity": "MEDIUM",
        "cvss": 6.1,
        "target": "https://demo.testfire.net/login.jsp?redirect=https://evil.com",
        "parameter": "redirect",
        "payload": "https://evil.com",
        "description": "The redirect parameter accepts arbitrary external URLs without validation, enabling phishing attacks using the legitimate domain.",
        "evidence": "After login, user was redirected to https://evil.com as specified in the redirect parameter.",
        "impact": "Phishing attacks, credential harvesting using trusted domain reputation.",
    },
    {
        "id": "VUL-007",
        "title": "Outdated Apache Web Server",
        "type": "Outdated Software",
        "severity": "MEDIUM",
        "cvss": 5.3,
        "target": "http://scanme.nmap.org:80",
        "parameter": "Server Header",
        "payload": "N/A",
        "description": "The web server is running Apache 2.4.7 (Ubuntu), which is end-of-life and contains multiple known CVEs including remote code execution vulnerabilities.",
        "evidence": "Server: Apache/2.4.7 (Ubuntu) returned in HTTP response header.",
        "impact": "Exploitation of known CVEs, potential remote code execution.",
    },
    {
        "id": "VUL-008",
        "title": "SMTP Port Open to Internet",
        "type": "Open Port",
        "severity": "LOW",
        "cvss": 3.1,
        "target": "scanme.nmap.org:587",
        "parameter": "Port 587",
        "payload": "N/A",
        "description": "Port 587 (SMTP submission) is open and accessible from the internet without authentication checks, potentially enabling mail relay abuse.",
        "evidence": "Port 587 TCP OPEN detected during port scan with no banner authentication.",
        "impact": "Potential spam relay, information disclosure of mail server software.",
    },
]


# ══════════════════════════════════════════════════════════════════════════════
class Finding:
    """Represents a single vulnerability finding."""

    def __init__(self, data: dict):
        self.id          = data.get("id", "VUL-000")
        self.title       = data.get("title", "Unnamed Finding")
        self.type        = data.get("type", "Unknown")
        self.cvss        = float(data.get("cvss", 0.0))
        self.severity    = data.get("severity") or cvss_to_severity(self.cvss)
        self.target      = data.get("target", "")
        self.parameter   = data.get("parameter", "")
        self.payload     = data.get("payload", "")
        self.description = data.get("description", "")
        self.evidence    = data.get("evidence", "")
        self.impact      = data.get("impact", "")
        self.remediation = data.get("remediation") or get_remediation(self.type)

    def to_dict(self):
        return vars(self)


# ══════════════════════════════════════════════════════════════════════════════
class ReportGenerator:
    """Generates a professional HTML vulnerability report."""

    SEVERITY_COLOURS = {
        "CRITICAL": "#8e44ad",
        "HIGH":     "#e74c3c",
        "MEDIUM":   "#e67e22",
        "LOW":      "#2ecc71",
        "INFO":     "#3498db",
    }

    SEVERITY_BG = {
        "CRITICAL": "rgba(142,68,173,0.15)",
        "HIGH":     "rgba(231,76,60,0.15)",
        "MEDIUM":   "rgba(230,126,34,0.15)",
        "LOW":      "rgba(46,204,113,0.15)",
        "INFO":     "rgba(52,152,219,0.15)",
    }

    def generate(self, findings: list[Finding], meta: dict, path: str):
        # Sort by CVSS score descending
        findings = sorted(findings, key=lambda f: f.cvss, reverse=True)

        # Counts
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        total     = len(findings)
        critical  = counts.get("CRITICAL", 0)
        high      = counts.get("HIGH", 0)
        medium    = counts.get("MEDIUM", 0)
        low       = counts.get("LOW", 0)
        avg_cvss  = round(sum(f.cvss for f in findings) / total, 1) if total else 0

        # Overall risk rating
        if critical > 0:
            overall_risk = "CRITICAL"
        elif high > 0:
            overall_risk = "HIGH"
        elif medium > 0:
            overall_risk = "MEDIUM"
        else:
            overall_risk = "LOW"

        overall_colour = self.SEVERITY_COLOURS.get(overall_risk, "#fff")

        # Executive summary
        exec_summary = f"""
        <section class='section'>
          <h2>1. Executive Summary</h2>
          <p>
            A security assessment was conducted against <strong>{meta.get('target', 'the target environment')}</strong>
            between <strong>{meta.get('start_date', 'N/A')}</strong> and <strong>{meta.get('end_date', datetime.now().strftime('%Y-%m-%d'))}</strong>
            by <strong>{meta.get('assessor', 'Egwu Donatus Achema')}</strong>.
          </p>
          <p style='margin-top:.8rem'>
            The assessment identified <strong>{total}</strong> vulnerability/vulnerabilities across
            <strong>{len(set(f.target for f in findings))}</strong> target(s).
            The overall risk rating is <strong style='color:{overall_colour}'>{overall_risk}</strong>
            with an average CVSS score of <strong>{avg_cvss}</strong>.
            Immediate remediation is recommended for all CRITICAL and HIGH severity findings.
          </p>
          <div class='summary-grid'>
            <div class='sum-card' style='border-color:#8e44ad'>
              <span style='color:#8e44ad'>CRITICAL</span><strong>{critical}</strong>
            </div>
            <div class='sum-card' style='border-color:#e74c3c'>
              <span style='color:#e74c3c'>HIGH</span><strong>{high}</strong>
            </div>
            <div class='sum-card' style='border-color:#e67e22'>
              <span style='color:#e67e22'>MEDIUM</span><strong>{medium}</strong>
            </div>
            <div class='sum-card' style='border-color:#2ecc71'>
              <span style='color:#2ecc71'>LOW</span><strong>{low}</strong>
            </div>
            <div class='sum-card' style='border-color:#58a6ff'>
              <span style='color:#58a6ff'>TOTAL</span><strong>{total}</strong>
            </div>
            <div class='sum-card' style='border-color:#f39c12'>
              <span style='color:#f39c12'>AVG CVSS</span><strong>{avg_cvss}</strong>
            </div>
          </div>
        </section>"""

        # Risk matrix
        matrix_cells = ""
        impact_levels   = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        likelihood_levels = ["HIGH", "MEDIUM", "LOW"]
        for imp in impact_levels:
            for lik in likelihood_levels:
                cell_findings = [
                    f for f in findings
                    if f.severity == imp
                ]
                count = len(cell_findings)
                col   = self.SEVERITY_COLOURS.get(imp, "#333") if count > 0 else "#21262d"
                matrix_cells += (
                    f"<td style='background:{col}22;color:{col};text-align:center'>"
                    f"{'●' * min(count, 3) if count else '—'}</td>"
                )

        risk_matrix = f"""
        <section class='section'>
          <h2>2. Risk Matrix</h2>
          <table class='matrix'>
            <thead>
              <tr>
                <th>Impact \\ Likelihood</th>
                <th>High</th><th>Medium</th><th>Low</th>
              </tr>
            </thead>
            <tbody>
              {''.join(f"<tr><td><strong>{imp}</strong></td>{matrix_cells}</tr>" for imp in impact_levels)}
            </tbody>
          </table>
        </section>"""

        # Findings table
        toc_rows = ""
        for f in findings:
            col = self.SEVERITY_COLOURS.get(f.severity, "#fff")
            toc_rows += (
                f"<tr>"
                f"<td><a href='#{f.id}' style='color:#58a6ff'>{f.id}</a></td>"
                f"<td>{f.title}</td>"
                f"<td style='color:{col};font-weight:bold'>{f.severity}</td>"
                f"<td>{f.cvss}</td>"
                f"<td style='word-break:break-all;font-size:.8em'>{f.target}</td>"
                f"</tr>\n"
            )

        findings_table = f"""
        <section class='section'>
          <h2>3. Findings Overview</h2>
          <table>
            <thead><tr>
              <th>ID</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Target</th>
            </tr></thead>
            <tbody>{toc_rows}</tbody>
          </table>
        </section>"""

        # Detailed findings
        detailed = "<section class='section'><h2>4. Technical Findings</h2>"
        for f in findings:
            col = self.SEVERITY_COLOURS.get(f.severity, "#fff")
            bg  = self.SEVERITY_BG.get(f.severity, "transparent")
            detailed += f"""
            <div class='finding-card' id='{f.id}' style='border-left:4px solid {col}'>
              <div class='finding-header' style='background:{bg}'>
                <span class='finding-id' style='color:{col}'>{f.id}</span>
                <span class='finding-title'>{f.title}</span>
                <span class='finding-badge' style='background:{col}'>{f.severity}</span>
              </div>
              <div class='finding-body'>
                <div class='finding-meta'>
                  <div><span class='label'>CVSS Score</span>
                    <span style='color:{col};font-weight:bold;font-size:1.2em'>{f.cvss}</span>
                  </div>
                  <div><span class='label'>Type</span>{f.type}</div>
                  <div><span class='label'>Target</span>
                    <span style='word-break:break-all'>{f.target}</span>
                  </div>
                  <div><span class='label'>Parameter</span>{f.parameter}</div>
                </div>
                <div class='finding-section'>
                  <h4>Description</h4>
                  <p>{f.description}</p>
                </div>
                <div class='finding-section'>
                  <h4>Payload / Proof of Concept</h4>
                  <code>{f.payload}</code>
                </div>
                <div class='finding-section'>
                  <h4>Evidence</h4>
                  <p>{f.evidence}</p>
                </div>
                <div class='finding-section'>
                  <h4>Impact</h4>
                  <p>{f.impact}</p>
                </div>
                <div class='finding-section remediation'>
                  <h4>Remediation</h4>
                  <p>{f.remediation}</p>
                </div>
              </div>
            </div>"""
        detailed += "</section>"

        # Full HTML
        html = f"""<!DOCTYPE html>
<html lang='en'>
<head>
  <meta charset='utf-8'>
  <title>Vulnerability Assessment Report</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:'Segoe UI',monospace;background:#0d1117;color:#c9d1d9;padding:0}}
    a{{color:#58a6ff;text-decoration:none}}

    /* Cover */
    .cover{{background:linear-gradient(135deg,#161b22 0%,#0d1117 100%);
            padding:4rem 3rem;border-bottom:1px solid #30363d;margin-bottom:2rem}}
    .cover h1{{color:#58a6ff;font-size:2rem;margin-bottom:.5rem}}
    .cover .subtitle{{color:#8b949e;font-size:1rem;margin-bottom:2rem}}
    .cover-meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));
                 gap:1rem;margin-top:1.5rem}}
    .cover-meta div{{background:#161b22;border:1px solid #30363d;
                     border-radius:8px;padding:.8rem 1rem}}
    .cover-meta span{{color:#8b949e;font-size:.75em;display:block}}
    .cover-meta strong{{color:#c9d1d9;font-size:.95em}}

    /* Sections */
    .section{{padding:2rem 3rem;border-bottom:1px solid #21262d}}
    .section h2{{color:#58a6ff;margin-bottom:1.2rem;font-size:1.2rem}}

    /* Summary grid */
    .summary-grid{{display:flex;gap:1rem;flex-wrap:wrap;margin-top:1.5rem}}
    .sum-card{{border:1px solid;border-radius:8px;padding:.6rem 1.2rem;
               display:flex;flex-direction:column;align-items:center;min-width:90px}}
    .sum-card span{{font-size:.7em}}
    .sum-card strong{{font-size:1.6em}}

    /* Tables */
    table{{width:100%;border-collapse:collapse;font-size:.85em;margin-top:.5rem}}
    th{{background:#161b22;color:#58a6ff;padding:.6rem .8rem;text-align:left}}
    td{{padding:.5rem .8rem;border-bottom:1px solid #21262d;vertical-align:top}}
    tr:hover{{background:#161b22}}
    .matrix td{{padding:.8rem;font-size:1.1em}}

    /* Finding cards */
    .finding-card{{margin:1.5rem 3rem;border:1px solid #30363d;
                   border-radius:8px;overflow:hidden}}
    .finding-header{{padding:.8rem 1rem;display:flex;
                     align-items:center;gap:1rem;flex-wrap:wrap}}
    .finding-id{{font-weight:bold;font-size:.9em;min-width:70px}}
    .finding-title{{flex:1;font-weight:bold;color:#c9d1d9}}
    .finding-badge{{padding:.2rem .8rem;border-radius:4px;
                    color:#fff;font-size:.75em;font-weight:bold}}
    .finding-body{{padding:1rem}}
    .finding-meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));
                   gap:.8rem;margin-bottom:1rem;background:#161b22;
                   border-radius:6px;padding:.8rem}}
    .label{{color:#8b949e;font-size:.75em;display:block;margin-bottom:.2rem}}
    .finding-section{{margin-bottom:1rem}}
    .finding-section h4{{color:#8b949e;font-size:.8em;
                         text-transform:uppercase;margin-bottom:.4rem}}
    .finding-section p{{font-size:.88em;line-height:1.6}}
    .finding-section code{{background:#161b22;color:#f0883e;padding:.3rem .6rem;
                           border-radius:4px;font-size:.85em;
                           display:inline-block;word-break:break-all}}
    .remediation{{background:rgba(46,204,113,0.05);
                  border:1px solid rgba(46,204,113,0.2);
                  border-radius:6px;padding:.8rem}}
    .remediation h4{{color:#2ecc71}}

    /* Footer */
    .footer{{padding:1.5rem 3rem;color:#8b949e;font-size:.8em;
             border-top:1px solid #21262d;margin-top:1rem}}
  </style>
</head>
<body>

  <div class='cover'>
    <h1>Vulnerability Assessment Report</h1>
    <div class='subtitle'>Penetration Testing & Security Assessment</div>
    <div class='cover-meta'>
      <div><span>Client / Target</span>
        <strong>{meta.get('target', 'N/A')}</strong></div>
      <div><span>Assessment Type</span>
        <strong>{meta.get('type', 'Web Application & Network')}</strong></div>
      <div><span>Assessor</span>
        <strong>{meta.get('assessor', 'Egwu Donatus Achema')}</strong></div>
      <div><span>Start Date</span>
        <strong>{meta.get('start_date', 'N/A')}</strong></div>
      <div><span>End Date</span>
        <strong>{meta.get('end_date', datetime.now().strftime('%Y-%m-%d'))}</strong></div>
      <div><span>Report Date</span>
        <strong>{datetime.now().strftime('%Y-%m-%d %H:%M')}</strong></div>
      <div><span>Overall Risk</span>
        <strong style='color:{overall_colour}'>{overall_risk}</strong></div>
      <div><span>Total Findings</span>
        <strong>{total}</strong></div>
    </div>
  </div>

  {exec_summary}
  {risk_matrix}
  {findings_table}
  {detailed}

  <div class='section'>
    <h2>5. Remediation Summary</h2>
    <table>
      <thead><tr>
        <th>ID</th><th>Finding</th><th>Severity</th><th>Recommendation</th>
      </tr></thead>
      <tbody>
        {''.join(f"<tr><td>{f.id}</td><td>{f.title}</td><td style='color:{self.SEVERITY_COLOURS.get(f.severity)};font-weight:bold'>{f.severity}</td><td style='font-size:.85em'>{f.remediation[:120]}...</td></tr>" for f in findings)}
      </tbody>
    </table>
  </div>

  <div class='footer'>
    Generated by Vulnerability Report Generator v1.0 |
    Author: Egwu Donatus Achema |
    {datetime.now().strftime('%Y-%m-%d %H:%M')}
  </div>

</body>
</html>"""

        Path(path).write_text(html, encoding="utf-8")
        print(f"{C.GREEN}[+] Report saved → {path}{C.RESET}")
        print(f"{C.CYAN}[*] {total} findings | {critical} critical | {high} high | avg CVSS {avg_cvss}{C.RESET}")


# ══════════════════════════════════════════════════════════════════════════════
def load_json(path: str) -> list[dict]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, list) else data.get("findings", [])
    except Exception as e:
        print(f"{C.RED}[!] Cannot read JSON: {e}{C.RESET}")
        return []

def load_csv(path: str) -> list[dict]:
    try:
        findings = []
        with open(path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                findings.append(dict(row))
        return findings
    except Exception as e:
        print(f"{C.RED}[!] Cannot read CSV: {e}{C.RESET}")
        return []

def parse_args():
    p = argparse.ArgumentParser(
        description="Vulnerability Report Generator — Professional pentest reports"
    )
    p.add_argument("--json",    help="Import findings from JSON file")
    p.add_argument("--csv",     help="Import findings from CSV file")
    p.add_argument("--demo",    action="store_true",
                   help="Generate a demo report with sample findings")
    p.add_argument("--report",  default="report.html",
                   help="Output HTML report path (default: report.html)")
    p.add_argument("--target",  default="Target Environment",
                   help="Target name for the report cover")
    p.add_argument("--assessor",default="Egwu Donatus Achema",
                   help="Assessor name")
    p.add_argument("--start",   default=datetime.now().strftime("%Y-%m-%d"),
                   help="Assessment start date (YYYY-MM-DD)")
    p.add_argument("--type",    default="Web Application & Network",
                   help="Assessment type")
    return p.parse_args()


# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    args = parse_args()

    print(f"""{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════╗
║      Vulnerability Report Generator v1.0     ║
║          Author: Egwu Donatus Achema         ║
╚══════════════════════════════════════════════╝
{C.RESET}""")

    raw_findings = []

    if args.demo:
        print(f"{C.CYAN}[*] Loading demo findings...{C.RESET}")
        raw_findings = DEMO_FINDINGS

    elif args.json:
        print(f"{C.CYAN}[*] Loading findings from {args.json}...{C.RESET}")
        raw_findings = load_json(args.json)

    elif args.csv:
        print(f"{C.CYAN}[*] Loading findings from {args.csv}...{C.RESET}")
        raw_findings = load_csv(args.csv)

    else:
        print(f"{C.RED}[!] Specify --json, --csv, or --demo. Use --help for usage.{C.RESET}")
        sys.exit(1)

    if not raw_findings:
        print(f"{C.RED}[!] No findings loaded. Check your input file.{C.RESET}")
        sys.exit(1)

    findings = [Finding(f) for f in raw_findings]

    meta = {
        "target":     args.target,
        "assessor":   args.assessor,
        "start_date": args.start,
        "end_date":   datetime.now().strftime("%Y-%m-%d"),
        "type":       args.type,
    }

    print(f"{C.CYAN}[*] Generating report for {len(findings)} finding(s)...{C.RESET}")
    ReportGenerator().generate(findings, meta, args.report)
