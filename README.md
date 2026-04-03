# 📋 Vulnerability Report Generator — Professional Penetration Testing Report Tool

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![stdlib](https://img.shields.io/badge/Dependencies-stdlib%20only-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Cybersecurity-red?style=flat-square)

> A professional Python-based vulnerability report generator that transforms raw security findings into a polished, client-ready HTML penetration testing report — complete with an executive summary, CVSS scores, risk matrix, detailed technical findings, and remediation recommendations.

---

## Screenshots

### Report Cover & Executive Summary
![Vulnerability Report Cover](report_screenshot1.png)

### Technical Findings & Severity Badges
![Vulnerability Report Findings](report_screenshot2.png)

---

## 📌 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [How It Works](#how-it-works)
- [Report Sections](#report-sections)
- [Installation](#installation)
- [Usage](#usage)
- [Sample Output](#sample-output)
- [Input Format](#input-format)
- [Project Structure](#project-structure)
- [Skills Demonstrated](#skills-demonstrated)
- [Future Improvements](#future-improvements)
- [Author](#author)

---

## Overview

The Vulnerability Report Generator is a Python tool that takes vulnerability findings from a penetration test and produces a professional, dark-themed HTML report ready to be shared with clients or added to a security portfolio.

It supports three input modes:
- **`--demo`** — generates a full report using 8 built-in real-world sample findings
- **`--json`** — imports findings from a structured JSON file
- **`--csv`** — imports findings from a CSV spreadsheet

The generated report mirrors the structure of professional pentest reports used by security firms like Offensive Security, Rapid7, and HackerOne.

---

## Features

| Feature | Detail |
|---|---|
| 📋 Cover Page | Client name, assessor, dates, assessment type, and overall risk rating |
| 📝 Executive Summary | Total findings, severity counts, average CVSS, and overall risk |
| 🎯 Risk Matrix | Visual impact vs likelihood grid colour-coded by severity |
| 📊 Findings Overview | Sortable table of all vulnerabilities with CVSS scores |
| 🔍 Technical Findings | Detailed cards with description, payload, evidence, and impact |
| 🛠️ Remediation Summary | Actionable fix recommendations for every finding |
| 🔢 CVSS Scoring | Auto-calculates severity from CVSS score if not provided |
| 💊 Auto-Remediation | Built-in remediation advice for 14 common vulnerability types |
| 📥 Multiple Input Modes | JSON file, CSV file, or built-in demo findings |
| 📦 Zero Dependencies | Built entirely on the Python standard library |

---

## How It Works

```
┌─────────────────────────────────────┐
│           Input Sources              │
│  ┌────────┐ ┌────────┐ ┌─────────┐  │
│  │  JSON  │ │  CSV   │ │  Demo   │  │
│  │  File  │ │  File  │ │Findings │  │
│  └───┬────┘ └───┬────┘ └────┬────┘  │
└──────┼──────────┼───────────┼────────┘
       │          │           │
       ▼          ▼           ▼
┌─────────────────────────────────────┐
│           Finding Objects            │
│  - CVSS score → severity mapping    │
│  - Auto remediation lookup          │
│  - Sort by CVSS descending          │
└──────────────────┬──────────────────┘
                   │
                   ▼
┌─────────────────────────────────────┐
│         ReportGenerator              │
│  1. Cover page                       │
│  2. Executive summary                │
│  3. Risk matrix                      │
│  4. Findings overview table          │
│  5. Technical finding cards          │
│  6. Remediation summary              │
└──────────────────┬──────────────────┘
                   │
                   ▼
         ┌──────────────────┐
         │   report.html     │  Dark-themed HTML report
         └──────────────────┘
```

---

## Report Sections

### 1. Cover Page
Displays the client/target name, assessment type, assessor name, start and end dates, report generation timestamp, overall risk rating, and total findings count.

### 2. Executive Summary
A management-friendly overview of the assessment including total findings by severity, average CVSS score, and an overall risk rating (CRITICAL / HIGH / MEDIUM / LOW).

### 3. Risk Matrix
A colour-coded grid mapping impact level against likelihood, helping stakeholders visualise the distribution of findings at a glance.

### 4. Findings Overview
A sortable table listing all vulnerabilities with their ID, title, severity, CVSS score, and affected target.

### 5. Technical Findings
Individual detailed cards for each vulnerability containing:
- **Description** — what the vulnerability is and how it was identified
- **Payload / Proof of Concept** — the exact payload used to confirm the finding
- **Evidence** — observed behaviour confirming the vulnerability
- **Impact** — what an attacker could achieve by exploiting it
- **Remediation** — specific steps to fix the vulnerability

### 6. Remediation Summary
A consolidated table of all findings with their recommended fixes, designed for the development or IT team to action.

---

## Installation

No third-party packages required. Runs on the **Python standard library only**.

```bash
# 1. Clone the repository
git clone https://github.com/Don-cybertech/10_vuln_report.git
cd 10_vuln_report

# 2. Confirm Python version (3.8+ required)
python3 --version

# 3. Run directly — no pip install needed
python3 vuln_report.py --help
```

---

## Usage

### Generate a demo report instantly
```bash
python3 vuln_report.py --demo --report report.html --target "demo.testfire.net"
```

### Import findings from a JSON file
```bash
python3 vuln_report.py --json findings.json --report report.html --target "Client ABC"
```

### Import findings from a CSV file
```bash
python3 vuln_report.py --csv findings.csv --report report.html --target "Client ABC"
```

### Full report with all metadata
```bash
python3 vuln_report.py --json findings.json \
  --report report.html \
  --target "demo.testfire.net" \
  --assessor "Egwu Donatus Achema" \
  --start "2026-03-01" \
  --type "Web Application & Network"
```

### CLI Reference

| Argument | Description | Default |
|---|---|---|
| `--json FILE` | Import findings from JSON file | — |
| `--csv FILE` | Import findings from CSV file | — |
| `--demo` | Use built-in sample findings | — |
| `--report HTML` | Output HTML report path | `report.html` |
| `--target NAME` | Client/target name for cover page | `Target Environment` |
| `--assessor NAME` | Assessor name | `Egwu Donatus Achema` |
| `--start DATE` | Assessment start date (YYYY-MM-DD) | Today |
| `--type STRING` | Assessment type | `Web Application & Network` |

---

## Sample Output

```
╔══════════════════════════════════════════════╗
║      Vulnerability Report Generator v1.0     ║
║          Author: Egwu Donatus Achema         ║
╚══════════════════════════════════════════════╝

[*] Loading demo findings...
[*] Generating report for 8 finding(s)...
[+] Report saved → report.html
[*] 8 findings | 1 critical | 3 high | avg CVSS 6.7
```

---

## Input Format

### JSON Format
```json
[
  {
    "id": "VUL-001",
    "title": "SQL Injection in Login Form",
    "type": "SQL Injection",
    "cvss": 9.8,
    "target": "https://example.com/login",
    "parameter": "username",
    "payload": "' OR 1=1--",
    "description": "The login form is vulnerable to SQL injection.",
    "evidence": "Payload returned successful login bypass.",
    "impact": "Full database access and authentication bypass."
  }
]
```

### CSV Format
```
id,title,type,cvss,target,parameter,payload,description,evidence,impact
VUL-001,SQL Injection,SQL Injection,9.8,https://example.com,username,' OR 1=1--,Login form vulnerable,...,...
```

### Auto-Remediation
The tool includes built-in remediation advice for 14 vulnerability types:
SQL Injection, XSS, Broken Authentication, Sensitive Data Exposure,
Security Misconfiguration, Outdated Software, Open Redirect,
Directory Traversal, Weak Credentials, Missing HTTPS, CSRF, RCE,
Privilege Escalation, Information Disclosure, and Open Ports.

---

## Project Structure

```
10_vuln_report/
├── vuln_report.py         # Entire report generator (single file)
├── report.html            # Generated HTML report
├── report_screenshot1.png # Screenshot of report cover and summary
├── report_screenshot2.png # Screenshot of technical findings
└── README.md
```

---

## Skills Demonstrated

- **Report Writing** — Professional pentest report structure matching industry standards
- **CVSS Scoring** — Automatic severity mapping from CVSS v3 score ranges
- **Data Processing** — JSON and CSV parsing with graceful error handling
- **HTML Generation** — Complex multi-section document generation with inline CSS
- **OOP Design** — Clean class-based architecture with separation of concerns
- **Security Knowledge** — 14 vulnerability types with real-world remediation advice
- **Standard Library Mastery** — `json`, `csv`, `argparse`, `pathlib`, `datetime`

---

## Future Improvements

- [ ] PDF export using WeasyPrint or ReportLab
- [ ] CVSS v3.1 vector string calculator
- [ ] Integration with web vuln scanner output
- [ ] Integration with port scanner output
- [ ] Word document (.docx) export
- [ ] Multi-language report support
- [ ] Charts and graphs for findings distribution

---

## Author

**Egwu Donatus Achema** — Cybersecurity Student | Python Developer
- GitHub: [@Don-cybertech](https://github.com/Don-cybertech)

> *"A vulnerability undocumented is a vulnerability unpatched."*

---

## License

This project is licensed under the **MIT License** — free to use, modify, and share with attribution.
