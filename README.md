# Phishing Email & Malicious URL Triage Tool

A lightweight Python CLI tool designed for **L1 SOC Analyst phishing triage** and incident response workflows. It parses raw `.eml` files to inspect email headers, flag **SPF/DKIM/DMARC** authentication failures, detect sender domain mismatches, extract Indicators of Compromise (**URLs** and **attachment SHA-256 hashes**), calculate a **Phishing Risk Score (0–100)**, and export structured JSON/CSV triage reports.

---

## Features
- **Header & Authentication Parsing:** Extracts `From`, `Reply-To`, `Return-Path`, `Subject`, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC`) using Python's built-in `email` library.
- **Spoofing & Mismatch Detection:** Flags domain mismatches between `From`, `Reply-To`, and `Return-Path` headers.
- **IOC Extraction:** Uses regular expressions to pull embedded URLs (flagging raw IP links and URL shorteners) and computes **SHA-256 hashes** for any attached files.
- **Urgency & Risk Scoring:** Assigns weighted risk points across technical and social-engineering indicators to classify emails as `LOW (Clean)`, `MEDIUM (Suspicious)`, or `HIGH (Likely Phishing)`.
- **Structured Reporting:** Exports triage-ready `triage_report.json` and `triage_report.csv` files inside `reports/`.

---

## Usage
```bash
git clone [https://github.com/nagpureprajwal10-cell/phishing-email-triage.git](https://github.com/nagpureprajwal10-cell/phishing-email-triage.git)
cd phishing-email-triage
python3 phishing_analyzer.py -f sample_phishing.eml -o reports
```

---

## Demo Output
![Phishing Email Triage Terminal Output](demo_output.png)

### Risk Scoring Breakdown
| Indicator | Points Added | Example Trigger |
|---|---|---|
| **Authentication Failure** | `+20` each | `SPF=FAIL`, `DKIM=FAIL`, `DMARC=FAIL` |
| **Raw IP-Based URL** | `+20` | `http://198.51.100.44/login-verify` |
| **From / Reply-To Mismatch** | `+15` | `yourbank-support.example` vs `malicious-drop.example` |
| **From / Return-Path Mismatch** | `+10` | `yourbank-support.example` vs `mailer-unknown.example` |
| **URL Shortener** | `+10` | `https://bit.ly/3fake-reset-link` |
| **Urgency Language** | `+10` | `"urgent"`, `"suspended"`, `"verify immediately"` |

*(Scores are capped at `100`; `>= 60` triggers **HIGH (Likely Phishing)**, `30–59` triggers **MEDIUM (Suspicious)**, and `< 30` is **LOW (Clean)**.)*

---

## SOC L1 Response Workflow
1. **Verify & Isolate:** Confirm the verdict and extracted URLs in `reports/triage_report.json`; do not click links directly—detonate/inspect them in an isolated sandbox or threat-intelligence platform.
2. **Block IOCs:** Submit confirmed malicious sender domains, IPs (`203.0.113.88`), URLs, and attachment SHA-256 hashes to email gateway and firewall blocklists.
3. **Hunt & Remediate:** Search mail logs for other recipients who received the same `Subject` or `Return-Path`, purge the email from mailboxes, and force credential resets for any user who clicked the link.

---

## Disclaimer
The sample file (`sample_phishing.eml`) uses synthetic `.example` domains and RFC 5737 documentation IP addresses (`198.51.100.44`, `203.0.113.88`) created solely for education, detection engineering, and portfolio demonstration purposes.
