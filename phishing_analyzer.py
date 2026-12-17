#!/usr/bin/env python3
"""
Phishing Email & Malicious URL Triage Tool
Parses raw .eml files to extract headers, validate SPF/DKIM/DMARC indicators,
extract URLs & attachment SHA-256 hashes, and calculate a phishing risk score.
"""

import argparse
import csv
import email
import hashlib
import json
import re
from email import policy
from pathlib import Path

URL_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
IP_URL_REGEX = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE)
URGENCY_KEYWORDS = ["urgent", "suspended", "verify immediately", "24 hours", "account lock", "confirm your password"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"]


def get_domain(addr: str) -> str:
    if "@" in addr:
        return addr.split("@")[-1].strip("<> ").lower()
    return ""


def analyze_eml(eml_path: Path):
    raw_bytes = eml_path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    subject = msg.get("Subject", "")
    auth_results = msg.get("Authentication-Results", "").lower()

    body = ""
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get("Content-Disposition", ""))
            if "attachment" in disposition:
                payload = part.get_payload(decode=True) or b""
                attachments.append({
                    "filename": part.get_filename() or "unknown",
                    "sha256": hashlib.sha256(payload).hexdigest(),
                })
            elif part.get_content_type() == "text/plain":
                body += part.get_content()
    else:
        body = msg.get_content()

    urls = sorted(set(URL_REGEX.findall(body)))

    # Scoring & Indicators
    score = 0
    flags = []

    for check in ("spf=fail", "dkim=fail", "dmarc=fail"):
        if check in auth_results:
            score += 20
            flags.append(f"Auth failure detected: {check.upper()}")

    from_domain = get_domain(from_hdr)
    reply_domain = get_domain(reply_to)
    return_domain = get_domain(return_path)

    if reply_domain and from_domain and reply_domain != from_domain:
        score += 15
        flags.append(f"From/Reply-To domain mismatch ({from_domain} vs {reply_domain})")

    if return_domain and from_domain and return_domain != from_domain:
        score += 10
        flags.append(f"From/Return-Path domain mismatch ({from_domain} vs {return_domain})")

    if any(IP_URL_REGEX.match(u) for u in urls):
        score += 20
        flags.append("Raw IP-based URL detected in email body")

    if any(any(s in u.lower() for s in SHORTENERS) for u in urls):
        score += 10
        flags.append("URL shortener detected in email body")

    combined_text = f"{subject} {body}".lower()
    matched_urgency = [k for k in URGENCY_KEYWORDS if k in combined_text]
    if matched_urgency:
        score += 10
        flags.append(f"Urgency language detected: {', '.join(matched_urgency)}")

    verdict = "HIGH (Likely Phishing)" if score >= 60 else ("MEDIUM (Suspicious)" if score >= 30 else "LOW (Clean)")

    return {
        "file": eml_path.name,
        "from": from_hdr,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": subject,
        "urls": urls,
        "attachments": attachments,
        "risk_score": min(score, 100),
        "verdict": verdict,
        "flags": flags,
    }


def export_reports(result: dict, output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "triage_report.json"
    csv_path = output_dir / "triage_report.csv"

    with json_path.open("w", encoding="utf-8") as jf:
        json.dump(result, jf, indent=2)

    flat_row = {
        "file": result["file"],
        "from": result["from"],
        "reply_to": result["reply_to"],
        "subject": result["subject"],
        "risk_score": result["risk_score"],
        "verdict": result["verdict"],
        "urls": "; ".join(result["urls"]),
        "flags": "; ".join(result["flags"]),
    }
    with csv_path.open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=list(flat_row.keys()))
        writer.writeheader()
        writer.writerow(flat_row)

    return json_path, csv_path


def main():
    parser = argparse.ArgumentParser(description="Phishing Email & Malicious URL Triage Tool")
    parser.add_argument("-f", "--file", required=True, help="Path to .eml file")
    parser.add_argument("-o", "--output", default="reports", help="Output directory")
    args = parser.parse_args()

    eml_path = Path(args.file)
    result = analyze_eml(eml_path)

    print(f"[+] Triaging Email: {result['file']}")
    print(f"[+] Subject       : {result['subject']}")
    print(f"[+] From          : {result['from']}")
    print(f"[+] Reply-To      : {result['reply_to']}")
    print(f"[+] Risk Score    : {result['risk_score']}/100  -->  [{result['verdict']}]\n")

    print("[!] Red Flags Detected:")
    for flag in result["flags"]:
        print(f"    - {flag}")

    print("\n[+] Extracted URLs (IOCs):")
    for u in result["urls"]:
        print(f"    - {u}")

    json_path, csv_path = export_reports(result, Path(args.output))
    print(f"\n[✓] Reports exported to:\n    - {json_path}\n    - {csv_path}")


if __name__ == "__main__":
    main()
