#!/usr/bin/env python3
"""
AegisScan — lightweight static pattern scanner for Solidity to help auditors.
Not a replacement for Slither/Mythril, but a fast pre-scan that highlights
suspicious patterns and prints recommendations.

Usage:
    python aegisscan.py path/to/contract.sol [--json out.json] [--md out.md]

Outputs a simple JSON or Markdown report.
"""
import re
import sys
import json
from pathlib import Path
from datetime import datetime
import argparse

# Simple rules: pattern -> (title, severity, description, swc)
RULES = [
    (r"\\btx\\.origin\\b", "Use of tx.origin", "tx.origin usage can lead to phishing-type attacks. Prefer msg.sender.", "SWC-107"),
    (r"\\.call\\(", "Low-level .call usage", "Low level call without checks may fail silently or be used for reentrancy. Audit intent and return checks.", "SWC-107"),
    (r"\\.delegatecall\\(", "delegatecall usage", "delegatecall executes code in caller's context — risky in upgradeable proxies or untrusted inputs.", "SWC-116"),
    (r"transfer\\(", "use of transfer()", "Using transfer() may fail due to gas changes — consider call with gas or checks.", "SWC-121"),
    (r"\\bunchecked\\b", "Unchecked block", "unchecked blocks bypass overflow checks — ensure values are safe or validated.", "SWC-101"),
    (r"reentr(y|an)cy|nonReentrant", "Reentrancy related token", "Look for patterns that either indicate attempts to mitigate or suspicious code that could allow reentrancy.", "SWC-107"),
    (r"address\\(.+\\)\\.balance", "Reading external balances", "Reading balances of other contracts can be misleading in presence of tokens with hooks.", "SWC-110"),
    (r"call\\(value:", "call{value:", "External call with value detected — check for proper checks-effects-interactions.", "SWC-107"),
    (r"constructor\\s*\\(", "Constructor present", "Check for initialization logic for upgradeable proxies (should be initializer instead).", "SWC-116"),
    (r"initialize\\s*\\(", "Initializer function", "Initializer used? Verify against proxy pattern and access control.", "SWC-116"),
    (r"\\bpublic\\b.*\\b(uint|int|bool|string|address)\\b", "Public variable", "Public variables expose storage getters; verify sensitivity.", "SWC-120"),
    (r"selfdestruct|suicide", "Self-destruct usage", "Contract allows self-destruct — evaluate intended behavior and access control.", "SWC-110"),
]

# Extra heuristic: external call before state update
EXTERNAL_CALL_RE = re.compile(r"(\\.call\\(|\\.delegatecall\\(|\\.transfer\\(|call\\{value:)")
STATE_ASSIGN_RE = re.compile(r"\\b(_?storage|mapping|balances|_balances|balances\\[\\w+\\])\\b|=\\s*\\w+;")

def load_contract_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")

def find_patterns(text: str, path_str: str):
    findings = []
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        for pattern, title, desc, swc in RULES:
            if re.search(pattern, line):
                findings.append({
                    "file": path_str,
                    "line": i,
                    "snippet": line.strip(),
                    "pattern": pattern,
                    "title": title,
                    "description": desc,
                    "swc": swc,
                    "severity": guess_severity(title),
                })
    # heuristic: external call followed by no immediate state write within next 6 lines -> possible CEI violation
    for i, line in enumerate(lines):
        if EXTERNAL_CALL_RE.search(line):
            # look next 6 lines for state write
            window = "\\n".join(lines[i:i+7])
            if not re.search(r"\\b(balance|balances|_balances|stateVar|=|-=|\\+=)\\b", window):
                findings.append({
                    "file": path_str,
                    "line": i+1,
                    "snippet": line.strip(),
                    "pattern": "external_call_before_state_update",
                    "title": "External call without nearby state update",
                    "description": "External call found, but no obvious state update nearby — check checks-effects-interactions.",
                    "swc": "SWC-107",
                    "severity": "Medium",
                })
    return findings

def guess_severity(title: str):
    title = title.lower()
    if "reentrancy" in title or "delegatecall" in title or "self-destruct" in title:
        return "High"
    if "tx.origin" in title or "low-level" in title or "external call" in title:
        return "Medium"
    return "Low"

def scan(path: Path):
    all_findings = []
    if path.is_dir():
        files = list(path.rglob("*.sol"))
    else:
        files = [path]
    for f in files:
        txt = load_contract_text(f)
        findings = find_patterns(txt, str(f))
        all_findings.extend(findings)
    return all_findings

def to_markdown(findings, project_name="AegisScan Report"):
    md = []
    md.append(f"# {project_name}\\n")
    md.append(f"_Generated: {datetime.utcnow().isoformat()}Z_\\n")
    if not findings:
        md.append("## ✅ No suspicious patterns found by AegisScan (manual review still required)\\n")
        return "\\n".join(md)
    md.append("## Findings\\n")
    for idx, f in enumerate(findings, start=1):
        md.append(f"### {idx}. {f['title']} — **{f['severity']}**\\n")
        md.append(f"- **File:** `{f['file']}`\\n")
        md.append(f"- **Line:** {f['line']}\\n")
        md.append(f"- **SWC hint:** {f['swc']}\\n")
        md.append(f"- **Snippet:** `{f['snippet']}`\\n")
        md.append(f"- **Description:** {f['description']}\\n")
        md.append("\\n")
    return "\\n".join(md)

def to_json(findings):
    return json.dumps({
        "generated": datetime.utcnow().isoformat() + "Z",
        "findings": findings
    }, indent=2)

def main():
    parser = argparse.ArgumentParser(description="AegisScan — lightweight Solidity pattern scanner")
    parser.add_argument("path", help="File or directory to scan")
    parser.add_argument("--json", help="Write JSON output to file")
    parser.add_argument("--md", help="Write Markdown output to file")
    args = parser.parse_args()

    path = Path(args.path)
    if not path.exists():
        print("Path not found:", path)
        sys.exit(2)

    findings = scan(path)
    print(f"Scanned {path}. Findings: {len(findings)}")
    for f in findings[:10]:
        print(f"- {f['title']} (line {f['line']}) : {f['snippet'][:100]}")

    if args.json:
        Path(args.json).write_text(to_json(findings), encoding="utf-8")
        print("Wrote JSON:", args.json)
    if args.md:
        Path(args.md).write_text(to_markdown(findings, project_name=f"AegisScan report for {path.name}"), encoding="utf-8")
        print("Wrote MD:", args.md)

if __name__ == "__main__":
    main()
