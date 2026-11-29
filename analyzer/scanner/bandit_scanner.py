import json
import subprocess
import sys
from pathlib import Path

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

def run_bandit(repo_path, rel_files):
    if not rel_files:
        return []

    root = Path(repo_path).resolve()
    cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", "-r", "."]
    proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=60)

    if not proc.stdout.strip():
        return []

    data = json.loads(proc.stdout)
    allowed = set(rel_files)
    findings = []

    for item in data.get("results", []):
        raw_file = item.get("filename", "")
        rel_file = Path(raw_file).as_posix().lstrip("./")
        if rel_file not in allowed:
            continue

        sev = str(item.get("issue_severity", "MEDIUM")).upper()
        if sev not in VALID_SEVERITIES:
            sev = "MEDIUM"

        findings.append({
            "file": rel_file,
            "line": item.get("line_number"),
            "severity": sev,
            "type": item.get("test_name", "Security Issue").replace("_", " ").title(),
            "description": item.get("issue_text", "Potential security issue detected."),
            "tool": "Bandit"
        })

    return findings