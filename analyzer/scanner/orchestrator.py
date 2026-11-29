from pathlib import Path
from scanner.ast_scanner import run_ast_checks
from scanner.bandit_scanner import run_bandit
from scanner.collector import collect_python_files

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

def _normalize_and_dedupe(raw_findings):
    cleaned = []
    seen = set()

    for item in raw_findings:
        sev = str(item.get("severity", "MEDIUM")).upper()
        if sev not in VALID_SEVERITIES:
            sev = "MEDIUM"

        finding = {
            "file": str(item.get("file", "")),
            "line": item.get("line"),
            "severity": sev,
            "type": str(item.get("type", "Issue")),
            "description": str(item.get("description", "")),
            "tool": str(item.get("tool", "Unknown"))
        }

        key = (finding["file"], finding["line"], finding["type"], finding["description"])
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(finding)

    return cleaned

def scan_repository(repository_path):
    root = Path(repository_path).resolve()
    repo_name = root.name

    try:
        files = collect_python_files(root)
    except ValueError:
        return {
            "repository": repo_name,
            "status": "failed",
            "total_issues": 0,
            "issues": []
        }

    findings = []
    findings.extend(run_bandit(root, files))
    findings.extend(run_ast_checks(root, files))
    issues = _normalize_and_dedupe(findings)

    return {
        "repository": repo_name,
        "status": "completed",
        "total_issues": len(issues),
        "issues": issues
    }