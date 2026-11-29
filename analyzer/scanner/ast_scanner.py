import ast
from pathlib import Path

DANGEROUS_CALLS = {"eval", "exec"}
SECRET_NAMES = {"api_key", "secret_key", "password", "passwd", "secret", "token"}

def run_ast_checks(repo_path, rel_files):
    root = Path(repo_path).resolve()
    findings = []

    for rel_file in rel_files:
        full_path = root / rel_file
        try:
            source = full_path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=rel_file)
        except SyntaxError as exc:
            findings.append({
                "file": rel_file,
                "line": exc.lineno or 1,
                "severity": "MEDIUM",
                "type": "Syntax Error",
                "description": f"Syntax error in Python source: {exc.msg}",
                "tool": "AST"
            })
            continue
        except OSError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_CALLS:
                findings.append({
                    "file": rel_file,
                    "line": getattr(node, "lineno", None),
                    "severity": "HIGH",
                    "type": "Dangerous Function Call",
                    "description": f"Use of {node.func.id}() can execute arbitrary code.",
                    "tool": "AST"
                })
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                if node.value.value.strip():
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id.lower() in SECRET_NAMES:
                            findings.append({
                                "file": rel_file,
                                "line": getattr(node, "lineno", None),
                                "severity": "HIGH",
                                "type": "Hardcoded Secret",
                                "description": f"Literal string assigned to '{target.id}'.",
                                "tool": "AST"
                            })

    return findings