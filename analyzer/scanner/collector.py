import os
from pathlib import Path

IGNORED_DIRS = {
    ".git", ".venv", "venv", "__pycache__",
    "node_modules", "dist", "build", ".idea", "pycache"
}
MAX_FILE_SIZE = 1024 * 1024

def is_valid_python_file(file_path):
    try:
        if not file_path.is_file() or file_path.is_symlink():
            return False
        if file_path.stat().st_size > MAX_FILE_SIZE:
            return False
        with open(file_path, "rb") as f:
            chunk = f.read(1024)
            if b"\x00" in chunk:
                return False
        return True
    except OSError:
        return False

def collect_python_files(repo_path):
    root = Path(repo_path).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Invalid repository path: {repo_path}")

    collected = []
    for current_root, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for filename in sorted(files):
            if filename.endswith(".py"):
                full_path = Path(current_root) / filename
                if is_valid_python_file(full_path):
                    rel_path = full_path.relative_to(root).as_posix()
                    collected.append(rel_path)
    return collected