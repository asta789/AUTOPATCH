import os
import sys
import shutil
import tempfile
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import git

# Allow importing Member 2's analyzer from ../analyzer when ready
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

try:
    from analyzer.scanner import scan_repository
    ANALYZER_READY = True
except ImportError:
    ANALYZER_READY = False

app = FastAPI(
    title="AutoPatch Backend API",
    description="Clones public GitHub repositories and runs static security analysis.",
    version="1.0.0"
)

# Allow Member 3's React frontend (from another laptop) to connect
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    repository_url: str

def extract_repo_name(url: str) -> str:
    path = urlparse(url.rstrip("/")).path
    name = path.split("/")[-1]
    return name[:-4] if name.endswith(".git") else name

@app.get("/")
def health_check():
    return {
        "status": "online",
        "analyzer_connected": ANALYZER_READY
    }

@app.post("/api/scan")
def scan_github_repo(request: ScanRequest):
    url = request.repository_url.strip()

    # 1. Validate GitHub URL
    if not url.startswith("https://github.com/") or len(url.split("/")) < 5:
        raise HTTPException(
            status_code=400,
            detail="Invalid URL. Provide a public GitHub repository URL like https://github.com/user/repo"
        )

    repo_name = extract_repo_name(url)
    temp_dir = tempfile.mkdtemp(prefix="autopatch_")

    try:
        # 2. Clone the repository (shallow clone for speed)
        try:
            git.Repo.clone_from(url, temp_dir, depth=1)
        except git.exc.GitCommandError as e:
            raise HTTPException(
                status_code=400,
                detail=f"Failed to clone repository. Ensure it is public and exists. ({str(e)})"
            )

        # 3. Run Member 2's analyzer (or temporary mock if Member 2 isn't merged yet)
        if ANALYZER_READY:
            result = scan_repository(temp_dir)
            result["repository"] = repo_name
            return result
        else:
            # Temporary mock response so you and Member 3 can test end-to-end immediately
            return {
                "status": "completed",
                "repository": repo_name,
                "total_issues": 2,
                "issues": [
                    {
                        "file": "app.py",
                        "line": 12,
                        "severity": "HIGH",
                        "type": "B105: hardcoded_password_string",
                        "description": "[MOCK DATA - Waiting for Member 2] Possible hardcoded password found."
                    },
                    {
                        "file": "utils.py",
                        "line": 27,
                        "severity": "MEDIUM",
                        "type": "B307: eval",
                        "description": "[MOCK DATA - Waiting for Member 2] Use of insecure eval() detected."
                    }
                ]
            }

    finally:
        # 4. Always delete the temporary cloned folder
        shutil.rmtree(temp_dir, ignore_errors=True)