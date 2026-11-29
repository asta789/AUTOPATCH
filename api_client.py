import time
from typing import Any, Dict, List, Optional
import requests

API_BASE_URL = "http://localhost:8000/api"


class AutoPatchClient:
    """Connects the Python Streamlit frontend to the FastAPI backend."""

    def __init__(self, base_url: str = API_BASE_URL, token: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})
        if token:
            self.session.headers.update({"Authorization": f"Bearer {token}"})

    def check_health(self) -> bool:
        """Verify if FastAPI backend is reachable."""
        try:
            res = self.session.get(f"{self.base_url}/health", timeout=3)
            return res.status_code == 200
        except requests.RequestException:
            return False

    def start_scan(self, repo_url: str, branch: str = "main") -> str:
        """POST /api/scans -> Starts background scan and returns scan_id."""
        response = self.session.post(
            f"{self.base_url}/scans",
            json={"repo_url": repo_url, "branch": branch},
            timeout=15,
        )
        response.raise_for_status()
        return response.json()["scan_id"]

    def get_scan_status(self, scan_id: str) -> Dict[str, Any]:
        """GET /api/scans/{scan_id}/status -> Polls current agent pipeline stage."""
        response = self.session.get(
            f"{self.base_url}/scans/{scan_id}/status",
            timeout=10,
        )
        response.raise_for_status()
        return response.json()

    def approve_patch(self, scan_id: str, issue_id: str) -> str:
        """POST /api/scans/{scan_id}/issues/{issue_id}/approve -> Opens GitHub PR."""
        response = self.session.post(
            f"{self.base_url}/scans/{scan_id}/issues/{issue_id}/approve",
            timeout=20,
        )
        response.raise_for_status()
        return response.json()["pr_url"]

    def reject_patch(self, scan_id: str, issue_id: str) -> None:
        """POST /api/scans/{scan_id}/issues/{issue_id}/reject -> Dismisses fix."""
        response = self.session.post(
            f"{self.base_url}/scans/{scan_id}/issues/{issue_id}/reject",
            timeout=10,
        )
        response.raise_for_status()