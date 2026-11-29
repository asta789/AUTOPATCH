import unittest
from pathlib import Path
from scanner.orchestrator import scan_repository

BASE = Path(__file__).resolve().parent.parent / "sample_repositories"

class TestScanner(unittest.TestCase):
    def test_vulnerable_repo_finds_issues(self):
        res = scan_repository(BASE / "vulnerable_sample")
        self.assertEqual(res["status"], "completed")
        self.assertGreater(res["total_issues"], 0)
        for item in res["issues"]:
            self.assertTrue({"file", "line", "severity", "type", "description", "tool"}.issubset(item.keys()))

    def test_safe_repo_has_zero_issues(self):
        res = scan_repository(BASE / "safe_sample")
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["total_issues"], 0)

    def test_missing_path_fails_cleanly(self):
        res = scan_repository(BASE / "does_not_exist")
        self.assertEqual(res["status"], "failed")
        self.assertEqual(res["total_issues"], 0)

if __name__ == "__main__":
    unittest.main()