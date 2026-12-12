import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from benchmark.fixtures import load_docs_theme_api_key
from tests.func.helpers import run_scan_cli


def git(repo, *args):
    return subprocess.run(
        [
            "git",
            "-c", "user.name=E2E",
            "-c", "user.email=e2e@example.invalid",
            "-c", "commit.gpgSign=false",
            "-c", f"core.hooksPath={repo.parent / 'hooks'}",
            *args,
        ],
        cwd=repo, check=True, capture_output=True, text=True, timeout=30,
    ).stdout.strip()


class TestGitHistoryCLI(unittest.TestCase):
    def test_git_history_reports_removed_key_at_introducing_commit(self):
        entry, input_with_key = load_docs_theme_api_key()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            report_path = root / "report.json"

            git(repo, "init", "-q")
            source = repo / entry.file
            source.parent.mkdir(parents=True)
            source.write_text(input_with_key, encoding="utf-8")
            git(repo, "add", "--", entry.file)
            git(repo, "commit", "-qm", "Add docs configuration")
            added_sha = git(repo, "rev-parse", "HEAD")

            source.write_text("const config = {\n};\n", encoding="utf-8")
            git(repo, "add", "--", entry.file)
            git(repo, "commit", "-qm", "Remove API key")
            self.assertNotIn(entry.value, git(repo, "show", f"HEAD:{entry.file}"))

            result = run_scan_cli("git", repo, report_path, "--revset", "HEAD", "--fail-on-findings")
            self.assertEqual(result.returncode, 2, msg=result.stderr)
            raw_report = report_path.read_text(encoding="utf-8")

        self.assertNotIn(entry.value, raw_report)
        report = json.loads(raw_report)
        self.assertEqual(report["scan"]["status"], "complete")
        self.assertEqual(report["reporting"]["detected_findings"], 1)
        self.assertEqual(report["reporting"]["reported_findings"], 1)
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["location"], {
            "path": entry.file,
            "line": 2,
            "commit_sha": added_sha,
        })
        self.assertEqual(finding["associated_name"], entry.expected_associated_name)
        self.assertEqual(finding["decision"]["disposition"], entry.expected_disposition.value)
        self.assertEqual(finding["match"], "***MASKED***")
        self.assertEqual(finding["context"], "***MASKED***")

    def test_git_range_reports_only_findings_introduced_after_base(self):
        _, input_with_key = load_docs_theme_api_key()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            git(repo, "init", "-q", "-b", "main")
            (repo / "base.js").write_text(input_with_key, encoding="utf-8")
            git(repo, "add", "--", "base.js")
            git(repo, "commit", "-qm", "Add base configuration")

            git(repo, "checkout", "-qb", "feature")
            (repo / "feature.js").write_text(input_with_key, encoding="utf-8")
            git(repo, "add", "--", "feature.js")
            git(repo, "commit", "-qm", "Add feature configuration")
            feature_sha = git(repo, "rev-parse", "HEAD")
            git(repo, "commit", "--allow-empty", "-qm", "Advance tip")

            report_path = root / "report.json"
            result = run_scan_cli("git", repo, report_path, "--revset", "main..HEAD", "--fail-on-findings")
            self.assertEqual(result.returncode, 2, msg=result.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(report["scan"]["status"], "complete")
        self.assertEqual(
            [finding["location"] for finding in report["findings"]],
            [{"path": "feature.js", "line": 2, "commit_sha": feature_sha}],
        )


if __name__ == "__main__":
    unittest.main()
