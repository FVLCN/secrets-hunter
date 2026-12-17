import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from benchmark.fixtures import load_docs_theme_api_key
from secrets_hunter import GitHistorySource, SecretsHunter
from secrets_hunter.models import GitIndexLocation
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
            (repo / ".gitattributes").write_text(
                "feature.js -diff\n", encoding="utf-8"
            )
            git(repo, "add", "--", "base.js", ".gitattributes")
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


class TestStagedGit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entry, cls.body = load_docs_theme_api_key()

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
            GIT_ATTR_NOSYSTEM="1", XDG_CONFIG_HOME=str(self.root / "xdg"),
        )
        self.enterContext(patch.dict(os.environ, env, clear=True))
        self.repo = self.root / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q")
        self.source = self.repo / self.entry.file
        self.source.parent.mkdir(parents=True)

    def stage(self, text):
        self.source.write_text(text, encoding="utf-8")
        git(self.repo, "add", "--", self.entry.file)

    def scan(self, target, expected_exit, *flags):
        output = self.root / "report.json"
        proc = run_scan_cli("git", target, output, "--staged", "--fail-on-findings", *flags)
        self.assertEqual(proc.returncode, expected_exit, msg=proc.stderr)
        raw = output.read_text(encoding="utf-8")
        self.assertNotIn(self.entry.value, raw)
        report = json.loads(raw)
        self.assertEqual(report["scan"]["source"], {
            "kind": "git", "target": str(target), "staged": True,
        })
        return report

    def test_first_commit_scans_missing_target_from_index(self):
        self.stage(self.body)
        (self.repo / "other.js").write_text(self.body, encoding="utf-8")
        git(self.repo, "add", "--", "other.js")
        self.source.unlink()
        self.source.parent.rmdir()

        report = self.scan(self.source, 2)
        self.assertEqual(report["scan"]["items"]["total"], 1)
        finding, = report["findings"]
        self.assertEqual(finding["location"], {
            "path": self.entry.file, "line": 2, "staged": True,
        })
        self.assertEqual(finding["match"], "***MASKED***")
        self.assertEqual(finding["context"], "***MASKED***")

    def test_only_added_line_in_hook_index_is_reported(self):
        self.stage(self.body)
        git(self.repo, "commit", "-qm", "Baseline")
        with patch.dict(os.environ, GIT_INDEX_FILE=str(self.root / "hook-index")):
            git(self.repo, "read-tree", "HEAD")
            self.stage(self.body + self.body.replace("const config", "const extra"))
            self.source.write_text("// working tree only\n", encoding="utf-8")
            result = SecretsHunter().scan(GitHistorySource(self.repo, staged=True))

        self.assertTrue(result.complete, result.failures)
        finding, = result.findings
        self.assertEqual(finding.location, GitIndexLocation(path=self.entry.file, line=5))
        self.assertEqual(finding.match, self.entry.value)

    def test_deletion_only_does_not_report_unchanged_or_unstaged_keys(self):
        self.stage(self.body + "// remove me\n")
        git(self.repo, "commit", "-qm", "Baseline")
        self.stage(self.body)
        self.source.write_text(self.body * 2, encoding="utf-8")

        for env in ({}, {"GIT_DIFF_OPTS": "-u3"}):
            with self.subTest(env=env), patch.dict(os.environ, env):
                report = self.scan(self.repo, 0)
                self.assertEqual(report["scan"]["items"]["successful"], 1)
                self.assertEqual(report["reporting"]["detected_findings"], 0)

    def test_pure_rename_intent_to_add_and_ignored_file_produce_no_work(self):
        self.stage(self.body)
        git(self.repo, "commit", "-qm", "Baseline")
        git(self.repo, "mv", "--", self.entry.file, "renamed.js")
        (self.repo / "pending.js").write_text(self.body, encoding="utf-8")
        git(self.repo, "add", "-N", "--", "pending.js")
        (self.repo / "ignored.bin").write_bytes(b"ignored\n")
        git(self.repo, "add", "--", "ignored.bin")

        report = self.scan(self.repo, 0)
        self.assertEqual(report["scan"]["items"]["total"], 0)
        self.assertEqual(report["findings"], [])

    def test_oversized_staged_blob_fails_with_index_label(self):
        self.stage(self.body + " " * 1024)
        report = self.scan(self.repo, 1, "--max-source-bytes", "512")
        self.assertEqual(report["scan"]["status"], "failed")
        failure, = report["scan"]["failures"]
        self.assertEqual(failure["label"], f"staged:{self.entry.file}")
        self.assertIn("maximum is 512 bytes", failure["message"])


if __name__ == "__main__":
    unittest.main()
