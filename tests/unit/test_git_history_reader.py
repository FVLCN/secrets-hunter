import unittest
from pathlib import Path
from unittest.mock import patch

from secrets_hunter.scanning.cancellation import ScanCancellation
from secrets_hunter.scanning.failures import OperationalScanError
from secrets_hunter.scanning.modes.git_history.process import GitProcessRunner
from secrets_hunter.scanning.modes.git_history.reader import GitHistoryReader
from secrets_hunter.scanning.read_result import SourceBytes, SourceReadFailure


COMMIT_SHA = "a" * 40


class TestGitHistoryReader(unittest.TestCase):
    def setUp(self):
        root = Path.cwd()
        self.run_git = self.enterContext(patch.object(GitProcessRunner, "run"))
        self.run_git.return_value = bytes(root) + b"\n"
        self.reader = GitHistoryReader(
            root,
            max_source_bytes=1024,
            source_timeout_seconds=5,
            cancellation=ScanCancellation(),
        )
        # The constructor has already looked up the repository root.
        self.run_git.reset_mock()

    def test_list_commits_bounds_count_and_treats_revset_as_operand(self):
        self.run_git.return_value = f"{COMMIT_SHA}\n".encode()

        commits = self.reader.list_commits("--all", max_count=1)

        self.assertEqual(commits, [COMMIT_SHA])
        self.assertEqual(
            self.run_git.call_args.args[0],
            ["rev-list", "--reverse", "--max-count", "1", "--end-of-options", "--all"],
        )

    def test_list_changed_files_preserves_newlines_in_paths(self):
        self.run_git.return_value = b"one.env\0line\nbreak.env\0"

        self.assertEqual(
            self.reader.list_changed_files(COMMIT_SHA),
            ["one.env", "line\nbreak.env"],
        )
        self.assertIn("-z", self.run_git.call_args.args[0])

    def test_list_added_lines_parses_zero_context_hunks(self):
        replacement = b"@@ -4 +4 @@\n-old\n+new\n"
        insertion = b"@@ -8,0 +9,3 @@\n+alpha\n+beta\n+gamma\n"
        deletion = b"@@ -12,2 +11,0 @@\n-old-a\n-old-b\n"

        cases = (
            ("omitted count means one", replacement, {4}),
            ("three inserted lines", insertion, {9, 10, 11}),
            ("deletion only", deletion, set()),
            ("two separate hunks", replacement + insertion, {4, 9, 10, 11}),
        )
        for name, diff, expected in cases:
            with self.subTest(case=name):
                self.run_git.return_value = diff
                self.assertEqual(self.reader.list_added_lines(COMMIT_SHA, "one.env"), expected)
                self.assertIn("--unified=0", self.run_git.call_args.args[0])

    def test_read_blob_returns_source_bytes(self):
        self.run_git.side_effect = [b"4\n", b"data"]

        result = self.reader.read_blob(COMMIT_SHA, "one.env")

        self.assertEqual(result, SourceBytes(b"data"))

    def test_missing_blob_returns_source_read_failure(self):
        self.run_git.side_effect = OperationalScanError("missing object")

        result = self.reader.read_blob(COMMIT_SHA, "missing.env")

        self.assertIsInstance(result, SourceReadFailure)
        self.assertIn("missing object", result.message)
        self.run_git.assert_called_once()
        self.assertEqual(
            self.run_git.call_args.args[0],
            ["cat-file", "-s", f"{COMMIT_SHA}:missing.env"],
        )

    def test_invalid_commit_rejected_before_running_git(self):
        for method, args in (
            (self.reader.list_changed_files, ()),
            (self.reader.read_blob, ("one.env",)),
            (self.reader.list_added_lines, ("one.env",)),
        ):
            with self.subTest(method=method.__name__):
                with self.assertRaises(ValueError):
                    method("--help", *args)
                self.run_git.assert_not_called()
