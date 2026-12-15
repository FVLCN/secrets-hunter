import unittest
from pathlib import Path
from unittest.mock import patch

from secrets_hunter.scanning.cancellation import ScanCancellation
from secrets_hunter.scanning.failures import OperationalScanError
from secrets_hunter.scanning.modes.git_history.process import GitProcessRunner
from secrets_hunter.scanning.modes.git_history.reader import GitHistoryReader, StagedChange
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

    def test_repository_root_preserves_trailing_whitespace(self):
        for suffix in (" ", "\t", "\n"):
            with self.subTest(suffix=suffix):
                root = Path.cwd() / f"repo{suffix}"
                self.run_git.return_value = bytes(root) + b"\n"

                self.assertEqual(
                    self.reader._find_repo_root(Path.cwd()),
                    root,
                )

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

    def test_staged_changes_preserve_paths_and_select_changed_regular_files(self):
        for width in (40, 64):
            with self.subTest(width=width):
                old, new, zero = "a" * width, "b" * width, "0" * width
                self.run_git.return_value = (
                    f":000000 100644 {zero} {new} A\0new.js\0"
                    f":100644 100644 {old} {new} R085\0old.js\0line\nbreak.js\0"
                    f":100644 100644 {old} {old} C100\0src.js\0copy.js\0"
                    f":100644 100644 {old} {old} R100\0a.js\0b.js\0"
                    f":100644 100755 {old} {old} M\0mode.js\0"
                    f":100644 000000 {old} {zero} D\0gone.js\0"
                    f":100644 120000 {old} {new} T\0link\0"
                    f":000000 160000 {zero} {new} A\0module\0"
                ).encode()
                self.assertEqual(self.reader.list_staged_changes(), [
                    StagedChange("new.js", None, new),
                    StagedChange("line\nbreak.js", old, new),
                    StagedChange("copy.js", None, old),
                ])

    def test_incomplete_or_unmerged_index_fails_closed(self):
        zero = "0" * 40
        for record in (
            "bad header\0file\0",
            f":000000 100644 {zero} {COMMIT_SHA} A\0truncated",
            f":100644 100644 {COMMIT_SHA} {COMMIT_SHA} R100\0old\0",
            f":000000 000000 {zero} {zero} U\0conflict.js\0",
        ):
            with self.subTest(record=record), self.assertRaises(OperationalScanError):
                self.run_git.return_value = record.encode()
                self.reader.list_staged_changes()

    def test_staged_hunks_use_the_captured_blob_ids(self):
        new = "b" * 40
        self.assertIsNone(self.reader.staged_added_lines(StagedChange("f", None, new)))
        self.run_git.assert_not_called()
        self.run_git.return_value = b"@@ -2 +2 @@\n-old\n+new\r@@ -0,0 +99 @@\n"
        change = StagedChange("f", COMMIT_SHA, new)
        self.assertEqual(self.reader.staged_added_lines(change), {2})
        self.assertEqual(self.run_git.call_args.args[0][-3:], [COMMIT_SHA, new, "--"])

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

    def test_invalid_object_id_rejected_before_running_git(self):
        for method, args in (
            (self.reader.list_changed_files, ()),
            (self.reader.read_blob, ("one.env",)),
            (self.reader.read_blob_by_oid, ()),
            (self.reader.list_added_lines, ("one.env",)),
        ):
            with self.subTest(method=method.__name__):
                with self.assertRaises(ValueError):
                    method("--help", *args)
                self.run_git.assert_not_called()
