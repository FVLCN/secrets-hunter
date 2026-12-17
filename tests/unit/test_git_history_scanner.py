import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from secrets_hunter import BUILTIN_SCAN_MODE_REGISTRY, GitHistorySource
from secrets_hunter.config import DEFAULT_SCAN_OPTIONS
from secrets_hunter.models import Finding, GitLocation, ScanFailure, ScanResult
from secrets_hunter.scanning.cancellation import ScanCancellation, ScanCancelledError
from secrets_hunter.scanning.content_safety import DEFAULT_CONTENT_SAFETY_POLICY
from secrets_hunter.scanning.content_validator import TextContentValidator
from secrets_hunter.scanning.control import ScanControl
from secrets_hunter.scanning.modes.git_history.reader import GitHistoryReader, StagedChange
from secrets_hunter.scanning.modes.git_history.scanner import GitBlobRef, GitHistoryScanner
from secrets_hunter.scanning.path_filter import PathFilter
from secrets_hunter.scanning.progress import NullScanProgressObserver
from secrets_hunter.scanning.read_result import SourceBytes, SourceReadFailure
from secrets_hunter.scanning.session import ScanSession
from secrets_hunter.scanning.source_identity import SourceIdentity, SourcePathResolver
from secrets_hunter.scanning.source_scanner import SourceScanner
from secrets_hunter.scanning.text_reader import SourceTextReader


COMMIT = "4f3c2b1a9e8d7c6b5a4f302918273645abcdef12"


class TestGitHistoryScanner(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent
        self.reader = Mock(spec=GitHistoryReader)
        self.reader.repo_root = self.root
        self.source_scanner = Mock(spec=SourceScanner)
        session = ScanSession(
            options=DEFAULT_SCAN_OPTIONS,
            control=ScanControl(ScanCancellation(), NullScanProgressObserver()),
            executor=Mock(),
            source_scanner=self.source_scanner,
        )
        self.scanner = GitHistoryScanner(
            session=session,
            path_filter=PathFilter({"ignored.env"}, {".bin"}, {"vendor"}),
            content_validator=TextContentValidator(DEFAULT_CONTENT_SAFETY_POLICY),
            source_text_reader=SourceTextReader(DEFAULT_CONTENT_SAFETY_POLICY),
            target=str(self.root),
            revset="main..HEAD",
            max_count=1,
        )

    def scan_blob(self):
        return self.scanner.scan_git_blob(
            self.reader, SourcePathResolver(self.root), COMMIT, ".env",
        )

    def test_python_git_source_rejects_invalid_selectors(self):
        for source, error in (
            (GitHistorySource("."), ValueError),
            (GitHistorySource(".", staged=1), TypeError),
            (GitHistorySource(".", "HEAD", staged=True), ValueError),
            (GitHistorySource(".", staged=True, max_count=1), ValueError),
        ):
            with self.subTest(source=source), self.assertRaises(error):
                BUILTIN_SCAN_MODE_REGISTRY.bind(source).validate()

    def test_cancellation_after_staged_diff_precedes_empty_result(self):
        change = StagedChange("config.js", COMMIT, "b" * 40)
        source = SourceIdentity.for_staged_blob(change.repo_rel_path)
        self.reader.read_blob_by_oid.return_value = SourceBytes(b"unchanged\n")

        def cancel_after_diff(_change):
            self.scanner.session.control.cancellation.cancel()
            return set()

        self.reader.staged_added_lines.side_effect = cancel_after_diff
        with self.assertRaises(ScanCancelledError):
            self.scanner._scan_staged_blob(self.reader, source, change)
        self.reader.read_blob_by_oid.assert_called_once_with(change.new_blob)
        self.source_scanner.scan.assert_not_called()

    def test_empty_plan_forwards_revset_and_limit(self):
        self.reader.list_commits.return_value = []
        with patch(
            "secrets_hunter.scanning.modes.git_history.scanner.GitHistoryReader",
            return_value=self.reader,
        ):
            plan = self.scanner.create_work_plan()

        self.reader.list_commits.assert_called_once_with("main..HEAD", max_count=1)
        self.assertEqual(plan.total_items, 0)
        self.assertEqual(tuple(plan.events), ())
        self.reader.list_changed_files.assert_not_called()

    def test_iter_git_blobs_filters_target_and_ignored_paths(self):
        self.reader.list_commits.return_value = [COMMIT]
        self.reader.list_changed_files.return_value = [
            ".env", "ignored.env", "image.bin", "vendor/config.env", "other/.env",
        ]
        self.reader.target_matches.side_effect = (
            lambda target, path: target == self.root and path != "other/.env"
        )

        self.assertEqual(list(self.scanner.iter_git_blobs(self.reader)), [GitBlobRef(COMMIT, ".env")])

    def test_blob_read_failure_preserves_label_and_reason(self):
        self.reader.read_blob.return_value = SourceReadFailure("missing object")

        result = self.scan_blob()

        self.assertEqual(result, ScanResult(
            total_items=1,
            attempted_items=1,
            failures=(ScanFailure(label=f"{COMMIT[:12]}:.env", message="missing object"),),
        ))
        self.source_scanner.scan.assert_not_called()
        self.reader.list_added_lines.assert_not_called()

    def test_binary_blob_counts_as_success_without_scanning(self):
        self.reader.read_blob.return_value = SourceBytes(b"\x00\x01\x02")

        result = self.scan_blob()

        self.assertEqual(result, ScanResult(total_items=1, attempted_items=1, successful_items=1))
        self.source_scanner.scan.assert_not_called()
        self.reader.list_added_lines.assert_not_called()

    def test_scan_git_blob_filters_findings_by_added_lines(self):
        expected_lines = ["one\rpart\u2028tail\n", "two\r\n", "three\n"]
        self.reader.read_blob.return_value = SourceBytes(
            "".join(expected_lines).encode("utf-8")
        )
        location = GitLocation(path=".env", commit_sha=COMMIT, line=1)
        findings = tuple(Mock(spec=Finding, location=location.at_line(n)) for n in (1, 2, 3))
        self.source_scanner.scan.return_value = ScanResult(
            findings=findings, total_items=1, attempted_items=1, successful_items=1,
        )

        for added_lines, expected in (({2}, (findings[1],)), (set(), ())):
            with self.subTest(added_lines=added_lines):
                self.reader.list_added_lines.return_value = added_lines
                self.source_scanner.scan.reset_mock()

                result = self.scan_blob()

                self.assertEqual(result, ScanResult(
                    findings=expected, total_items=1, attempted_items=1, successful_items=1,
                ))
                self.source_scanner.scan.assert_called_once()
                lines, source = self.source_scanner.scan.call_args.args
                self.assertEqual(list(lines), expected_lines)
                self.assertEqual(source.location, location)
                self.assertEqual(source.display_label, str(self.root / ".env"))

    def test_cancel_after_diff_preserves_only_added_line_findings(self):
        location = GitLocation(path=".env", commit_sha=COMMIT, line=1)
        existing = Mock(spec=Finding, location=location)
        introduced = Mock(spec=Finding, location=location.at_line(2))
        self.reader.read_blob.return_value = SourceBytes(b"existing\nintroduced\n")
        self.source_scanner.scan.return_value = ScanResult(
            findings=(existing, introduced),
            total_items=1,
            attempted_items=1,
            successful_items=1,
        )

        def cancel_and_return_added_lines(_commit_sha, _path):
            self.scanner.session.control.cancellation.cancel()
            return {2}

        self.reader.list_added_lines.side_effect = cancel_and_return_added_lines
        result = self.scan_blob()

        self.assertEqual(result, ScanResult(
            findings=(introduced,),
            total_items=1,
            attempted_items=1,
            successful_items=0,
            aborted=True,
        ))

    def test_cancel_during_diff_discards_unverified_blob_findings(self):
        location = GitLocation(path=".env", commit_sha=COMMIT, line=1)
        findings = tuple(
            Mock(spec=Finding, location=location.at_line(n)) for n in (1, 2)
        )
        self.reader.read_blob.return_value = SourceBytes(b"first\nsecond\n")
        self.source_scanner.scan.return_value = ScanResult(
            findings=findings,
            total_items=1,
            attempted_items=1,
            successful_items=1,
        )

        def cancel_during_diff(_commit_sha, _path):
            self.scanner.session.control.cancellation.cancel()
            raise ScanCancelledError()

        self.reader.list_added_lines.side_effect = cancel_during_diff
        result = self.scan_blob()

        self.reader.list_added_lines.assert_called_once_with(COMMIT, ".env")
        self.assertEqual(result, ScanResult(
            findings=(),
            total_items=1,
            attempted_items=1,
            successful_items=0,
            aborted=True,
        ))
