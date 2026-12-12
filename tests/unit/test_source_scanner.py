import unittest
from dataclasses import replace
from unittest.mock import ANY, Mock

from secrets_hunter.detection.engine import DetectionEngine
from secrets_hunter.detection.fragmenter.lines_reader import PEMAwareLinesReader
from secrets_hunter.detection.fragmenter.models import SourceFragment
from secrets_hunter.models import Finding, ScanFailure, ScanResult, ScanSkip
from secrets_hunter.scanning.cancellation import ScanCancellation
from secrets_hunter.scanning.content_safety import DEFAULT_CONTENT_SAFETY_POLICY
from secrets_hunter.scanning.control import ScanControl
from secrets_hunter.scanning.progress import NullScanProgressObserver
from secrets_hunter.scanning.source_identity import SourceIdentity
from secrets_hunter.scanning.source_scanner import SourceScanner
from secrets_hunter.scanning.text_reader import SourceTextReader


FIRST_LINE = "abc\n"


class TestSourceScanner(unittest.TestCase):
    def setUp(self):
        self.source = SourceIdentity.for_text("sample")
        self.finding = Mock(spec=Finding, location=self.source.location)
        self.engine = Mock(spec=DetectionEngine)
        self.engine.scan_fragment.return_value = [self.finding]
        self.scanner = SourceScanner(
            self.engine,
            PEMAwareLinesReader(),
            ScanControl(ScanCancellation(), NullScanProgressObserver()),
        )

    def scan(self, lines):
        result = self.scanner.scan(lines, self.source)
        self.engine.scan_fragment.assert_called_once_with(
            SourceFragment(content=FIRST_LINE, start_line=1, end_line=1),
            self.source.location,
            context_provider=ANY,
        )
        return result

    def test_preserves_finding_at_end_of_source(self):
        result = self.scan([FIRST_LINE])

        self.assertEqual(result, ScanResult(
            findings=(self.finding,),
            total_items=1, attempted_items=1, successful_items=1,
            skips=(),
            failures=(),
        ))

    def test_preserves_finding_when_next_line_exceeds_limit(self):
        policy = replace(DEFAULT_CONTENT_SAFETY_POLICY, max_line_length=8)
        lines = SourceTextReader(policy).safe_lines([FIRST_LINE, "123456789\n"])

        result = self.scan(lines)

        self.assertEqual(result, ScanResult(
            findings=(self.finding,),
            total_items=1, attempted_items=1, successful_items=0,
            skips=(ScanSkip(
                label="sample",
                message="Line 2 exceeds the maximum supported length of 8 characters",
            ),),
            failures=(),
        ))

    def test_preserves_finding_when_next_read_fails(self):
        def broken_lines():
            yield FIRST_LINE
            raise OSError("read interrupted")

        result = self.scan(broken_lines())

        self.assertEqual(result, ScanResult(
            findings=(self.finding,),
            total_items=1, attempted_items=1, successful_items=0,
            skips=(),
            failures=(ScanFailure(label="sample", message="read interrupted"),),
        ))
