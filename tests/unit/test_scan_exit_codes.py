import unittest
from unittest.mock import patch

from secrets_hunter.cli import CLI
from secrets_hunter.cli.commands import scan
from secrets_hunter.models import (
    Decision, DetectionMethod, Disposition, Finding, FindingKind, RuleActivation,
    ScanFailure, ScanResult, TextLocation,
)


def make_finding(disposition: Disposition, confidence: int) -> Finding:
    rule = RuleActivation(
        rule_id="sample", phase="pattern", priority=1, disposition=disposition,
        confidence=confidence / 100, reasoning="test fixture", selected=True,
    )
    return Finding(
        location=TextLocation(label="sample", line=1),
        kind=FindingKind("sample", "Sample"),
        match="sample", context="name=sample",
        detection_method=DetectionMethod.PATTERN,
        decision=Decision(trace=(rule,)),
    )


class TestScanExitCodes(unittest.TestCase):
    def setUp(self):
        self.cli = CLI()
        self.enterContext(patch.object(scan, "load_application_runtime"))
        application = self.enterContext(patch.object(scan, "ScanApplication"))
        self.prepared_scan = application.return_value.prepare.return_value
        self.enterContext(patch.object(scan.logging, "basicConfig"))
        self.enterContext(patch.object(scan, "log_scan_result"))
        self.enterContext(patch.object(scan.ConsoleReporter, "format_report"))

    def assert_exit_codes(self, case, result, *, without_flag, with_flag):
        self.prepared_scan.run.return_value = result
        for flags, expected in (((), without_flag), (("--fail-on-findings",), with_flag)):
            with self.subTest(case=case, fail_on_findings=bool(flags)):
                args = self.cli.parse(["scan", "--min-confidence", "80", *flags])
                self.assertEqual(args.command_handler(args), expected)

    def test_complete_scan_exit_codes(self):
        report = make_finding(Disposition.REPORT, 80)
        review = make_finding(Disposition.REVIEW, 80)
        rejected = make_finding(Disposition.REJECT, 90)
        below = make_finding(Disposition.REPORT, 79)
        cases = (
            ("no findings", (), 0),
            ("report at threshold", (report,), 2),
            ("review at threshold", (review,), 2),
            ("rejected only", (rejected,), 0),
            ("report below threshold", (below,), 0),
            ("rejected and below-threshold report", (rejected, below), 0),
            ("rejected and selected review", (rejected, review), 2),
        )
        for case, findings, with_flag in cases:
            result = ScanResult(findings=findings, total_items=1, attempted_items=1, successful_items=1)
            self.assert_exit_codes(case, result, without_flag=0, with_flag=with_flag)

    def test_incomplete_scan_exit_codes(self):
        failure = ScanFailure(label="source", message="unreadable")
        failed = ScanResult(total_items=1, attempted_items=1, failures=(failure,))
        partial = ScanResult(
            total_items=2, attempted_items=2, successful_items=1, failures=(failure,),
            findings=(make_finding(Disposition.REPORT, 80),),
        )
        aborted = ScanResult(
            total_items=2, attempted_items=1, successful_items=1, aborted=True,
            findings=(make_finding(Disposition.REVIEW, 80),),
        )
        for case, result in (("failed", failed), ("partial", partial), ("aborted", aborted)):
            self.assert_exit_codes(case, result, without_flag=1, with_flag=1)
