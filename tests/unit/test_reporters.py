import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from secrets_hunter.config import (
    DEFAULT_FINDING_PRESENTATION_OPTIONS,
    FindingPresentationOptions,
    FindingSelectionOptions,
)
from secrets_hunter.models import (
    Decision, DetectionMethod, Disposition, Fact, Finding, FindingKind,
    GitIndexLocation, GitLocation, HttpLocation, RuleActivation, ScanResult, SemanticAnalysisResult,
)
from secrets_hunter.reporters.console_reporter import ConsoleReporter
from secrets_hunter.reporters.finding_presentation import present_findings
from secrets_hunter.reporters.finding_selection import select_for_reporting
from secrets_hunter.reporters.json_reporter import JSONReporter
from secrets_hunter.reporters.sarif_reporter import SARIFReporter
from secrets_hunter.scanning.modes import ScanSourceDescription


MARKER = "synthetic-reporter-marker"
COMMIT = "4f3c2b1a9e8d7c6b5a4f302918273645abcdef12"
GIT = GitLocation(path="config.env", commit_sha=COMMIT, line=3)
REQUESTED = "https://example.test/.env"
EFFECTIVE = "https://example.test/config/env"


def make_finding(location, *, confidence=0.80, analysis=None):
    rule = RuleActivation(
        rule_id="sample_rule", phase="pattern", priority=1,
        disposition=Disposition.REPORT, confidence=confidence,
        reasoning="matched sample pattern", selected=True,
    )
    return Finding(
        location=location, kind=FindingKind("api_key", "API key"),
        match=MARKER, context=f"API_KEY={MARKER}",
        detection_method=DetectionMethod.PATTERN, decision=Decision(trace=(rule,)),
        associated_name="API_KEY", semantic_analysis=analysis,
    )


class TestReporters(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def export_json(self, findings, *, minimum=0, options=DEFAULT_FINDING_PRESENTATION_OPTIONS):
        selection = FindingSelectionOptions(min_confidence=minimum)
        selected = select_for_reporting(findings, selection)
        result = ScanResult(
            findings=findings, total_items=1, attempted_items=1, successful_items=1,
        )
        path = self.directory / "results.json"
        JSONReporter.export(
            ScanSourceDescription("git", {"target": ".", "revset": "HEAD"}),
            result, present_findings(selected, options), str(path),
            elapsed_seconds=0.25, selection_options=selection, presentation_options=options,
        )
        return json.loads(path.read_text(encoding="utf-8"))

    def export_sarif(self, findings, *, options=DEFAULT_FINDING_PRESENTATION_OPTIONS):
        result = ScanResult(
            findings=findings, total_items=1, attempted_items=1, successful_items=1,
        )
        path = self.directory / "results.sarif"
        SARIFReporter.export(result, present_findings(findings, options), str(path), exit_code=0)
        return json.loads(path.read_text(encoding="utf-8"))

    def test_json_reports_detected_and_selected_findings(self):
        below = make_finding(GIT.at_line(4), confidence=0.79)
        boundary = make_finding(GIT, confidence=0.80)
        report = self.export_json((below, boundary), minimum=80)

        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["scan"]["status"], "complete")
        self.assertEqual(report["reporting"]["detected_findings"], 2)
        self.assertEqual(report["reporting"]["reported_findings"], 1)
        finding, = report["findings"]
        self.assertEqual(finding["location"], {
            "path": "config.env", "commit_sha": COMMIT, "line": 3,
        })
        self.assertEqual(finding["decision"]["disposition"], "report")
        self.assertEqual(finding["decision"]["confidence"], 80)

    def test_sarif_preserves_git_and_redirected_http_locations(self):
        http = HttpLocation(requested_url=REQUESTED, effective_url=EFFECTIVE, line=8)
        report = self.export_sarif((make_finding(GIT), make_finding(http)))

        self.assertEqual(report["version"], "2.1.0")
        locations = []
        for result in report["runs"][0]["results"]:
            self.assertEqual(result["ruleId"], "api_key")
            physical = result["locations"][0]["physicalLocation"]
            locations.append((
                physical["artifactLocation"]["uri"],
                physical["region"]["startLine"],
                result["properties"]["location"],
            ))

        self.assertCountEqual(locations, [
            ("config.env", 3, {
                "kind": "git", "path": "config.env", "commit_sha": COMMIT, "line": 3,
            }),
            (EFFECTIVE, 8, {
                "kind": "http", "requested_url": REQUESTED,
                "effective_url": EFFECTIVE, "line": 8,
            }),
        ])

    def test_staged_console_and_sarif_preserve_path_and_mask_value(self):
        path = "src/key #1\n.env"
        finding = make_finding(GitIndexLocation(path=path, line=3))
        views = present_findings([finding], DEFAULT_FINDING_PRESENTATION_OPTIONS)
        with redirect_stdout(io.StringIO()) as output:
            ConsoleReporter.format_report(views)
        console = output.getvalue()
        self.assertIn(f"{path!r}:3", console)
        self.assertIn("Git index (staged)", console)
        self.assertNotIn("Commit:", console)
        self.assertNotIn(MARKER, console)

        report = self.export_sarif((finding,))
        result, = report["runs"][0]["results"]
        physical = result["locations"][0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "src/key%20%231%0A.env")
        self.assertEqual(physical["region"]["startLine"], 3)
        self.assertEqual(physical["region"]["snippet"]["text"], "***MASKED***")
        self.assertEqual(result["properties"]["match"], "***MASKED***")
        self.assertEqual(result["properties"]["location"], {
            "kind": "git", "path": path, "staged": True, "line": 3,
        })
        self.assertNotIn(MARKER, json.dumps(report))

    def test_default_masking_and_explicit_reveal_in_both_exports(self):
        fact = Fact(
            name="sample", display_name="Sample", evidence=MARKER,
            details={"raw": MARKER}, sensitive=True,
        )
        analysis = SemanticAnalysisResult(concepts=(), providers=(), facts=(fact,))
        finding = make_finding(GIT, analysis=analysis)
        modes = (
            (False, DEFAULT_FINDING_PRESENTATION_OPTIONS),
            (True, FindingPresentationOptions(reveal_findings=True)),
        )
        for reveal, options in modes:
            with self.subTest(reveal=reveal):
                report = self.export_json((finding,), options=options)
                sarif = self.export_sarif((finding,), options=options)
                if not reveal:
                    self.assertNotIn(MARKER, json.dumps(report))
                    self.assertNotIn(MARKER, json.dumps(sarif))

                item, = report["findings"]
                result, = sarif["runs"][0]["results"]
                region = result["locations"][0]["physicalLocation"]["region"]
                props = result["properties"]
                expected_value = MARKER if reveal else "***MASKED***"
                expected_context = finding.context if reveal else "***MASKED***"
                expected_details = {"raw": MARKER} if reveal else {}
                self.assertEqual(item["match"], expected_value)
                self.assertEqual(props["match"], expected_value)
                self.assertEqual(item["context"], expected_context)
                self.assertEqual(region["snippet"]["text"], expected_context)
                for facts in (item["semantic_analysis"]["facts"], props["facts"]):
                    exported_fact, = facts
                    self.assertEqual(exported_fact["evidence"], expected_value)
                    self.assertEqual(exported_fact.get("details", {}), expected_details)
