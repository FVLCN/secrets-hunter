import json
import tempfile
import unittest
from pathlib import Path

from benchmark.fixtures import load_docs_theme_api_key
from tests.func.helpers import run_scan_cli


class TestFilesystemCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entry, cls.input_with_key = load_docs_theme_api_key()

    def run_scan(self, contents, *flags, expected_exit):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "input"
            source = target / self.entry.file
            source.parent.mkdir(parents=True)
            source.write_text(contents, encoding="utf-8")
            report_path = root / "report.json"

            result = run_scan_cli("directory", target, report_path, *flags)
            self.assertEqual(result.returncode, expected_exit, msg=result.stderr)
            raw_report = report_path.read_text(encoding="utf-8")

        self.assertNotIn(self.entry.value, raw_report)
        report = json.loads(raw_report)
        self.assertEqual(report["scan"]["status"], "complete")
        return report

    def assert_masked_finding(self, report, expected_path):
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["location"], {"path": expected_path, "line": 2})
        self.assertEqual(finding["associated_name"], self.entry.expected_associated_name)
        self.assertEqual(finding["decision"]["disposition"], self.entry.expected_disposition.value)
        self.assertEqual(finding["match"], "***MASKED***")
        self.assertEqual(finding["context"], "***MASKED***")

    def test_clean_directory_with_fail_on_findings_exits_0(self):
        report = self.run_scan("const config = {};\n", "--fail-on-findings", expected_exit=0)
        self.assertEqual(report["reporting"]["detected_findings"], 0)
        self.assertEqual(report["findings"], [])

    def test_binary_file_exits_1_and_reports_failed_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "binary.dat"
            target.write_bytes(b"\x00binary content")
            report_path = root / "report.json"

            result = run_scan_cli("file", target, report_path)
            self.assertEqual(result.returncode, 1, msg=result.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(report["scan"]["status"], "failed")
        (failure,) = report["scan"]["failures"]
        self.assertEqual(failure["kind"], "source")
        self.assertEqual(failure["label"], str(target))
        self.assertIn("not a text file", failure["message"])
        self.assertEqual(report["findings"], [])

    def test_finding_without_flag_exits_0_and_writes_masked_json(self):
        report = self.run_scan(self.input_with_key, expected_exit=0)
        self.assert_masked_finding(report, self.entry.file)

    def test_finding_with_fail_on_findings_exits_2_and_writes_masked_json(self):
        report = self.run_scan(self.input_with_key, "--fail-on-findings", expected_exit=2)
        self.assert_masked_finding(report, self.entry.file)

    def test_directory_scan_without_fail_on_findings_exits_0_and_writes_masked_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "input"
            source = target / self.entry.file
            source.parent.mkdir(parents=True)
            source.write_text(self.input_with_key, encoding="utf-8")
            report_path = root / "report.sarif"

            proc = run_scan_cli("directory", target, report_path, report_flag="--sarif")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            raw_report = report_path.read_text(encoding="utf-8")

        self.assertNotIn(self.entry.value, raw_report)
        sarif = json.loads(raw_report)
        self.assertEqual(sarif["version"], "2.1.0")
        (run,) = sarif["runs"]
        (result,) = run["results"]
        (location,) = result["locations"]
        self.assertEqual(result["ruleId"], "high_entropy_hex")
        physical = location["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], self.entry.file)
        self.assertEqual(physical["region"]["startLine"], 2)
        self.assertEqual(physical["region"]["snippet"]["text"], "***MASKED***")
        properties = result["properties"]
        self.assertEqual(properties["match"], "***MASKED***")
        self.assertEqual(properties["associated_name"], self.entry.expected_associated_name)
        self.assertEqual(properties["disposition"], self.entry.expected_disposition.value)

    def test_file_source_scans_only_the_target_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "input" / self.entry.file
            target.parent.mkdir(parents=True)
            target.write_text(self.input_with_key, encoding="utf-8")
            sibling = target.with_name("sibling.js")
            sibling.write_text("\n" + self.input_with_key, encoding="utf-8")

            file_report_path = root / "file.json"
            result = run_scan_cli("file", target, file_report_path, "--fail-on-findings")
            self.assertEqual(result.returncode, 2, msg=result.stderr)
            raw_report = file_report_path.read_text(encoding="utf-8")
            self.assertNotIn(self.entry.value, raw_report)
            report = json.loads(raw_report)
            self.assertEqual(report["scan"]["source"]["kind"], "filesystem")
            self.assertEqual(report["scan"]["source"]["target"], str(target))
            self.assertEqual(report["scan"]["status"], "complete")
            self.assertEqual(report["scan"]["items"]["attempted"], 1)
            self.assertEqual(report["reporting"]["detected_findings"], 1)
            self.assertEqual(report["reporting"]["reported_findings"], 1)
            self.assert_masked_finding(report, target.name)

            directory_report_path = root / "directory.json"
            control = run_scan_cli(
                "directory", target.parent, directory_report_path, "--fail-on-findings"
            )
            self.assertEqual(control.returncode, 2, msg=control.stderr)
            directory_report = json.loads(directory_report_path.read_text(encoding="utf-8"))
            self.assertEqual(directory_report["scan"]["status"], "complete")
            self.assertEqual(directory_report["scan"]["items"]["attempted"], 2)
            self.assertCountEqual(
                [finding["location"] for finding in directory_report["findings"]],
                [{"path": target.name, "line": 2}, {"path": sibling.name, "line": 3}],
            )

    def test_directory_applies_configured_ignores(self):
        paths = (
            "keep.js",
            "nested/omit-name.js",
            "nested/omit-ext.omitext",
            "nested/ignored-tree/config.js",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "input"
            for relative_path in paths:
                source = target / relative_path
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text(self.input_with_key, encoding="utf-8")

            overlay = root / "ignores.toml"
            overlay.write_text(
                '[ignore]\n'
                'files = ["omit-name.js"]\n'
                'extensions = [".omitext"]\n'
                'dirs = ["ignored-tree"]\n',
                encoding="utf-8",
            )
            cases = (
                ("control", (), paths),
                ("with_ignores", ("--config", str(overlay)), ("keep.js",)),
            )
            for name, flags, expected_paths in cases:
                with self.subTest(name=name):
                    report_path = root / f"{name}.json"
                    result = run_scan_cli("directory", target, report_path, "--fail-on-findings", *flags)
                    self.assertEqual(result.returncode, 2, msg=result.stderr)
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                    self.assertEqual(report["scan"]["status"], "complete")
                    self.assertEqual(report["scan"]["items"]["attempted"], len(expected_paths))
                    self.assertCountEqual(
                        [finding["location"] for finding in report["findings"]],
                        [{"path": path, "line": 2} for path in expected_paths],
                    )


if __name__ == "__main__":
    unittest.main()
