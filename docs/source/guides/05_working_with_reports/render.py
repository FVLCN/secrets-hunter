import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from docs.shared.page import Context, PageData
from docs.shared.samples import DETECTION_CONFIG, assignments
from docs.shared.scan_examples import (
    CI_THRESHOLD, PYTHON_COMMAND, export_examples, format_command, option_flag,
)
from docs.shared.scan_output import field_value, run_scan, run_scan_command
from secrets_hunter.cli.exit_codes import ScanExitCode
from secrets_hunter.cli.source_adapters import filesystem
from secrets_hunter.models import Disposition, ScanStatus
from secrets_hunter.reporters.finding_presentation import MASKED_VALUE
from secrets_hunter.scanning.content_safety import DEFAULT_CONTENT_SAFETY_POLICY


REPORTS = Path("docs/examples/reports")
REVIEW_SCRIPT = Path(__file__).parent / "fixtures" / "review.py"
JSON_FIELDS = {
    "schema_version": "Version of the JSON report structure",
    "tool": "Scanner name and version",
    "scan": "Source, execution status, duration, item counts, failures and skips",
    "reporting": "Reporting options and finding counts",
    "findings": "Findings included in the report",
}
FINDING_FIELDS = (
    ("Finding kind", "finding_kind.id", "ruleId"),
    ("Associated name", "associated_name", "properties.associated_name"),
    ("Confidence", "decision.confidence", "properties.confidence"),
    ("Decision", "decision.disposition", "properties.disposition"),
    ("Decision rule", "decision.rule_id", None),
    ("Severity", "severity", "properties.severity"),
    ("Facts", "semantic_analysis.facts", "properties.facts"),
    ("Matched signals", "semantic_analysis.matched_signals", "properties.matched_signals"),
    ("Model signals", "semantic_analysis.model_signals", "properties.model_signals"),
)


def field(record, path):
    for key in path.split("."):
        record = record[key]
    return record


def verify_exports(report, sarif, exit_code):
    run, = sarif["runs"]
    invocation, = run["invocations"]
    if (report["scan"]["status"] != ScanStatus.COMPLETE or report["scan"]["skips"]
            or not invocation["executionSuccessful"] or invocation["exitCode"] != exit_code
            or invocation["properties"]["scanStatus"] != report["scan"]["status"]):
        raise ValueError("Expected complete JSON and SARIF scans with the documented exit code")

    counts = report["reporting"]
    if counts["findings_revealed"] or counts["reported_findings"] != len(report["findings"]):
        raise ValueError("Expected a masked JSON report with matching finding counts")
    for finding, result in zip(report["findings"], run["results"], strict=True):
        location = finding["location"]
        physical = result["locations"][0]["physicalLocation"]
        if (physical["artifactLocation"]["uri"] != location["path"]
                or physical["region"]["startLine"] != location["line"]
                or result["properties"]["location"] != {"kind": "file", **location}):
            raise ValueError(f"SARIF location differs from JSON for {finding['title']}")
        masked = {
            finding["match"], finding["context"], result["properties"]["match"],
            physical["region"]["snippet"]["text"],
        }
        if masked != {MASKED_VALUE}:
            raise ValueError(f"Expected masked exports for {finding['title']}")
        for label, json_path, sarif_path in FINDING_FIELDS:
            if sarif_path and field(finding, json_path) != field(result, sarif_path):
                raise ValueError(f"{label} differs between JSON and SARIF for {finding['title']}")
    return run


def review(directory, filename):
    args = [REVIEW_SCRIPT.name, filename]
    result = subprocess.run(
        [sys.executable, *args], cwd=directory, capture_output=True, encoding="utf-8",
    )
    if result.returncode:
        raise ValueError(f"Could not review {filename}: {result.stderr.strip()}")
    return format_command(PYTHON_COMMAND, args), result.stdout.rstrip("\n")


def render(context: Context) -> PageData:
    cli = context.shared.cli
    actions, scan_args, command = cli.actions, cli.scan_args, cli.command
    sample = DETECTION_CONFIG
    source = sample.read_text(encoding="utf-8")
    opaque, = {value for _, value, _ in assignments(source)}
    script = REVIEW_SCRIPT.read_text(encoding="utf-8")
    args = scan_args(filesystem.FILE_SOURCE, target=sample.name)
    filtered_args = scan_args(filesystem.FILE_SOURCE, target=sample.name, min_confidence=str(CI_THRESHOLD))
    ci_args = [*filtered_args, option_flag(actions["fail_on_findings"])]
    exports = export_examples(actions)
    values = {
        "filename": sample.name, "source": source.rstrip("\n"), "command": command(args),
        "script_name": REVIEW_SCRIPT.name, "script": script.rstrip("\n"),
    }
    downloads = {}
    with TemporaryDirectory() as workdir:
        directory = Path(workdir)
        (directory / sample.name).write_text(source, encoding="utf-8")
        (directory / REVIEW_SCRIPT.name).write_text(script, encoding="utf-8")
        blocks = run_scan(directory, args)
        values["console"] = "".join(blocks)
        if opaque in values["console"]:
            raise ValueError("Console report exposed the fixture value")

        def capture(label, export, base, stem=None, expected_exit=ScanExitCode.SUCCESS.value):
            filename = export.filename(stem) if stem else export.filename()
            argv = export.args(base, Path(filename))
            run_scan_command(directory, argv, expected_exit=expected_exit)
            raw = (directory / filename).read_text(encoding="utf-8")
            if opaque in raw:
                raise ValueError(f"{filename} exposed the fixture value")
            values[f"{label}_filename"] = filename
            values[f"{label}_command"] = command(argv)
            data = json.loads(raw)
            if stem is None:
                downloads[filename] = raw
            return data

        report = capture("json", exports["json_output"], args)
        sarif = capture("sarif", exports["sarif_output"], args)
        filtered = capture("filtered", exports["json_output"], filtered_args, "filtered")
        ci = capture("ci", exports["sarif_output"], ci_args, "filtered", ScanExitCode.FINDINGS.value)
        verify_exports(report, sarif, ScanExitCode.SUCCESS.value)
        ci_run = verify_exports(filtered, ci, ScanExitCode.FINDINGS.value)
        # Keep the live scan intact for the walkthrough. Normalize only the download.
        stable = {**report, "scan": {**report["scan"], "duration_seconds": 0.0}}
        downloads[values["json_filename"]] = json.dumps(stable, ensure_ascii=False, indent=4) + "\n"

        for label in ("json", "filtered"):
            values[f"{label}_review_command"], values[f"{label}_review_output"] = review(
                directory, values[f"{label}_filename"]
            )

        repeated = directory / "repeated.txt"
        repeated.write_text("x" * DEFAULT_CONTENT_SAFETY_POLICY.max_repeat_run, encoding="utf-8")
        skip_args = scan_args(filesystem.FILE_SOURCE, target=repeated.name)
        skipped = capture("skipped", exports["json_output"], skip_args, "skipped")
        skip, = skipped["scan"]["skips"]
        if skipped["scan"]["status"] != ScanStatus.COMPLETE:
            raise ValueError("Expected a completed scan with a skipped file")
        values["skip_message"] = skip["message"]

    if report.keys() != JSON_FIELDS.keys():
        raise ValueError("Update the top-level JSON fields in Working with Reports")
    findings = report["findings"]
    expected = [Disposition.REPORT, Disposition.REVIEW, Disposition.REJECT]
    if [item["decision"]["disposition"] for item in findings] != expected:
        raise ValueError("Expected Report, Review and Reject in the unfiltered report")
    for block, finding in zip(blocks, findings, strict=True):
        if (not block.splitlines()[0].endswith(f"] {finding['title']}")
                or field_value(block, "Name:") != finding["associated_name"]):
            raise ValueError(f"Console and JSON findings differ for {finding['title']}")
    first = findings[0]
    if (filtered["findings"] != [first]
            or any(data["reporting"]["detected_findings"] != len(findings) for data in (report, filtered))):
        raise ValueError("Expected filtering to retain only the first finding")

    result, = ci_run["results"]
    properties = result["properties"]
    values.update(
        count=str(len(findings)),
        name=first["associated_name"],
        line=str(first["location"]["line"]),
        rejected_name=findings[-1]["associated_name"],
        json_fields="\n".join(f"| `{key}` | {JSON_FIELDS[key]} |" for key in report),
        scan=json.dumps({key: report["scan"][key] for key in ("status", "items", "failures", "skips")}, indent=2),
        finding=json.dumps({key: first[key] for key in (
            "location", "finding_kind", "associated_name", "decision"
        )}, indent=2),
        kind=first["finding_kind"]["id"],
        rule=first["decision"]["rule_id"],
        reporting=json.dumps(filtered["reporting"], indent=2),
        result=json.dumps({
            "ruleId": result["ruleId"],
            "properties": {key: properties[key] for key in ("confidence", "disposition", "associated_name", "location")},
        }, indent=2),
        field_rows="\n".join(
            f"| {label} | `{json_path}` | " + (f"`{sarif_path}`" if sarif_path else "—") + " |"
            for label, json_path, sarif_path in FINDING_FIELDS
        ),
        invocation=json.dumps(ci_run["invocations"][0], indent=2),
    )
    raw = context.shared.project_values["raw_repository_url"]
    values["url"] = f"{raw}/{REPORTS.as_posix()}"
    return PageData(
        values={f"reports_{key}": value for key, value in values.items()},
        downloads={REPORTS / name: text for name, text in downloads.items()},
    )
