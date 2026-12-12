"""Verify the README's output examples against the same fixture as Quick Start."""

import ast
import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from docs.scripts.scan_output import finding_field_line, run_scan, run_scan_command
from secrets_hunter.cli.defaults import FINDINGS_EXIT_CODE
from secrets_hunter.models import Disposition
from secrets_hunter.reporters.finding_presentation import MASKED_VALUE


def field_value(finding: str, label: str) -> str:
    return finding_field_line(finding, label).partition(":")[2].strip()


def verify_reveal(sample: Path, args: list[str], masked: list[str]) -> list[tuple[int, str]]:
    literals = {
        (node.lineno, node.value)
        for node in ast.walk(ast.parse(sample.read_text(encoding="utf-8")))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    revealed = run_scan(sample.parent, args)
    matches = []
    for before, after in zip(masked, revealed, strict=True):
        title = after.splitlines()[0]
        _, separator, line = title.rpartition(f" at {sample.name}:")
        if title != before.splitlines()[0] or not separator or not line.isdecimal():
            raise ValueError("Reveal must show the same fixture findings as Quick Start")
        match = (int(line), field_value(after, "Value:"))
        if match not in literals or match[1] not in field_value(after, "Context:"):
            raise ValueError(f"Reveal did not show the fixture value and context at {sample.name}:{line}")
        if (field_value(before, "Value:") != MASKED_VALUE
                or field_value(before, "Context:") != MASKED_VALUE or match[1] in before):
            raise ValueError(f"The default finding at {sample.name}:{line} exposed the fixture value")
        matches.append(match)
    return matches


def verify_export(sample: Path, args: list[str], filename: str, matches: list[tuple[int, str]]) -> None:
    with TemporaryDirectory() as workdir:
        directory = Path(workdir)
        copyfile(sample, directory / sample.name)
        run_scan_command(directory, args)
        raw = (directory / filename).read_text(encoding="utf-8")

    if any(value in raw for _, value in matches):
        raise ValueError(f"{filename} exposed a fixture value")
    report = json.loads(raw)
    records = []
    try:
        if filename.endswith(".json"):
            if report["reporting"]["findings_revealed"] or report["scan"]["status"] != "complete":
                raise ValueError(f"{filename} should contain a complete, masked scan")
            for finding in report["findings"]:
                location = finding["location"]
                records.append((location["path"], location["line"], finding["match"], finding["context"]))
        elif filename.endswith(".sarif"):
            for run in report["runs"]:
                for result in run["results"]:
                    match = result["properties"]["match"]
                    for location in result["locations"]:
                        physical = location["physicalLocation"]
                        region = physical["region"]
                        records.append((physical["artifactLocation"]["uri"], region["startLine"],
                                        match, region["snippet"]["text"]))
        else:
            raise ValueError(f"Unknown report format for {filename}")
    except (KeyError, TypeError) as error:
        raise ValueError(f"Unexpected report structure in {filename}: {error}") from error
    expected = [(sample.name, line, MASKED_VALUE, MASKED_VALUE) for line, _ in matches]
    if sorted(records) != sorted(expected):
        raise ValueError(f"{filename} should contain the masked findings at their fixture locations")


def verify_ci_exit(sample: Path, args: list[str], threshold: int) -> None:
    findings = run_scan(sample.parent, args, expected_exit=FINDINGS_EXIT_CODE)
    dispositions = []
    for finding in findings:
        confidence = int(field_value(finding, "Confidence:").partition("%")[0])
        if confidence < threshold:
            raise ValueError("The CI example reported a finding below its minimum confidence")
        dispositions.append(Disposition(field_value(finding, "Decision:").split()[0].lower()))
    if all(disposition == Disposition.REJECT for disposition in dispositions):
        raise ValueError("The CI example needs a qualifying non-rejected finding")
    with TemporaryDirectory() as empty_dir:
        run_scan(Path(empty_dir), args, expect_clean=True)
