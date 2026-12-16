import ast
import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from docs.shared.page import Context, PageData
from docs.shared.samples import SAME_VALUE
from docs.shared.scan_examples import (
    BASE_BRANCH, BRANCH_REVSET, CI_THRESHOLD, EXAMPLE_DIRECTORY,
    confidence_example, export_examples, option_flag,
)
from docs.shared.scan_output import field_value, run_scan, run_scan_command
from secrets_hunter.cli.exit_codes import ScanExitCode
from secrets_hunter.cli.source_adapters import domain, filesystem, git_history
from secrets_hunter.models import Disposition, ScanStatus
from secrets_hunter.reporters.finding_presentation import MASKED_VALUE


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


def verify_export(
    sample: Path, args: list[str], filename: str, dest: str, matches: list[tuple[int, str]]
) -> None:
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
        if dest == "json_output":
            if report["reporting"]["findings_revealed"] or report["scan"]["status"] != ScanStatus.COMPLETE:
                raise ValueError(f"{filename} should contain a complete, masked scan")
            for finding in report["findings"]:
                location = finding["location"]
                records.append((location["path"], location["line"], finding["match"], finding["context"]))
        elif dest == "sarif_output":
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
    findings = run_scan(sample.parent, args, expected_exit=ScanExitCode.FINDINGS.value)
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


def readme_source_examples(filename: str) -> dict[str, tuple[str, dict[str, str]]]:
    return {
        filesystem.FILE_SOURCE: ("Scan a file", {"target": filename}),
        filesystem.DIRECTORY_SOURCE: ("Scan a directory", {"target": EXAMPLE_DIRECTORY}),
        git_history.GIT_SOURCE: (
            f"Scan added lines in non-merge commits on your branch since it diverged from `{BASE_BRANCH}`",
            {"git_revset": BRANCH_REVSET},
        ),
        domain.DOMAIN_SOURCE: ("Check a domain you control", {"target": "https://example.test"}),
    }


def command_rows(sample, masked_findings, actions, current_args, scan_args, command) -> str:
    examples = [("Scan the current directory", current_args)]
    source_examples = readme_source_examples(sample.name)
    for source in actions["source"].choices:
        if source not in source_examples:
            raise ValueError(f"Missing README example for scan source {source!r}")
        task, options = source_examples[source]
        examples.append((task, scan_args(source, **options)))

    reveal_args = [*current_args, option_flag(actions["reveal_findings"])]
    matches = verify_reveal(sample, reveal_args, masked_findings)
    examples.append((
        "Reveal matched values, surrounding context and sensitive evidence",
        reveal_args,
    ))

    for dest, export in export_examples(actions).items():
        args = export.args(current_args)
        verify_export(sample, args, export.filename(), dest, matches)
        examples.append((f"Save a {export.extension.upper()} report", args))

    ci_args = confidence_example(actions, fail=True)
    verify_ci_exit(sample, ci_args, CI_THRESHOLD)
    examples.append((f"Fail CI on non-rejected findings with confidence of {CI_THRESHOLD} or higher", ci_args))
    return "\n".join(f"| {task} | `{command(args)}` |" for task, args in examples)


def render(context: Context) -> PageData:
    cli = context.shared.cli
    actions, scan_args, command = cli.actions, cli.scan_args, cli.command
    required = context.required
    current_args = cli.current_args
    demo_args = scan_args(filesystem.FILE_SOURCE, target=SAME_VALUE.name)
    values = {"filename": SAME_VALUE.name, "demo_command": command(demo_args)}
    if required.isdisjoint({"demo_source", "demo_findings", "command_rows"}):
        return PageData(values)

    source = SAME_VALUE.read_text(encoding="utf-8")
    values["demo_source"] = source.rstrip("\n")
    if required.intersection({"demo_findings", "command_rows"}):
        with TemporaryDirectory() as workdir:
            sample = Path(workdir) / SAME_VALUE.name
            sample.write_text(source, encoding="utf-8")
            masked = run_scan(sample.parent, demo_args)
            values["demo_findings"] = "".join(masked)
            if "command_rows" in required:
                values["command_rows"] = command_rows(
                    sample, masked, actions, current_args, scan_args, command
                )
    return PageData(values)
