"""Build the CLI reference from the same argument parsers used by the CLI."""

import argparse
import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from docs.scripts.detection_examples import FIXTURES, assignments
from docs.scripts.scan_examples import (
    BRANCH_REVSET, CI_THRESHOLD, ExportExample, confidence_example, export_examples, option_flag,
)
from docs.scripts.scan_output import field_value, run_scan, run_scan_command
from secrets_hunter.cli.app import normalize_argv
from secrets_hunter.cli.commands import scan, showconfig, train_model
from secrets_hunter.cli.defaults import FINDINGS_EXIT_CODE
from secrets_hunter.cli.source_adapters import filesystem, git_history
from secrets_hunter.config.settings import MAX_WORKERS_MULTIPLIER
from secrets_hunter.detection.entropy_families import ENTROPY_FAMILIES
from secrets_hunter.detection.patterns.values import HEX
from secrets_hunter.models import Disposition, ScanStatus
from secrets_hunter.reporters.console_reporter import ConsoleReporter
from secrets_hunter.reporters.finding_presentation import (
    GENERIC_HEAD_CHARS,
    GENERIC_TAIL_CHARS,
    MASKED_VALUE,
)


# Display names for arguments whose parser has no explicit metavar.
METAVARS = {
    "cli_scan_source": "SOURCE",
    "cli_train_model_output": "FILE",
    "cli_train_model_smoothing": "VALUE",
}


def default_cell(action: argparse.Action) -> str:
    if action.required:
        return "Required"
    if action.default is None:
        return "Unlimited" if action.dest == "git_max_count" else "—"
    if isinstance(action.default, bool):
        return "On" if action.default else "Off"
    return f"`{action.default}`"


def join_labels(labels: list[str]) -> str:
    return ", ".join(labels[:-1]) + " and " + labels[-1] if len(labels) > 1 else labels[0]


def choices(items) -> str:
    return join_labels([f"`{item}`" for item in items])


def ci_rows(
    *, baseline_args: list[str], ci_args: list[str], json_export: ExportExample, threshold: int
) -> str:
    config = (FIXTURES / "config.py").read_text(encoding="utf-8")
    opaque, = {value for _, value, _ in assignments(config)}
    examples = [
        ("config.py", f'{name} = "{opaque}"\n')
        for name in ("api_key", "github_key", "x")
    ]
    examples.append(("tokens.py", (FIXTURES / "tokens.py").read_text(encoding="utf-8")))

    def capture(directory: Path, args: list[str], output: Path):
        process = run_scan_command(
            directory, json_export.args(args, output), expected_exit=(0, FINDINGS_EXIT_CODE)
        )
        # Argument errors can share the findings exit code but produce no report.
        if not output.is_file():
            raise ValueError(f"Missing CI report {output.name}: {process.stderr.strip()}")
        report = json.loads(output.read_text(encoding="utf-8"))
        if report["scan"]["status"] != ScanStatus.COMPLETE or report["reporting"]["detected_findings"] != 1:
            raise ValueError(f"Expected one detected finding in a complete scan for {output.name}")
        return report["findings"], process.returncode == FINDINGS_EXIT_CODE

    rows = []
    has_boundary_review = False
    has_rejection = False
    for filename, source in examples:
        # Isolate each finding so the process exit code applies to just this row.
        with TemporaryDirectory() as workdir:
            root = Path(workdir)
            directory = root / "input"
            directory.mkdir()
            (directory / filename).write_text(source, encoding="utf-8")
            baseline, baseline_fails = capture(directory, baseline_args, root / json_export.filename("baseline"))
            filtered, fails = capture(directory, ci_args, root / json_export.filename("filtered"))

        if len(baseline) != 1 or (filtered and filtered != baseline):
            raise ValueError(f"Expected the same single finding before and after filtering {filename}")
        decision = baseline[0]["decision"]
        disposition = Disposition(decision["disposition"])
        score = decision["confidence"]
        included = score >= threshold
        non_rejected = disposition is not Disposition.REJECT

        if bool(filtered) != included:
            raise ValueError(f"Unexpected confidence filtering for {filename}")

        if baseline_fails != non_rejected or fails != (included and non_rejected):
            raise ValueError(f"Unexpected CI exit code for {filename}")

        if disposition is Disposition.REVIEW and score == threshold:
            has_boundary_review = True
        if disposition is Disposition.REJECT:
            has_rejection = True
        rows.append(f"| {disposition.value.capitalize()} | {score}% "
                    f"| {'Yes' if filtered else 'No'} | {'Yes' if fails else 'No'} |")

    if not has_boundary_review or not has_rejection:
        raise ValueError("CI examples need a Review at the reporting threshold and a Reject")
    return "\n".join(rows)


def truncation_example_values(
    command, scan_args, options: dict[str, str], exports: dict[str, ExportExample], required: set[str]
) -> dict[str, str]:
    value = base64.b64encode(bytes(range(174))).decode("ascii")
    source = f"API_KEY={value}"
    filename = "sample.env"
    base = scan_args(filesystem.FILE_SOURCE, target=filename)
    reveal = options["cli_scan_reveal_findings_flag"]
    truncate = options["cli_scan_truncate_long_matches_flag"]
    json_export = exports["json_output"]
    values = {
        "cli_truncation_filename": filename,
        "cli_truncation_source": source,
        "cli_truncation_length": str(len(value)),
        "cli_truncation_command": command(json_export.args([*base, reveal, truncate])),
        "cli_truncation_head": str(GENERIC_HEAD_CHARS),
        "cli_truncation_tail": str(GENERIC_TAIL_CHARS),
    }
    if required.isdisjoint({"cli_truncation_match", "cli_truncation_rows"}):
        return values

    sarif_export = exports["sarif_output"]

    def capture(*flags: str) -> tuple[str, str]:
        args = [*base, *flags]
        with TemporaryDirectory() as workdir:
            directory = Path(workdir)
            (directory / filename).write_text(source + "\n", encoding="utf-8")
            block, = run_scan(directory, args)
            console = field_value(block, "Value:")
            run_scan_command(directory, json_export.args(args))
            run_scan_command(directory, sarif_export.args(args))
            report = json.loads((directory / json_export.filename()).read_text(encoding="utf-8"))
            sarif = json.loads((directory / sarif_export.filename()).read_text(encoding="utf-8"))

        finding, = report["findings"]
        run, = sarif["runs"]
        result, = run["results"]
        match = finding["match"]
        if match != result["properties"]["match"]:
            raise ValueError("JSON and SARIF must show the same match in the truncation example")
        if reveal not in flags and (console != MASKED_VALUE or match != MASKED_VALUE):
            raise ValueError("The truncation example must stay masked unless findings are revealed")
        return console, match

    def describe(match: str) -> str:
        return "Masked" if match == MASKED_VALUE else f"{len(match)} characters"

    revealed = capture(reveal)
    truncated = capture(reveal, truncate)
    examples = (
        ("Default", capture()),
        (f"`{truncate}`", capture(truncate)),
        (f"`{reveal}`", revealed),
        ("Both", truncated),
    )
    _, full = revealed
    _, shortened = truncated
    if (full != value or len(shortened) >= len(full)
            or not shortened.startswith(value[:GENERIC_HEAD_CHARS])
            or not shortened.endswith(value[-GENERIC_TAIL_CHARS:])):
        raise ValueError("The truncation example must shorten the value and retain both ends")

    values["cli_truncation_match"] = shortened
    values["cli_truncation_rows"] = "\n".join(
        f"| {label} | {describe(console)} | {describe(match)} |"
        for label, (console, match) in examples
    )
    return values


def cli_reference_values(
    root, subcommands, actions, command, scan_args, *, required: set[str], cli_keys: set[str] | None
) -> dict[str, str]:
    if normalize_argv([]) != [scan.NAME]:
        raise ValueError("CLI Reference assumes scan is the default command")

    values = {}
    help_commands = []
    pending_entropy = {f"cli_scan_{family.cli_dest}": family for family in ENTROPY_FAMILIES}
    entropy_rows = []

    def document(key, value):
        if cli_keys is not None and key not in cli_keys:
            raise ValueError(f"CLI Reference is missing {value} (template key {key})")
        values[key] = value

    def options(parser, prefix, argv):
        for action in parser._actions:
            if action is subcommands:
                continue
            key = f"{prefix}_{action.dest}"
            if isinstance(action, argparse._HelpAction):
                help_commands.append(command([*argv, option_flag(action)]))
                if argv:
                    continue
            if not action.option_strings:
                document(key, choices(action.choices) if action.choices else action.dest)
                continue
            metavar = action.metavar or METAVARS.get(key)
            suffix = f" {metavar}" if metavar else ""
            flags = ", ".join(f"`{flag}{suffix}`" for flag in action.option_strings)
            if key in pending_entropy:
                family = pending_entropy.pop(key)
                if family.cli_flag not in action.option_strings or action.default != family.default:
                    raise ValueError(f"CLI does not match entropy definition for {family.cli_flag}")
                names = join_labels([
                    alphabet.name.lower() if alphabet is HEX else alphabet.name
                    for alphabet in family.alphabets
                ])
                entropy_rows.append(
                    f"| {flags} | {default_cell(action)} | 0–{family.maximum} | "
                    f"Minimum entropy for {names} candidates, in bits per character. |"
                )
                continue
            document(key, flags)
            flag = option_flag(action)
            values[f"{key}_flag"] = flag
            values[f"{key}_usage"] = flag + suffix
            values[f"{key}_default"] = default_cell(action)
            if isinstance(action, argparse._AppendAction):
                values[f"{key}_repeat"] = "Can be supplied multiple times."
            if key == "cli_scan_source":
                for source in action.choices:
                    document(f"cli_source_{source}", source)
            elif action.choices:
                values[f"{key}_choices"] = choices(action.choices)

    options(root, "cli", [])
    for name, parser in subcommands.choices.items():
        prefix = "cli_" + name.replace("-", "_")
        document(prefix, name)
        options(parser, prefix, [name])

    if pending_entropy:
        missing = ", ".join(family.cli_flag for family in pending_entropy.values())
        raise ValueError(f"CLI is missing entropy options: {missing}")
    document("cli_entropy_options", "\n".join(entropy_rows))

    exports = export_examples(actions)
    ci_args = confidence_example(actions, fail=True)
    if "cli_ci_rows" in required:
        values["cli_ci_rows"] = ci_rows(
            baseline_args=confidence_example(actions, fail=True, threshold=0),
            ci_args=ci_args,
            json_export=exports["json_output"],
            threshold=CI_THRESHOLD,
        )
    if any(key.startswith("cli_truncation_") for key in required):
        values.update(truncation_example_values(command, scan_args, values, exports, required))

    return {
        **values,
        "cli_ci_command": command(ci_args),
        "cli_filtered_command": command(confidence_example(actions, fail=False)),
        "cli_export_commands": "\n".join(command(export.args([scan.NAME])) for export in exports.values()),
        "cli_console_match_limit": str(ConsoleReporter.MAX_MATCH_CHARS),
        "cli_executable": command([]),
        "cli_help_commands": "\n".join(help_commands),
        "cli_default_commands": "\n".join((
            command([]), command([scan.NAME]), command(scan_args(filesystem.DIRECTORY_SOURCE, target=".")),
        )),
        "cli_git_commands": "\n".join((
            command(scan_args(git_history.GIT_SOURCE, git_revset=BRANCH_REVSET)),
            command(scan_args(git_history.GIT_SOURCE, git_revset="HEAD", git_max_count="20")),
        )),
        "cli_showconfig_commands": "\n".join(
            command([showconfig.NAME, *sections])
            for sections in ((), showconfig.SECTIONS[-1:], showconfig.SECTIONS[:2])
        ),
        "cli_training_command": command([train_model.NAME, values["cli_train_model_output_flag"], "model.json"]),
        "cli_worker_multiplier": "twice" if MAX_WORKERS_MULTIPLIER == 2 else f"{MAX_WORKERS_MULTIPLIER} times",
        "cli_findings_exit": str(FINDINGS_EXIT_CODE),
        "cli_threshold": str(CI_THRESHOLD),
    }
