"""Build CLI commands and share example inputs across documentation pages."""

import argparse
import shlex
from dataclasses import dataclass
from pathlib import Path

from secrets_hunter.cli.commands import scan
from secrets_hunter.cli.options import REPORT_FILE_EXTENSIONS


PYTHON_COMMAND = "python3"
EXAMPLE_DIRECTORY = "src"
BASE_BRANCH = "main"
BRANCH_REVSET = f"{BASE_BRANCH}..HEAD"
CI_THRESHOLD = 75


def option_flag(action: argparse.Action) -> str:
    return next(
        (flag for flag in action.option_strings if flag.startswith("--")),
        action.option_strings[0],
    )


def format_command(executable: str, args: list[str]) -> str:
    return shlex.join([executable, *args])


def build_scan_args(actions, source: str, **options: str) -> list[str]:
    args = [scan.NAME, option_flag(actions["source"]), source]
    for dest, value in options.items():
        args.extend([option_flag(actions[dest]), value])
    return args


@dataclass(frozen=True)
class ExportExample:
    extension: str
    flag: str

    def filename(self, stem: str = "results") -> str:
        return f"{stem}.{self.extension}"

    def args(self, base: list[str], output: Path | None = None) -> list[str]:
        return [*base, self.flag, str(output or self.filename())]


def export_examples(actions) -> dict[str, ExportExample]:
    return {
        dest: ExportExample(extension, option_flag(actions[dest]))
        for dest, extension in REPORT_FILE_EXTENSIONS.items()
    }


def confidence_example(actions, *, fail: bool, threshold: int = CI_THRESHOLD):
    args = [scan.NAME, option_flag(actions["min_confidence"]), str(threshold)]
    if fail:
        args.append(option_flag(actions["fail_on_findings"]))
    return args
