"""Read CLI metadata without rendering the CLI Reference."""

import argparse
from functools import cached_property, partial

from docs.shared.scan_examples import (
    CI_THRESHOLD, ExportExample, build_scan_args, confidence_example, format_command, option_flag,
)
from secrets_hunter import cli
from secrets_hunter.cli.commands import scan
from secrets_hunter.cli.exit_codes import ScanExitCode
from secrets_hunter.cli.options import REPORT_FILE_EXTENSIONS
from secrets_hunter.cli.source_adapters import filesystem


class Cli:
    def __init__(self, project):
        entry = f"{cli.__name__}:{cli.main.__name__}"
        scripts = project.metadata["scripts"]
        self.executable, = (name for name, target in scripts.items() if target == entry)
        self.root = cli.CLI().parser
        version, = (a for a in self.root._actions if isinstance(a, argparse._VersionAction))
        self.version_flag = option_flag(version)
        self.subcommands, = (a for a in self.root._actions if isinstance(a, argparse._SubParsersAction))
        parser = self.subcommands.choices[scan.NAME]
        self.actions = {a.dest: a for a in parser._actions}
        self.command = partial(format_command, self.executable)
        self.scan_args = partial(build_scan_args, self.actions)
        self.ci_args = confidence_example(self.actions, fail=True)

    @cached_property
    def exports(self) -> dict[str, ExportExample]:
        return {
            dest: ExportExample(extension, option_flag(self.actions[dest]))
            for dest, extension in REPORT_FILE_EXTENSIONS.items()
        }

    @property
    def current_args(self) -> list[str]:
        default = self.actions["source"].default
        if default != filesystem.DIRECTORY_SOURCE:
            raise ValueError(f"The docs describe a directory scan by default. The CLI defaults to {default!r}.")
        return [scan.NAME]

    def values(self) -> dict[str, str]:
        return {
            "cli_executable": self.command([]),
            "cli_ci_command": self.command(self.ci_args),
            "cli_threshold": str(CI_THRESHOLD),
            "cli_findings_exit": str(ScanExitCode.FINDINGS.value),
            **{f"cli_{name.replace('-', '_')}": name for name in self.subcommands.choices},
            **{f"cli_source_{name}": name for name in self.actions["source"].choices},
            **{
                f"cli_scan_{dest}_flag": option_flag(action)
                for dest, action in self.actions.items() if action.option_strings
            },
        }
