"""Capture console findings from the scanner for documentation examples."""

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from secrets_hunter import cli
from secrets_hunter.cli.exit_codes import ScanExitCode
from secrets_hunter.reporters.console_reporter import EvidenceSection


def example_environment() -> dict[str, str]:
    # Keep a caller's Git repository, hooks, configuration and proxy out of the demo.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_ATTR_NOSYSTEM="1",
        # Git also looks up per-user ignore and attribute files through XDG.
        GIT_CONFIG_COUNT="2",
        GIT_CONFIG_KEY_0="core.excludesFile",
        GIT_CONFIG_VALUE_0=os.devnull,
        GIT_CONFIG_KEY_1="core.attributesFile",
        GIT_CONFIG_VALUE_1=os.devnull,
        no_proxy="127.0.0.1",
        NO_PROXY="127.0.0.1",
    )
    return env


def python_environment() -> dict[str, str]:
    return {
        **example_environment(),
        "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src"),
        "PYTHONIOENCODING": "utf-8",
    }


def run_scan_command(
    directory: Path, args: list[str], *, expected_exit: int | tuple[int, ...] = 0
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, "-P", "-m", cli.__name__, *args],
        cwd=directory,
        env=python_environment(),
        capture_output=True,
        encoding="utf-8",
    )
    allowed = (expected_exit,) if isinstance(expected_exit, int) else expected_exit
    if result.returncode not in allowed:
        raise ValueError(f"{shlex.join(args)} exited with {result.returncode}, expected {expected_exit}\n"
                         f"{result.stderr.strip()}")
    return result


def split_findings(stdout: str) -> list[str]:
    report = re.sub(r"\n-+\Z", "", stdout.rstrip("\n"))
    # Discard the banner and keep each numbered header with its own console lines.
    return re.split(r"(?=^\[\d+\] )", report, flags=re.MULTILINE)[1:]


def run_scan(
    directory: Path, args: list[str], *, expect_clean: bool = False,
    expected_exit: int = ScanExitCode.SUCCESS.value,
) -> list[str]:
    """Return numbered finding blocks that join to reproduce the full findings text."""
    result = run_scan_command(directory, args, expected_exit=expected_exit)
    findings = split_findings(result.stdout)
    if expect_clean:
        if findings or "No candidates found" not in result.stderr:
            raise ValueError(f"{shlex.join(args)} should have no candidates")
    elif not findings:
        raise ValueError(f"{shlex.join(args)} produced no recognizable console findings")
    return findings


def field_value(finding: str, label: str) -> str:
    prefix = f"    {label}"
    for line in finding.splitlines():
        if line.startswith(prefix):
            return line.removeprefix(prefix).strip()
    raise ValueError(f"Missing {label} in {finding.splitlines()[0]}")


def finding_section(finding: str, label: str, *, indent: int = 4) -> str:
    """Copy a console field and any indented lines that belong to it."""
    prefix = " " * indent
    lines = iter(finding.splitlines())
    for line in lines:
        if line.startswith(prefix + label):
            section = [line]
            for detail in lines:
                if not detail.startswith(prefix + "  "):
                    break
                section.append(detail)
            return "\n".join(section)
    raise ValueError(f"Missing {label} in {finding.splitlines()[0]}")


def matched_concept(finding: str, concept_id: str) -> str:
    """Copy just one directly matched concept and its evidence."""
    matched = finding_section(finding, EvidenceSection.MATCHED.header)
    return finding_section(matched, f"{concept_id} [", indent=6)


def excerpt(block: str, *sections: str) -> str:
    fields = ("Confidence:", "Decision:", *sections)
    return "\n".join([block.splitlines()[0], *(finding_section(block, label) for label in fields)])


def evidence_excerpt(block: str, *sections: EvidenceSection) -> str:
    """Include the requested evidence sections in console order, defaulting to all."""
    return excerpt(
        block,
        *(section.header for section in EvidenceSection if not sections or section in sections),
    )
