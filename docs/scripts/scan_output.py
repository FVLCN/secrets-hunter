"""Capture console findings from the scanner for documentation examples."""

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from secrets_hunter import cli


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


def run_scan_command(
    directory: Path, args: list[str], *, expected_exit: int = 0
) -> subprocess.CompletedProcess[str]:
    source_dir = Path(__file__).resolve().parents[2] / "src"
    result = subprocess.run(
        [sys.executable, "-P", "-m", cli.__name__, *args],
        cwd=directory,
        env={**example_environment(), "PYTHONPATH": str(source_dir), "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        encoding="utf-8",
    )
    if result.returncode != expected_exit:
        raise ValueError(f"{shlex.join(args)} exited with {result.returncode}, expected {expected_exit}\n"
                         f"{result.stderr.strip()}")
    return result


def run_scan(
    directory: Path, args: list[str], *, expect_clean: bool = False, expected_exit: int = 0
) -> list[str]:
    """Return numbered finding blocks that join to reproduce the full findings text."""
    result = run_scan_command(directory, args, expected_exit=expected_exit)
    report = re.sub(r"\n-+\Z", "", result.stdout.rstrip("\n"))
    # Discard the banner and keep each numbered header with its own console lines.
    findings = re.split(r"(?=^\[\d+\] )", report, flags=re.MULTILINE)[1:]
    if expect_clean:
        if findings or "No candidates found" not in result.stderr:
            raise ValueError(f"{shlex.join(args)} should have no candidates")
    elif not findings:
        raise ValueError(f"{shlex.join(args)} produced no recognizable console findings")
    return findings


def finding_field_line(finding: str, label: str) -> str:
    for line in finding.splitlines():
        if line.startswith(f"    {label}"):
            return line
    raise ValueError(f"Missing {label} in {finding.splitlines()[0]}")


def finding_excerpt(findings: list[str], location_label: str, *, number: int) -> str:
    """Copy excerpt lines from the finding with the given one-based number."""
    if not 1 <= number <= len(findings):
        raise ValueError(f"Requested finding {number} from a scan with {len(findings)} findings")
    finding = findings[number - 1]
    excerpt = [finding.splitlines()[0]]
    for field in ("Confidence:", "Decision:", location_label):
        excerpt.append(finding_field_line(finding, field))
    return "\n".join(excerpt)
