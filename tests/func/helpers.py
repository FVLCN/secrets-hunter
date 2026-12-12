import subprocess
import sys
from pathlib import Path


def run_scan_cli(
    source: str, target: str | Path, report_path: Path, *flags: str, report_flag: str = "--json"
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable, "-m", "secrets_hunter.cli", "scan",
            "--source", source, "--target", str(target), report_flag, str(report_path),
            *flags,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
