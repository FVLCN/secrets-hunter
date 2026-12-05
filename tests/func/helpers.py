import subprocess
import sys
from pathlib import Path

from benchmark.loader import BenchmarkCaseLoader
from benchmark.models import BenchmarkEntry


def load_docs_theme_api_key() -> tuple[BenchmarkEntry, str]:
    case = next(
        case for case in BenchmarkCaseLoader().load_cases()
        if case.case_id == "strong-secrets"
    )
    entry = next(entry for entry in case.entries if entry.id == "docs-theme-api-key")
    property_line = case.file_contents[entry.file].splitlines()[entry.line - 1]
    return entry, f"const config = {{\n{property_line}\n}};\n"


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
