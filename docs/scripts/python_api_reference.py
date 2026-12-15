"""Build the Python API reference from the checkout and runnable Python examples."""

import inspect
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from docs.scripts.configuration_reference import LOCAL, TEAM, VENDOR_FILE
from docs.scripts.detection_examples import FIXTURES, assignments
from docs.scripts.scan_examples import CI_THRESHOLD, EXAMPLE_DIRECTORY
from docs.scripts.scan_output import example_environment
from secrets_hunter import (
    BUILTIN_SCAN_MODE_REGISTRY, FindingPresentationOptions, FindingSelectionOptions,
    ScanFailureKind, ScanModeDefinition, ScanProgressObserver, SecretsHunter,
)
from secrets_hunter.config.settings import SCAN_OPTION_FIELDS
from secrets_hunter.models import DetectionMethod, Disposition, ScanStatus, Severity
from secrets_hunter.reporters.finding_presentation import MASKED_VALUE


def signature(operation) -> str:
    """Keep parameter order, defaults and keyword-only markers without module-qualified types."""
    parameters = [
        parameter.replace(annotation=inspect.Parameter.empty)
        for parameter in inspect.signature(operation).parameters.values()
        if parameter.name != "self"
    ]
    return f"{operation.__name__}{inspect.Signature(parameters)}"


def labels(enum) -> str:
    return ", ".join(f"`{item.value}`" for item in enum)


def source_rows() -> str:
    rows = []
    for mode in BUILTIN_SCAN_MODE_REGISTRY.modes:
        source = mode.source_type
        description = " ".join((source.__doc__ or "").split())
        # Dataclasses without an explicit docstring get their constructor signature.
        if not description or description.startswith(f"{source.__name__}("):
            raise ValueError(f"Missing source description for {source.__name__}")
        description = description.replace("|", r"\|")
        rows.append(f"| `{signature(source)}` | {description} |")
    return "\n".join(rows)


def option_rows() -> str:
    return "\n".join(
        f"| `{field.name}` | `{field.default}` | {spec.accepted} | {spec.description} |"
        for field, spec in SCAN_OPTION_FIELDS
    )


def status_rows() -> str:
    return "\n".join(f"| `{status.value}` | {status.description} |" for status in ScanStatus)


def example_values() -> dict[str, str]:
    fixture = FIXTURES / "config.py"
    content = fixture.read_text(encoding="utf-8")
    lines = "\n".join(f"    {line!r}" for line in content.splitlines(keepends=True))
    scan = f'''from secrets_hunter import SecretsHunter, TextSource

content = (
{lines}
)
scanner = SecretsHunter()
source = TextSource(content, name="{fixture.name}")
result = scanner.scan(source)

print(result.status.value, len(result.findings))
for finding in result.findings:
    loc = finding.location
    print(f"{{loc.locator}}:{{loc.line}}  {{finding.disposition.value}}  {{finding.confidence}}%")'''

    select = f'''from secrets_hunter import FindingPresentationOptions, FindingSelectionOptions
from secrets_hunter.reporters.finding_presentation import present_findings
from secrets_hunter.reporters.finding_selection import select_for_reporting

options = FindingSelectionOptions(min_confidence={CI_THRESHOLD})
selected = select_for_reporting(result.findings, options)
views = present_findings(selected, FindingPresentationOptions())
for view in views:
    print(view.associated_name, view.match, f"{{view.confidence}}%")'''

    configured = f'''from secrets_hunter import FilesystemSource, ScanOptions, SecretsHunter

project = SecretsHunter.from_config(
    ["{TEAM.name}", "{LOCAL.name}"],
    scan_options=ScanOptions(max_workers=2),
)
project_result = project.scan(FilesystemSource("{EXAMPLE_DIRECTORY}"))
print(project_result.status.value, project_result.successful_items)'''

    missing = '''from secrets_hunter import FilesystemSource

failed = scanner.scan(FilesystemSource("missing.py"))
print(failed.status.value)
for failure in failed.failures:
    print(failure.kind.value, failure.label)'''

    # Run the displayed blocks together so the reporting example uses the original result.
    program = "\nprint()\n".join((scan, select, configured, missing))
    sample = Path(EXAMPLE_DIRECTORY) / VENDOR_FILE
    with TemporaryDirectory() as workdir:
        root = Path(workdir)
        for path in (TEAM, LOCAL):
            (root / path.name).write_bytes(path.read_bytes())
        (root / sample).parent.mkdir(parents=True)
        (root / sample).write_text(content, encoding="utf-8")
        source_dir = Path(__file__).resolve().parents[2] / "src"
        process = subprocess.run(
            [sys.executable, "-P", "-"], input=program,
            cwd=root, capture_output=True, encoding="utf-8",
            env={**example_environment(), "PYTHONPATH": str(source_dir), "PYTHONIOENCODING": "utf-8"},
        )
    if process.returncode:
        raise ValueError(f"Python API example failed: {process.stderr.strip()}")
    scan_output, selected_output, project_output, missing_output = process.stdout.rstrip().split("\n\n")
    if project_output != f"{ScanStatus.COMPLETE.value} 1" or MASKED_VALUE not in selected_output:
        raise ValueError("Expected a complete project scan and a masked finding")
    if any(value in process.stdout for _, value, _ in assignments(content)):
        raise ValueError("Python API output exposed an unmasked example value")
    return {
        "api_scan": scan, "api_scan_output": scan_output,
        "api_select": select, "api_select_output": selected_output,
        "api_missing": missing, "api_missing_output": missing_output,
        "api_configured": configured, "api_configured_output": project_output,
        "api_directory": EXAMPLE_DIRECTORY, "api_sample": sample.as_posix(),
        "api_threshold": str(CI_THRESHOLD),
    }


def python_api_reference_values() -> dict[str, str]:
    return {
        **example_values(),
        "api_constructor": signature(SecretsHunter),
        "api_from_config": signature(SecretsHunter.from_config),
        "api_scan_method": signature(SecretsHunter.scan),
        "api_sources": source_rows(),
        "api_options": option_rows(),
        "api_statuses": status_rows(),
        "api_source_failure": ScanFailureKind.SOURCE.value,
        "api_internal_failure": ScanFailureKind.INTERNAL.value,
        "api_methods": labels(DetectionMethod),
        "api_dispositions": labels(Disposition),
        "api_severities": labels(Severity),
        "api_selection": signature(FindingSelectionOptions),
        "api_presentation": signature(FindingPresentationOptions),
        "api_progress": "\n".join(
            signature(method) for name, method in vars(ScanProgressObserver).items()
            if not name.startswith("_") and inspect.isfunction(method)
        ),
        "api_mode": signature(ScanModeDefinition),
    }
