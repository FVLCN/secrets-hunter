import inspect
import subprocess
import sys
from dataclasses import fields
from enum import Enum
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import get_type_hints

from docs.shared.markdown import prose_cell
from docs.shared.page import Context, PageData
from docs.shared.samples import DETECTION_CONFIG, LOCAL, TEAM, VENDOR_FILE, assignments
from docs.shared.scan_examples import CI_THRESHOLD, EXAMPLE_DIRECTORY
from docs.shared.scan_output import python_environment
from secrets_hunter import (
    BUILTIN_SCAN_MODE_REGISTRY, FindingPresentationOptions, FindingSelectionOptions,
    ScanFailureKind, ScanModeDefinition, ScanProgressObserver, SecretsHunter,
)
from secrets_hunter.config.settings import MIN_CONFIDENCE_BOUNDS, SCAN_OPTION_FIELDS
from secrets_hunter.models import Finding, FindingKind, RuleActivation, ScanStatus, SourceLocation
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
        description = prose_cell(source.__doc__ or "")
        # Dataclasses without an explicit docstring get their constructor signature.
        if not description or description.startswith(f"{source.__name__}("):
            raise ValueError(f"Missing source description for {source.__name__}")
        rows.append(f"| `{signature(source)}` | {description} |")
    return "\n".join(rows)


def option_rows() -> str:
    return "\n".join(
        f"| `{field.name}` | `{field.default}` "
        f"| {prose_cell(spec.accepted)} | {prose_cell(spec.description)} |"
        for field, spec in SCAN_OPTION_FIELDS
    )


def status_rows() -> str:
    return "\n".join(f"| `{status.value}` | {prose_cell(status.description)} |" for status in ScanStatus)


def model_members(model):
    hints = get_type_hints(model)
    members = {
        f.name: (hints[f.name], f.metadata.get("description"))
        for f in fields(model) if not f.name.startswith("_")
    }
    for name, prop in vars(model).items():
        if isinstance(prop, property) and not name.startswith("_"):
            members[name] = get_type_hints(prop.fget)["return"], prop.__doc__
    return members


def finding_rows() -> str:
    members = model_members(Finding)
    decision, _ = members.pop("decision")
    for name, member in model_members(decision).items():
        members[f"decision.{name}"] = member

    children = {
        SourceLocation: ("locator", "line"),
        FindingKind: ("id", "display_name"),
        RuleActivation: ("rule_id",),
    }
    rows = []
    for group in (
        ("location",), ("kind",), ("associated_name",), ("match", "context"),
        ("detection_method",), ("decision.disposition",), ("decision.severity",),
        ("decision.confidence",), ("decision.confidence_percent",),
        ("decision.selected_rule", "decision.reasoning"),
        ("decision.trace",), ("semantic_analysis",),
    ):
        names, meanings = [], []
        for path in group:
            if path not in members:
                raise ValueError(f"Unknown or duplicate finding attribute: {path}")
            kind, description = members.pop(path)
            if inspect.isclass(kind) and issubclass(kind, Enum):
                names.append(f"`{path}.value`")
                meanings.append(labels(kind))
                continue
            if not description or not description.strip():
                raise ValueError(f"Missing description for {path}")
            meanings.append(description)
            if kind in children:
                available = model_members(kind)
                for child in children[kind]:
                    if child not in available:
                        raise ValueError(f"Unknown attribute: {path}.{child}")
                    names.append(f"`{path}.{child}`")
            else:
                names.append(f"`{path}`")
        meaning = prose_cell(" ".join(meanings))
        rows.append(f"| {', '.join(names)} | {meaning} |")
    if members:
        raise ValueError(f"Missing table rows for {', '.join(members)}")
    return "\n".join(rows)


def example_values() -> dict[str, str]:
    fixture = DETECTION_CONFIG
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
    decision = finding.decision
    print(
        f"{{loc.locator}}:{{loc.line}}  "
        f"{{decision.disposition.value}}  {{decision.confidence_percent}}%"
    )'''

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
        process = subprocess.run(
            [sys.executable, "-P", "-"], input=program,
            cwd=root, capture_output=True, encoding="utf-8",
            env=python_environment(),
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


def render(context: Context) -> PageData:
    return PageData({
        **example_values(),
        "api_constructor": signature(SecretsHunter),
        "api_from_config": signature(SecretsHunter.from_config),
        "api_scan_method": signature(SecretsHunter.scan),
        "api_sources": source_rows(),
        "api_options": option_rows(),
        "api_statuses": status_rows(),
        "api_source_failure": ScanFailureKind.SOURCE.value,
        "api_internal_failure": ScanFailureKind.INTERNAL.value,
        "api_finding_fields": finding_rows(),
        "api_selection": signature(FindingSelectionOptions),
        "api_min_confidence_range": "{} to {}".format(*MIN_CONFIDENCE_BOUNDS),
        "api_presentation": signature(FindingPresentationOptions),
        "api_progress": "\n".join(
            signature(method) for name, method in vars(ScanProgressObserver).items()
            if not name.startswith("_") and inspect.isfunction(method)
        ),
        "api_mode": signature(ScanModeDefinition),
    })
