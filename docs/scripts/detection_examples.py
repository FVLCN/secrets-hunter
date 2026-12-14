"""Prepare and capture the examples shared by the detection and decision articles."""

import ast
from collections.abc import Sequence
from contextlib import contextmanager, redirect_stdout
from dataclasses import dataclass
from functools import partial
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from docs.scripts.scan_output import evidence_excerpt, finding_section, run_scan, split_findings
from secrets_hunter import ApplicationRuntime, FilesystemSource, SecretsHunter
from secrets_hunter.cli.source_adapters import filesystem
from secrets_hunter.config import DEFAULT_FINDING_PRESENTATION_OPTIONS, DEFAULT_FINDING_SELECTION_OPTIONS
from secrets_hunter.detection.finding_kinds import JWT_TOKEN_KIND
from secrets_hunter.detection.value_analysis import ValueAnalyzer
from secrets_hunter.models import DetectionMethod, Disposition
from secrets_hunter.reporters.console_reporter import ConsoleReporter, EvidenceSection
from secrets_hunter.reporters.finding_presentation import present_findings
from secrets_hunter.reporters.finding_selection import select_for_reporting
from secrets_hunter.reporters.finding_view import FindingView


FIXTURES = Path(__file__).parent / "fixtures" / "detection"
STRIPE_PREFIXES = ("sk_live_", "pk_live_", "price_")


@dataclass(frozen=True)
class FileExample:
    filename: str
    source: str
    command: str
    views: list[FindingView]
    blocks: list[str]

    def fields(self, label: str) -> dict[str, str]:
        return {
            f"{label}_filename": self.filename,
            f"{label}_source": self.source.rstrip("\n"),
            f"{label}_command": self.command,
        }

    def in_source_order(self) -> list[tuple[FindingView, str]]:
        # Pair console blocks with API findings before changing the confidence order.
        return sorted(zip(self.views, self.blocks, strict=True), key=lambda pair: pair[0].location.line)


def scan_views(scanner, source) -> list[FindingView]:
    result = scanner.scan(source)
    if not result.complete:
        raise ValueError(f"Incomplete scan of {source}")
    selected = select_for_reporting(result.findings, DEFAULT_FINDING_SELECTION_OPTIONS)
    if len(selected) != len(result.findings):
        raise ValueError("Detection examples need all candidates, including rejected ones")
    return present_findings(selected, DEFAULT_FINDING_PRESENTATION_OPTIONS)


def excerpts(blocks: list[str]) -> str:
    return "\n\n".join(evidence_excerpt(block, EvidenceSection.FACTS) for block in blocks)


def assignments(source: str, views: Sequence[FindingView] = ()):
    """Keep source order and include assignments that produced no candidate."""
    by_line = {view.location.line: view for view in views}
    if len(by_line) != len(views):
        raise ValueError("Expected at most one finding per assignment")
    for node in ast.parse(source).body:
        view = by_line.pop(node.lineno, None)
        match node:
            case ast.Assign(targets=[ast.Name(id=name)], value=ast.Constant(value=str(value))):
                if view and view.associated_name != name:
                    raise ValueError(f"Unexpected name for {name} on line {node.lineno}")
                yield name, value, view
            case _:
                raise ValueError(f"Expected a simple string assignment on line {node.lineno}")
    if by_line:
        raise ValueError(f"Findings outside example assignments on lines {list(by_line)}")


def provider_source(google_key, opaque):
    names = (
        f'github_api_key = "{google_key}"\n'
        f'github_api_key = "{opaque}"\n'
        f'github_key = "{opaque}"\n'
    )
    suffix = opaque[:24]
    stripe = "".join(f'api_key = "{prefix}{suffix}"\n' for prefix in STRIPE_PREFIXES)
    return names + "\n" + stripe


def evidence(view: FindingView):
    return {c.concept_id: c.strength for c in view.semantic_analysis.concepts if c.origin == "evidence"}


class DetectionExamples:
    def __init__(self, root: Path, scan_args, command, runtime: ApplicationRuntime, cases):
        from benchmark.fixtures import benchmark_entry

        self.root = root
        self.scan_args = scan_args
        self.command = command
        self.scanner = SecretsHunter(runtime)
        self.value_analyzer = ValueAnalyzer(runtime.value_classifier)
        self.catalog = runtime.semantics.catalog
        self.benchmark_entry = partial(benchmark_entry, cases)

        self.context = self.scan_file("config.py")
        self.context_items = list(assignments(self.context.source, self.context.views))
        self._validate_context()
        _, self.opaque, _ = self.context_items[0]

        # Both articles use the Google key. Only Detection Methods scans values.py.
        self.values_source = (FIXTURES / "values.py").read_text(encoding="utf-8")
        _, google_key, _ = list(assignments(self.values_source))[-1]
        self.providers = self.scan_file("providers.py", provider_source(google_key, self.opaque))
        if any(view is None for _, _, view in assignments(self.providers.source, self.providers.views)):
            raise ValueError("Expected one finding per assignment in providers.py")
        self.conflict, self.github_api_key, self.github_key, *self.stripe = self.providers.in_source_order()

        self.jwt = self.scan_file("tokens.py")
        jwt, = self.jwt.views
        if jwt.kind != JWT_TOKEN_KIND or jwt.disposition != Disposition.REJECT:
            raise ValueError("Expected a rejected JWT placeholder in tokens.py")

    def _validate_context(self):
        items = self.context_items
        blocks = self.context.blocks
        outcomes = [view.disposition if view else None for _, _, view in items]
        if len({value for _, value, _ in items}) != 1 or outcomes != [
            Disposition.REPORT, Disposition.REVIEW, Disposition.REJECT
        ]:
            raise ValueError("config.py must illustrate three decisions for the same value")
        if (any(view.detection_method != DetectionMethod.ENTROPY for _, _, view in items)
                or len({finding_section(block, EvidenceSection.FACTS.header) for block in blocks}) != 1):
            raise ValueError("The three config.py findings must share the same entropy evidence")

    def shared_values(self) -> dict[str, str]:
        return {
            **self.context.fields("detection_context"),
            **self.providers.fields("detection_providers"),
            **self.jwt.fields("detection_jwt"),
        }

    def sample(self, filename: str, source: str) -> None:
        path = self.root / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")

    def capture(self, source, target):
        args = self.scan_args(source, target=target)
        blocks = run_scan(self.root, args)
        # The CLI prints only the winning decision. The API also retains the trace.
        views = scan_views(self.scanner, FilesystemSource(self.root / target))
        with redirect_stdout(StringIO()) as output:
            ConsoleReporter.format_report(views)
        if split_findings(output.getvalue()) != blocks:
            raise ValueError(f"CLI and API findings differ for {self.command(args)}")
        return self.command(args), views, blocks

    def scan_file(self, filename: str, source: str | None = None) -> FileExample:
        if source is None:
            source = (FIXTURES / filename).read_text(encoding="utf-8")
        self.sample(filename, source)
        command, views, blocks = self.capture(filesystem.FILE_SOURCE, filename)
        return FileExample(filename, source, command, views, blocks)


@contextmanager
def detection_examples(scan_args, command, runtime: ApplicationRuntime, cases):
    with TemporaryDirectory() as workdir:
        yield DetectionExamples(Path(workdir), scan_args, command, runtime, cases)
