"""Per-build resources and the input and output of a page renderer."""

from contextlib import ExitStack
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from docs.shared.cli import Cli
from docs.shared.detection_examples import detection_examples
from docs.shared.project import Project
from docs.shared.providers import provider_counts
from secrets_hunter import load_application_runtime
from secrets_hunter.detection.semantics.catalog import load_semantic_catalog


class Shared:
    def __init__(self, root: Path, stack: ExitStack):
        self._stack = stack
        self._catalog = None
        self.project = Project(root)
        self.cli = Cli(self.project)
        self.project_values = self.project.values()
        self.cli_values = self.cli.values()

    @cached_property
    def cases(self):
        from benchmark.fixtures import load_cases_by_id

        return load_cases_by_id()

    @cached_property
    def examples(self):
        runtime = load_application_runtime()
        self._catalog = runtime.semantics.catalog
        return self._stack.enter_context(
            detection_examples(self.cli.scan_args, self.cli.command, runtime, self.cases)
        )

    @property
    def catalog(self):
        if self._catalog is None:
            self._catalog = load_semantic_catalog()
        return self._catalog

    @cached_property
    def counts(self):
        return provider_counts(self.catalog)


@dataclass(frozen=True)
class Context:
    shared: Shared
    required: set[str]


@dataclass(frozen=True)
class PageData:
    values: dict[str, str] = field(default_factory=dict)
    downloads: dict[Path, str] = field(default_factory=dict)
