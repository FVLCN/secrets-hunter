from collections.abc import Mapping

from benchmark.loader import BenchmarkCaseLoader
from benchmark.models import BenchmarkCase, BenchmarkEntry


def load_cases_by_id() -> dict[str, BenchmarkCase]:
    return {case.case_id: case for case in BenchmarkCaseLoader().load_cases()}


def benchmark_entry(
    cases: Mapping[str, BenchmarkCase], case_id: str, entry_id: str
) -> tuple[BenchmarkEntry, str]:
    case = cases.get(case_id)
    if case is not None:
        for entry in case.entries:
            if entry.id == entry_id:
                return entry, case.file_contents[entry.file]

    raise ValueError(f"Missing benchmark example: {case_id}/{entry_id}")


def load_docs_theme_api_key(
    cases: Mapping[str, BenchmarkCase] | None = None,
) -> tuple[BenchmarkEntry, str]:
    if cases is None:
        cases = load_cases_by_id()
    entry, content = benchmark_entry(cases, "strong-secrets", "docs-theme-api-key")
    property_line = content.splitlines()[entry.line - 1]
    return entry, f"const config = {{\n{property_line}\n}};\n"
