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
