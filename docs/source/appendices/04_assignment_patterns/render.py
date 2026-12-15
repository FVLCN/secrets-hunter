from inspect import getdoc

from docs.shared.page import Context, PageData
from secrets_hunter.detection.patterns.assignments import (
    DEFAULT_ASSIGNMENT_PATTERNS,
    assignment_name,
)
from secrets_hunter.detection.regex import compile_regex


def description(definition) -> str:
    doc = getdoc(definition)
    if not doc:
        raise ValueError(f"Missing documentation for {definition.__name__}")
    return f"## {doc}"


def cell(value: str) -> str:
    escaped = value.replace("|", r"\|")
    fence = "``" if "`" in escaped else "`"
    return f"{fence} {escaped} {fence}"


def pattern_section(definition) -> str:
    pattern = definition()
    regex = compile_regex(pattern.source, source=definition.__name__)

    rows = [
        description(definition),
        "",
        "| Source | Captured name | Captured value |",
        "|---|---|---|",
    ]

    for example in pattern.examples:
        matches = list(regex.finditer(example))

        if not matches:
            raise ValueError(
                f"{definition.__name__} no longer matches {example!r}"
            )

        for match in matches:
            rows.append(
                f"| {cell(example)} "
                f"| {cell(match[1])} "
                f"| {cell(match[2])} |"
            )

    return "\n".join(rows)


def render(context: Context) -> PageData:
    patterns = DEFAULT_ASSIGNMENT_PATTERNS

    return PageData({
        "assignments_count": str(len(patterns)),
        "assignments_names": description(assignment_name),
        "assignments_sections": "\n\n".join(
            pattern_section(definition)
            for definition in patterns
        ),
    })
