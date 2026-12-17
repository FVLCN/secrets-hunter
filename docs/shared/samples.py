"""Inputs shared by more than one documentation page."""

import ast
from collections.abc import Iterable, Sequence
from pathlib import Path

from secrets_hunter.reporters.finding_view import FindingView


FIXTURES = Path(__file__).parent / "fixtures"
SAME_VALUE = FIXTURES / "same-value" / "config.py"
DETECTION_CONFIG = FIXTURES / "detection" / "config.py"
TOKENS = FIXTURES / "detection" / "tokens.py"
VALUES = FIXTURES / "detection" / "values.py"
TEAM = FIXTURES / "configuration" / "team.toml"
LOCAL = FIXTURES / "configuration" / "local.toml"
VENDOR_FILE = Path("vendor/config.env")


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


def common_value(items: Iterable[tuple[str, str, FindingView | None]]) -> str:
    values = {value for _, value, _ in items}
    if len(values) != 1:
        raise ValueError(f"Expected one distinct assignment value, got {len(values)}")
    return values.pop()
