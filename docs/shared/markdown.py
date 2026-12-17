from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from secrets_hunter.reporters.finding_view import FindingView


def prose_cell(text: str) -> str:
    return " ".join(text.split()).replace("|", r"\|")


def decision_cells(view: "FindingView") -> str:
    return f"{view.disposition.value.capitalize()} | {view.confidence}%"


def phase_label(name: str) -> str:
    return name.replace("_", " ").capitalize()
