from inspect import getdoc
from itertools import groupby

from docs.shared.markdown import phase_label, prose_cell
from docs.shared.page import Context, PageData
from secrets_hunter.detection.semantics.policy.decision import (
    FIXTURE_CAP_DISPOSITION,
    strong_fixture_confidence_cap,
)
from secrets_hunter.detection.semantics.policy.rules import DEFAULT_REGISTRY


def condition(predicate) -> str:
    doc = getdoc(predicate)
    if not doc:
        raise ValueError(f"Missing condition for {predicate.__name__}")
    return prose_cell(doc)


def render(context: Context) -> PageData:
    catalog = context.shared.catalog
    confidence = catalog.policy.confidence
    rules = DEFAULT_REGISTRY.rules
    sections = []
    for phase, group in groupby(rules, key=lambda rule: rule.phase):
        rows = [
            f"## {phase_label(phase.name)}",
            "",
            "| Priority | Rule | Decision | Confidence | Condition |",
            "|---:|---|---|---:|---|",
        ]
        for rule in group:
            rows.append(
                f"| {rule.priority} | `{rule.rule_id}` | {rule.disposition.value.capitalize()} "
                f"| {rule.resolve_confidence(confidence):.0%} | {condition(rule.predicate)} |"
            )
        sections.append("\n".join(rows))
    return PageData({
        "rules_count": str(len(rules)),
        "rules_sections": "\n\n".join(sections),
        "rules_constraint": strong_fixture_confidence_cap.__name__,
        "rules_condition": condition(strong_fixture_confidence_cap),
        "rules_cap_decision": FIXTURE_CAP_DISPOSITION.value.capitalize(),
        "rules_cap": f"{confidence.fixture_confidence_cap:.0%}",
    })
