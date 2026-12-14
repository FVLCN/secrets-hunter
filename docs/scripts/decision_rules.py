"""Render the Decision Rules appendix from the scanner's registry and policy."""

from inspect import getdoc
from itertools import groupby

from secrets_hunter.detection.semantics.catalog import SemanticCatalog
from secrets_hunter.detection.semantics.policy.decision import (
    FIXTURE_CAP_DISPOSITION,
    strong_fixture_confidence_cap,
)
from secrets_hunter.detection.semantics.policy.rules import DEFAULT_REGISTRY


def condition(predicate) -> str:
    doc = getdoc(predicate)
    if not doc:
        raise ValueError(f"Missing condition for {predicate.__name__}")
    return " ".join(doc.split()).replace("|", r"\|")


def decision_rules_values(catalog: SemanticCatalog) -> dict[str, str]:
    confidence = catalog.policy.confidence
    rules = DEFAULT_REGISTRY.rules
    sections = []
    for phase, group in groupby(rules, key=lambda rule: rule.phase):
        rows = [
            f"## {phase.name.replace('_', ' ').capitalize()}",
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
    return {
        "rules_count": str(len(rules)),
        "rules_sections": "\n\n".join(sections),
        "rules_constraint": strong_fixture_confidence_cap.__name__,
        "rules_condition": condition(strong_fixture_confidence_cap),
        "rules_cap_decision": FIXTURE_CAP_DISPOSITION.value.capitalize(),
        "rules_cap": f"{confidence.fixture_confidence_cap:.0%}",
    }
