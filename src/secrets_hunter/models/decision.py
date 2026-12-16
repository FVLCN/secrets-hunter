from dataclasses import dataclass, field
from enum import StrEnum


class Disposition(StrEnum):
    REPORT = "report"
    REVIEW = "review"
    REJECT = "reject"

    @property
    def description(self) -> str:
        return _DISPOSITION_DESCRIPTIONS[self]


_DISPOSITION_DESCRIPTIONS = {
    Disposition.REPORT: "The evidence points to a likely secret.",
    Disposition.REVIEW: "The finding needs further investigation.",
    Disposition.REJECT: "The evidence does not support treating the candidate as a secret.",
}


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

    def __str__(self) -> str:
        return self.name


def severity_for_confidence(confidence: int) -> Severity:
    confidence = int(confidence)

    if confidence < 0 or confidence > 100:
        raise ValueError(f"confidence must be between 0 and 100, got {confidence}")

    if confidence <= 10:
        return Severity.INFO

    if confidence <= 35:
        return Severity.LOW

    if confidence <= 69:
        return Severity.MEDIUM

    if confidence <= 89:
        return Severity.HIGH

    return Severity.CRITICAL


@dataclass(frozen=True)
class RuleActivation:
    rule_id: str
    phase: str
    priority: int
    disposition: Disposition
    confidence: float
    reasoning: str
    selected: bool

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("Rule confidence must be between 0 and 1")

        if not self.phase:
            raise ValueError("Rule phase must not be empty")

        if self.priority < 0:
            raise ValueError("Rule priority must not be negative")

@dataclass(frozen=True)
class Decision:
    trace: tuple[RuleActivation, ...] = field(metadata={
        "description": "Tuple of matching rules, with the winning entry marked `selected=True`.",
    })

    def __post_init__(self) -> None:
        selected = tuple(
            activation
            for activation in self.trace
            if activation.selected
        )

        if len(selected) != 1:
            raise ValueError("Decision trace must contain exactly one selected rule")

    @property
    def selected_rule(self) -> RuleActivation:
        """The winning rule determines disposition and confidence."""
        return next(
            activation
            for activation in self.trace
            if activation.selected
        )

    @property
    def confidence(self) -> float:
        """Confidence score from 0 to 1."""
        return self.selected_rule.confidence

    @property
    def confidence_percent(self) -> int:
        """The same score rounded to an integer percentage from 0 to 100."""
        return round(self.confidence * 100)

    @property
    def severity(self) -> Severity:
        return severity_for_confidence(self.confidence_percent)

    @property
    def disposition(self) -> Disposition:
        return self.selected_rule.disposition

    @property
    def reasoning(self) -> str:
        """The reasoning explains why the rule applied."""
        return self.selected_rule.reasoning
