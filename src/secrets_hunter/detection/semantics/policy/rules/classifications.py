from secrets_hunter.detection.semantics.observation import FactId
from secrets_hunter.models import Disposition

from .context import DecisionContext
from .models import DecisionPhase
from .rule_set import RuleSet

rules = RuleSet(DecisionPhase.SEMANTIC)


@rules.when(
    priority=1900,
    disposition=Disposition.REPORT,
    reasoning="credential and secret-target evidence",
)
def strong_secret_context(context: DecisionContext) -> bool:
    return context.strong_secret_context


@rules.when(
    priority=1300,
    disposition=Disposition.REVIEW,
    reasoning="inferred credential requires review",
)
def inferred_credential(context: DecisionContext) -> bool:
    return (
        context.has_credential_context
        and not context.has_strong_direct_credential_evidence
    )


@rules.when(
    priority=1200,
    disposition=Disposition.REPORT,
    confidence=lambda values: values.credential_with_value_signal,
    reasoning="credential evidence with high entropy",
)
def credential_with_entropy(context: DecisionContext) -> bool:
    return (
        context.has_fact(FactId.HIGH_ENTROPY)
        and context.has_strong_direct_credential_evidence
    )


@rules.when(
    priority=1100,
    disposition=Disposition.REVIEW,
    reasoning="secret-target evidence without credential evidence",
)
def target_only(context: DecisionContext) -> bool:
    return not context.has_credential_context and context.has_target_context


RULES = rules.freeze()
