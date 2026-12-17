from secrets_hunter.models import Disposition

from .context import DecisionContext
from .models import DecisionPhase
from .rule_set import RuleSet

rules = RuleSet(DecisionPhase.SEMANTIC)


@rules.when(
    priority=2490,
    disposition=Disposition.REVIEW,
    confidence=lambda values: values.context_reject_with_credential,
    reasoning="fixture-like context with credential evidence",
)
def fixture_with_credential(context: DecisionContext) -> bool:
    """Fixture and credential contexts are present."""
    return context.has_fixture_context and context.has_credential_context


@rules.when(
    priority=1750,
    disposition=Disposition.REVIEW,
    confidence=lambda values: values.context_reject_with_target,
    reasoning="fixture-like context with secret-target evidence",
)
def fixture_with_target(context: DecisionContext) -> bool:
    """Fixture and target contexts are present without credential context."""
    return (
        context.has_fixture_context
        and not context.has_credential_context
        and context.has_target_context
    )


@rules.when(
    priority=2470,
    disposition=Disposition.REJECT,
    confidence=lambda values: values.context_reject,
    reasoning="fixture-like context without supporting secret evidence",
)
def fixture_context(context: DecisionContext) -> bool:
    """Fixture context is present without credential or target context.
    The value has no recorded rejection reason.
    """
    return (
        context.has_fixture_context
        and context.observation.value_rejection is None
        and not context.has_credential_context
        and not context.has_target_context
    )


RULES = rules.freeze()
