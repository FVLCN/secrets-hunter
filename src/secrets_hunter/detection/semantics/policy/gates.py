from dataclasses import dataclass
from typing import Self

from secrets_hunter.detection.semantics.catalog import ConceptId
from secrets_hunter.detection.semantics.catalog.policy import DecisionThresholds
from secrets_hunter.models.semantic_analysis import DecisionGate

from .indexes import PolicyIndexes


@dataclass(frozen=True)
class PolicyGates:
    credential: DecisionGate
    target: DecisionGate
    reject: DecisionGate
    identifier: DecisionGate
    ordinary: DecisionGate
    fixture: DecisionGate

    @classmethod
    def from_thresholds(cls, thresholds: DecisionThresholds) -> Self:
        return cls(
            credential=DecisionGate("credential context", thresholds.credential),
            target=DecisionGate("target context", thresholds.target),
            reject=DecisionGate("reject context", thresholds.reject),
            identifier=DecisionGate("identifier context", thresholds.context_reject),
            ordinary=DecisionGate("ordinary context", thresholds.neutral_reject),
            fixture=DecisionGate("fixture context", thresholds.reject),
        )

    def for_concept(
        self,
        concept_id: ConceptId,
        indexes: PolicyIndexes,
    ) -> DecisionGate | None:
        if concept_id in indexes.credentials:
            return self.credential
        if concept_id in indexes.targets:
            return self.target
        if concept_id is ConceptId.PUBLIC_CRYPTO_ARTIFACT:
            # This concept only enters the decision path through direct evidence.
            return None
        if concept_id in indexes.artifacts or concept_id in indexes.value_rejections:
            return self.reject
        if concept_id in indexes.identifiers:
            return self.identifier
        if concept_id in indexes.ordinary:
            return self.ordinary
        if concept_id is ConceptId.TEST_FIXTURE:
            return self.fixture
        return None
