import unittest
from dataclasses import replace

from secrets_hunter.detection.semantics.catalog import ConceptId, EvidenceStrength, load_semantic_catalog
from secrets_hunter.detection.semantics.classification import ConceptScores
from secrets_hunter.detection.semantics.evidence_sources import EvidenceSource
from secrets_hunter.detection.semantics.observation import FactId, SemanticObservation
from secrets_hunter.detection.semantics.observation.facts import make_fact
from secrets_hunter.detection.semantics.policy.concept_groups import PolicyConceptGroups
from secrets_hunter.detection.semantics.policy.decision import SecretDecisionPolicy
from secrets_hunter.detection.semantics.policy.indexes import PolicyIndexes
from secrets_hunter.detection.semantics.policy.models import ConceptKeywordEvidence
from secrets_hunter.models import Disposition, FindingKind, RuleActivation, ValueKind


def observation(*facts: FactId) -> SemanticObservation:
    return SemanticObservation(
        finding_kind=FindingKind("sample", "Sample"), value_kind=ValueKind.GENERIC,
        name_tokens=(), name_role_tokens=(), neutral_identifier_tokens=(),
        unknown_identifier_tokens=(), file_extension="", file_extension_tokens=(),
        path_tokens=(), finding_kind_tokens=(), rejection_pattern_tokens=(),
        value_shape_tokens=(), value_length_bucket="", value_entropy_bucket="",
        english_words_in_value_tokens=(),
        fact_records=tuple(make_fact(fact, "sample") for fact in facts),
    )


class TestDecisionPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        catalog = load_semantic_catalog()
        cls.policy = SecretDecisionPolicy(catalog)
        cls.indexes = PolicyIndexes.from_catalog(catalog)
        cls.confidence = catalog.policy.confidence
        cls.pattern_with_fixture = RuleActivation(
            "known_pattern_with_fixture", "known_pattern", 300, Disposition.REPORT,
            cls.confidence.strong_secret_context_with_fixture,
            "known secret pattern in fixture context", selected=True,
        )
        cls.pattern_match = RuleActivation(
            "known_pattern_match", "known_pattern", 100, Disposition.REPORT,
            cls.confidence.known_pattern, "known secret pattern match", selected=False,
        )
        cls.fixture_context = RuleActivation(
            "fixture_context", "semantic", 2470, Disposition.REJECT,
            cls.confidence.context_reject, "fixture-like context without supporting secret evidence",
            selected=False,
        )

    def groups(self, *, inferred=None, evidence=None):
        return PolicyConceptGroups.resolve(
            ConceptScores(inferred or {}), evidence or {}, self.indexes, self.policy.policy,
        )

    def assert_decision(self, decision, winner, *other_matches):
        self.assertEqual(decision.trace, (winner, *other_matches))
        self.assertEqual(decision.selected_rule, winner)
        self.assertEqual(decision.disposition, winner.disposition)
        self.assertEqual(decision.confidence, winner.confidence)

    def test_competing_rules_select_by_phase_then_priority(self):
        groups = self.groups(inferred={ConceptId.TEST_FIXTURE: 0.90})

        decision = self.policy.decide(observation(FactId.KNOWN_PATTERN_MATCH), groups)

        self.assert_decision(decision, self.pattern_with_fixture, self.pattern_match, self.fixture_context)

    def test_no_matches_selects_only_the_fallback(self):
        decision = self.policy.decide(observation(), self.groups())

        self.assert_decision(decision, RuleActivation(
            "default", "fallback", 0, Disposition.REJECT, self.confidence.default,
            "no actionable secret classification", selected=True,
        ))

    def test_strong_fixture_evidence_caps_reports_and_preserves_rejections(self):
        evidence = ConceptKeywordEvidence("fixture", EvidenceSource.PATH, EvidenceStrength.STRONG)
        groups = self.groups(evidence={ConceptId.TEST_FIXTURE: (evidence,)})

        with self.subTest(case="fixture with known pattern"):
            decision = self.policy.decide(observation(FactId.KNOWN_PATTERN_MATCH), groups)
            cap = RuleActivation(
                "strong_fixture_confidence_cap", "constraint", 0, Disposition.REVIEW,
                min(self.confidence.fixture_confidence_cap, self.pattern_with_fixture.confidence),
                "strong fixture evidence", selected=True,
            )
            self.assert_decision(
                decision, cap, replace(self.pattern_with_fixture, selected=False),
                self.pattern_match, self.fixture_context,
            )

        with self.subTest(case="fixture only"):
            decision = self.policy.decide(observation(), groups)
            self.assert_decision(decision, replace(self.fixture_context, selected=True))
