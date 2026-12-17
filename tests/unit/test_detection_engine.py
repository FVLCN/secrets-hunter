import unittest
from unittest.mock import Mock, sentinel

from secrets_hunter.detection.assignment_resolver import AssignmentResolver
from secrets_hunter.detection.candidate_assessor import CandidateAssessor
from secrets_hunter.detection.detectors.base import Detector
from secrets_hunter.detection.detectors.models import DetectionCandidate
from secrets_hunter.detection.engine import DetectionEngine
from secrets_hunter.detection.fragmenter.fragmenter import SourceFragmenter
from secrets_hunter.detection.fragmenter.models import GenericStringFragment, SourceFragment
from secrets_hunter.models import DetectionMethod, FindingKind, TextLocation


class TestDetectionEngine(unittest.TestCase):
    def setUp(self):
        self.pattern = Mock(spec=Detector)
        self.entropy = Mock(spec=Detector)
        self.fragmenter = Mock(spec=SourceFragmenter)
        self.assessor = Mock(spec=CandidateAssessor)
        self.engine = DetectionEngine(
            pattern_detector=self.pattern,
            entropy_detector=self.entropy,
            source_fragmenter=self.fragmenter,
            assignment_resolver=AssignmentResolver(()),
            candidate_assessor=self.assessor,
        )
        self.source = SourceFragment("prefix-token other-value", start_line=7, end_line=7)
        self.location = TextLocation(label="sample", line=7)

    def candidate(self, fragment, method, match):
        return DetectionCandidate(
            location=self.location,
            finding_kind=FindingKind("sample", "Sample"),
            match=match,
            context=self.source.content,
            detection_method=method,
            fragment=fragment,
        )

    def test_pattern_supersedes_entropy_only_for_its_own_fragment(self):
        shared = GenericStringFragment("prefix-token")
        other = GenericStringFragment("other-value")
        self.fragmenter.extract.return_value = [shared, other]

        pattern = self.candidate(shared, DetectionMethod.PATTERN, "token")
        independent = self.candidate(other, DetectionMethod.ENTROPY, "other-value")
        self.pattern.detect.return_value = [pattern]
        self.entropy.detect.return_value = [independent]
        self.assessor.assess.side_effect = [sentinel.first_finding, sentinel.second_finding]

        findings = self.engine.scan_fragment(self.source, self.location)

        self.entropy.detect.assert_called_once_with(
            self.source.content,
            self.source.start_line,
            self.location,
            [other]
        )
        assessed = [call.args[0] for call in self.assessor.assess.call_args_list]
        self.assertCountEqual(assessed, [pattern, independent])
        self.assertCountEqual(findings, [sentinel.first_finding, sentinel.second_finding])

    def test_no_candidates_skips_assessment(self):
        self.fragmenter.extract.return_value = [GenericStringFragment("other-value")]
        self.pattern.detect.return_value = []
        self.entropy.detect.return_value = []

        self.assertEqual(self.engine.scan_fragment(self.source, self.location), [])
        self.assessor.assess.assert_not_called()

    def test_no_fragments_skips_both_detectors(self):
        self.fragmenter.extract.return_value = []

        self.assertEqual(self.engine.scan_fragment(self.source, self.location), [])
        self.pattern.detect.assert_not_called()
        self.entropy.detect.assert_not_called()
        self.assessor.assess.assert_not_called()
