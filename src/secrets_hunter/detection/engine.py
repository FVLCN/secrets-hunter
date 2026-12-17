from collections.abc import Callable

from secrets_hunter.detection.assignment_resolver import AssignmentResolver
from secrets_hunter.detection.candidate_assessor import CandidateAssessor
from secrets_hunter.detection.detectors.base import Detector
from secrets_hunter.detection.detectors.models import DetectionCandidate
from secrets_hunter.detection.fragmenter.fragmenter import SourceFragmenter
from secrets_hunter.detection.fragmenter.models import LineFragment, SourceContext, SourceFragment
from secrets_hunter.detection.value_context import value_context_fact_records
from secrets_hunter.models import Finding, SourceLocation


class DetectionEngine:
    def __init__(
        self,
        pattern_detector: Detector,
        entropy_detector: Detector,
        source_fragmenter: SourceFragmenter,
        assignment_resolver: AssignmentResolver,
        candidate_assessor: CandidateAssessor
    ) -> None:
        self.pattern_detector = pattern_detector
        self.entropy_detector = entropy_detector
        self.source_fragmenter = source_fragmenter
        self.assignment_resolver = assignment_resolver
        self.candidate_assessor = candidate_assessor

    def _detect_candidates(
        self,
        fragments: list[LineFragment],
        source: str,
        line: int,
        source_location: SourceLocation
    ) -> list[DetectionCandidate]:
        pattern_candidates = self.pattern_detector.detect(
            source,
            line,
            source_location,
            fragments
        )

        if not pattern_candidates:
            return self.entropy_detector.detect(
                source,
                line,
                source_location,
                fragments
            )

        pattern_fragments = {
            candidate.fragment.content
            for candidate in pattern_candidates
        }

        remaining_fragments = [
            fragment
            for fragment in fragments
            if fragment.content not in pattern_fragments
        ]

        if not remaining_fragments:
            return pattern_candidates

        entropy_candidates = self.entropy_detector.detect(
            source,
            line,
            source_location,
            remaining_fragments
        )

        return [*pattern_candidates, *entropy_candidates]

    def scan_fragment(
        self,
        source_fragment: SourceFragment,
        source_location: SourceLocation,
        *,
        context_provider: Callable[[], SourceContext | None] | None = None
    ) -> list[Finding]:
        fragments = self.source_fragmenter.extract(source_fragment)

        if not fragments:
            return []

        candidates = self._detect_candidates(
            fragments,
            source_fragment.content,
            source_fragment.start_line,
            source_location
        )

        if not candidates:
            return []

        source_context = (
            context_provider()
            if context_provider is not None
            else source_fragment.source_context
        )
        assignment_context = self.assignment_resolver.build(
            source_fragment.content
        )
        return [
            self.candidate_assessor.assess(
                candidate,
                assignment_context.associated_names_for(
                    match=candidate.fragment.content,
                    candidate_context=candidate.context
                ),
                source_text=source_fragment.content,
                usage_facts=value_context_fact_records(
                    source_context,
                    candidate_line=candidate.location.line,
                    candidate_value=candidate.match,
                    file_path=source_location.locator
                )
            )
            for candidate in candidates
        ]
