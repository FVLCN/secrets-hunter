from dataclasses import dataclass
from enum import StrEnum

from .decision import Decision
from .finding_kind import FindingKind
from .semantic_analysis import SemanticAnalysisResult
from .source_location import SourceLocation


class DetectionMethod(StrEnum):
    PATTERN = "pattern"
    ENTROPY = "entropy"


@dataclass(frozen=True)
class Finding:
    location: SourceLocation
    kind: FindingKind
    match: str
    context: str
    detection_method: DetectionMethod
    decision: Decision
    associated_name: str | None = None
    semantic_analysis: SemanticAnalysisResult | None = None
