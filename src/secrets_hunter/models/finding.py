from dataclasses import dataclass, field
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
    location: SourceLocation = field(metadata={
        "description": "Source label, path or effective URL and one-based line number.",
    })
    kind: FindingKind = field(metadata={
        "description": "Identifier and display name of the `FindingKind`.",
    })
    match: str = field(metadata={"description": "The matched value is unmasked."})
    context: str = field(metadata={"description": "The surrounding text may also expose secrets."})
    detection_method: DetectionMethod
    decision: Decision
    associated_name: str | None = field(default=None, metadata={
        "description": "Name associated with the value, or `None`.",
    })
    semantic_analysis: SemanticAnalysisResult | None = field(default=None, metadata={
        "description": "Evidence and model signals when available, otherwise `None`.",
    })
