from dataclasses import dataclass

from secrets_hunter.detection.entropy_families import BASE64_ENTROPY, HEX_ENTROPY


HEX_ENTROPY_MAX = HEX_ENTROPY.maximum
B64_ENTROPY_MAX = BASE64_ENTROPY.maximum
MAX_WORKERS_MULTIPLIER = 2


@dataclass(frozen=True)
class ScanOptions:
    hex_entropy_threshold: float = HEX_ENTROPY.default
    b64_entropy_threshold: float = BASE64_ENTROPY.default
    min_string_length: int = 10
    max_workers: int = 4
    max_source_bytes: int = 10 * 1024 * 1024
    source_timeout_seconds: float = 5.0


@dataclass(frozen=True)
class FindingSelectionOptions:
    min_confidence: int = 0


@dataclass(frozen=True)
class FindingPresentationOptions:
    reveal_findings: bool = False
    truncate_long_matches: bool = False


DEFAULT_SCAN_OPTIONS = ScanOptions()
DEFAULT_FINDING_SELECTION_OPTIONS = FindingSelectionOptions()
DEFAULT_FINDING_PRESENTATION_OPTIONS = FindingPresentationOptions()
