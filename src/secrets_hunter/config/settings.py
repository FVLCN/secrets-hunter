import math
import os
from collections.abc import Callable
from dataclasses import dataclass, field, fields

from secrets_hunter.detection.entropy_families import (
    BASE64_ENTROPY, ENTROPY_FAMILIES, HEX_ENTROPY, EntropyFamilyDefinition
)
from secrets_hunter.detection.patterns.values import HEX


HEX_ENTROPY_MAX = HEX_ENTROPY.maximum
B64_ENTROPY_MAX = BASE64_ENTROPY.maximum
MAX_WORKERS_MULTIPLIER = 2


@dataclass(frozen=True)
class ScanOption:
    flag: str
    description: str
    accepted: str
    validate: Callable[[str, object], None]

    @property
    def dest(self) -> str:
        return self.flag.removeprefix("--").replace("-", "_")


def _option[T: (int, float)](default: T, spec: ScanOption) -> T:
    return field(default=default, metadata={"option": spec})


def _entropy(family: EntropyFamilyDefinition) -> float:
    names = " and ".join(
        alphabet.name.lower() if alphabet is HEX else alphabet.name
        for alphabet in family.alphabets
    )
    low, high = 0.0, family.maximum

    def validate(name: str, value: object) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError(f"{name} must be a number")
        if not low <= value <= high:
            raise ValueError(f"{name} must be between {low} and {high}")

    return _option(family.default, ScanOption(
        family.cli_flag,
        f"Minimum entropy for {names} candidates, in bits per character.",
        f"{low:g}–{high}",
        validate,
    ))


def _integer(
    default: int, flag: str, description: str, *, cpu_multiplier: int | None = None
) -> int:
    accepted = "Positive integer"
    if cpu_multiplier is not None:
        accepted += f" up to the greater of the default and {cpu_multiplier} × CPU count"

    def validate(name: str, value: object) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} must be an integer")
        if value <= 0:
            raise ValueError(f"{name} must be greater than zero")
        if cpu_multiplier is not None:
            limit = max(default, (os.cpu_count() or 1) * cpu_multiplier)
            if value > limit:
                raise ValueError(f"{name} cannot exceed {limit}")

    return _option(default, ScanOption(flag, description, accepted, validate))


def _timeout(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    if not math.isfinite(float(value)) or value <= 0:
        raise ValueError(f"{name} must be finite and greater than zero")


@dataclass(frozen=True)
class ScanOptions:
    hex_entropy_threshold: float = _entropy(HEX_ENTROPY)
    b64_entropy_threshold: float = _entropy(BASE64_ENTROPY)
    min_string_length: int = _integer(
        10, "--min-length",
        "Minimum length for unquoted strings and values split from inline assignments."
    )
    max_workers: int = _integer(
        4, "--workers", "Number of parallel workers.",
        cpu_multiplier=MAX_WORKERS_MULTIPLIER
    )
    max_source_bytes: int = _integer(
        10 * 1024 * 1024, "--max-source-bytes",
        "Maximum size in bytes for HTTP response bodies, Git blobs and applicable Git command output."
    )
    source_timeout_seconds: float = _option(5.0, ScanOption(
        "--source-timeout", "Timeout in seconds for HTTP requests and Git commands.",
        "Positive finite number", _timeout,
    ))


SCAN_OPTION_FIELDS = tuple((f, f.metadata["option"]) for f in fields(ScanOptions))

for family in ENTROPY_FAMILIES:
    if not any(
        f.name == family.option_name and spec.flag == family.cli_flag
        for f, spec in SCAN_OPTION_FIELDS
    ):
        raise ValueError(f"Missing scan option for {family.option_name}")


MIN_CONFIDENCE_BOUNDS = (0, 100)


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
