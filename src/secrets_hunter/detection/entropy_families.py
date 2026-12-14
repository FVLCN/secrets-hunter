from dataclasses import dataclass
from functools import cached_property

from secrets_hunter.detection.default_value_classification import DEFAULT_VALUE_KIND_SPECS
from secrets_hunter.detection.finding_kinds import (
    HIGH_ENTROPY_BASE64_KIND,
    HIGH_ENTROPY_HEX_KIND
)
from secrets_hunter.detection.patterns.values import Alphabet
from secrets_hunter.detection.value_classification import EntropyFamily
from secrets_hunter.immutability import frozen_mapping
from secrets_hunter.models import FindingKind


@dataclass(frozen=True)
class EntropyFamilyDefinition:
    family: EntropyFamily
    option_name: str
    cli_flag: str
    default: float
    finding_kind: FindingKind

    @cached_property
    def alphabets(self) -> tuple[Alphabet, ...]:
        return tuple(
            spec.alphabet
            for spec in DEFAULT_VALUE_KIND_SPECS
            if spec.entropy_family == self.family and spec.alphabet is not None
        )

    @cached_property
    def maximum(self) -> float:
        return max(alphabet.max_entropy for alphabet in self.alphabets)

    @property
    def cli_dest(self) -> str:
        return self.cli_flag.removeprefix("--").replace("-", "_")

    def __post_init__(self) -> None:
        if not self.alphabets:
            raise ValueError(f"No alphabets for entropy family {self.family}")
        rules = {(alphabet.case_sensitive, alphabet.max_padding) for alphabet in self.alphabets}
        if len(rules) != 1:
            raise ValueError(f"Incompatible normalization rules for entropy family {self.family}")
        if not 0 <= self.default <= self.maximum:
            raise ValueError(f"Invalid default for {self.option_name}")

    def normalize(self, value: str) -> str:
        # A value may match more than one alphabet in this family.
        return self.alphabets[0].normalize(value)


HEX_ENTROPY = EntropyFamilyDefinition(
    family=EntropyFamily.HEX,
    option_name="hex_entropy_threshold",
    cli_flag="--hex-entropy",
    default=3.0,
    finding_kind=HIGH_ENTROPY_HEX_KIND
)
BASE64_ENTROPY = EntropyFamilyDefinition(
    family=EntropyFamily.BASE64,
    option_name="b64_entropy_threshold",
    cli_flag="--b64-entropy",
    default=4.25,
    finding_kind=HIGH_ENTROPY_BASE64_KIND
)
ENTROPY_FAMILIES = (HEX_ENTROPY, BASE64_ENTROPY)
ENTROPY_FAMILIES_BY_ID = frozen_mapping({
    definition.family: definition for definition in ENTROPY_FAMILIES
})

if (
    len(ENTROPY_FAMILIES_BY_ID) != len(ENTROPY_FAMILIES)
    or set(ENTROPY_FAMILIES_BY_ID) != set(EntropyFamily)
):
    raise ValueError("Each entropy family must have exactly one definition")
