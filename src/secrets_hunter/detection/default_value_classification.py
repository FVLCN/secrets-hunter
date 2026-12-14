from secrets_hunter.detection.value_classification import (
    EntropyFamily,
    ValueClassificationPlan,
    ValueKindSpec
)
from secrets_hunter.detection.patterns.values import (
    BASE64,
    BASE64URL,
    CREDENTIAL_URI_RE,
    HEX,
    JWT_TOKEN_VALUE_RE,
    UUID_VALUE_RE
)
from secrets_hunter.models import ValueKind


DEFAULT_VALUE_KIND_SPECS = (
    ValueKindSpec(ValueKind.JWT, (JWT_TOKEN_VALUE_RE,)),
    ValueKindSpec(ValueKind.UUID, (UUID_VALUE_RE,)),
    ValueKindSpec(ValueKind.CREDENTIAL_URI, (CREDENTIAL_URI_RE,)),
    ValueKindSpec.from_alphabet(ValueKind.HEX, HEX, EntropyFamily.HEX),
    ValueKindSpec(
        ValueKind.BASE64_LIKE,
        (BASE64.pattern, BASE64URL.pattern),
        EntropyFamily.BASE64
    ),
    ValueKindSpec.from_alphabet(ValueKind.BASE64, BASE64, EntropyFamily.BASE64),
    ValueKindSpec.from_alphabet(ValueKind.BASE64URL, BASE64URL, EntropyFamily.BASE64)
)


def build_default_value_classifier() -> ValueClassificationPlan:
    return ValueClassificationPlan(DEFAULT_VALUE_KIND_SPECS)
