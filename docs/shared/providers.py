"""Provider classifications and counts for Detection Methods and Provider Coverage."""

from dataclasses import dataclass

from secrets_hunter.detection.semantics.catalog import ProviderPatternClassification, SemanticCatalog


@dataclass(frozen=True)
class ClassificationPresentation:
    singular: str
    plural: str
    purpose: str


CLASSIFICATIONS = {
    ProviderPatternClassification.SECRET: ClassificationPresentation(
        "Secret",
        "Secrets",
        "potentially sensitive credentials",
    ),
    ProviderPatternClassification.PUBLIC_CREDENTIAL: ClassificationPresentation(
        "Public credential",
        "Public credentials",
        "credentials intended for public use",
    ),
    ProviderPatternClassification.NON_SECRET_IDENTIFIER: ClassificationPresentation(
        "Non-secret identifier",
        "Non-secret identifiers",
        "resource identifiers",
    ),
}


def provider_counts(catalog: SemanticCatalog) -> dict[str, str]:
    missing = set(ProviderPatternClassification) - CLASSIFICATIONS.keys()
    if missing:
        raise ValueError(f"Missing provider classification descriptions for {', '.join(sorted(missing))}")

    patterned = set()
    secret_providers = set()
    for pattern in catalog.provider_patterns:
        if pattern.provider_id is None:
            continue
        patterned.add(pattern.provider_id)
        if pattern.classification == ProviderPatternClassification.SECRET:
            secret_providers.add(pattern.provider_id)

    return {
        "coverage_provider_count": str(len(catalog.providers)),
        "coverage_pattern_provider_count": str(sum(p.id in patterned for p in catalog.providers)),
        "coverage_secret_provider_count": str(len(secret_providers)),
    }
