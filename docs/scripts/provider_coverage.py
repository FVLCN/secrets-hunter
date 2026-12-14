"""Render the provider appendix and share classifications and counts with Detection Methods."""

from collections import Counter, defaultdict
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


def provider_coverage_values(catalog: SemanticCatalog) -> dict[str, str]:
    missing = set(ProviderPatternClassification) - CLASSIFICATIONS.keys()
    if missing:
        raise ValueError(f"Missing provider classification descriptions for {', '.join(sorted(missing))}")

    patterns = defaultdict(list)
    counts = Counter()
    secret_providers = set()
    for pattern in catalog.provider_patterns:
        patterns[pattern.provider_id].append(pattern)
        counts[pattern.classification] += 1
        if pattern.provider_id and pattern.classification == ProviderPatternClassification.SECRET:
            secret_providers.add(pattern.provider_id)

    classification_rows = "\n".join(
        f"| {item.singular} | {counts[kind]} | Recognize {item.purpose}. |"
        for kind, item in CLASSIFICATIONS.items()
    )
    classification_list = "\n".join(
        f"- **{item.singular}** patterns identify {item.purpose}."
        for item in CLASSIFICATIONS.values()
    )

    pattern_rows = []
    context_rows = []
    for provider in sorted(catalog.providers, key=lambda item: item.name.casefold()):
        terms = ", ".join(f"`{term}`" for term in provider.terms)
        matches = patterns.get(provider.id, [])
        if not matches:
            context_rows.append(f"| {provider.name} | {terms} |")
            continue

        cells = [provider.name, terms]
        for kind in CLASSIFICATIONS:
            names = [
                pattern.name.removeprefix(f"{provider.name} ")
                for pattern in matches if pattern.classification == kind
            ]
            cells.append(", ".join(names) or "—")
        pattern_rows.append("| " + " | ".join(cells) + " |")

    headings = ["Provider", "Recognized terms", *(item.plural for item in CLASSIFICATIONS.values())]
    pattern_table = "\n".join([
        "| " + " | ".join(headings) + " |",
        "|---" * len(headings) + "|",
        *pattern_rows,
    ])

    # Only non-secret identifiers can omit the provider in the catalog.
    shared_patterns = "\n\n".join(
        f"Multiple providers share the **{pattern.name}** pattern. "
        f"Secrets Hunter classifies matching values as {CLASSIFICATIONS[pattern.classification].plural.lower()}. "
        "The variable name or file path can still identify the provider."
        for pattern in patterns[None]
    )
    return {
        "coverage_provider_count": str(len(catalog.providers)),
        "coverage_pattern_provider_count": str(len(pattern_rows)),
        "coverage_context_provider_count": str(len(context_rows)),
        "coverage_secret_provider_count": str(len(secret_providers)),
        "coverage_classification_rows": classification_rows,
        "coverage_classification_list": classification_list,
        "coverage_pattern_table": pattern_table,
        "coverage_context_rows": "\n".join(context_rows),
        "coverage_shared_patterns": shared_patterns,
    }
