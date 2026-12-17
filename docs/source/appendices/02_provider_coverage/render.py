from collections import defaultdict

from docs.shared.page import Context, PageData
from docs.shared.providers import CLASSIFICATIONS


def render(context: Context) -> PageData:
    catalog = context.shared.catalog
    patterns = defaultdict(list)
    for pattern in catalog.provider_patterns:
        patterns[pattern.provider_id].append(pattern)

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
    return PageData({
        **context.shared.counts,
        "coverage_context_provider_count": str(len(context_rows)),
        "coverage_classification_list": classification_list,
        "coverage_pattern_table": pattern_table,
        "coverage_context_rows": "\n".join(context_rows),
        "coverage_shared_patterns": shared_patterns,
    })
