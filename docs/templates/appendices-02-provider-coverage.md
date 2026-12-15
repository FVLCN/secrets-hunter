# Provider Coverage

Secrets Hunter recognizes **${coverage_provider_count} providers** through names, aliases and dedicated value patterns.

A provider can be recognized from a variable name or file path even when its credentials have no dedicated pattern. The entropy detector can still discover those credentials.

For an explanation of how these detection methods work together, see [Detection Methods](${page_detection_methods_url}).

## Providers with dedicated patterns

${coverage_pattern_provider_count} providers have dedicated value patterns. Of these, ${coverage_secret_provider_count} have dedicated secret patterns.

${coverage_classification_list}

Public credentials and non-secret identifiers help the scanner reject values picked up by other detection methods.

Secrets Hunter matches provider terms against consecutive parts of assignment names and file paths. For example, `GOOGLE_CLOUD_API_KEY` matches both `google` and `googlecloud`.

${coverage_pattern_table}

${coverage_shared_patterns}

## Providers recognized through names and paths

The following ${coverage_context_provider_count} providers contribute evidence through recognized terms in assignment names and file paths.

| Provider | Recognized terms |
|---|---|
${coverage_context_rows}
