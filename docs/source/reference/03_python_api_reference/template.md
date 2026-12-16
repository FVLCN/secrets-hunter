# Python API Reference

Use `SecretsHunter.scan()` to scan one source from Python. The call waits for the scan to finish and returns a `ScanResult`. You can reuse the same scanner across calls.

## Scan a string

After [installing Secrets Hunter](${page_installation_url}) in your Python environment, run this example. The source is in memory. Its name identifies the text in the results without opening a file.

```python
${api_scan}
```

```text
${api_scan_output}
```

The same synthetic value appears under three names. The API returns all three findings, including the one the scanner rejected. See [Decisions and Confidence](${page_decisions_and_confidence_url}) for how the name affects the decision.

> **Raw findings contain unmasked values.** Avoid logging a whole result or finding. The example prints only the scan status, count, locations, decisions and confidence percentages.

## Filter and mask findings

Continue with `result` from the first example. Select findings with at least ${api_threshold}% confidence and print their masked values.

```python
${api_select}
```

```text
${api_select_output}
```

- `${api_selection}` sets the minimum integer percentage from 0 to 100. `select_for_reporting()` returns the qualifying findings in descending confidence order. It applies no disposition filter.
- `${api_presentation}` controls the views returned by `present_findings()`. By default, it masks matches, context and sensitive evidence. Set `reveal_findings=True` to expose values and `truncate_long_matches=True` to shorten long matches.

Both operations leave `result.findings` unchanged. The selected findings still contain the original values. For JSON and SARIF examples, see [Working with Reports](${page_working_with_reports_url}).

## Create a scanner

```text
${api_constructor}
SecretsHunter.${api_from_config}
scanner.${api_scan_method} -> ScanResult
```

`SecretsHunter()` loads the packaged defaults. Use `from_config()` to apply a list of TOML files in order. Each path can be a string or a `pathlib.Path`.

Start in an empty directory with the two TOML files from [Configuration Reference](${page_configuration_reference_url}). Create `${api_sample}` with the three assignments from the first example. The team configuration excludes `vendor` directories and the local configuration includes them again.

```python
${api_configured}
```

The scan completes and processes the one file under `${api_directory}/`.

```text
${api_configured_output}
```

To share configuration and detection data across scanners, import `load_application_runtime` from `secrets_hunter`. Call it once and pass the returned `ApplicationRuntime` to each scanner with `SecretsHunter(runtime=runtime)`.

## Sources

Import the source classes from `secrets_hunter`. Pass one instance to `scanner.scan(source)`. Filesystem and Git targets accept a string or a `pathlib.Path`.

| Constructor | Input |
|---|---|
${api_sources}

For Git history, use a nonblank `revset`, as in `GitHistorySource(".", revset="HEAD", max_count=20)`. The optional commit limit must be a positive integer. For changes staged for the next commit, use `GitHistorySource(".", staged=True)` and omit both `revset` and `max_count`.

Domain scans request a predefined set of paths and can follow redirects to other hosts. Only scan authorized targets, including redirect destinations. See [Run a Scan](${page_run_a_scan_url}) for source-specific behavior.

## Scan options

Pass `ScanOptions(...)` as `scan_options` when creating the scanner. The options apply to every scan on that instance.

| Option | Default | Accepted values | Description |
|---|---:|---|---|
${api_options}

See [Detection Methods](${page_detection_methods_url}) for how the length and entropy settings affect candidate selection.

## Scan results

Check `result.complete` and `result.skips` before treating an empty `result.findings` tuple as a clean scan. Skipped items count toward completion. Cancellation takes precedence over the other statuses.

| `result.status.value` | Meaning |
|---|---|
${api_statuses}

Use `total_items`, `attempted_items`, `successful_items` and `skipped_items` to check coverage. The total can be `None` if discovery ended early. Each entry in `result.skips` has a `label` and a `message` explaining why the item was skipped.

### Errors and failures

The scanner validates options during construction and the source when you call `scan()`. Invalid arguments can raise `TypeError` or `ValueError` before a result exists.

A valid path can still point to a missing file. With `scanner` from the first example, run this in a directory without `missing.py`.

```python
${api_missing}
```

```text
${api_missing_output}
```

Each `ScanFailure` in `result.failures` has a `label`, a `message` and a `kind`. Use `failure.kind.value` to distinguish problems reading a source (`${api_source_failure}`) from unexpected scanner errors (`${api_internal_failure}`). Internal failures can also include `exception_type` and a traceback in `diagnostic`.

### Finding fields

Each item in `result.findings` is a `Finding`. The API does not guarantee confidence order. Import `Finding`, `Disposition` and `ScanStatus` from `secrets_hunter.models` for type annotations or enum comparisons.

| Attribute | Meaning |
|---|---|
| `location.locator`, `location.line` | Source label, path or effective URL and one-based line number. |
| `kind.id`, `kind.display_name` | Identifier and display name of the `FindingKind`. |
| `associated_name` | Name associated with the value, or `None`. |
| `match`, `context` | Original match and surrounding text. Both may contain secrets. |
| `detection_method.value` | ${api_methods} |
| `decision.disposition.value` | ${api_dispositions} |
| `decision.severity.value` | ${api_severities} |
| `decision.confidence` | Confidence score from 0 to 1. |
| `decision.confidence_percent` | The same score rounded to an integer percentage from 0 to 100. |
| `decision.selected_rule.rule_id`, `decision.reasoning` | Winning rule and its explanation. |
| `decision.trace` | Tuple of matching rules, with the winning entry marked `selected=True`. |
| `semantic_analysis` | Evidence and model signals when available, otherwise `None`. |

Git history locations include `path` and `commit_sha`. Staged findings use `GitIndexLocation` with a `path` and no commit SHA. HTTP locations include both `requested_url` and `effective_url`.

## Progress and cancellation

Pass an object implementing `ScanProgressObserver` as `progress_observer`. Its callbacks have these signatures.

```text
${api_progress}
```

The total can be `None` while the scanner discovers items. Single-source scans can finish without an `item_completed` callback. Callbacks run one at a time and may run on worker threads. If a callback raises an exception, the scanner logs it and disables the observer for the rest of that scan.

To allow cancellation, create a `ScanCancellation` instance and pass it as `cancellation` to `scan()`. Call its `cancel()` method from another thread or a progress callback. The scanner stops at a cancellation check. Inspect `result.aborted` and use a fresh cancellation object for the next scan.

## Custom scan modes

The `scan_modes` argument replaces the built-in `ScanModeRegistry`. To keep the built-in sources, create a definition and pass `BUILTIN_SCAN_MODE_REGISTRY.with_mode(definition)` as `scan_modes`.

```text
${api_mode}
```

Give the mode a unique ID and a distinct `ScanSource` subclass. The registry matches the exact source type. `validate_source(source)` checks the input, `create_scanner(source, context)` builds the scanner using a `ScannerContext`, and `describe_source(source)` provides the parameters for its `ScanSourceDescription`.
