# Python API Reference

Use `SecretsHunter.scan()` to scan one source from Python. The call waits for the scan to finish and returns a `ScanResult`. You can reuse the same scanner across calls.

## Scan a string

After [installing Secrets Hunter](https://docs.fvlcn.dev/secrets-hunter/installation/) in your Python environment, run this example. The source is in memory. Its name identifies the text in the results without opening a file.

```python
from secrets_hunter import SecretsHunter, TextSource

content = (
    'api_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"\n'
    'value = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"\n'
    'asset_integrity = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"\n'
)
scanner = SecretsHunter()
source = TextSource(content, name="config.py")
result = scanner.scan(source)

print(result.status.value, len(result.findings))
for finding in result.findings:
    loc = finding.location
    decision = finding.decision
    print(
        f"{loc.locator}:{loc.line}  "
        f"{decision.disposition.value}  {decision.confidence_percent}%"
    )
```

```text
complete 3
config.py:1  report  95%
config.py:2  review  45%
config.py:3  reject  5%
```

The same synthetic value appears under three names. The API returns all three findings, including the one the scanner rejected. See [Decisions and Confidence](https://docs.fvlcn.dev/secrets-hunter/decisions-and-confidence/) for how the name affects the decision.

> **Raw findings contain unmasked values.** Avoid logging a whole result or finding. The example prints only the scan status, count, locations, decisions and confidence percentages.

## Filter and mask findings

Continue with `result` from the first example. Select findings with at least 75% confidence and print their masked values.

```python
from secrets_hunter import FindingPresentationOptions, FindingSelectionOptions
from secrets_hunter.reporters.finding_presentation import present_findings
from secrets_hunter.reporters.finding_selection import select_for_reporting

options = FindingSelectionOptions(min_confidence=75)
selected = select_for_reporting(result.findings, options)
views = present_findings(selected, FindingPresentationOptions())
for view in views:
    print(view.associated_name, view.match, f"{view.confidence}%")
```

```text
api_key ***MASKED*** 95%
```

- `FindingSelectionOptions(min_confidence=0)` sets the minimum integer percentage from 0 to 100. `select_for_reporting()` returns the qualifying findings in descending confidence order. It applies no disposition filter.
- `FindingPresentationOptions(reveal_findings=False, truncate_long_matches=False)` controls the views returned by `present_findings()`. By default, it masks matches, context and sensitive evidence. Set `reveal_findings=True` to expose values and `truncate_long_matches=True` to shorten long matches.

Both operations leave `result.findings` unchanged. The selected findings still contain the original values. For JSON and SARIF examples, see [Working with Reports](https://docs.fvlcn.dev/secrets-hunter/working-with-reports/).

## Create a scanner

```text
SecretsHunter(runtime=None, scan_options=None, scan_modes=None)
SecretsHunter.from_config(user_configs=None, scan_options=None, scan_modes=None)
scanner.scan(source, *, cancellation=None, progress_observer=None) -> ScanResult
```

`SecretsHunter()` loads the packaged defaults. Use `from_config()` to apply a list of TOML files in order. Each path can be a string or a `pathlib.Path`.

Start in an empty directory with the two TOML files from [Configuration Reference](https://docs.fvlcn.dev/secrets-hunter/configuration-reference/). Create `src/vendor/config.env` with the three assignments from the first example. The team configuration excludes `vendor` directories and the local configuration includes them again.

```python
from secrets_hunter import FilesystemSource, ScanOptions, SecretsHunter

project = SecretsHunter.from_config(
    ["team.toml", "local.toml"],
    scan_options=ScanOptions(max_workers=2),
)
project_result = project.scan(FilesystemSource("src"))
print(project_result.status.value, project_result.successful_items)
```

The scan completes and processes the one file under `src/`.

```text
complete 1
```

To share configuration and detection data across scanners, import `load_application_runtime` from `secrets_hunter`. Call it once and pass the returned `ApplicationRuntime` to each scanner with `SecretsHunter(runtime=runtime)`.

## Sources

Import the source classes from `secrets_hunter`. Pass one instance to `scanner.scan(source)`. Filesystem and Git targets accept a string or a `pathlib.Path`.

| Constructor | Input |
|---|---|
| `TextSource(content, name='<memory>')` | Pass a string and an optional nonblank label. The label appears in finding locations. |
| `FilesystemSource(target)` | Pass a file or directory path. An explicit file bypasses ignore settings. |
| `GitHistorySource(target, revset=None, max_count=None, *, staged=False)` | Pass a local repository or a path inside it. Choose a revision expression or staged changes. |
| `DomainSource(domain, skip_tls_verify=False)` | Pass an HTTP(S) URL or hostname. A bare hostname uses HTTPS. Set `skip_tls_verify=True` to disable certificate verification. |

For Git history, use a nonblank `revset`, as in `GitHistorySource(".", revset="HEAD", max_count=20)`. The optional commit limit must be a positive integer. For changes staged for the next commit, use `GitHistorySource(".", staged=True)` and omit both `revset` and `max_count`.

Domain scans request a predefined set of paths and can follow redirects to other hosts. Only scan authorized targets, including redirect destinations. See [Run a Scan](https://docs.fvlcn.dev/secrets-hunter/run-a-scan/) for source-specific behavior.

## Scan options

Pass `ScanOptions(...)` as `scan_options` when creating the scanner. The options apply to every scan on that instance.

| Option | Default | Accepted values | Description |
|---|---:|---|---|
| `hex_entropy_threshold` | `3.0` | 0–4.0 | Minimum entropy for hexadecimal candidates, in bits per character. |
| `b64_entropy_threshold` | `4.25` | 0–6.0 | Minimum entropy for Base64 and Base64URL candidates, in bits per character. |
| `min_string_length` | `10` | Positive integer | Minimum length for unquoted strings and values split from inline assignments. |
| `max_workers` | `4` | Positive integer up to the greater of the default and 2 × CPU count | Number of parallel workers. |
| `max_source_bytes` | `10485760` | Positive integer | Maximum size in bytes for HTTP response bodies, Git blobs and applicable Git command output. |
| `source_timeout_seconds` | `5.0` | Positive finite number | Timeout in seconds for HTTP requests and Git commands. |

See [Detection Methods](https://docs.fvlcn.dev/secrets-hunter/detection-methods/) for how the length and entropy settings affect candidate selection.

## Scan results

Check `result.complete` and `result.skips` before treating an empty `result.findings` tuple as a clean scan. Skipped items count toward completion. Cancellation takes precedence over the other statuses.

| `result.status.value` | Meaning |
|---|---|
| `complete` | Every item succeeded or was skipped. There were no failures. |
| `partial` | The scan was incomplete, but at least one item succeeded or was skipped. |
| `failed` | The scan was incomplete and no item succeeded or was skipped. |
| `aborted` | The scan stopped early after cancellation or interruption. Some findings may be available. |

Use `total_items`, `attempted_items`, `successful_items` and `skipped_items` to check coverage. The total can be `None` if discovery ended early. Each entry in `result.skips` has a `label` and a `message` explaining why the item was skipped.

### Errors and failures

The scanner validates options during construction and the source when you call `scan()`. Invalid arguments can raise `TypeError` or `ValueError` before a result exists.

A valid path can still point to a missing file. With `scanner` from the first example, run this in a directory without `missing.py`.

```python
from secrets_hunter import FilesystemSource

failed = scanner.scan(FilesystemSource("missing.py"))
print(failed.status.value)
for failure in failed.failures:
    print(failure.kind.value, failure.label)
```

```text
failed
source missing.py
```

Each `ScanFailure` in `result.failures` has a `label`, a `message` and a `kind`. Use `failure.kind.value` to distinguish problems reading a source (`source`) from unexpected scanner errors (`internal`). Internal failures can also include `exception_type` and a traceback in `diagnostic`.

### Finding fields

Each item in `result.findings` is a `Finding`. The API does not guarantee confidence order. Import `Finding`, `Disposition` and `ScanStatus` from `secrets_hunter.models` for type annotations or enum comparisons.

| Attribute | Meaning |
|---|---|
| `location.locator`, `location.line` | Source label, path or effective URL and one-based line number. |
| `kind.id`, `kind.display_name` | Identifier and display name of the `FindingKind`. |
| `associated_name` | Name associated with the value, or `None`. |
| `match`, `context` | The matched value is unmasked. The surrounding text may also expose secrets. |
| `detection_method.value` | `pattern`, `entropy` |
| `decision.disposition.value` | `report`, `review`, `reject` |
| `decision.severity.value` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` |
| `decision.confidence` | Confidence score from 0 to 1. |
| `decision.confidence_percent` | The same score rounded to an integer percentage from 0 to 100. |
| `decision.selected_rule.rule_id`, `decision.reasoning` | The winning rule determines disposition and confidence. The reasoning explains why the rule applied. |
| `decision.trace` | Tuple of matching rules, with the winning entry marked `selected=True`. |
| `semantic_analysis` | Evidence and model signals when available, otherwise `None`. |

Git history locations include `path` and `commit_sha`. Staged findings use `GitIndexLocation` with a `path` and no commit SHA. HTTP locations include both `requested_url` and `effective_url`.

## Progress and cancellation

Pass an object implementing `ScanProgressObserver` as `progress_observer`. Its callbacks have these signatures.

```text
scan_started(total_items, max_workers, *, single_source)
source_started(label)
source_progress(label, current_line)
item_completed(completed_items, total_items)
scan_completed(result)
```

The total can be `None` while the scanner discovers items. Single-source scans can finish without an `item_completed` callback. Callbacks run one at a time and may run on worker threads. If a callback raises an exception, the scanner logs it and disables the observer for the rest of that scan.

To allow cancellation, create a `ScanCancellation` instance and pass it as `cancellation` to `scan()`. Call its `cancel()` method from another thread or a progress callback. The scanner stops at a cancellation check. Inspect `result.aborted` and use a fresh cancellation object for the next scan.

## Custom scan modes

The `scan_modes` argument replaces the built-in `ScanModeRegistry`. To keep the built-in sources, create a definition and pass `BUILTIN_SCAN_MODE_REGISTRY.with_mode(definition)` as `scan_modes`.

```text
ScanModeDefinition(mode_id, source_type, validate_source, create_scanner, describe_source)
```

Give the mode a unique ID and a distinct `ScanSource` subclass. The registry matches the exact source type. `validate_source(source)` checks the input, `create_scanner(source, context)` builds the scanner using a `ScannerContext`, and `describe_source(source)` provides the parameters for its `ScanSourceDescription`.
