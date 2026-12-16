# CLI Reference

Secrets Hunter provides commands for scanning sources, inspecting configuration and training the semantic model.

```text
secrets-hunter [command] [options]
```

| Command | Description |
|---|---|
| `scan` | Scan a source for secrets. This is the default command. |
| `showconfig` | Display the effective ignore settings. |
| `train-model` | Train the semantic concept model from the packaged catalogs. |

## Global options

| Option | Description |
|---|---|
| `-h`, `--help` | Display available commands and options. |
| `--version` | Print the installed version. |

Each command also supports `--help`.

```bash
secrets-hunter --help
secrets-hunter scan --help
secrets-hunter showconfig --help
secrets-hunter train-model --help
```

## scan

Scan files, directories, staged changes, Git history or domains.

```text
secrets-hunter scan [options]
```

Secrets Hunter runs `scan` by default. The following commands are equivalent.

```bash
secrets-hunter
secrets-hunter scan
secrets-hunter scan --source directory --target .
```

For a walkthrough of each source, see [Run a Scan](https://docs.fvlcn.dev/secrets-hunter/run-a-scan/).

### Source selection

| Option | Default | Description |
|---|---|---|
| `--source SOURCE` | `directory` | Select the type of source to scan. |
| `--target TARGET` | Depends on source | Specify the target to scan. |

| Source | Target | Requirements |
|---|---|---|
| `file` | Existing file | `--target` is required. |
| `directory` | Existing directory | Defaults to the current directory. |
| `git` | Local repository, directory or file | Choose exactly one of `--staged` and `--revset`. The target defaults to the current directory. |
| `domain` | Hostname or HTTP(S) URL | `--target` is required. Hostnames without a scheme use HTTPS. |

### Git

These options require `--source git`.

| Option | Default | Description |
|---|---|---|
| `--staged` | Off | Scan changes staged for the next commit. |
| `--revset REVSET` | — | Git revision expression selecting the commits to scan. |
| `--max-count N` | Unlimited | Limit the number of selected commits. Requires `--revset` and a positive integer. |

See [Integration Templates](https://docs.fvlcn.dev/secrets-hunter/integration-templates/) for a pre-commit hook.

```bash
secrets-hunter scan --source git --revset main..HEAD
secrets-hunter scan --source git --revset HEAD --max-count 20
```

Git history scans report findings on added lines in selected non-merge commits. The commit limit applies before filtering by target path.

### Domain

This option requires `--source domain`.

| Option | Default | Description |
|---|---|---|
| `--skip-tls-verify` | Off | Disable TLS certificate verification. |

Domain scans request a predefined set of paths under the supplied base URL. Secrets Hunter follows HTTP redirects, including redirects to other hosts.

> [!WARNING]
> Only scan hosts you control or have permission to assess, including redirect destinations.

### Detection

| Option | Default | Accepted values | Description |
|---|---:|---|---|
| `--hex-entropy HEX_ENTROPY` | `3.0` | 0–4.0 | Minimum entropy for hexadecimal candidates, in bits per character. |
| `--b64-entropy B64_ENTROPY` | `4.25` | 0–6.0 | Minimum entropy for Base64 and Base64URL candidates, in bits per character. |
| `--min-length MIN_LENGTH` | `10` | Positive integer | Minimum length for unquoted strings and values split from inline assignments. |

Known patterns can identify values below the entropy thresholds.

Quoted strings, PEM blocks and database connection strings have separate extraction logic. `--min-length` does not impose a universal minimum on every finding.

See [Detection Methods](https://docs.fvlcn.dev/secrets-hunter/detection-methods/) for how minimum lengths and entropy thresholds affect candidate selection.

### Execution

| Option | Default | Accepted values | Description |
|---|---:|---|---|
| `--config FILE` | — | TOML file | Apply a configuration overlay. Can be supplied multiple times. |
| `--workers WORKERS` | `4` | Positive integer up to the greater of the default and 2 × CPU count | Number of parallel workers. |
| `--max-source-bytes MAX_SOURCE_BYTES` | `10485760` | Positive integer | Maximum size in bytes for HTTP response bodies, Git blobs and applicable Git command output. |
| `--source-timeout SOURCE_TIMEOUT` | `5.0` | Positive finite number | Timeout in seconds for HTTP requests and Git commands. |
| `--log-level LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` and `CRITICAL` | Minimum logging level. |

See [Configuration Reference](https://docs.fvlcn.dev/secrets-hunter/configuration-reference/) for supported configuration settings and examples.

### Reporting

| Option | Default | Description |
|---|---|---|
| `--min-confidence MIN_CONFIDENCE` | `0` | Minimum confidence required to include a finding in the report. Accepts integers from 0 to 100. |
| `--reveal-findings` | Off | Reveal matched values, surrounding context and sensitive evidence. |
| `--truncate-long-matches` | Off | Shorten long revealed matches by replacing their middle with an omission marker. |
| `--json FILE` | — | Write the report to a JSON file. |
| `--sarif FILE` | — | Write the report to a SARIF file. |
| `--fail-on-findings` | Off | Exit with code `2` when a completed scan reports non-rejected findings. |

By default, Secrets Hunter displays findings in the console and masks sensitive values.

```bash
secrets-hunter scan --min-confidence 75
secrets-hunter scan --json results.json
secrets-hunter scan --sarif results.sarif
```

JSON and SARIF exports are mutually exclusive. The output directory must already exist. Selecting an export format replaces the console findings report.

#### Truncating long matches

In an empty directory, create `sample.env` with this synthetic 232-character value.

```dotenv
API_KEY=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6yt
```

Reveal the finding and export it to JSON with truncation enabled.

```bash
secrets-hunter scan --source file --target sample.env --reveal-findings --truncate-long-matches --json results.json
```

The exported `match` retains the first 80 and last 80 characters. The marker shows how many characters were omitted.

```text
AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7(... truncated 72 chars ...)cnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6yt
```

Secrets Hunter uses the marker only when it shortens the match. The console limits displayed values to 120 characters even when truncation is off.

| Options | Console | JSON and SARIF |
|---|---|---|
| Default | Masked | Masked |
| `--truncate-long-matches` | Masked | Masked |
| `--reveal-findings` | 120 characters | 232 characters |
| Both | 120 characters | 188 characters |

> **Sensitive output**
>
> `--reveal-findings` also affects exported reports. Truncation applies only to the match. Surrounding context and other evidence may still expose sensitive information.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan completed successfully and no enabled failure condition was met. |
| `1` | Configuration loading, scanning or report generation failed. |
| `2` | A completed scan met the `--fail-on-findings` condition. |

Invalid arguments also cause the CLI to exit with code `2`. Check the error output for a usage message before treating that code as evidence of a finding.

Use the following command to fail a CI job when Secrets Hunter reports a non-rejected finding with confidence of 75% or higher.

```bash
secrets-hunter scan --min-confidence 75 --fail-on-findings
```

Secrets Hunter applies the confidence filter before evaluating `--fail-on-findings`. The following examples assume a completed scan.

| Decision | Confidence | Included in report | Triggers failure |
|---|---:|---|---|
| Report | 95% | Yes | Yes |
| Review | 75% | Yes | Yes |
| Review | 40% | No | No |
| Reject | 2% | No | No |

Rejected findings never trigger `--fail-on-findings`, even when included in the report.

An incomplete scan returns `1` regardless of its findings. JSON and SARIF reports include the scan status and any failures. The `--min-confidence` filter still applies to findings in both formats.

See [Decisions and Confidence](https://docs.fvlcn.dev/secrets-hunter/decisions-and-confidence/) for how the scanner assigns decisions and confidence scores.

## showconfig

Display the effective ignore settings.

```text
secrets-hunter showconfig [--config FILE]... [SECTION ...]
```

| Argument | Description |
|---|---|
| `--config FILE` | Apply a TOML configuration overlay. Can be supplied multiple times. |
| `SECTION` | Restrict the output to one or more configuration sections. |

Available sections are `ignore_files`, `ignore_extensions` and `ignore_dirs`. Omit the section names to display all sections.

```bash
secrets-hunter showconfig
secrets-hunter showconfig ignore_dirs
secrets-hunter showconfig ignore_files ignore_extensions
```

## train-model

Train the semantic concept model using the packaged catalogs and training examples.

```text
secrets-hunter train-model --output FILE [--smoothing VALUE]
```

| Option | Default | Description |
|---|---|---|
| `--output FILE` | Required | Destination for the trained JSON model. |
| `--smoothing VALUE` | `0.1` | Classifier smoothing parameter. Must be a positive, finite number. |

```bash
secrets-hunter train-model --output model.json
```

The command creates missing parent directories, overwrites an existing output file and prints the training statistics, output location and model SHA-256 checksum.

Writing a model to a separate file does not change the model used by subsequent scans.
