# CLI Reference

Secrets Hunter provides commands for scanning sources, inspecting configuration and training the semantic model.

```text
${cli_executable} [command] [options]
```

| Command | Description |
|---|---|
| `${cli_scan}` | Scan a source for secrets. This is the default command. |
| `${cli_showconfig}` | Display effective configuration settings. |
| `${cli_train_model}` | Train the semantic concept model. |

## Global options

| Option | Description |
|---|---|
| ${cli_help} | Display available commands and options. |
| ${cli_version} | Print the installed version. |

Each command also supports `${cli_help_flag}`.

```bash
${cli_help_commands}
```

## ${cli_scan}

Scan files, directories, staged changes, Git history or domains.

```text
${cli_executable} ${cli_scan} [options]
```

Secrets Hunter runs `${cli_scan}` by default. The following commands are equivalent.

```bash
${cli_default_commands}
```

For a walkthrough of each source, see [Run a Scan](${page_run_a_scan_url}).

### Source selection

| Option | Default | Description |
|---|---|---|
| ${cli_scan_source} | ${cli_scan_source_default} | Select the type of source to scan. |
| ${cli_scan_target} | Depends on source | Specify the target to scan. |

| Source | Target | Requirements |
|---|---|---|
| `${cli_source_file}` | Existing file | `${cli_scan_target_flag}` is required. |
| `${cli_source_directory}` | Existing directory | Defaults to the current directory. |
| `${cli_source_git}` | Local repository, directory or file | Choose exactly one of `${cli_scan_git_staged_flag}` and `${cli_scan_git_revset_flag}`. The target defaults to the current directory. |
| `${cli_source_domain}` | Hostname or HTTP(S) URL | `${cli_scan_target_flag}` is required. Hostnames without a scheme use HTTPS. |

### Git

These options require `${cli_scan_source_flag} ${cli_source_git}`.

| Option | Default | Description |
|---|---|---|
| ${cli_scan_git_staged} | ${cli_scan_git_staged_default} | Scan changes staged for the next commit. See [Integration Templates](${page_integration_templates_url}) for a pre-commit hook. |
| ${cli_scan_git_revset} | ${cli_scan_git_revset_default} | Git revision expression selecting the commits to scan. |
| ${cli_scan_git_max_count} | ${cli_scan_git_max_count_default} | Limit the number of selected commits. Requires `${cli_scan_git_revset_flag}` and a positive integer. |

```bash
${cli_git_commands}
```

Git history scans report findings on added lines in selected non-merge commits. The commit limit applies before filtering by target path.

### Domain

| Option | Default | Description |
|---|---|---|
| ${cli_scan_skip_tls_verify} | ${cli_scan_skip_tls_verify_default} | Disable TLS certificate verification. Requires `${cli_scan_source_flag} ${cli_source_domain}`. |

Domain scans request a predefined set of paths under the supplied base URL. Secrets Hunter follows HTTP redirects, including redirects to other hosts.

> Only scan hosts you control or have permission to assess, including redirect destinations.

### Detection

| Option | Default | Accepted values | Description |
|---|---:|---|---|
${cli_entropy_options}
| ${cli_scan_min_length} | ${cli_scan_min_length_default} | Positive integer | Minimum length for unquoted strings and values split from inline assignments. |

Known patterns can identify values below the entropy thresholds.

Quoted strings, PEM blocks and database connection strings have separate extraction logic. ${cli_scan_min_length} does not impose a universal minimum on every finding.

See [Detection Methods](${page_detection_methods_url}) for how minimum lengths and entropy thresholds affect candidate selection.

### Execution

| Option | Default | Description |
|---|---:|---|
| ${cli_scan_config} | ${cli_scan_config_default} | Apply a TOML configuration overlay. ${cli_scan_config_repeat} |
| ${cli_scan_workers} | ${cli_scan_workers_default} | Number of parallel workers. |
| ${cli_scan_max_source_bytes} | ${cli_scan_max_source_bytes_default} | Maximum size in bytes for HTTP response bodies, Git blobs and applicable Git command output. |
| ${cli_scan_source_timeout} | ${cli_scan_source_timeout_default} | Timeout in seconds for HTTP requests and Git commands. |
| ${cli_scan_log_level} | ${cli_scan_log_level_default} | Minimum logging level. |

Worker counts and byte limits must be positive integers. The maximum number of workers is the greater of ${cli_scan_workers_default} and ${cli_worker_multiplier} the CPU count.

The source timeout must be a positive, finite number.

Available logging levels are ${cli_scan_log_level_choices}.

See **Configuration Reference** for supported configuration settings and examples.

### Reporting

| Option | Default | Description |
|---|---|---|
| ${cli_scan_min_confidence} | ${cli_scan_min_confidence_default} | Minimum confidence required to include a finding in the report. Accepts integers from 0 to 100. |
| ${cli_scan_reveal_findings} | ${cli_scan_reveal_findings_default} | Reveal matched values, surrounding context and sensitive evidence. |
| ${cli_scan_truncate_long_matches} | ${cli_scan_truncate_long_matches_default} | Shorten long revealed matches by replacing their middle with an omission marker. |
| ${cli_scan_json_output} | ${cli_scan_json_output_default} | Write the report to a JSON file. |
| ${cli_scan_sarif_output} | ${cli_scan_sarif_output_default} | Write the report to a SARIF file. |
| ${cli_scan_fail_on_findings} | ${cli_scan_fail_on_findings_default} | Exit with code `${cli_findings_exit}` when a completed scan reports non-rejected findings. |

By default, Secrets Hunter displays findings in the console and masks sensitive values.

```bash
${cli_filtered_command}
${cli_export_commands}
```

JSON and SARIF exports are mutually exclusive. The output directory must already exist. Selecting an export format replaces the console findings report.

#### Truncating long matches

In an empty directory, create `${cli_truncation_filename}` with this synthetic ${cli_truncation_length}-character value.

```dotenv
${cli_truncation_source}
```

Reveal the finding and export it to JSON with truncation enabled.

```bash
${cli_truncation_command}
```

The exported `match` retains the first ${cli_truncation_head} and last ${cli_truncation_tail} characters. The marker shows how many characters were omitted.

```text
${cli_truncation_match}
```

Secrets Hunter uses the marker only when it shortens the match. The console limits displayed values to ${cli_console_match_limit} characters even when truncation is off.

| Options | Console | JSON and SARIF |
|---|---|---|
${cli_truncation_rows}

> **Sensitive output**
>
> ${cli_scan_reveal_findings} also affects exported reports. Truncation applies only to the match. Surrounding context and other evidence may still expose sensitive information.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan completed successfully and no enabled failure condition was met. |
| `1` | Configuration loading, scanning or report generation failed. |
| `${cli_findings_exit}` | A completed scan met the ${cli_scan_fail_on_findings} condition. |

Invalid arguments also cause the CLI to exit with code `2`. Check the error output for a usage message before treating that code as evidence of a finding.

Use the following command to fail a CI job when Secrets Hunter reports a non-rejected finding with confidence of ${cli_threshold}% or higher.

```bash
${cli_ci_command}
```

Secrets Hunter applies the confidence filter before evaluating ${cli_scan_fail_on_findings}. The following examples assume a completed scan.

| Decision | Confidence | Included in report | Triggers failure |
|---|---:|---|---|
${cli_ci_rows}

Rejected findings never trigger ${cli_scan_fail_on_findings}, even when included in the report.

An incomplete scan returns `1` regardless of its findings. JSON and SARIF reports include the scan status and any failures. The ${cli_scan_min_confidence} filter still applies to findings in both formats.

See [Decisions and Confidence](${page_decisions_and_confidence_url}) for how the scanner assigns decisions and confidence scores.

## ${cli_showconfig}

Display the effective ignore settings.

```text
${cli_executable} ${cli_showconfig} [${cli_showconfig_config_usage}]... [SECTION ...]
```

| Argument | Description |
|---|---|
| ${cli_showconfig_config} | Apply a TOML configuration overlay. ${cli_showconfig_config_repeat} |
| `SECTION` | Restrict the output to one or more configuration sections. |

Available sections are ${cli_showconfig_sections}. Omit the section names to display all sections.

```bash
${cli_showconfig_commands}
```

## ${cli_train_model}

Train the semantic concept model using the packaged catalogs and training examples.

```text
${cli_executable} ${cli_train_model} ${cli_train_model_output_usage} [${cli_train_model_smoothing_usage}]
```

| Option | Default | Description |
|---|---|---|
| ${cli_train_model_output} | ${cli_train_model_output_default} | Destination for the trained JSON model. |
| ${cli_train_model_smoothing} | ${cli_train_model_smoothing_default} | Classifier smoothing parameter. Must be a positive, finite number. |

```bash
${cli_training_command}
```

The command creates missing parent directories, overwrites an existing output file and prints the training statistics, output location and model SHA-256 checksum.

Writing a model to a separate file does not change the model used by subsequent scans.
