# CLI Reference

Secrets Hunter provides commands for scanning sources, inspecting configuration and training the semantic model.

```text
${cli_executable} [command] [options]
```

| Command | Description |
|---|---|
${cli_command_rows}

## Global options

| Option | Description |
|---|---|
${cli_global_option_rows}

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
${cli_scan_source_row}
${cli_scan_target_row}

| Source | Target | Requirements |
|---|---|---|
${cli_source_rows}

### Git

These options require `${cli_scan_source_flag} ${cli_source_git}`.

| Option | Default | Description |
|---|---|---|
${cli_scan_git_staged_row}
${cli_scan_git_revset_row}
${cli_scan_git_max_count_row}

See [Integration Templates](${page_integration_templates_url}) for a pre-commit hook.

```bash
${cli_git_commands}
```

Git history scans report findings on added lines in selected non-merge commits. The commit limit applies before filtering by target path.

### Domain

This option requires `${cli_scan_source_flag} ${cli_source_domain}`.

| Option | Default | Description |
|---|---|---|
${cli_scan_skip_tls_verify_row}

Domain scans request a predefined set of paths under the supplied base URL. Secrets Hunter follows HTTP redirects, including redirects to other hosts.

> [!WARNING]
> Only scan hosts you control or have permission to assess, including redirect destinations.

### Detection

| Option | Default | Accepted values | Description |
|---|---:|---|---|
${cli_scan_hex_entropy_row}
${cli_scan_b64_entropy_row}
${cli_scan_min_length_row}

Known patterns can identify values below the entropy thresholds.

Quoted strings, PEM blocks and database connection strings have separate extraction logic. ${cli_scan_min_length} does not impose a universal minimum on every finding.

See [Detection Methods](${page_detection_methods_url}) for how minimum lengths and entropy thresholds affect candidate selection.

### Execution

| Option | Default | Accepted values | Description |
|---|---:|---|---|
${cli_scan_config_row}
${cli_scan_workers_row}
${cli_scan_max_source_bytes_row}
${cli_scan_source_timeout_row}
${cli_scan_log_level_row}

See [Configuration Reference](${page_configuration_reference_url}) for supported configuration settings and examples.

### Reporting

| Option | Default | Description |
|---|---|---|
${cli_scan_min_confidence_row}
${cli_scan_reveal_findings_row}
${cli_scan_truncate_long_matches_row}
${cli_report_file_rows}
${cli_scan_fail_on_findings_row}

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
${cli_executable} ${cli_showconfig} ${cli_showconfig_config_usage} [SECTION ...]
```

| Argument | Description |
|---|---|
${cli_showconfig_config_row}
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
