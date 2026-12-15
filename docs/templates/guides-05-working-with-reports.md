# Working with Reports

Use the console to investigate individual findings, JSON to process scan results in a script, and SARIF to share findings with tools that read static analysis reports.

To follow along, use the CLI from [Run a Scan](${page_run_a_scan_url}) in an empty directory. Save the three synthetic assignments from [Decisions and Confidence](${page_decisions_and_confidence_url}) as `${reports_filename}`.

```python
${reports_source}
```

## Example reports

Download the complete reports for this file. Each contains the same ${reports_count} findings with matched values and surrounding context masked.

| Format | Download | Reproduce locally |
|---|---|---|
| JSON | [${reports_json_filename}](${reports_url}/${reports_json_filename}) | `${reports_json_command}` |
| SARIF | [${reports_sarif_filename}](${reports_url}/${reports_sarif_filename}) | `${reports_sarif_command}` |

The downloadable JSON example sets `scan.duration_seconds` to `0.0` so the file stays identical across runs. Your scan records the actual elapsed time.

To see the findings in the terminal, run the same scan without an export option.

```bash
${reports_command}
```

```text
${reports_console}
```

## Reading a finding

Findings appear in descending order of confidence. The number in brackets identifies a finding within this report and can change between scans.

Start with the location and associated name. In the first finding, `${reports_filename}:${reports_line}` points to the assignment to `${reports_name}`. Open the source at that line to inspect the value and how the application uses it.

| Source | Where to look |
|---|---|
| File | The indicated line in the selected file |
| Directory | The file relative to the selected directory |
| Git history | The file at the reported commit |
| Staged Git changes | The staged version of the file, which may differ from the working tree |
| Domain | The response from the effective URL after redirects |

> Treat reports as potentially sensitive. The `${cli_scan_reveal_findings_flag}` option also reveals matched values, surrounding context and sensitive evidence in exported reports.

## Working with JSON

Open `${reports_json_filename}`. The top-level fields describe the scan and the findings it produced.

| Field | Contents |
|---|---|
${reports_json_fields}

### Check scan coverage

Before processing findings, check `scan.status` and `scan.items`. These fields from `scan` show that the scanner successfully processed the only file.

```json
${reports_scan}
```

If the status is `partial`, `failed` or `aborted`, treat the results as incomplete. Check `scan.failures` for details about any failures.

A completed scan can still contain skipped items. For example, a file with a long sequence of repeated characters can produce this message in `scan.skips`.

```text
${reports_skip_message}
```

**An empty findings list alone does not establish that the scanner examined every item.**

### Find the corresponding record

Look for `${reports_name}` in the `findings` array. The following fields belong to the first console finding.

```json
${reports_finding}
```

Two identifiers describe different aspects of this finding.

- `finding_kind.id` identifies what the scanner detected. Here it found a `${reports_kind}` value.
- `decision.rule_id` identifies the rule that determined the decision. See [Decision Rules](${page_decision_rules_url}) for the conditions behind `${reports_rule}`.

When present, `semantic_analysis` contains the facts, matched signals and model signals shown in the console.

### Understand filtered results

Export the same file again with a minimum confidence of ${cli_threshold}%.

```bash
${reports_filtered_command}
```

The `reporting` section in `${reports_filtered_filename}` shows how the filter affected the results.

```json
${reports_reporting}
```

`detected_findings` counts findings before filtering. `reported_findings` counts entries in the `findings` array. Only `${reports_name}` met the threshold.

To investigate an excluded finding later, keep the unfiltered report or repeat the scan with a lower threshold.

## Building a review list

You can use the JSON report to list findings that need attention without printing matched values. The following script stops if the scan was incomplete or skipped any items. It then lists findings with a `report` or `review` decision.

Save this script as `${reports_script_name}`. It uses the Python standard library and expects a JSON report from a file or directory scan.

```python
${reports_script}
```

Run the script against the original report.

```bash
${reports_json_review_command}
```

```text
${reports_json_review_output}
```

The summary counts every finding in the report. The review list leaves out the rejected `${reports_rejected_name}` finding.

Now use the filtered report.

```bash
${reports_filtered_review_command}
```

```text
${reports_filtered_review_output}
```

Only the finding on line ${reports_line} remains available for review.

## Working with SARIF

The downloadable `${reports_sarif_filename}` contains all ${reports_count} findings. To see what a CI job would receive, export a second SARIF report with the ${cli_threshold}% threshold and `${cli_scan_fail_on_findings_flag}` enabled.

```bash
${reports_ci_command}
```

This command writes `${reports_ci_filename}` and exits with code `${cli_findings_exit}`.

### Locate a finding

Open `${reports_ci_filename}` and look under `runs[0].results`. These fields belong to the same `${reports_name}` finding.

```json
${reports_result}
```

SARIF uses `ruleId` for the finding kind, `${reports_kind}`. To look up the selected decision rule, `${reports_rule}`, use the JSON report.

The file and line appear under `locations[0].physicalLocation` in each result. Secrets Hunter also includes the source location and additional details under `properties`.

| Information | JSON finding | SARIF result |
|---|---|---|
${reports_field_rows}

### Check whether the scan succeeded

The first entry in `runs[0].invocations` describes the execution.

```json
${reports_invocation}
```

The scanner completed successfully. The command returned `${cli_findings_exit}` because the report contained a qualifying finding and `${cli_scan_fail_on_findings_flag}` was enabled.

If the scan encounters failures, inspect `toolExecutionNotifications` for details.

For reporting options and exit codes, see [CLI Reference](${page_cli_reference_url}). For ready-to-use CI examples, see [Integration Templates](${page_integration_templates_url}).
