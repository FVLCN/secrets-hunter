# Working with Reports

Use the console to investigate individual findings, JSON to process scan results in a script, and SARIF to share findings with tools that read static analysis reports.

To follow along, use the CLI from [Run a Scan](https://docs.fvlcn.dev/secrets-hunter/run-a-scan/) in an empty directory. Save the three synthetic assignments from [Decisions and Confidence](https://docs.fvlcn.dev/secrets-hunter/decisions-and-confidence/) as `config.py`.

```python
api_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
value = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
asset_integrity = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
```

## Example reports

Download the complete reports for this file. Each contains the same 3 findings with matched values and surrounding context masked.

| Format | Download | Reproduce locally |
|---|---|---|
| JSON | [results.json](https://raw.githubusercontent.com/FVLCN/secrets-hunter/main/docs/examples/reports/results.json) | `secrets-hunter scan --source file --target config.py --json results.json` |
| SARIF | [results.sarif](https://raw.githubusercontent.com/FVLCN/secrets-hunter/main/docs/examples/reports/results.sarif) | `secrets-hunter scan --source file --target config.py --sarif results.sarif` |

The downloadable JSON example sets `scan.duration_seconds` to `0.0` so the file stays identical across runs. Your scan records the actual elapsed time.

To see the findings in the terminal, run the same scan without an export option.

```bash
secrets-hunter scan --source file --target config.py
```

```text
[1] Hardcoded api key at config.py:1
    Value:      ***MASKED***
    Confidence: 95% [CRITICAL]
    Name:       api_key
    Context:    ***MASKED***
    Decision:   Report — credential and secret-target evidence
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)
    Matched:
      auth_system_target [strong]
          Name: api
      key_credential [strong]
          Name: api_key, key
----------------------------------------------------------------------------------------
[2] Hardcoded value at config.py:2
    Value:      ***MASKED***
    Confidence: 45% [MEDIUM]
    Name:       value
    Context:    ***MASKED***
    Decision:   Review — assigned high-entropy value
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)
    Matched:
      generic_assignment_name [strong]
          Name: value
    Model signals (Beta):
      Test fixture       [▇▇▇▇▇·····] 49%
      Key credential     [▇▇▇·······] 32%
      Token credential   [▇▇▇·······] 25%
      Identifier context [▇·········] 13%
----------------------------------------------------------------------------------------
[3] Hardcoded asset integrity at config.py:3
    Value:      ***MASKED***
    Confidence: 5% [INFO]
    Name:       asset_integrity
    Context:    ***MASKED***
    Decision:   Reject — non-secret artifact evidence
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)
    Matched:
      hash_artifact [strong]
          Name: integrity
      ordinary_identifier_words [weak]
          Name: asset
    Model signals (Beta):
      Test fixture            [▇▇▇▇▇▇····] 61%
      Generic assignment name [▇▇········] 15%
```

## Reading a finding

Findings appear in descending order of confidence. The number in brackets identifies a finding within this report and can change between scans.

Start with the location and associated name. In the first finding, `config.py:1` points to the assignment to `api_key`. Open the source at that line to inspect the value and how the application uses it.

| Source | Where to look |
|---|---|
| File | The indicated line in the selected file |
| Directory | The file relative to the selected directory |
| Git history | The file at the reported commit |
| Staged Git changes | The staged version of the file, which may differ from the working tree |
| Domain | The response from the effective URL after redirects |

> Treat reports as potentially sensitive. The `--reveal-findings` option also reveals matched values, surrounding context and sensitive evidence in exported reports.

## Working with JSON

Open `results.json`. The top-level fields describe the scan and the findings it produced.

| Field | Contents |
|---|---|
| `schema_version` | Version of the JSON report structure |
| `tool` | Scanner name and version |
| `scan` | Source, execution status, duration, item counts, failures and skips |
| `reporting` | Reporting options and finding counts |
| `findings` | Findings included in the report |

### Check scan coverage

Before processing findings, check `scan.status` and `scan.items`. These fields from `scan` show that the scanner successfully processed the only file.

```json
{
  "status": "complete",
  "items": {
    "total": 1,
    "attempted": 1,
    "successful": 1,
    "skipped": 0
  },
  "failures": [],
  "skips": []
}
```

If the status is `partial`, `failed` or `aborted`, treat the results as incomplete. Check `scan.failures` for details about any failures.

A completed scan can still contain skipped items. For example, a file with a long sequence of repeated characters can produce this message in `scan.skips`.

```text
Line 1 contains a repeated-character run of at least 1000 characters
```

**An empty findings list alone does not establish that the scanner examined every item.**

### Find the corresponding record

Look for `api_key` in the `findings` array. The following fields belong to the first console finding.

```json
{
  "location": {
    "path": "config.py",
    "line": 1
  },
  "finding_kind": {
    "id": "high_entropy_base64",
    "display_name": "High Entropy Base64 String"
  },
  "associated_name": "api_key",
  "decision": {
    "rule_id": "strong_secret_context",
    "phase": "semantic",
    "disposition": "report",
    "confidence": 95,
    "reasoning": "Credential and secret-target evidence"
  }
}
```

Two identifiers describe different aspects of this finding.

- `finding_kind.id` identifies what the scanner detected. Here it found a `high_entropy_base64` value.
- `decision.rule_id` identifies the rule that determined the decision. See [Decision Rules](https://docs.fvlcn.dev/secrets-hunter/decision-rules/) for the conditions behind `strong_secret_context`.

When present, `semantic_analysis` contains the facts, matched signals and model signals shown in the console.

### Understand filtered results

Export the same file again with a minimum confidence of 75%.

```bash
secrets-hunter scan --source file --target config.py --min-confidence 75 --json filtered.json
```

The `reporting` section in `filtered.json` shows how the filter affected the results.

```json
{
  "min_confidence": 75,
  "findings_revealed": false,
  "long_matches_truncated": false,
  "detected_findings": 3,
  "reported_findings": 1
}
```

`detected_findings` counts findings before filtering. `reported_findings` counts entries in the `findings` array. Only `api_key` met the threshold.

To investigate an excluded finding later, keep the unfiltered report or repeat the scan with a lower threshold.

## Building a review list

You can use the JSON report to list findings that need attention without printing matched values. The following script stops if the scan was incomplete or skipped any items. It then lists findings with a `report` or `review` decision.

Save this script as `review.py`. It uses the Python standard library and expects a JSON report from a file or directory scan.

```python
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
scan = report["scan"]
if scan["status"] != "complete" or scan["skips"]:
    sys.exit("Check scan.status, scan.failures and scan.skips before using this report.")

counts = report["reporting"]
print(f"{counts['reported_findings']} of {counts['detected_findings']} findings in the report")

for finding in report["findings"]:
    decision = finding["decision"]
    if decision["disposition"] == "reject":
        continue
    loc = finding["location"]
    print(f"{loc['path']}:{loc['line']}  {decision['disposition']}  {decision['confidence']}%")
```

Run the script against the original report.

```bash
python3 review.py results.json
```

```text
3 of 3 findings in the report
config.py:1  report  95%
config.py:2  review  45%
```

The summary counts every finding in the report. The review list leaves out the rejected `asset_integrity` finding.

Now use the filtered report.

```bash
python3 review.py filtered.json
```

```text
1 of 3 findings in the report
config.py:1  report  95%
```

Only the finding on line 1 remains available for review.

## Working with SARIF

The downloadable `results.sarif` contains all 3 findings. To see what a CI job would receive, export a second SARIF report with the 75% threshold and `--fail-on-findings` enabled.

```bash
secrets-hunter scan --source file --target config.py --min-confidence 75 --fail-on-findings --sarif filtered.sarif
```

This command writes `filtered.sarif` and exits with code `2`.

### Locate a finding

Open `filtered.sarif` and look under `runs[0].results`. These fields belong to the same `api_key` finding.

```json
{
  "ruleId": "high_entropy_base64",
  "properties": {
    "confidence": 95,
    "disposition": "report",
    "associated_name": "api_key",
    "location": {
      "kind": "file",
      "path": "config.py",
      "line": 1
    }
  }
}
```

SARIF uses `ruleId` for the finding kind, `high_entropy_base64`. To look up the selected decision rule, `strong_secret_context`, use the JSON report.

The file and line appear under `locations[0].physicalLocation` in each result. Secrets Hunter also includes the source location and additional details under `properties`.

| Information | JSON finding | SARIF result |
|---|---|---|
| Finding kind | `finding_kind.id` | `ruleId` |
| Associated name | `associated_name` | `properties.associated_name` |
| Confidence | `decision.confidence` | `properties.confidence` |
| Decision | `decision.disposition` | `properties.disposition` |
| Decision rule | `decision.rule_id` | — |
| Severity | `severity` | `properties.severity` |
| Facts | `semantic_analysis.facts` | `properties.facts` |
| Matched signals | `semantic_analysis.matched_signals` | `properties.matched_signals` |
| Model signals | `semantic_analysis.model_signals` | `properties.model_signals` |

### Check whether the scan succeeded

The first entry in `runs[0].invocations` describes the execution.

```json
{
  "executionSuccessful": true,
  "exitCode": 2,
  "properties": {
    "scanStatus": "complete"
  },
  "toolExecutionNotifications": []
}
```

The scanner completed successfully. The command returned `2` because the report contained a qualifying finding and `--fail-on-findings` was enabled.

If the scan encounters failures, inspect `toolExecutionNotifications` for details.

For reporting options and exit codes, see [CLI Reference](https://docs.fvlcn.dev/secrets-hunter/cli-reference/). For ready-to-use CI examples, see [Integration Templates](https://docs.fvlcn.dev/secrets-hunter/integration-templates/).
