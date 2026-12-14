# Decisions and Confidence

Once Secrets Hunter discovers a candidate, it evaluates what the value might represent, how it is used and whether the surrounding context suggests a credential.

Each candidate receives a decision and a confidence score.

| Decision | Meaning |
|---|---|
| Report | The evidence points to a likely secret. |
| Review | The finding needs further investigation. |
| Reject | The evidence does not support treating the candidate as a secret. |

Confidence reflects how strongly the evidence suggests that a value is a secret. It does not establish whether a credential is valid or active. The severity label in brackets is derived directly from the confidence score.

To follow along, use the CLI from [Run a Scan](${page_run_a_scan_url}) in an empty directory. All the values in these examples are synthetic. The console excerpts omit unrelated fields.

Consider three assignments containing the same value. Save them as `${detection_context_filename}`.

```python
${detection_context_source}
```

```bash
${detection_context_command}
```

All three values pass the same entropy check. What changes is the evidence supplied by their names.

## What the name contributes

The `${console_matched}` sections show which parts of each name supplied direct evidence and how strongly they matched.

```text
${decisions_matched}
```

In `api_key`, `key` suggests a credential and `api` suggests what it might grant access to. The name `value` only tells us that someone assigned the string. In `asset_integrity`, `integrity` suggests a hash used to check an asset.

### How assignment context is resolved

Secrets Hunter looks for assignments in the source fragment containing a detected value. It recognizes several forms, including variable assignments, JSON and YAML key-value pairs, Docker `ENV` statements and C preprocessor definitions.

See [Assignment Patterns](${page_assignment_patterns_url}) for the
complete list of recognized assignment forms and examples.

The scanner splits the associated name into tokens. Capitalization changes, underscores and other separators help identify individual words.

Save the following as `${decisions_names_filename}`.

```python
${decisions_names_source}
```

```bash
${decisions_names_command}
```

| Associated name | Tokens | Decision | Confidence |
|---|---|---|---:|
${decisions_names_rows}

The first two names produce identical tokens. Adding `id` changes how the scanner interprets the third assignment.

```text
${decisions_identifier_finding}
```

The scanner still recognizes `api_key`. The terminal `id` suggests the value identifies a credential. This suffix prevents the credential match from establishing credential context.

The fourth assignment takes a different path.

```text
${decisions_short_name_finding}
```

A short variable name provides weak evidence about the purpose of a value. Here, the short-assignment rule limits confidence to ${decisions_short_assignment_cap} and leaves the finding for review.

The final string has no associated name. Without additional evidence suggesting a secret, the scanner rejects the unassigned high-entropy value. Other evidence can still cause an unassigned value to require review.

## Semantic concepts and evidence

A **semantic concept** describes what a candidate might represent or how it might be used. A single assignment can suggest several things. For example, `github_api_key` suggests both a credential and a service that might accept it.

The scanner recognizes ${decisions_concept_count} concepts. Here are some you’ll encounter in findings.

| Concept | What it represents |
|---|---|
| `key_credential` | An API key or another type of secret key. |
| `token_credential` | An authentication or authorization token. |
| `password_credential` | A password. |
| `product_service_target` | A product or service associated with the candidate. |
| `cloud_provider_target` | A cloud provider. |
| `hash_artifact` | A hash, checksum or integrity value. |
| `placeholder_value` | An example or placeholder value. |
| `test_fixture` | Data associated with testing. |
| `identifier_context` | A value used as an identifier. |

### Strong and weak evidence

Use `${detection_providers_filename}` from [Detection Methods](${page_detection_methods_url}). If you've already scanned it, reuse the results.

```bash
${detection_providers_command}
```

Compare the second and third assignments. They give the same value two different names, `github_api_key` and `github_key`.

Both names contain `key`. On its own, that word could refer to a dictionary key or a configuration key. The phrase `api_key` supplies stronger evidence of a credential.

**`github_api_key`**

```text
${decisions_strong_match}
```

**`github_key`**

```text
${decisions_weak_match}
```

| Name | Credential evidence | Provider evidence | Decision | Confidence |
|---|---|---|---|---:|
${decisions_name_rows}

Removing `api` changes the strength of the credential evidence. The evidence for GitHub stays strong. Some rules specifically look for this combination of weak credential evidence and a strong service target in the name.

### Direct evidence and model inference

The scanner combines observed facts, direct matches and predictions from its semantic model.

| Evidence | Source | Console section |
|---|---|---|
${decisions_evidence_rows}

The finding for `github_key` illustrates these sections.

```text
${decisions_weak_finding}
```

The scanner matched `github` and `key` directly. Each model percentage describes a separate concept, so the percentages do not need to add up to 100%.

### How the model learns

Secrets Hunter ships with a statistical model trained on labeled examples. The model runs locally during a scan.

Each training example describes a candidate and the semantic concepts associated with it. The model learns which characteristics occur more frequently in examples of each concept. These characteristics are called **features**.

| Feature | Example |
|---|---|
| Name token | `key` |
| Name phrase | `api_key` |
| Path token | `src` |
| File extension | `.js` |
| Value kind | Hexadecimal |
| Value length | ${decisions_value_length} |
| Value property | High entropy |
| Usage | Compared with a calculated hash |

Different concepts use different features. For example, the model estimates whether a value represents a key credential using clues from its associated name and file path.

During training, each feature receives a weight for the relevant concept.

- A positive weight increases the estimated probability.
- A negative weight decreases it.
- A feature with no learned weight leaves the estimate unchanged.

The model also accounts for overlapping name features. In `github_api_key`, the individual words `api` and `key` overlap with the phrase `api_key`. The model adjusts their contributions so that repeated information carries less weight.

For each concept it scores, the model starts with a learned baseline, adjusts it using the observed features and converts the result into a probability. The decision rules then determine how those probabilities contribute to the finding.

### When direct evidence takes precedence

Strong direct evidence can suppress competing model predictions.

- Strong credential evidence suppresses inferences about credentials, artifacts, identifiers, generic assignment names, ordinary identifier words and test fixtures.
- Strong artifact or identifier evidence suppresses inferences about credentials, secret targets, artifacts and identifiers.

Direct matches remain visible. Some concepts also require direct evidence to affect a decision. For example, the model can suggest a public cryptographic artifact, but that suggestion alone cannot establish that a key is public.

## Model thresholds

A signal can appear in a finding even when its probability is too low to affect the decision.

### Model signal display limits

| Setting | Default |
|---|---:|
| Minimum displayed model probability | ${decisions_reporting_threshold} |
| Maximum displayed model signals per finding | ${decisions_signal_limit} |

The scanner evaluates eligible model probabilities before selecting which signals to display. It shows the highest probabilities first. A concept that already appears under `${console_matched}` does not receive a second entry under `${console_model_signals}`. When a direct match is weak, the scanner can still use the model’s probability for that concept when evaluating decision thresholds. The displayed signals are a summary of the model’s predictions.

### Decision thresholds

The scanner compares the highest eligible model probability in each group with the corresponding threshold. It uses the underlying probability before rounding it for display.

| Context | Example concept | Threshold |
|---|---|---:|
${decisions_threshold_rows}

Meeting a threshold makes that context available to decision rules. Strong direct evidence can also establish context independently of the model.

Some model signals, such as `generic_assignment_name`, have no decision threshold. For these signals, JSON and SARIF reports show `null` for `decision_gate`, `decision_threshold` and `threshold_hit`.

### Which signals influenced the decision?

Return to the model signals for `github_key`.

| Model signal | Probability | Threshold | Met |
|---|---:|---:|---|
${decisions_signal_rows}

Every signal in the table qualified for display. None met a decision threshold.

The scanner still assigns **Review at ${decisions_weak_confidence}** because the rule matches the combination of high entropy, weak credential evidence and a strong service target in the variable name.

| Value | Meaning |
|---|---|
| Model probability | How likely the model considers a particular concept. |
| Decision threshold | The minimum probability needed to satisfy a particular model condition. |
| Finding confidence | The confidence assigned by the selected rule, subject to any applicable constraints. |

## How the scan path affects detection

What happens when a signal crosses its threshold? Even changing the scan root can make the difference.

Create `${decisions_model_filename}`, including its parent directories, with the following content.

```javascript
${decisions_model_source}
```

Run all three commands from the same working directory.

```bash
${decisions_model_commands}
```

Each scan reports the path relative to its scan root. The file contents remain identical.

| Path seen by the scanner | Key credential | Threshold met | Decision | Confidence |
|---|---:|---|---|---:|
${decisions_model_rows}

### When a path changes the model’s prediction

The current model assigns a positive weight to the path token `src` when estimating the key credential concept.

Making that directory visible increases the predicted probability from ${decisions_file_probability} to ${decisions_directory_probability}, crossing the ${decisions_threshold_credential} decision threshold.

```text
${decisions_model_findings}
```

Both findings receive the same confidence. Compare their `Decision` lines to see how the reasoning changes.

### When a path identifies a test fixture

The third scan makes another directory visible.

```text
${decisions_fixture_finding}
```

The key credential probability stays at ${decisions_fixture_probability}. The directory name `demo` supplies strong direct evidence that the value belongs to a test fixture.

The scanner applies an additional confidence constraint in this situation.

| Step | Decision | Confidence |
|---|---|---:|
${decisions_fixture_rows}

Strong direct fixture evidence changes a Report to Review and caps the confidence of non-rejected findings at ${decisions_fixture_cap}. A model prediction alone cannot activate this constraint.

> The scan root determines which parts of the path are available to the scanner. Scanning an individual file can produce a different assessment from scanning the project that contains it.

## Choosing a decision

Several rules can match a single candidate. The earliest phase with a match wins. Within that phase, the scanner selects the matching rule with the highest priority.

| Phase | Purpose |
|---|---|
${decisions_phase_rows}

See [Decision Rules](${page_decision_rules_url}) for the complete list of rules, their conditions, priorities, decisions and confidence scores.

### When phases take precedence

Consider the JSON Web Token (JWT) with a placeholder signature from [Detection Methods](${page_detection_methods_url}). Save it as `${detection_jwt_filename}`.

```python
${detection_jwt_source}
```

```bash
${detection_jwt_command}
```

The console shows the selected decision. The scanner’s decision trace shows all the rules that matched this candidate.

| Phase | Rule | Priority | Decision | Confidence | Selected |
|---|---|---:|---|---:|---|
${decisions_jwt_rows}

The structural phase takes precedence over both later phases. The placeholder rejection wins even though the semantic rule has a higher numerical priority and the known pattern rule assigns higher confidence.

### When priority takes precedence

What happens when several matching rules belong to the same phase? Save the following as `${decisions_hash_filename}`.

```python
${decisions_hash_source}
```

```bash
${decisions_hash_command}
```

Start with the two assignments.

```text
${decisions_hash_findings}
```

The session token has the shape of a hash and a name that suggests a credential. Compare the rules that matched `SESSION_TOKEN`.

| Rule | Priority | Decision | Confidence | Selected |
|---|---:|---|---:|---|
${decisions_decision_rows}

The rule that accounts for the hash shape has higher priority than the more general credential rule. It wins even though it assigns lower confidence.

### How surrounding code contributes evidence

A variable name is only one way to understand what a value represents. Sometimes the surrounding code describes how the value is used.

Look at the assertion at the end of `${decisions_hash_filename}`. It compares a calculated SHA1 digest with the same hexadecimal string.

```python
${decisions_assertion_source}
```

```text
${decisions_assertion_finding}
```

The assertion supplies the `${decisions_assertion_fact}` fact. The `Decision` line attributes the rejection to the SHA1 pattern. Compare all three uses of the same string.

| Usage | Decision | Confidence |
|---|---|---:|
${decisions_usage_rows}

Secrets Hunter recognizes several forms of surrounding context.

| Context | What the scanner looks for |
|---|---|
${decisions_surrounding_context_rows}

These checks can supply additional facts or identify a reason to reject a candidate.

## Back to the original three findings

| Name | Bits per character | Matched concepts | Decision | Confidence |
|---|---:|---|---|---:|
${decisions_context_rows}

The same entropy check picked up all three strings. The names supplied the evidence that separated a likely credential from a value worth reviewing and a likely integrity hash.
