# Decisions and Confidence

Once Secrets Hunter discovers a candidate, it evaluates what the value might represent, how it is used and whether the surrounding context suggests a credential.

Each candidate receives a decision and a confidence score.

| Decision | Meaning |
|---|---|
| Report | The evidence points to a likely secret. |
| Review | The finding needs further investigation. |
| Reject | The evidence does not support treating the candidate as a secret. |

Confidence reflects how strongly the evidence suggests that a value is a secret. It does not establish whether a credential is valid or active. The severity label in brackets is derived directly from the confidence score.

To follow along, use the CLI from [Run a Scan](https://docs.fvlcn.dev/secrets-hunter/run-a-scan/) in an empty directory. All the values in these examples are synthetic. The console excerpts omit unrelated fields.

Consider three assignments containing the same value. Save them as `config.py`.

```python
api_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
value = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
asset_integrity = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
```

```bash
secrets-hunter scan --source file --target config.py
```

All three values pass the same entropy check. What changes is the evidence supplied by their names.

## What the name contributes

The `Matched` sections show which parts of each name supplied direct evidence and how strongly they matched.

```text
[1] Hardcoded api key at config.py:1
    Matched:
      auth_system_target [strong]
          Name: api
      key_credential [strong]
          Name: api_key, key

[2] Hardcoded value at config.py:2
    Matched:
      generic_assignment_name [strong]
          Name: value

[3] Hardcoded asset integrity at config.py:3
    Matched:
      hash_artifact [strong]
          Name: integrity
      ordinary_identifier_words [weak]
          Name: asset
```

In `api_key`, `key` suggests a credential and `api` suggests what it might grant access to. The name `value` only tells us that someone assigned the string. In `asset_integrity`, `integrity` suggests a hash used to check an asset.

### How assignment context is resolved

Secrets Hunter looks for assignments in the source fragment containing a detected value. It recognizes several forms, including variable assignments, JSON and YAML key-value pairs, Docker `ENV` statements and C preprocessor definitions.

See [Assignment Patterns](https://docs.fvlcn.dev/secrets-hunter/assignment-patterns/) for the
complete list of recognized assignment forms and examples.

The scanner splits the associated name into tokens. Capitalization changes, underscores and other separators help identify individual words.

Save the following as `names.py`.

```python
api_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
apiKey = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
api_key_id = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
x = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
"qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
```

```bash
secrets-hunter scan --source file --target names.py
```

| Associated name | Tokens | Decision | Confidence |
|---|---|---|---:|
| `api_key` | `api`, `key` | Report | 95% |
| `apiKey` | `api`, `key` | Report | 95% |
| `api_key_id` | `api`, `key`, `id` | Reject | 5% |
| `x` | `x` | Review | 40% |
| — | — | Reject | 5% |

The first two names produce identical tokens. Adding `id` changes how the scanner interprets the third assignment.

```text
[4] Hardcoded api key id at names.py:3
    Confidence: 5% [INFO]
    Decision:   Reject — non-secret identifier context
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)
      Terminal identifier suffix in name (ends with "id")
    Matched:
      auth_system_target [strong]
          Name: api
      identifier_context [strong]
          Name role: terminal_identifier_suffix
      key_credential [strong]
          Name: api_key, key
```

The scanner still recognizes `api_key`. The terminal `id` suggests the value identifies a credential. This suffix prevents the credential match from establishing credential context.

The fourth assignment takes a different path.

```text
[3] Hardcoded x at names.py:4
    Confidence: 40% [MEDIUM]
    Decision:   Review — high-entropy value assigned to a short name
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)
      Short assignment name ("x": 1 character, fewer than 3)
    Matched:
      identifier_context [weak]
          Name role: short_assignment_name
```

A short variable name provides weak evidence about the purpose of a value. Here, the short-assignment rule limits confidence to 40% and leaves the finding for review.

The final string has no associated name. Without additional evidence suggesting a secret, the scanner rejects the unassigned high-entropy value. Other evidence can still cause an unassigned value to require review.

## Semantic concepts and evidence

A **semantic concept** describes what a candidate might represent or how it might be used. A single assignment can suggest several things. For example, `github_api_key` suggests both a credential and a service that might accept it.

The scanner recognizes 19 concepts. Here are some you’ll encounter in findings.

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

Use `providers.py` from [Detection Methods](https://docs.fvlcn.dev/secrets-hunter/detection-methods/). If you've already scanned it, reuse the results.

```bash
secrets-hunter scan --source file --target providers.py
```

Compare the second and third assignments. They give the same value two different names, `github_api_key` and `github_key`.

Both names contain `key`. On its own, that word could refer to a dictionary key or a configuration key. The phrase `api_key` supplies stronger evidence of a credential.

**`github_api_key`**

```text
      key_credential [strong]
          Name: api_key, key
```

**`github_key`**

```text
      key_credential [weak]
          Name: key
```

| Name | Credential evidence | Provider evidence | Decision | Confidence |
|---|---|---|---|---:|
| `github_api_key` | Strong | Strong | Report | 95% |
| `github_key` | Weak | Strong | Review | 75% |

Removing `api` changes the strength of the credential evidence. The evidence for GitHub stays strong. Some rules specifically look for this combination of weak credential evidence and a strong service target in the name.

### Direct evidence and model inference

The scanner combines observed facts, direct matches and predictions from its semantic model.

| Evidence | Source | Console section |
|---|---|---|
| Observed facts | Value properties, assignment context and usage | `Facts` |
| Direct matches | Recognized terms, phrases and patterns associated with semantic concepts | `Matched` |
| Model inference | Estimated likelihood of a semantic concept | `Model signals (Beta)` |

The finding for `github_key` illustrates these sections.

```text
[4] Hardcoded github key at providers.py:3
    Confidence: 75% [HIGH]
    Decision:   Review — weak name credential with direct name target
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)
    Matched:
      product_service_target [strong]
          Provider: GitHub
          Name:     github
      key_credential [weak]
          Name: key
    Model signals (Beta):
      Test fixture              [▇▇▇▇······] 38%
      Secret credential         [▇▇▇·······] 27%
      Identifier context        [▇▇········] 23%
      Ordinary identifier words [▇▇········] 22%
      Auth system target        [▇·········] 11%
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
| Value length | 25–32 characters |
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
| Minimum displayed model probability | 10% |
| Maximum displayed model signals per finding | 5 |

The scanner evaluates eligible model probabilities before selecting which signals to display. It shows the highest probabilities first. A concept that already appears under `Matched` does not receive a second entry under `Model signals (Beta)`. When a direct match is weak, the scanner can still use the model’s probability for that concept when evaluating decision thresholds. The displayed signals are a summary of the model’s predictions.

### Decision thresholds

The scanner compares the highest eligible model probability in each group with the corresponding threshold. It uses the underlying probability before rounding it for display.

| Context | Example concept | Threshold |
|---|---|---:|
| Credential | `key_credential` | 70% |
| Secret target | `cloud_provider_target` | 70% |
| Artifact or value rejection | `hash_artifact` | 80% |
| Test fixture | `test_fixture` | 80% |
| Identifier | `identifier_context` | 80% |
| Ordinary identifier | `ordinary_identifier_words` | 80% |

Meeting a threshold makes that context available to decision rules. Strong direct evidence can also establish context independently of the model.

Some model signals, such as `generic_assignment_name`, have no decision threshold. For these signals, JSON and SARIF reports show `null` for `decision_gate`, `decision_threshold` and `threshold_hit`.

### Which signals influenced the decision?

Return to the model signals for `github_key`.

| Model signal | Probability | Threshold | Met |
|---|---:|---:|---|
| Test fixture | 38% | 80% | No |
| Secret credential | 27% | 70% | No |
| Identifier context | 23% | 80% | No |
| Ordinary identifier words | 22% | 80% | No |
| Auth system target | 11% | 70% | No |

Every signal in the table qualified for display. None met a decision threshold.

The scanner still assigns **Review at 75%** because the rule matches the combination of high entropy, weak credential evidence and a strong service target in the variable name.

| Value | Meaning |
|---|---|
| Model probability | How likely the model considers a particular concept. |
| Decision threshold | The minimum probability needed to satisfy a particular model condition. |
| Finding confidence | The confidence assigned by the selected rule, subject to any applicable constraints. |

## How the scan path affects detection

What happens when a signal crosses its threshold? Even changing the scan root can make the difference.

Create `project/demo/src/config.js`, including its parent directories, with the following content.

```javascript
const yy0D0cu1I33YSEEyQE7rtw = "Xuk6KVcEd6LFGO2nagPF65qa6JlWPwdha5roxe2vwgo";
```

Run all three commands from the same working directory.

```bash
secrets-hunter scan --source file --target project/demo/src/config.js
secrets-hunter scan --source directory --target project/demo
secrets-hunter scan --source directory --target project
```

Each scan reports the path relative to its scan root. The file contents remain identical.

| Path seen by the scanner | Key credential | Threshold met | Decision | Confidence |
|---|---:|---|---|---:|
| `config.js` | 69% | No | Review | 55% |
| `src/config.js` | 71% | Yes | Review | 55% |
| `demo/src/config.js` | 71% | Yes | Review | 25% |

### When a path changes the model’s prediction

The current model assigns a positive weight to the path token `src` when estimating the key credential concept.

Making that directory visible increases the predicted probability from 69% to 71%, crossing the 70% decision threshold.

```text
[1] Hardcoded yy0D0cu1I33YSEEyQE7rtw at config.js:1
    Confidence: 55% [MEDIUM]
    Decision:   Review — high-entropy value in unknown identifier context

[1] Hardcoded yy0D0cu1I33YSEEyQE7rtw at src/config.js:1
    Confidence: 55% [MEDIUM]
    Decision:   Review — inferred credential requires review
```

Both findings receive the same confidence. Compare their `Decision` lines to see how the reasoning changes.

### When a path identifies a test fixture

The third scan makes another directory visible.

```text
[1] Hardcoded yy0D0cu1I33YSEEyQE7rtw at demo/src/config.js:1
    Confidence: 25% [LOW]
    Decision:   Review — strong fixture evidence
    Matched:
      test_fixture [strong]
          Path: demo
    Model signals (Beta):
      Key credential          [▇▇▇▇▇▇▇···] 71%
      Identifier context      [▇▇▇·······] 28%
      Public crypto artifact  [▇▇▇·······] 28%
      Generic assignment name [▇▇········] 23%
      Auth system target      [▇▇········] 21%
```

The key credential probability stays at 71%. The directory name `demo` supplies strong direct evidence that the value belongs to a test fixture.

The scanner applies an additional confidence constraint in this situation.

| Step | Decision | Confidence |
|---|---|---:|
| Fixture with credential evidence | Review | 30% |
| Strong fixture confidence cap | Review | 25% |

Strong direct fixture evidence changes a Report to Review and caps the confidence of non-rejected findings at 25%. A model prediction alone cannot activate this constraint.

> The scan root determines which parts of the path are available to the scanner. Scanning an individual file can produce a different assessment from scanning the project that contains it.

## Choosing a decision

Several rules can match a single candidate. The earliest phase with a match wins. Within that phase, the scanner selects the matching rule with the highest priority.

| Phase | Purpose |
|---|---|
| Structural | Check for invalid structures, placeholders and known public values. |
| Known pattern | Evaluate known pattern matches in their surrounding context. |
| Semantic | Weigh evidence about credentials, artifacts, identifiers and usage. |
| Fallback | Supply a decision if no other rule matches. |

See [Decision Rules](https://docs.fvlcn.dev/secrets-hunter/decision-rules/) for the complete list of rules, their conditions, priorities, decisions and confidence scores.

### When phases take precedence

Consider the JSON Web Token (JWT) with a placeholder signature from [Detection Methods](https://docs.fvlcn.dev/secrets-hunter/detection-methods/). Save it as `tokens.py`.

```python
token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature"
```

```bash
secrets-hunter scan --source file --target tokens.py
```

The console shows the selected decision. The scanner’s decision trace shows all the rules that matched this candidate.

| Phase | Rule | Priority | Decision | Confidence | Selected |
|---|---|---:|---|---:|---|
| Structural | `exact_value_rejection` | 200 | Reject | 2% | Yes |
| Known pattern | `known_pattern_strong_context` | 200 | Report | 99% | No |
| Semantic | `strong_secret_context` | 1900 | Report | 95% | No |

The structural phase takes precedence over both later phases. The placeholder rejection wins even though the semantic rule has a higher numerical priority and the known pattern rule assigns higher confidence.

### When priority takes precedence

What happens when several matching rules belong to the same phase? Save the following as `hashes.py`.

```python
SESSION_TOKEN = "1e422cbe8fbdb45891dfef80210ef623dc787bad"
BUILD_COMMIT_SHA = "1e422cbe8fbdb45891dfef80210ef623dc787bad"

self.assertEqual(
    hashlib.sha1(data).hexdigest(),
    "1e422cbe8fbdb45891dfef80210ef623dc787bad"
)
```

```bash
secrets-hunter scan --source file --target hashes.py
```

Start with the two assignments.

```text
[1] Hardcoded SESSION TOKEN at hashes.py:1
    Confidence: 85% [HIGH]
    Decision:   Report — credential evidence with hash-shaped value
    Facts:
      Hash-shaped value (SHA1 shape)
      High entropy in value (3.80 bits/char >= 3.00 hex threshold)

[2] Hardcoded BUILD COMMIT SHA at hashes.py:2
    Confidence: 5% [INFO]
    Decision:   Reject — non-secret artifact evidence
    Facts:
      Hash-shaped value (SHA1 shape)
      High entropy in value (3.80 bits/char >= 3.00 hex threshold)
```

The session token has the shape of a hash and a name that suggests a credential. Compare the rules that matched `SESSION_TOKEN`.

| Rule | Priority | Decision | Confidence | Selected |
|---|---:|---|---:|---|
| `credential_with_hash_shape` | 2400 | Report | 85% | Yes |
| `strong_secret_context` | 1900 | Report | 95% | No |
| `credential_with_entropy` | 1200 | Report | 75% | No |

The rule that accounts for the hash shape has higher priority than the more general credential rule. It wins even though it assigns lower confidence.

### How surrounding code contributes evidence

A variable name is only one way to understand what a value represents. Sometimes the surrounding code describes how the value is used.

Look at the assertion at the end of `hashes.py`. It compares a calculated SHA1 digest with the same hexadecimal string.

```python
self.assertEqual(
    hashlib.sha1(data).hexdigest(),
    "1e422cbe8fbdb45891dfef80210ef623dc787bad"
)
```

```text
[3] Hardcoded High Entropy Hex String at hashes.py:6
    Confidence: 2% [INFO]
    Decision:   Reject — value matched a rejection pattern: SHA1 (hash)
    Facts:
      Asserted hash value (assertEqual() compares the value with sha1().hexdigest())
      Hash-shaped value (SHA1 shape)
      High entropy in value (3.80 bits/char >= 3.00 hex threshold)
      No assignment context (no associated name found)
```

The assertion supplies the `Asserted hash value` fact. The `Decision` line attributes the rejection to the SHA1 pattern. Compare all three uses of the same string.

| Usage | Decision | Confidence |
|---|---|---:|
| Assigned to `SESSION_TOKEN` | Report | 85% |
| Assigned to `BUILD_COMMIT_SHA` | Reject | 5% |
| Compared with a calculated SHA1 digest | Reject | 2% |

Secrets Hunter recognizes several forms of surrounding context.

| Context | What the scanner looks for |
|---|---|
| Hashing operations | Values passed to hashing functions (Python, JavaScript, TypeScript) |
| Hash assertions | Expected hash values in assertions (Python, JavaScript, TypeScript) |
| GitHub Actions | Commit hashes in action pins and related comments |
| Git references | Commit hashes in recognized repository URLs |
| JavaScript and TypeScript | Identifiers used as code references |
| SAML | Recognized authentication request structures |
| Darktable | Image-processing parameters in XMP files |
| Abbreviated JWTs | JWT headers followed by an ellipsis |

These checks can supply additional facts or identify a reason to reject a candidate.

## Back to the original three findings

| Name | Bits per character | Matched concepts | Decision | Confidence |
|---|---:|---|---|---:|
| `api_key` | 5.00 | `auth_system_target`, `key_credential` | Report | 95% |
| `value` | 5.00 | `generic_assignment_name` | Review | 45% |
| `asset_integrity` | 5.00 | `hash_artifact`, `ordinary_identifier_words` | Reject | 5% |

The same entropy check picked up all three strings. The names supplied the evidence that separated a likely credential from a value worth reviewing and a likely integrity hash.
