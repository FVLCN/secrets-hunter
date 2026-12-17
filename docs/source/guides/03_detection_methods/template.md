# Detection Methods

Secrets Hunter uses two complementary detection methods to discover potential secrets. Pattern detection recognizes known formats, while entropy analysis identifies strings with an unusual distribution of characters.

A value can match a known secret format even when its entropy is low. A high-entropy string can turn out to be a harmless identifier.

How does the scanner distinguish them?

To follow along, use the CLI from [Run a Scan](${page_run_a_scan_url}) in an empty directory. All the values in these examples are synthetic. The console excerpts omit unrelated fields.

## How context changes a finding

Save these assignments as `${detection_context_filename}`. Only the name changes.

```python
${detection_context_source}
```

```bash
${detection_context_command}
```

```text
${methods_context_findings}
```

All three findings have the same `${console_facts}` section. The assignment name changes how the scanner interprets each value, leading to three different decisions. Rejected findings are visible by default.

## How candidates are selected

Secrets Hunter first separates PEM blocks and connection strings containing credentials. It then looks for quoted strings and long unquoted chunks in the remaining text.

Each fragment is evaluated using two complementary detection methods.

| Method | What it looks for |
|---|---|
| Pattern detection | Recognizable formats, such as provider credentials, JWTs and private keys |
| Entropy detection | Strings whose character distribution meets the entropy threshold for their character set |

When both detectors match the same fragment, Secrets Hunter keeps the pattern matches and discards the entropy candidate.

Each selected candidate undergoes further assessment, covered in [Decisions and Confidence](${page_decisions_and_confidence_url}).

## Measuring entropy

Shannon entropy measures how evenly characters are distributed in a string, in bits per character. A repeated character has zero entropy. A string with many equally frequent characters has higher entropy, even if it follows a predictable sequence.

Before measuring entropy, Secrets Hunter extracts strings from the source text. The minimum length depends on how the string appears.

| String type | Example | Default minimum length |
|---|---|---:|
| Strings enclosed in single quotes, double quotes or backticks | `token = "${methods_quoted_example}"` | ${methods_quoted_min_length} characters |
| Unquoted strings | `${methods_unquoted_example}` | ${methods_min_length} characters |
| Values split from inline assignments using `=` or `:` | `"token=${methods_unquoted_example}"` | ${methods_min_length} characters |

These minimum lengths govern extraction. An extracted string must still pass a detection method to become a candidate.

The entropy detector recognizes the following alphabets.

| Format | Alphabet | Entropy family | Default threshold |
|---|---|---|---:|
${methods_entropy_formats}

Thresholds are measured in bits per character.

Secrets Hunter checks hexadecimal values first and treats uppercase and lowercase hexadecimal digits as equivalent.

Base64 and Base64URL are case-sensitive and share the same entropy threshold. Both accept up to ${methods_base64_padding} trailing `=` padding characters, which are excluded from entropy calculations.

What happens when a value has high entropy but contains an unsupported character?

Keep the name fixed this time. Save these lines as `${methods_values_filename}`.

```python
${methods_values_source}
```

```bash
${methods_values_command}
```

The table shows the measured entropy of every input in file order, including values that produced no finding.

| Value | Bits per character | Detection method | Result |
|---|---:|---|---|
${methods_entropy_rows}

The console lists findings by descending confidence.

```text
${methods_values_findings}
```

The first two values differ by a single character. Replacing `m` with `!` leaves the entropy unchanged, but takes the value outside the supported character sets. No known pattern matches it either.

The third value has zero entropy. The fourth clears the hexadecimal threshold, but matches a known placeholder. The last value falls below the entropy threshold but still matches a Google Cloud API key pattern.

> **No finding and Reject mean different things.** A rejected value reached the decision rules. A value that passes neither detector never reaches semantic analysis, regardless of its variable name.

## Recognizing providers

Secrets Hunter can recognize a provider from the format of a value, the name it’s assigned to or the file path.

| Capability | Providers |
|---|---:|
| Recognized through the provider catalog | ${coverage_provider_count} |
| Have dedicated value patterns | ${coverage_pattern_provider_count} |
| Have dedicated secret patterns | ${coverage_secret_provider_count} |

Some providers have dedicated patterns for public credentials or resource identifiers. Others are recognized through their names and aliases.

For example, Secrets Hunter recognizes OpenAI response and conversation identifiers. It can also recognize OpenAI in a variable name. These are separate capabilities from detecting a provider-specific API key format.

The entropy detector can still discover a credential when the scanner has no dedicated pattern for its provider.

See [Provider Coverage](${page_provider_coverage_url}) for the complete list of recognized providers, aliases and dedicated value patterns.

What happens when the provider’s name and the format of the value disagree?

Save the following synthetic examples as `${detection_providers_filename}`. Each assignment is a separate example.

```python
${detection_providers_source}
```

```bash
${detection_providers_command}
```

### Provider-specific patterns

The first assignment gives the Google Cloud example from `${methods_values_filename}` a deliberately misleading name.

```text
${methods_conflict_finding}
```

Both providers appear under `${console_matched}`. The value matches a Google Cloud API key pattern, so Google Cloud receives strong evidence. The conflicting GitHub match comes from the variable name and is marked weak.

The `Known provider` fact identifies the provider associated with the matched pattern. Secrets Hunter checks the format locally. It does not contact the provider to verify whether the credential works.

### Provider names and paths

The second assignment keeps the name `github_api_key` and replaces the value with the string from `${detection_context_filename}`.

```text
${methods_name_finding}
```

This time the entropy detector picked up the value. The name supplies strong evidence for GitHub. Notice that GitHub appears under `${console_matched}` and the `Known provider` fact is absent.

A directory named `github` can also supply provider evidence. For example, scanning a project containing `github/${detection_context_filename}` lets Secrets Hunter recognize GitHub from the path. Scanning the file directly leaves only `${detection_context_filename}` for assessment.

### Public credentials and identifiers

Recognizing a provider leaves another question open. Is the value supposed to be secret?

| Classification | Patterns | Purpose |
|---|---:|---|
${coverage_classification_rows}

The last three assignments in `${detection_providers_filename}` use the same variable name and the same synthetic suffix. Only the prefix changes.

| Prefix | Recognized format | Classification | Decision | Confidence |
|---|---|---|---|---:|
${methods_stripe_rows}

Consider the publishable key.

```text
${methods_public_finding}
```

Secret patterns can produce candidates directly. Public credential and identifier patterns help the scanner reject values that another detector picked up. Here, the publishable key passed the entropy check. Recognizing its public format explains the rejection.

## Checking structured values

### PEM blocks

Secrets Hunter recognizes PEM blocks by their headers and examines their structure and contents to determine whether they may contain private key material.

Save these two blocks as `${methods_pem_filename}`.

```text
${methods_pem_source}
```

```bash
${methods_pem_command}
```

```text
${methods_pem_findings}
```

The first body decodes to ${methods_pem_bytes} bytes of dummy data. The second decodes to ${methods_pem_short_bytes} bytes. The first passes the structural checks even though the example contains no usable key.

Secrets Hunter evaluates the following checks in order. The first matching rejection condition wins.

| PEM input | Decision |
|---|---|
${methods_pem_rows}

The table shows the PEM finding for each variation scanned separately. With a missing footer, the scanner can also pick up the body as a separate high-entropy value.

### Database connections

Secrets Hunter recognizes connection strings containing credentials in the following form.

```text
scheme://username:password@host
```

Supported schemes include ${methods_db_schemes}.

JDBC connections are also recognized when `${methods_jdbc_prefix}` is followed by a driver name consisting of lowercase ASCII letters.

The scanner examines the password for placeholder evidence.

Save these lines as `${methods_db_filename}`.

```python
${methods_db_source}
```

```bash
${methods_db_command}
```

```text
${methods_db_findings}
```

Both values match the same connection string pattern. In the second URI, the placeholder in the password field takes precedence over the pattern match.

### JSON Web Tokens

A signed JSON Web Token (JWT) normally contains three segments separated by periods. They represent the header, payload and signature.

Secrets Hunter recognizes JWT-shaped values whose header and payload segments both begin with `${methods_jwt_json_prefix}`. Each segment uses characters from the Base64URL alphabet.

A recognizable structure can still contain placeholder data.

Save this synthetic example as `${detection_jwt_filename}`.

```python
${detection_jwt_source}
```

```bash
${detection_jwt_command}
```

```text
${methods_jwt_finding}
```

The value matches the JWT pattern. Secrets Hunter rejects it because the third segment contains the placeholder `signature`.

Secrets Hunter does not cryptographically verify the signature or establish whether the token is valid.
