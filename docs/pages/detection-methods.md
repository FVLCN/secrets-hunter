# Detection Methods

Secrets Hunter uses two complementary detection methods to discover potential secrets. Pattern detection recognizes known formats, while entropy analysis identifies strings with an unusual distribution of characters.

A value can match a known secret format even when its entropy is low. A high-entropy string can turn out to be a harmless identifier.

How does the scanner distinguish them?

To follow along, use the CLI from [Run a Scan](https://docs.fvlcn.dev/secrets-hunter/run-a-scan/) in an empty directory. All the values in these examples are synthetic. The console excerpts omit unrelated fields.

## How context changes a finding

Save these assignments as `config.py`. Only the name changes.

```python
api_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
value = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
asset_integrity = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
```

```bash
secrets-hunter scan --source file --target config.py
```

```text
[1] Hardcoded api key at config.py:1
    Confidence: 95% [CRITICAL]
    Decision:   Report — credential and secret-target evidence
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)

[2] Hardcoded value at config.py:2
    Confidence: 45% [MEDIUM]
    Decision:   Review — assigned high-entropy value
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)

[3] Hardcoded asset integrity at config.py:3
    Confidence: 5% [INFO]
    Decision:   Reject — non-secret artifact evidence
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)
```

All three findings have the same `Facts` section. The assignment name changes how the scanner interprets each value, leading to three different decisions. Rejected findings are visible by default.

## How candidates are selected

Secrets Hunter first separates PEM blocks and connection strings containing credentials. It then looks for quoted strings and long unquoted chunks in the remaining text.

Each fragment is evaluated using two complementary detection methods.

| Method | What it looks for |
|---|---|
| Pattern detection | Recognizable formats, such as provider credentials, JWTs and private keys |
| Entropy detection | Strings whose character distribution meets the entropy threshold for their character set |

When both detectors match the same fragment, Secrets Hunter keeps the pattern matches and discards the entropy candidate.

Each selected candidate undergoes further assessment, covered in [Decisions and Confidence](https://docs.fvlcn.dev/secrets-hunter/decisions-and-confidence/).

## Measuring entropy

Shannon entropy measures how evenly characters are distributed in a string, in bits per character. A repeated character has zero entropy. A string with many equally frequent characters has higher entropy, even if it follows a predictable sequence.

Before measuring entropy, Secrets Hunter extracts strings from the source text. The minimum length depends on how the string appears.

| String type | Example | Default minimum length |
|---|---|---:|
| Strings enclosed in single quotes, double quotes or backticks | `token = "01234"` | 5 characters |
| Unquoted strings | `0123456789` | 10 characters |
| Values split from inline assignments using `=` or `:` | `"token=0123456789"` | 10 characters |

These minimum lengths govern extraction. An extracted string must still pass a detection method to become a candidate.

The entropy detector recognizes the following alphabets.

| Format | Alphabet | Entropy family | Default threshold |
|---|---|---|---:|
| Hexadecimal | `0123456789abcdef` | `hex` | 3.00 |
| Base64 | `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/` | `base64` | 4.25 |
| Base64URL | `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_` | `base64` | 4.25 |

Thresholds are measured in bits per character.

Secrets Hunter checks hexadecimal values first and treats uppercase and lowercase hexadecimal digits as equivalent.

Base64 and Base64URL are case-sensitive and share the same entropy threshold. Both accept up to two trailing `=` padding characters, which are excluded from entropy calculations.

What happens when a value has high entropy but contains an unsupported character?

Keep the name fixed this time. Save these lines as `values.py`.

```python
api_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
api_key = "qF7xN2pL9vR4sT8!K3zY6dH1wC5bJ0uA"
api_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
api_key = "123abc456def"
api_key = "AIza3fYeYN4EeVHRV_BEVzEfHYf28K4zBe4H_84"
```

```bash
secrets-hunter scan --source file --target values.py
```

The table shows the measured entropy of every input in file order, including values that produced no finding.

| Value | Bits per character | Detection method | Result |
|---|---:|---|---|
| `qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA` | 5.00 | Entropy | Report · 95% |
| `qF7xN2pL9vR4sT8!K3zY6dH1wC5bJ0uA` | 5.00 | — | No finding |
| `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | 0.00 | — | No finding |
| `123abc456def` | 3.58 | Entropy | Reject · 2% |
| `AIza3fYeYN4EeVHRV_BEVzEfHYf28K4zBe4H_84` | 4.07 | Pattern | Report · 99% |

The console lists findings by descending confidence.

```text
[1] Hardcoded api key at values.py:5
    Confidence: 99% [CRITICAL]
    Decision:   Report — known secret pattern with strong secret classification
    Facts:
      Known pattern match (Google Cloud API Key)
      Known provider (Google Cloud)

[2] Hardcoded api key at values.py:1
    Confidence: 95% [CRITICAL]
    Decision:   Report — credential and secret-target evidence
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)

[3] Hardcoded api key at values.py:4
    Confidence: 2% [INFO]
    Decision:   Reject — 123abc placeholder
    Facts:
      High entropy in value (3.58 bits/char >= 3.00 hex threshold)
```

The first two values differ by a single character. Replacing `m` with `!` leaves the entropy unchanged, but takes the value outside the supported character sets. No known pattern matches it either.

The third value has zero entropy. The fourth clears the hexadecimal threshold, but matches a known placeholder. The last value falls below the entropy threshold but still matches a Google Cloud API key pattern.

> **No finding and Reject mean different things.** A rejected value reached the decision rules. A value that passes neither detector never reaches semantic analysis, regardless of its variable name.

## Recognizing providers

Secrets Hunter can recognize a provider from the format of a value, the name it’s assigned to or the file path.

| Capability | Providers |
|---|---:|
| Recognized through the provider catalog | 30 |
| Have dedicated value patterns | 10 |
| Have dedicated secret patterns | 7 |

Some providers have dedicated patterns for public credentials or resource identifiers. Others are recognized through their names and aliases.

For example, Secrets Hunter recognizes OpenAI response and conversation identifiers. It can also recognize OpenAI in a variable name. These are separate capabilities from detecting a provider-specific API key format.

The entropy detector can still discover a credential when the scanner has no dedicated pattern for its provider.

See [Provider Coverage](https://docs.fvlcn.dev/secrets-hunter/provider-coverage/) for the complete list of recognized providers, aliases and dedicated value patterns.

What happens when the provider’s name and the format of the value disagree?

Save the following synthetic examples as `providers.py`. Each assignment is a separate example.

```python
github_api_key = "AIza3fYeYN4EeVHRV_BEVzEfHYf28K4zBe4H_84"
github_api_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"
github_key = "qF7xN2pL9vR4sT8mK3zY6dH1wC5bJ0uA"

api_key = "sk_live_qF7xN2pL9vR4sT8mK3zY6dH1"
api_key = "pk_live_qF7xN2pL9vR4sT8mK3zY6dH1"
api_key = "price_qF7xN2pL9vR4sT8mK3zY6dH1"
```

```bash
secrets-hunter scan --source file --target providers.py
```

### Provider-specific patterns

The first assignment gives the Google Cloud example from `values.py` a deliberately misleading name.

```text
[1] Hardcoded github api key at providers.py:1
    Confidence: 99% [CRITICAL]
    Decision:   Report — known secret pattern with strong secret classification
    Facts:
      Known pattern match (Google Cloud API Key)
      Known provider (Google Cloud)
    Matched:
      auth_system_target [strong]
          Name: api
      cloud_provider_target [strong]
          Provider:         Google Cloud
          Provider pattern: gcp
      key_credential [strong]
          Name:         api_key, key
          Finding kind: key
      product_service_target [weak]
          Provider: GitHub
          Name:     github
```

Both providers appear under `Matched`. The value matches a Google Cloud API key pattern, so Google Cloud receives strong evidence. The conflicting GitHub match comes from the variable name and is marked weak.

The `Known provider` fact identifies the provider associated with the matched pattern. Secrets Hunter checks the format locally. It does not contact the provider to verify whether the credential works.

### Provider names and paths

The second assignment keeps the name `github_api_key` and replaces the value with the string from `config.py`.

```text
[3] Hardcoded github api key at providers.py:2
    Confidence: 95% [CRITICAL]
    Decision:   Report — credential and secret-target evidence
    Facts:
      High entropy in value (5.00 bits/char >= 4.25 base64 threshold)
    Matched:
      auth_system_target [strong]
          Name: api
      key_credential [strong]
          Name: api_key, key
      product_service_target [strong]
          Provider: GitHub
          Name:     github
```

This time the entropy detector picked up the value. The name supplies strong evidence for GitHub. Notice that GitHub appears under `Matched` and the `Known provider` fact is absent.

A directory named `github` can also supply provider evidence. For example, scanning a project containing `github/config.py` lets Secrets Hunter recognize GitHub from the path. Scanning the file directly leaves only `config.py` for assessment.

### Public credentials and identifiers

Recognizing a provider leaves another question open. Is the value supposed to be secret?

| Classification | Patterns | Purpose |
|---|---:|---|
| Secret | 11 | Recognize potentially sensitive credentials. |
| Public credential | 3 | Recognize credentials intended for public use. |
| Non-secret identifier | 9 | Recognize resource identifiers. |

The last three assignments in `providers.py` use the same variable name and the same synthetic suffix. Only the prefix changes.

| Prefix | Recognized format | Classification | Decision | Confidence |
|---|---|---|---|---:|
| `sk_live_` | Stripe API Key | Secret | Report | 99% |
| `pk_live_` | Stripe Publishable Key | Public credential | Reject | 10% |
| `price_` | Stripe Price ID | Non-secret identifier | Reject | 2% |

Consider the publishable key.

```text
[5] Hardcoded api key at providers.py:6
    Confidence: 10% [INFO]
    Decision:   Reject — known public value (Stripe publishable keys are designed for client-side use)
    Facts:
      High entropy in value (4.81 bits/char >= 4.25 base64 threshold)
      Known pattern match (Stripe Publishable Key)
      Known provider (Stripe)
```

Secret patterns can produce candidates directly. Public credential and identifier patterns help the scanner reject values that another detector picked up. Here, the publishable key passed the entropy check. Recognizing its public format explains the rejection.

## Checking structured values

### PEM blocks

Secrets Hunter recognizes PEM blocks by their headers and examines their structure and contents to determine whether they may contain private key material.

Save these two blocks as `keys.pem`.

```text
-----BEGIN PRIVATE KEY-----
AAECAwQFBgcICQoLDA0ODw==
-----END PRIVATE KEY-----

-----BEGIN PRIVATE KEY-----
data
-----END PRIVATE KEY-----
```

```bash
secrets-hunter scan --source file --target keys.pem
```

```text
[1] Hardcoded PEM Key at keys.pem:1
    Confidence: 95% [CRITICAL]
    Decision:   Report — known secret pattern match
    Facts:
      Known pattern match (PEM Key)
      No assignment context (no associated name found)

[2] Hardcoded PEM Key at keys.pem:5
    Confidence: 2% [INFO]
    Decision:   Reject — too short pem body
    Facts:
      Known pattern match (PEM Key)
      No assignment context (no associated name found)
```

The first body decodes to 16 bytes of dummy data. The second decodes to 3 bytes. The first passes the structural checks even though the example contains no usable key.

Secrets Hunter evaluates the following checks in order. The first matching rejection condition wins.

| PEM input | Decision |
|---|---|
| Complete private key block | Report — known secret pattern match |
| Missing footer | Reject — missing pem footer |
| Empty body | Reject — missing pem body |
| Public key block | Reject — public key |
| Invalid Base64 | Reject — invalid pem base64 body |
| Decoded body shorter than 16 bytes | Reject — too short pem body |
| 10 or more consecutive identical Base64 characters | Reject — repeated character placeholder (10+ in a row) |

The table shows the PEM finding for each variation scanned separately. With a missing footer, the scanner can also pick up the body as a separate high-entropy value.

### Database connections

Secrets Hunter recognizes connection strings containing credentials in the following form.

```text
scheme://username:password@host
```

Supported schemes include `postgresql`, `postgres`, `mysql`, `mongodb`, `mongodb+srv`, `redis`, `rediss`, `amqp`, `amqps`.

JDBC connections are also recognized when `jdbc:` is followed by a driver name consisting of lowercase ASCII letters.

The scanner examines the password for placeholder evidence.

Save these lines as `database.py`.

```python
DATABASE_URL = "postgres://app_user:S3cr3tPassw0rd!@db.example.com:5432/app"
DATABASE_URL = "postgres://app_user:{password}@db.example.com:5432/app"
```

```bash
secrets-hunter scan --source file --target database.py
```

```text
[1] Hardcoded DATABASE URL at database.py:1
    Confidence: 99% [CRITICAL]
    Decision:   Report — known secret pattern with strong secret classification
    Facts:
      Known pattern match (DB Connection String)

[2] Hardcoded DATABASE URL at database.py:2
    Confidence: 2% [INFO]
    Decision:   Reject — db connection placeholder
    Facts:
      English words in value (***MASKED***)
      Known pattern match (DB Connection String)
```

Both values match the same connection string pattern. In the second URI, the placeholder in the password field takes precedence over the pattern match.

### JSON Web Tokens

A signed JSON Web Token (JWT) normally contains three segments separated by periods. They represent the header, payload and signature.

Secrets Hunter recognizes JWT-shaped values whose header and payload segments both begin with `eyJ`. Each segment uses characters from the Base64URL alphabet.

A recognizable structure can still contain placeholder data.

Save this synthetic example as `tokens.py`.

```python
token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature"
```

```bash
secrets-hunter scan --source file --target tokens.py
```

```text
[1] Hardcoded token at tokens.py:1
    Confidence: 2% [INFO]
    Decision:   Reject — jwt signature placeholder (signature)
    Facts:
      Known pattern match (JWT Token)
    Matched:
      auth_system_target [strong]
          Finding kind: jwt
      placeholder_value [strong]
          Rejection pattern: JWT signature
      token_credential [strong]
          Name:         token
          Finding kind: jwt, token
```

The value matches the JWT pattern. Secrets Hunter rejects it because the third segment contains the placeholder `signature`.

Secrets Hunter does not cryptographically verify the signature or establish whether the token is valid.
