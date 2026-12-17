# Secrets Hunter

[![PyPI](https://raw.githubusercontent.com/FVLCN/secrets-hunter/main/badges/pypi.svg)](https://pypi.org/project/secrets-hunter/)
[![Python](https://raw.githubusercontent.com/FVLCN/secrets-hunter/main/badges/python.svg)](https://python.org/)

**Secrets Hunter** is a context-aware, language-agnostic secrets scanner with no third-party Python dependencies. It scans local files and directories, searches Git history for secrets introduced in commits, and checks commonly exposed paths on a domain for leaked credentials.

## Context Matters

A session token and a Git commit hash can both look like 40 random hexadecimal characters. In a pull request, one may be a leaked credential while the other tells you which revision produced a build.

Secrets Hunter uses surrounding context to evaluate whether a value is likely to be a secret. It looks at the value’s format, the variable name, the file path, and nearby text. Each finding shows the evidence behind the scanner’s decision to report it, flag it for review, or reject it.

## Installation

> PyPI and source installations require Python 3.12 or newer. Git history scans also require Git. The Docker image includes both.

Secrets Hunter can be installed via PyPI, from source, or using Docker. For a quick start, install directly from PyPI:

```bash
python3 -m pip install secrets-hunter
```

For installation from source or Docker, see the [Installation docs](https://docs.fvlcn.dev/secrets-hunter/installation/).

## Quick Start

Save these lines as `config.py`. The value is identical, only the variable name changes.

```python
SESSION_TOKEN = "1e422cbe8fbdb45891dfef80210ef623dc787bad"
BUILD_COMMIT_SHA = "1e422cbe8fbdb45891dfef80210ef623dc787bad"
```

Scan the file:

```bash
secrets-hunter scan --source file --target config.py
```

**Findings**

Compare the `Decision` lines and the evidence under `Matched`. Secrets Hunter shows rejected findings by default so you can inspect its reasoning.

```text
[1] Hardcoded SESSION TOKEN at config.py:1
    Value:      ***MASKED***
    Confidence: 85% [HIGH]
    Name:       SESSION_TOKEN
    Context:    ***MASKED***
    Decision:   Report — credential evidence with hash-shaped value
    Facts:
      Hash-shaped value (SHA1 shape)
      High entropy in value (3.80 bits/char >= 3.00 hex threshold)
    Matched:
      auth_system_target [strong]
          Name: session
      token_credential [strong]
          Name: session_token, token
    Model signals (Beta):
      Product service target [▇▇········] 22%
----------------------------------------------------------------------------------------
[2] Hardcoded BUILD COMMIT SHA at config.py:2
    Value:      ***MASKED***
    Confidence: 5% [INFO]
    Name:       BUILD_COMMIT_SHA
    Context:    ***MASKED***
    Decision:   Reject — non-secret artifact evidence
    Facts:
      Hash-shaped value (SHA1 shape)
      High entropy in value (3.80 bits/char >= 3.00 hex threshold)
    Matched:
      hash_artifact [strong]
          Name: sha
      version_or_reference_artifact [strong]
          Name: build, commit
    Model signals (Beta):
      Test fixture [▇▇▇▇▇▇····] 61%
```

Matched values and surrounding source are masked by default.

## Scan your project

Secrets Hunter scans the current directory by default. For repository-wide Git history scans, run the command from the repository root.

| Task | Command |
|---|---|
| Scan the current directory | `secrets-hunter scan` |
| Scan a file | `secrets-hunter scan --source file --target config.py` |
| Scan a directory | `secrets-hunter scan --source directory --target src` |
| Scan added lines in non-merge commits on your branch since it diverged from `main` | `secrets-hunter scan --source git --revset main..HEAD` |
| Check a domain you control | `secrets-hunter scan --source domain --target https://example.test` |
| Reveal matched values, surrounding context and sensitive evidence | `secrets-hunter scan --reveal-findings` |
| Save a JSON report | `secrets-hunter scan --json results.json` |
| Save a SARIF report | `secrets-hunter scan --sarif results.sarif` |
| Fail CI on non-rejected findings with confidence of 75 or higher | `secrets-hunter scan --min-confidence 75 --fail-on-findings` |

## Learn More

- [Read the documentation](https://docs.fvlcn.dev/secrets-hunter/)
- [Explore the interactive benchmark](https://fvlcn.dev/secrets-hunter/benchmark/)

## License

Secrets Hunter is released under the MIT License, meaning you are free to use, modify, and distribute it for both personal and commercial purposes.

## Acknowledgment

This project was made possible by [whitespots.io](https://whitespots.io).
