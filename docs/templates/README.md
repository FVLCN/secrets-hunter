# Secrets Hunter

[![PyPI](badges/pypi.svg)](https://pypi.org/project/${package_name}/)
[![Python](badges/python.svg)](https://python.org/)

**Secrets Hunter** is a context-aware, language-agnostic secrets scanner with no third-party Python dependencies. It scans local files and directories, searches Git history for secrets introduced in commits, and checks commonly exposed paths on a domain for leaked credentials.

## Context Matters

A session token and a Git commit hash can both look like 40 random hexadecimal characters. In a pull request, one may be a leaked credential while the other tells you which revision produced a build.

Secrets Hunter uses surrounding context to evaluate whether a value is likely to be a secret. It looks at the value’s format, the variable name, the file path, and nearby text. Each finding shows the evidence behind the scanner’s decision to report it, flag it for review, or reject it.

## Installation

> Requires Python ${python_requirement}. Git history scans require Git.

Secrets Hunter can be installed via PyPI, from source, or using Docker. For a quick start, install directly from PyPI:

```bash
${install_command}
```

For installation from source or Docker, see the [Installation docs](${page_installation_url}).

## Quick Start

Save these lines as `${filename}`. The value is identical, only the variable name changes.

```python
${demo_source}
```

Scan the file:

```bash
${demo_command}
```

**Findings**

Compare the `Decision` and `Matched` lines to see how the variable name affects each finding.

```text
${demo_findings}
```

Matched values and surrounding source are masked by default.

## Scan your project

Secrets Hunter scans the current directory by default, with options to choose another target, export findings, or fail a CI build.

| Task | Command |
|---|---|
${command_rows}

## Learn More

- [Read the documentation](${docs_url})
- [Explore the interactive benchmark](${benchmark})

## License

Secrets Hunter is released under the MIT License, meaning you are free to use, modify, and distribute it for both personal and commercial purposes.

## Acknowledgment

This project was made possible by [whitespots.io](https://whitespots.io).
