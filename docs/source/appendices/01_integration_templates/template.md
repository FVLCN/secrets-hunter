# Integration Templates

## Continuous integration

These jobs report findings on added lines in non-merge commits introduced by a merge or pull request. They fail if the scan fails or if a `Report` or `Review` finding has at least ${cli_threshold}% confidence.

Both examples fetch the full Git history so Secrets Hunter can scan individual commits, including secrets introduced in one commit and removed in another.

### GitLab CI/CD

Add this job to `.gitlab-ci.yml`.

```yaml
secrets-hunter:
  image: python:3.13-trixie
  variables:
    GIT_DEPTH: "0"
  rules:
    - if: '$$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - ${python_command} -I -m pip install ${package_name}
    - HEAD_SHA="$${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA:-$$CI_COMMIT_SHA}"
    - >-
      ${cli_ci_command}
      ${cli_scan_source_flag} ${cli_source_git}
      ${cli_scan_git_revset_flag} "$${CI_MERGE_REQUEST_DIFF_BASE_SHA:?}..$${HEAD_SHA:?}"
```

### GitHub Actions

Save this workflow as `.github/workflows/secrets-hunter.yml`.

```yaml
name: Secrets Hunter

on: pull_request

permissions:
  contents: read

jobs:
  secrets-hunter:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          ref: $${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false

      - uses: actions/setup-python@v6
        with:
          python-version: "3.13"

      - run: ${python_command} -I -m pip install ${package_name}

      - name: Scan pull request
        env:
          BASE_SHA: $${{ github.event.pull_request.base.sha }}
        run: >-
          ${cli_ci_command}
          ${cli_scan_source_flag} ${cli_source_git} ${cli_scan_git_revset_flag} "$${BASE_SHA:?}..HEAD"
```

## Git pre-commit hook

This hook scans staged changes and ignores unstaged edits. It blocks the commit if the scan fails or if a `Report` or `Review` finding has at least ${cli_threshold}% confidence.

Make sure `${cli_executable}` is on Git’s `PATH`. If you use the default hooks directory and have no existing pre-commit hook, save this script as `.git/hooks/pre-commit`.

```sh
#!/bin/sh
exec ${cli_ci_command} ${cli_scan_source_flag} ${cli_source_git} ${cli_scan_git_staged_flag}
```

From the repository root, make the hook executable.

```sh
chmod +x .git/hooks/pre-commit
```
