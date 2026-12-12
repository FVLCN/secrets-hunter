"""Shared inputs for the README and Run a Scan examples."""

from secrets_hunter.cli.source_adapters import domain, filesystem, git_history


EXAMPLE_DIRECTORY = "src"
BASE_BRANCH = "main"
BRANCH_REVSET = f"{BASE_BRANCH}..HEAD"


def readme_source_examples(filename: str) -> dict[str, tuple[str, dict[str, str]]]:
    return {
        filesystem.FILE_SOURCE: ("Scan a file", {"target": filename}),
        filesystem.DIRECTORY_SOURCE: ("Scan a directory", {"target": EXAMPLE_DIRECTORY}),
        git_history.GIT_SOURCE: (
            f"Scan commits on your branch since it diverged from `{BASE_BRANCH}`",
            {"git_revset": BRANCH_REVSET},
        ),
        domain.DOMAIN_SOURCE: ("Check a domain you control", {"target": "https://example.test"}),
    }
