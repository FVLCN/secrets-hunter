"""Read package metadata used by multiple pages."""

import re
import shlex
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from docs.shared.scan_examples import PYTHON_COMMAND


class Project:
    def __init__(self, root: Path):
        with (root / "pyproject.toml").open("rb") as stream:
            self.metadata = tomllib.load(stream)["project"]
        self.repository = self.metadata["urls"]["Repository"].rstrip("/").removesuffix(".git")
        self.repository_path = urlsplit(self.repository).path.strip("/")
        self.pip_install = [PYTHON_COMMAND, "-m", "pip", "install"]

    def values(self) -> dict[str, str]:
        requirement = self.metadata["requires-python"]
        minimum = re.fullmatch(r">=\s*(\d+(?:\.\d+)*)", requirement)
        raw = f"https://raw.githubusercontent.com/{self.repository_path}/main"
        return dict(
            package_name=self.metadata["name"],
            docs_url=self.metadata["urls"]["Documentation"],
            benchmark=self.metadata["urls"]["Benchmark"],
            raw_repository_url=raw,
            badges_url=f"{raw}/badges",
            python_command=PYTHON_COMMAND,
            python_requirement=f"{minimum[1]} or newer" if minimum else requirement,
            install_command=shlex.join([*self.pip_install, self.metadata["name"]]),
        )
