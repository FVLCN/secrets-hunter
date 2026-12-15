"""Build installation commands from project metadata and CLI options."""

import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit

from docs.scripts.scan_examples import PYTHON_COMMAND
from secrets_hunter.cli.source_adapters import filesystem
from tools.docker_tags import image_reference


def installation_values(project, executable: str, version_flag: str, scan_args) -> dict[str, str]:
    requirement = project["requires-python"]
    minimum = re.fullmatch(r">=\s*(\d+(?:\.\d+)*)", requirement)
    repository = project["urls"]["Repository"].rstrip("/").removesuffix(".git")
    repository_path = urlsplit(repository).path.strip("/")
    raw_repository_url = f"https://raw.githubusercontent.com/{repository_path}/main"
    pip_install = [PYTHON_COMMAND, "-m", "pip", "install"]
    venv_dir = ".venv"
    image = image_reference(repository_path)
    docker_run = ["docker", "run", "--rm"]
    docker_scan_target = "/scan"
    docker_scan = shlex.join([image, *scan_args(filesystem.DIRECTORY_SOURCE, target=docker_scan_target)])
    return dict(
        raw_repository_url=raw_repository_url,
        badges_url=f"{raw_repository_url}/badges",
        python_command=PYTHON_COMMAND,
        python_requirement=f"{minimum[1]} or newer" if minimum else requirement,
        install_command=shlex.join([*pip_install, project["name"]]),
        upgrade_command=shlex.join([*pip_install, "--upgrade", project["name"]]),
        clone_command=shlex.join(["git", "clone", f"{repository}.git"]),
        checkout_command=shlex.join(["cd", Path(repository_path).name]),
        create_venv_command=shlex.join([PYTHON_COMMAND, "-m", "venv", venv_dir]),
        activate_venv_command=shlex.join(["source", f"{venv_dir}/bin/activate"]),
        activate_venv_powershell_command=rf".\{venv_dir}\Scripts\Activate.ps1",
        editable_install_command=shlex.join(["python", "-m", "pip", "install", "-e", "."]),
        version_command=shlex.join([executable, version_flag]),
        docker_pull_command=shlex.join(["docker", "pull", image]),
        docker_version_command=shlex.join([*docker_run, image, version_flag]),
        docker_scan_target=docker_scan_target,
        docker_scan_command=f'{shlex.join(docker_run)} -v "${{PWD}}:{docker_scan_target}:ro" {docker_scan}',
    )
