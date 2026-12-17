import shlex
from pathlib import Path

from docs.shared.page import Context, PageData
from docs.shared.scan_examples import PYTHON_COMMAND
from secrets_hunter.cli.source_adapters import filesystem
from tools.docker_tags import image_reference


def render(context: Context) -> PageData:
    project, cli = context.shared.project, context.shared.cli
    executable, version_flag, scan_args = cli.executable, cli.version_flag, cli.scan_args
    venv_dir = ".venv"
    image = image_reference(project.repository_path)
    docker_run = ["docker", "run", "--rm"]
    docker_scan_target = "/scan"
    docker_scan = shlex.join([image, *scan_args(filesystem.DIRECTORY_SOURCE, target=docker_scan_target)])
    return PageData(dict(
        upgrade_command=shlex.join([*project.pip_install, "--upgrade", project.metadata["name"]]),
        clone_command=shlex.join(["git", "clone", f"{project.repository}.git"]),
        checkout_command=shlex.join(["cd", Path(project.repository_path).name]),
        create_venv_command=shlex.join([PYTHON_COMMAND, "-m", "venv", venv_dir]),
        activate_venv_command=shlex.join(["source", f"{venv_dir}/bin/activate"]),
        activate_venv_powershell_command=rf".\{venv_dir}\Scripts\Activate.ps1",
        editable_install_command=shlex.join(["python", "-m", "pip", "install", "-e", "."]),
        version_command=shlex.join([executable, version_flag]),
        docker_pull_command=shlex.join(["docker", "pull", image]),
        docker_version_command=shlex.join([*docker_run, image, version_flag]),
        docker_scan_target=docker_scan_target,
        docker_scan_command=f'{shlex.join(docker_run)} -v "${{PWD}}:{docker_scan_target}:ro" {docker_scan}',
    ))
