# Installation

Choose PyPI for the published release, a source checkout for development, or Docker to run the scanner in a container.

For Git history scans outside Docker, make sure Git is on your `PATH`.

The examples use `${python_command}` on macOS and Linux. On Windows, substitute `py` or `python`. Make sure your interpreter is Python ${python_requirement}.

## From PyPI

Install Secrets Hunter in your Python environment and check the installed version.

```bash
${install_command}
${version_command}
```

To upgrade an existing installation to the latest release, run:

```bash
${upgrade_command}
```

## From source

Clone the repository and create a virtual environment.

```bash
${clone_command}
${checkout_command}
${create_venv_command}
```

Activate the environment on macOS or Linux.

```bash
${activate_venv_command}
```

On Windows, use PowerShell.

```powershell
${activate_venv_powershell_command}
```

Install the checkout in editable mode so changes to the source take effect on the next run.

```bash
${editable_install_command}
${version_command}
```

## With Docker

The image includes Python and Git. Pull the published image and check the scanner version inside the container.

```bash
${docker_pull_command}
${docker_version_command}
```

To scan the current directory, mount it read-only at `${docker_scan_target}` inside the container.

```bash
${docker_scan_command}
```
