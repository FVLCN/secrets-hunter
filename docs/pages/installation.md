# Installation

Choose PyPI for the published release, a source checkout for development, or Docker to run the scanner in a container.

For Git history scans outside Docker, make sure Git is on your `PATH`.

The examples use `python3` on macOS and Linux. On Windows, substitute `py` or `python`. Make sure your interpreter is Python 3.12 or newer.

## From PyPI

Install Secrets Hunter in your Python environment and check the installed version.

```bash
python3 -m pip install secrets-hunter
secrets-hunter --version
```

To upgrade an existing installation to the latest release, run:

```bash
python3 -m pip install --upgrade secrets-hunter
```

## From source

Clone the repository and create a virtual environment.

```bash
git clone https://github.com/FVLCN/secrets-hunter.git
cd secrets-hunter
python3 -m venv .venv
```

Activate the environment on macOS or Linux.

```bash
source .venv/bin/activate
```

On Windows, use PowerShell.

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the checkout in editable mode so changes to the source take effect on the next run.

```bash
python -m pip install -e .
secrets-hunter --version
```

## With Docker

The image includes Python and Git. Pull the published image and check the scanner version inside the container.

```bash
docker pull ghcr.io/fvlcn/secrets-hunter:latest
docker run --rm ghcr.io/fvlcn/secrets-hunter:latest --version
```

To scan the current directory, mount it read-only at `/scan` inside the container.

```bash
docker run --rm -v "${PWD}:/scan:ro" ghcr.io/fvlcn/secrets-hunter:latest scan --source directory --target /scan
```
