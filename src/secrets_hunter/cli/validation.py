import argparse
import stat
from pathlib import Path

from .options import CONFIG_SUFFIX, REPORT_FILE_EXTENSIONS


def _path_mode(path: Path) -> int | None:
    try:
        return path.stat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return None


def validate_config_options(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace
) -> None:
    for configured_path in args.config or []:
        try:
            path = Path(configured_path).expanduser().resolve()
            mode = _path_mode(path)
        except (OSError, RuntimeError) as error:
            parser.error(f"--config cannot inspect path: {error}")

        if mode is None or not stat.S_ISREG(mode):
            parser.error(f"--config file does not exist: {path}")

        if path.suffix.lower() != CONFIG_SUFFIX:
            parser.error(f"--config must be a {CONFIG_SUFFIX} file: {path}")


def validate_output_options(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace
) -> None:
    outputs = [(flag_name, getattr(args, dest)) for dest, flag_name in REPORT_FILE_EXTENSIONS.items()]
    supplied_flags = [f"--{flag_name}" for flag_name, path in outputs if path]
    if len(supplied_flags) > 1:
        parser.error(f"{' and '.join(supplied_flags)} cannot be used together")

    for flag_name, path in outputs:
        _validate_output_file(parser, path, flag_name)


def _validate_output_file(
    parser: argparse.ArgumentParser,
    path: str | None,
    flag_name: str
) -> None:
    if not path:
        return

    output = Path(path)
    parent = output.parent

    try:
        output_mode = _path_mode(output)
        parent_mode = _path_mode(parent)
    except OSError as error:
        parser.error(f"--{flag_name} cannot inspect path: {error}")

    if output_mode is not None and stat.S_ISDIR(output_mode):
        parser.error(f"--{flag_name} must be a file, but {output} is a directory")

    if parent_mode is None or not stat.S_ISDIR(parent_mode):
        parser.error(f"--{flag_name} parent dir does not exist: {parent}")
