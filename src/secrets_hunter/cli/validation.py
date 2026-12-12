import argparse
from pathlib import Path

from .options import REPORT_FILE_EXTENSIONS


def validate_config_options(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace
) -> None:
    for configured_path in args.config or []:
        path = Path(configured_path).expanduser().resolve()
        if not path.exists() or not path.is_file():
            parser.error(f"--config file does not exist: {path}")
        if path.suffix.lower() != ".toml":
            parser.error(f"--config must be a .toml file: {path}")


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

    parent = Path(path).parent
    if not parent.exists() or not parent.is_dir():
        parser.error(f"--{flag_name} parent dir does not exist: {parent}")
