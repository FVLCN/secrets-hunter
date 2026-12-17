import argparse
from pathlib import Path

from secrets_hunter.application import FilesystemSource
from secrets_hunter.scanning.modes.filesystem.mode import FILESYSTEM_MODE

from ..targets import SourceTarget, resolve_target


FILE_SOURCE = "file"
DIRECTORY_SOURCE = "directory"
TARGETS = {
    FILE_SOURCE: SourceTarget("Existing file"),
    DIRECTORY_SOURCE: SourceTarget("Existing directory", default="."),
}
SCAN_MODE = FILESYSTEM_MODE


def create_source(args: argparse.Namespace) -> FilesystemSource:
    target = resolve_target(args, TARGETS)
    path = Path(target)
    if args.source == FILE_SOURCE and not path.is_file():
        raise ValueError("--target must be an existing file for --source file")
    if args.source == DIRECTORY_SOURCE and not path.is_dir():
        raise ValueError(
            "--target must be an existing directory for --source directory"
        )

    return FilesystemSource(target)
