import argparse
import sys

from secrets_hunter.config import load_runtime_config
from secrets_hunter.reporters.runtime_cfg_reporter import RuntimeConfigReporter

from ..options import add_config_option
from ..protocols import SubparserRegistry
from ..validation import validate_config_options


NAME = "showconfig"
DESCRIPTION = "Display the effective ignore settings."
SECTIONS = ["ignore_files", "ignore_extensions", "ignore_dirs"]
SECTIONS_NOTE = "Available sections are {sections}. Omit the section names to display all sections."


def register(subparsers: SubparserRegistry) -> None:
    parser = subparsers.add_parser(
        NAME,
        help=DESCRIPTION,
        description=DESCRIPTION,
        epilog=SECTIONS_NOTE.format(sections=", ".join(SECTIONS)),
    )
    add_config_option(parser)
    parser.add_argument(
        "sections",
        nargs="*",
        metavar="SECTION",
        help="Restrict the output to one or more configuration sections.",
        choices=SECTIONS,
    )
    parser.set_defaults(command_handler=run, command_validator=validate)


def validate(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    validate_config_options(parser, args)


def run(args: argparse.Namespace) -> int:
    try:
        runtime_cfg = load_runtime_config(args.config)
    except (OSError, ValueError) as error:
        print(f"Could not load configuration: {error}", file=sys.stderr)
        return 1

    RuntimeConfigReporter.pretty_runtime_cfg(runtime_cfg, args.sections)
    return 0
