import argparse

from secrets_hunter.config import (
    DEFAULT_FINDING_PRESENTATION_OPTIONS,
    DEFAULT_FINDING_SELECTION_OPTIONS
)
from secrets_hunter.config.settings import MIN_CONFIDENCE_BOUNDS, SCAN_OPTION_FIELDS

from .defaults import (
    DEFAULT_FAIL_ON_FINDINGS,
    DEFAULT_LOG_LEVEL,
    DEFAULT_SKIP_TLS_VERIFY,
)
from .exit_codes import ScanExitCode
from .source_adapters.domain import DOMAIN_SOURCE
from .source_adapters.git_history import GIT_SOURCE


CONFIG_SUFFIX = ".toml"
CONFIG_FORMAT = CONFIG_SUFFIX.removeprefix(".").upper()
CONFIG_REPEAT_HELP = "Can be supplied multiple times."
SCAN_OPTION_DESCRIPTIONS = {
    "source": "Select the type of source to scan.",
    "target": "Specify the target to scan.",
    "git_staged": "Scan changes staged for the next commit.",
    "git_revset": "Git revision expression selecting the commits to scan.",
    "git_max_count": "Limit the number of selected commits. Requires {revset} and a positive integer.",
    "skip_tls_verify": "Disable TLS certificate verification.",
    "log_level": "Minimum logging level.",
    "min_confidence": (
        "Minimum confidence required to include a finding in the report. "
        "Accepts integers from {} to {}."
    ).format(*MIN_CONFIDENCE_BOUNDS),
    "reveal_findings": "Reveal matched values, surrounding context and sensitive evidence.",
    "truncate_long_matches": "Shorten long revealed matches by replacing their middle with an omission marker.",
    "fail_on_findings": "Exit with code {exit_code} when a completed scan reports non-rejected findings.",
}
REPORT_FILES_GROUP = "report files"
REPORT_FILE_EXTENSIONS = {"json_output": "json", "sarif_output": "sarif"}


def config_description(*, include_format: bool = True) -> str:
    qualifier = f"{CONFIG_FORMAT} " if include_format else ""
    return f"Apply a {qualifier}configuration overlay."


def add_config_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        action="append",
        default=None,
        metavar="FILE",
        help=f"{config_description()} {CONFIG_REPEAT_HELP}",
    )


def add_scan_options(parser: argparse.ArgumentParser) -> None:
    git_selection = parser.add_mutually_exclusive_group()
    revset = git_selection.add_argument(
        "--revset",
        dest="git_revset",
        type=str,
        metavar="REVSET",
        help=f"{SCAN_OPTION_DESCRIPTIONS['git_revset']} (requires --source {GIT_SOURCE})"
    )
    git_selection.add_argument(
        "--staged",
        dest="git_staged",
        action="store_true",
        help=f"{SCAN_OPTION_DESCRIPTIONS['git_staged']} (requires --source {GIT_SOURCE})"
    )
    parser.add_argument(
        "--max-count",
        dest="git_max_count",
        type=int,
        default=None,
        metavar="N",
        help=SCAN_OPTION_DESCRIPTIONS["git_max_count"].format(revset=revset.option_strings[0])
    )
    parser.add_argument(
        "--skip-tls-verify",
        action="store_true",
        default=DEFAULT_SKIP_TLS_VERIFY,
        help=f"{SCAN_OPTION_DESCRIPTIONS['skip_tls_verify']} (requires --source {DOMAIN_SOURCE})"
    )
    parser.add_argument(
        "--reveal-findings",
        action="store_true",
        default=DEFAULT_FINDING_PRESENTATION_OPTIONS.reveal_findings,
        help=f"{SCAN_OPTION_DESCRIPTIONS['reveal_findings']} (default: %(default)s)"
    )
    add_config_option(parser)
    report_files = parser.add_argument_group(REPORT_FILES_GROUP)
    for dest, extension in REPORT_FILE_EXTENSIONS.items():
        report_files.add_argument(
            f"--{extension}",
            dest=dest,
            metavar="FILE",
            help=f"Write the report to a {extension.upper()} file.",
        )
    for field, spec in SCAN_OPTION_FIELDS:
        parser.add_argument(
            spec.flag,
            dest=spec.dest,
            type=field.type,
            default=field.default,
            help=f"{spec.description} {spec.accepted} (default: %(default)s)",
        )
    parser.add_argument(
        "--log-level",
        type=str,
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default=DEFAULT_LOG_LEVEL,
        help=f"{SCAN_OPTION_DESCRIPTIONS['log_level']} (default: %(default)s)",
    )
    parser.add_argument(
        "--min-confidence",
        type=int,
        default=DEFAULT_FINDING_SELECTION_OPTIONS.min_confidence,
        help=f"{SCAN_OPTION_DESCRIPTIONS['min_confidence']} (default: %(default)s)",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        default=DEFAULT_FAIL_ON_FINDINGS,
        help=SCAN_OPTION_DESCRIPTIONS["fail_on_findings"].format(exit_code=ScanExitCode.FINDINGS.value),
    )
    parser.add_argument(
        "--truncate-long-matches",
        action="store_true",
        dest="truncate_long_matches",
        default=DEFAULT_FINDING_PRESENTATION_OPTIONS.truncate_long_matches,
        help=SCAN_OPTION_DESCRIPTIONS["truncate_long_matches"],
    )
