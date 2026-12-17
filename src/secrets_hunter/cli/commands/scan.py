import argparse
import logging
import sys
import time

from secrets_hunter.application import ScanApplication
from secrets_hunter.cli.scan_progress import TerminalScanProgressObserver
from secrets_hunter.cli.scan_reporting import (
    log_findings_summary,
    log_scan_result
)
from secrets_hunter.cli.source_adapters import (
    CLI_SCAN_MODE_REGISTRY,
    CLI_SOURCE_ADAPTERS
)
from secrets_hunter.cli.source_adapters.domain import DOMAIN_SOURCE
from secrets_hunter.cli.source_adapters.git_history import GIT_SOURCE
from secrets_hunter.config import (
    FindingPresentationOptions,
    FindingSelectionOptions,
    ScanOptions
)
from secrets_hunter.config.settings import SCAN_OPTION_FIELDS
from secrets_hunter.config.validation import (
    FindingPresentationOptionsValidator,
    FindingSelectionOptionsValidator,
    ScanOptionsValidator
)
from secrets_hunter.models import Disposition, Finding, ScanResult
from secrets_hunter.reporters.console_reporter import ConsoleReporter
from secrets_hunter.reporters.finding_presentation import present_findings
from secrets_hunter.reporters.finding_selection import select_for_reporting
from secrets_hunter.reporters.json_reporter import JSONReporter
from secrets_hunter.reporters.sarif_reporter import SARIFReporter
from secrets_hunter.runtime import load_application_runtime

from ..defaults import DEFAULT_CLI_SCAN_SOURCE
from ..exit_codes import ScanExitCode
from ..options import SCAN_OPTION_DESCRIPTIONS, add_scan_options
from ..protocols import SubparserRegistry
from ..validation import (
    validate_config_options,
    validate_output_options
)


NAME = "scan"
DESCRIPTION = "Scan a source for secrets."


def register(subparsers: SubparserRegistry) -> None:
    parser = subparsers.add_parser(
        NAME,
        help=DESCRIPTION,
        description=DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.set_defaults(
        command_handler=run,
        command_validator=validate
    )

    parser.add_argument(
        "--source",
        choices=tuple(CLI_SOURCE_ADAPTERS),
        default=DEFAULT_CLI_SCAN_SOURCE,
        help=f"{SCAN_OPTION_DESCRIPTIONS['source']} (default: %(default)s)"
    )
    targets = []
    for name, adapter in CLI_SOURCE_ADAPTERS.items():
        default = adapter.TARGETS[name].default
        if default == ".":
            default = "current directory"
        targets.append(f"{name}: {default if default is not None else 'required'}")
    parser.add_argument(
        "--target",
        metavar="TARGET",
        help=f"{SCAN_OPTION_DESCRIPTIONS['target']} ({', '.join(targets)})"
    )
    add_scan_options(parser)


def validate(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    validate_config_options(parser, args)

    try:
        if args.source != GIT_SOURCE:
            if args.git_revset is not None:
                raise ValueError(f"--revset requires --source {GIT_SOURCE}")
            if args.git_staged:
                raise ValueError(f"--staged requires --source {GIT_SOURCE}")
            if args.git_max_count is not None:
                raise ValueError(f"--max-count requires --source {GIT_SOURCE}")
        if args.skip_tls_verify and args.source != DOMAIN_SOURCE:
            raise ValueError(f"--skip-tls-verify requires --source {DOMAIN_SOURCE}")

        ScanOptionsValidator.validate(create_scan_options(args))
        FindingSelectionOptionsValidator.validate(
            create_finding_selection_options(args)
        )
        FindingPresentationOptionsValidator.validate(
            create_finding_presentation_options(args)
        )
        source = CLI_SOURCE_ADAPTERS[args.source].create_source(args)
        CLI_SCAN_MODE_REGISTRY.bind(source).validate()
        args.scan_source = source
    except (TypeError, ValueError) as error:
        parser.error(str(error))

    validate_output_options(parser, args)


def create_scan_options(args: argparse.Namespace) -> ScanOptions:
    return ScanOptions(**{
        field.name: getattr(args, spec.dest)
        for field, spec in SCAN_OPTION_FIELDS
    })


def create_finding_selection_options(
    args: argparse.Namespace
) -> FindingSelectionOptions:
    return FindingSelectionOptions(
        min_confidence=args.min_confidence
    )


def create_finding_presentation_options(
    args: argparse.Namespace
) -> FindingPresentationOptions:
    return FindingPresentationOptions(
        reveal_findings=args.reveal_findings,
        truncate_long_matches=args.truncate_long_matches
    )


def _scan_exit_code(
    result: ScanResult,
    selected_findings: list[Finding],
    fail_on_findings: bool
) -> ScanExitCode:
    if not result.complete:
        return ScanExitCode.ERROR

    if fail_on_findings and any(
        finding.decision.disposition is not Disposition.REJECT
        for finding in selected_findings
    ):
        return ScanExitCode.FINDINGS

    return ScanExitCode.SUCCESS


def run(args: argparse.Namespace) -> int:
    scan_options = create_scan_options(args)
    selection_options = create_finding_selection_options(args)
    presentation_options = create_finding_presentation_options(args)
    try:
        runtime = load_application_runtime(args.config)
    except (OSError, ValueError) as error:
        print(f"Could not initialize scanner: {error}", file=sys.stderr)
        return ScanExitCode.ERROR.value

    logging.basicConfig(
        level=args.log_level,
        format="%(asctime)s | %(levelname)s | %(module)s.%(funcName)s:%(lineno)d - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    progress_observer = TerminalScanProgressObserver()
    source = args.scan_source
    application = ScanApplication(
        runtime,
        scan_options,
        scan_modes=CLI_SCAN_MODE_REGISTRY
    )
    prepared_scan = application.prepare(source)
    started = time.monotonic()
    try:
        result = prepared_scan.run(
            progress_observer=progress_observer
        )
    finally:
        progress_observer.finish_progress_line()

    elapsed_seconds = time.monotonic() - started
    log_scan_result(result, elapsed_seconds)

    selected_findings = select_for_reporting(
        result.findings,
        selection_options
    )
    finding_views = present_findings(
        selected_findings,
        presentation_options
    )

    if result.complete or finding_views:
        log_findings_summary(
            finding_views,
            selection_options,
            total_detected_findings=len(result.findings)
        )

    exit_code = _scan_exit_code(
        result,
        selected_findings,
        args.fail_on_findings
    ).value
    if not (args.json_output or args.sarif_output):
        ConsoleReporter.format_report(finding_views)
        return exit_code

    try:
        if args.json_output:
            JSONReporter.export(
                prepared_scan.source_description,
                result,
                finding_views,
                args.json_output,
                elapsed_seconds=elapsed_seconds,
                selection_options=selection_options,
                presentation_options=presentation_options
            )
        else:
            SARIFReporter.export(
                result,
                finding_views,
                args.sarif_output,
                exit_code=exit_code
            )
    except OSError as error:
        print(f"Could not write report: {error}", file=sys.stderr)
        return ScanExitCode.ERROR.value

    return exit_code
