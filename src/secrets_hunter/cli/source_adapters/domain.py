import argparse

from secrets_hunter.application import DomainSource
from secrets_hunter.scanning.modes.domain.mode import DOMAIN_MODE

from ..targets import SourceTarget, resolve_target


DOMAIN_SOURCE = "domain"
TARGETS = {
    DOMAIN_SOURCE: SourceTarget("Hostname or HTTP(S) URL"),
}
SCAN_MODE = DOMAIN_MODE


def create_source(args: argparse.Namespace) -> DomainSource:
    return DomainSource(
        resolve_target(args, TARGETS),
        skip_tls_verify=args.skip_tls_verify
    )
