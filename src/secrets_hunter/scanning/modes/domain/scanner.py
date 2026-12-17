import logging
import urllib.parse

from typing import assert_never, override

from secrets_hunter.config import DOMAIN_SCAN_PATHS
from secrets_hunter.models import (
    ScanFailure,
    ScanResult
)
from secrets_hunter.scanning.content_validator import TextContentValidator
from secrets_hunter.scanning.read_result import (
    SourceCancelled,
    SourceMissing,
    SourceReadFailure
)
from secrets_hunter.scanning.scanner import BaseScanner
from secrets_hunter.scanning.session import ScanSession
from secrets_hunter.scanning.source_identity import SourceIdentity
from secrets_hunter.scanning.text_reader import SourceTextReader
from secrets_hunter.scanning.work import ScanWorkItem, ScanWorkPlan
from secrets_hunter.scanning.modes.domain.client import (
    DomainClient,
    FetchedHttpResponse
)
from secrets_hunter.scanning.modes.domain.url import display_url

logger = logging.getLogger(__name__)


class DomainScanner(BaseScanner):
    def __init__(
        self,
        session: ScanSession,
        content_validator: TextContentValidator,
        source_text_reader: SourceTextReader,
        domain: str,
        *,
        skip_tls_verify: bool = False
    ) -> None:
        super().__init__(session)
        self.content_validator = content_validator
        self.source_text_reader = source_text_reader
        self.domain = domain
        self.skip_tls_verify = skip_tls_verify

    @override
    def create_work_plan(self) -> ScanWorkPlan:
        domain_client = DomainClient(
            self.domain,
            self.session.options.max_source_bytes,
            self.session.options.source_timeout_seconds,
            self.session.control.cancellation,
            skip_tls_verify=self.skip_tls_verify
        )
        base_label = display_url(domain_client.base_url)
        logger.info(f"Collecting likely sensitive URLs from {base_label}...")
        urls = self.collect_urls_to_scan(domain_client)
        return ScanWorkPlan(
            label=base_label,
            events=tuple(
                ScanWorkItem(
                    label=display_url(url),
                    run=lambda url=url: self.scan_url_response(domain_client, url)
                )
                for url in urls
            ),
            total_items=len(urls)
        )

    @staticmethod
    def collect_urls_to_scan(domain_client: DomainClient) -> list[str]:
        return [
            urllib.parse.urljoin(domain_client.base_url, path)
            for path in DOMAIN_SCAN_PATHS
        ]

    def scan_url_response(
        self,
        domain_client: DomainClient,
        url: str
    ) -> ScanResult:
        if self.session.control.cancellation.cancelled:
            return ScanResult(
                total_items=1,
                attempted_items=1,
                aborted=True
            )

        read_result = domain_client.read_url(url)

        if self.session.control.cancellation.cancelled:
            return ScanResult(
                total_items=1,
                attempted_items=1,
                aborted=True
            )

        if isinstance(read_result, SourceReadFailure):
            return ScanResult(
                total_items=1,
                attempted_items=1,
                failures=(
                    ScanFailure(
                        label=display_url(url),
                        message=read_result.message
                    ),
                )
            )

        if isinstance(read_result, SourceCancelled):
            return ScanResult(
                total_items=1,
                attempted_items=1,
                aborted=True
            )

        if isinstance(read_result, SourceMissing):
            return ScanResult(
                total_items=1,
                attempted_items=1,
                successful_items=1
            )

        if not isinstance(read_result, FetchedHttpResponse):
            assert_never(read_result)

        response_body = read_result.content
        if not self.content_validator.is_text_content(response_body):
            return ScanResult(
                total_items=1,
                attempted_items=1,
                successful_items=1
            )

        return self.session.source_scanner.scan(
            self.source_text_reader.bytes_to_lines(response_body),
            SourceIdentity.for_http_response(
                requested_url=url,
                effective_url=read_result.effective_url
            )
        )
