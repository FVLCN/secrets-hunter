import unittest
from unittest.mock import Mock, call, patch

from secrets_hunter.config import ScanOptions
from secrets_hunter.models import HttpLocation, ScanFailure, ScanResult
from secrets_hunter.scanning.cancellation import ScanCancellation
from secrets_hunter.scanning.content_safety import DEFAULT_CONTENT_SAFETY_POLICY
from secrets_hunter.scanning.content_validator import TextContentValidator
from secrets_hunter.scanning.control import ScanControl
from secrets_hunter.scanning.modes.domain import scanner as domain_scanner
from secrets_hunter.scanning.modes.domain.client import DomainClient, FetchedHttpResponse
from secrets_hunter.scanning.progress import NullScanProgressObserver
from secrets_hunter.scanning.read_result import SourceMissing, SourceReadFailure
from secrets_hunter.scanning.session import ScanSession
from secrets_hunter.scanning.source_scanner import SourceScanner
from secrets_hunter.scanning.text_reader import SourceTextReader


DOMAIN = "https://example.test/app"
BASE_URL = DOMAIN + "/"
REQUESTED_URL = BASE_URL + "a.txt"
SUCCESS = ScanResult(total_items=1, attempted_items=1, successful_items=1)


class TestDomainScanner(unittest.TestCase):
    def setUp(self):
        self.client = Mock(spec=DomainClient, base_url=BASE_URL)
        self.source_scanner = Mock(spec=SourceScanner)
        self.cancellation = ScanCancellation()
        session = ScanSession(
            options=ScanOptions(max_source_bytes=4096, source_timeout_seconds=2),
            control=ScanControl(self.cancellation, NullScanProgressObserver()),
            executor=Mock(),
            source_scanner=self.source_scanner,
        )
        self.scanner = domain_scanner.DomainScanner(
            session=session,
            content_validator=TextContentValidator(DEFAULT_CONTENT_SAFETY_POLICY),
            source_text_reader=SourceTextReader(DEFAULT_CONTENT_SAFETY_POLICY),
            domain=DOMAIN,
            skip_tls_verify=True,
        )

    def test_work_plan_joins_paths_and_binds_each_url(self):
        self.client.read_url.return_value = SourceMissing()
        with (
            patch.object(domain_scanner, "DomainClient", return_value=self.client) as make_client,
            patch.object(domain_scanner, "DOMAIN_SCAN_PATHS", ("a.txt", "nested/b.txt")),
        ):
            plan = self.scanner.create_work_plan()

        make_client.assert_called_once_with(DOMAIN, 4096, 2, self.cancellation, skip_tls_verify=True)
        urls = [REQUESTED_URL, BASE_URL + "nested/b.txt"]
        items = tuple(plan.events)
        self.assertEqual(plan.label, BASE_URL)
        self.assertEqual(plan.total_items, 2)
        self.assertEqual([item.label for item in items], urls)
        self.client.read_url.assert_not_called()

        self.assertEqual([item.run() for item in items], [SUCCESS, SUCCESS])
        self.assertEqual(self.client.read_url.call_args_list, [call(url) for url in urls])

    def test_fetch_failure_preserves_url_and_reason(self):
        self.client.read_url.return_value = SourceReadFailure("connection refused")

        result = self.scanner.scan_url_response(self.client, REQUESTED_URL)

        self.assertEqual(result, ScanResult(
            total_items=1,
            attempted_items=1,
            failures=(ScanFailure(label=REQUESTED_URL, message="connection refused"),),
        ))
        self.source_scanner.scan.assert_not_called()

    def test_missing_and_binary_responses_count_as_success(self):
        for response in (SourceMissing(), FetchedHttpResponse(b"\x00data", REQUESTED_URL)):
            with self.subTest(response=response):
                self.client.read_url.return_value = response

                result = self.scanner.scan_url_response(self.client, REQUESTED_URL)

                self.assertEqual(result, SUCCESS)
                self.source_scanner.scan.assert_not_called()

    def test_text_response_preserves_requested_and_effective_urls(self):
        effective_url = BASE_URL + "final.txt"
        self.client.read_url.return_value = FetchedHttpResponse(b"one\ntwo\n", effective_url)
        self.source_scanner.scan.return_value = SUCCESS

        result = self.scanner.scan_url_response(self.client, REQUESTED_URL)

        self.assertIs(result, SUCCESS)
        self.source_scanner.scan.assert_called_once()
        lines, source = self.source_scanner.scan.call_args.args
        self.assertEqual(list(lines), ["one\n", "two\n"])
        self.assertEqual(source.display_label, effective_url)
        self.assertEqual(source.location, HttpLocation(
            requested_url=REQUESTED_URL, effective_url=effective_url, line=1,
        ))
