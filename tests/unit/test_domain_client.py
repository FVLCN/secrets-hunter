import ssl
import unittest
from email.message import Message
from io import BytesIO
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler
from urllib.response import addinfourl

from secrets_hunter.scanning.cancellation import ScanCancellation
from secrets_hunter.scanning.modes.domain.client import DomainClient, FetchedHttpResponse
from secrets_hunter.scanning.read_result import SourceCancelled, SourceMissing, SourceReadFailure


URL = "https://example.test/app/.env"


def make_client(domain="example.test", *, max_source_bytes=1024, **options):
    return DomainClient(
        domain,
        max_source_bytes=max_source_bytes,
        source_timeout_seconds=5,
        cancellation=ScanCancellation(),
        **options,
    )


def ok_response(url, body):
    response = addinfourl(BytesIO(body), Message(), url, code=200)
    response.msg = "OK"
    return response


class TestDomainClient(unittest.TestCase):
    def test_normalizes_base_url(self):
        for domain, expected in (
            ("example.test", "https://example.test/"),
            ("https://example.test/app", "https://example.test/app/"),
            ("https://example.test/app?q=1#section", "https://example.test/app/"),
        ):
            with self.subTest(domain=domain):
                self.assertEqual(make_client(domain).base_url, expected)

    def test_rejects_invalid_base_url(self):
        for domain in ("file:///sample", "https:///missing-host"):
            with self.subTest(domain=domain):
                with self.assertRaises(ValueError):
                    make_client(domain)

    def test_read_returns_body_and_effective_url_at_size_limit(self):
        client = make_client(max_source_bytes=4)
        with patch.object(client.opener, "open", return_value=ok_response(URL, b"data")):
            result = client.read_url(URL)
        self.assertEqual(result, FetchedHttpResponse(b"data", URL))

    def test_follows_relative_redirect(self):
        client = make_client()
        effective = "https://example.test/app/config/env"
        headers = Message()
        headers["Location"] = "config/env"
        redirect = HTTPError(URL, 302, "Found", headers, None)
        responses = [redirect, ok_response(effective, b"redirected data")]

        with patch.object(client.opener, "open", side_effect=responses) as open_request:
            result = client.read_url(URL)

        requested_urls = [call.args[0].full_url for call in open_request.call_args_list]
        self.assertEqual(requested_urls, [URL, effective])
        self.assertEqual(result, FetchedHttpResponse(b"redirected data", effective))

    def test_404_returns_missing(self):
        client = make_client()
        error = HTTPError(URL, 404, "Not Found", Message(), None)
        with patch.object(client.opener, "open", side_effect=error):
            self.assertEqual(client.read_url(URL), SourceMissing())

    def test_connection_error_returns_failure(self):
        client = make_client()
        with patch.object(client.opener, "open", side_effect=URLError("connection refused")):
            result = client.read_url(URL)
        self.assertIsInstance(result, SourceReadFailure)
        self.assertIn("connection refused", result.message)

    def test_invalid_request_url_fails_before_open(self):
        client = make_client()
        for url in ("file:///sample", "https:///missing-host"):
            with self.subTest(url=url):
                with patch.object(client.opener, "open") as open_request:
                    result = client.read_url(url)
                self.assertIsInstance(result, SourceReadFailure)
                open_request.assert_not_called()

    def test_tls_verification_defaults_on_and_can_be_disabled(self):
        for options, verify in (({}, True), ({"skip_tls_verify": True}, False)):
            with self.subTest(options=options):
                client = make_client(**options)
                reply = ok_response(URL, b"ok")
                with patch.object(HTTPSHandler, "do_open", return_value=reply) as transport:
                    result = client.read_url(URL)

                self.assertEqual(result, FetchedHttpResponse(b"ok", URL))
                transport.assert_called_once()
                context = transport.call_args.kwargs.get("context")
                if context is None:
                    # urllib can delegate to HTTPSConnection's verified default.
                    self.assertTrue(verify)
                else:
                    self.assertEqual(context.check_hostname, verify)
                    expected_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
                    self.assertEqual(context.verify_mode, expected_mode)

    def test_cancelled_read_never_opens_request(self):
        client = make_client()
        client.cancellation.cancel()
        with patch.object(client.opener, "open") as open_request:
            self.assertEqual(client.read_url(URL), SourceCancelled())
        open_request.assert_not_called()

    def test_streamed_body_over_limit_without_content_length(self):
        limit = DomainClient.READ_CHUNK_BYTES
        client = make_client(max_source_bytes=limit)
        response = ok_response(URL, b"x" * limit + b"y")
        with patch.object(client.opener, "open", return_value=response):
            result = client.read_url(URL)
        self.assertIsInstance(result, SourceReadFailure)
        self.assertIn(f"maximum is {limit} bytes", result.message)
