import json
import os
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from benchmark.fixtures import load_docs_theme_api_key
from tests.func.helpers import run_scan_cli


class TestDomainCLI(unittest.TestCase):
    def test_domain_reports_masked_api_key_with_http_location(self):
        entry, input_with_key = load_docs_theme_api_key()
        body = input_with_key.encode("utf-8")

        class ConfigHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/config.js":
                    self.send_response(404)
                    self.end_headers()
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), ConfigHandler) as server:
            base_url = f"http://127.0.0.1:{server.server_port}"
            report_path = Path(tmp) / "report.json"
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                with patch.dict(os.environ, no_proxy="127.0.0.1"):
                    result = run_scan_cli(
                        "domain", base_url, report_path, "--workers", "1", "--fail-on-findings",
                    )
            finally:
                server.shutdown()
                thread.join()

            self.assertEqual(result.returncode, 2, msg=result.stderr)
            raw_report = report_path.read_text(encoding="utf-8")

        self.assertNotIn(entry.value, raw_report)
        report = json.loads(raw_report)
        self.assertEqual(report["scan"]["source"]["kind"], "domain")
        self.assertEqual(report["scan"]["status"], "complete")
        self.assertEqual(report["scan"]["failures"], [])
        self.assertEqual(report["reporting"]["detected_findings"], 1)
        self.assertEqual(report["reporting"]["reported_findings"], 1)
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        config_url = f"{base_url}/config.js"
        self.assertEqual(finding["location"], {
            "requested_url": config_url,
            "effective_url": config_url,
            "line": 2,
        })
        self.assertEqual(finding["associated_name"], entry.expected_associated_name)
        self.assertEqual(finding["decision"]["disposition"], entry.expected_disposition.value)
        self.assertEqual(finding["match"], "***MASKED***")
        self.assertEqual(finding["context"], "***MASKED***")


if __name__ == "__main__":
    unittest.main()
