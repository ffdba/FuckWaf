from __future__ import annotations

import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from wafprobe.engine import ScanEngine, ScanOptions
from wafprobe.model import HttpRequest
from wafprobe.parameters import ParameterTarget


class MockWafHandler(BaseHTTPRequestHandler):
    server_version = "MockWaf/1.0"

    def do_GET(self) -> None:  # noqa: N802
        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        raw_query = urlsplit(self.path).query
        if "<script>alert(1)</script>" in (query.get("q") or [""])[0]:
            self._reply(
                403,
                b'{"code":403,"message":"blocked by Chaitin SafeLine Web '
                b'Application Firewall","event_id":"mock"}',
            )
            return
        if "q=%253Cscript%253E" in raw_query:
            self._reply(200, b"search results: double encoded request passed")
            return
        self._reply(200, b"search results: hello")

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-WAF", "MockWAF")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockWafHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_finds_double_encoding_bypass_candidate(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="GET",
            target="/search?q=hello",
            headers=[
                ("Host", f"127.0.0.1:{self.port}"),
                ("User-Agent", "WAFProbe-Test"),
            ],
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = ScanEngine(
                request=request,
                target=ParameterTarget("q", "query"),
                payload="<script>alert(1)</script>",
                profile="quick",
                output_dir=Path(temp_dir),
                options=ScanOptions(
                    authorized=True,
                    allow_hosts={"127.0.0.1"},
                    max_requests=30,
                    delay_seconds=0,
                    stop_after_blocks=10,
                    emit_raw_requests=True,
                ),
            ).run()
            self.assertGreaterEqual(len(result.report.candidates), 1)
            self.assertEqual(result.report.waf_profile, "safeline")
            self.assertEqual(result.report.adaptive_rounds_run, 2)
            self.assertTrue(
                any("adaptive" in attempt.tags for attempt in result.report.attempts)
            )
            self.assertTrue((Path(temp_dir) / "report.json").exists())
            self.assertTrue((Path(temp_dir) / "summary.md").exists())
            request_files = list((Path(temp_dir) / "requests").glob("*.http"))
            self.assertTrue(request_files)
            self.assertIn(b"HTTP/1.1", request_files[0].read_bytes())
            tags = {
                tag
                for candidate in result.report.candidates
                for tag in candidate.tags
            }
            self.assertIn("double-url", tags)


if __name__ == "__main__":
    unittest.main()

