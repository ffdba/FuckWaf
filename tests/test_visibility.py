from __future__ import annotations

import gzip
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wafprobe.model import HttpRequest
from wafprobe.parameters import ParameterTarget
from wafprobe.visibility import map_visibility


class VisibilityHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        compressed = (self.headers.get("Content-Encoding") or "").lower() == "gzip"
        if compressed:
            body = gzip.decompress(body)
        marker = b"WAFLAB_VISIBILITY_TEST"
        if marker in body and not compressed:
            self._reply(403, b"request blocked", marker=None)
            return
        self._reply(
            200,
            b"ok",
            marker=marker.decode("ascii") if compressed else None,
        )

    def _reply(self, status: int, body: bytes, marker: str | None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        if marker:
            self.send_header("Set-Cookie", f"probe={marker}; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class VisibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), VisibilityHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_finds_waf_backend_visibility_divergence(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/login",
            headers=[
                ("Host", f"127.0.0.1:{self.port}"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"id=1",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = map_visibility(
                request=request,
                target=ParameterTarget("id", "form"),
                marker="WAFLAB_VISIBILITY_TEST",
                output_dir=Path(temp_dir),
                authorized=True,
                allow_hosts={"127.0.0.1"},
                waf="safeline",
                strategies=["gzip"],
            )
            self.assertEqual(len(result.measurements), 1)
            self.assertEqual(result.measurements[0].verdict, "PARSER_DIVERGENCE")
            self.assertTrue(result.measurements[0].waf_bypassed)
            self.assertTrue(result.measurements[0].backend_observed)
            self.assertIn("cookie", result.measurements[0].marker_locations)
            self.assertTrue((Path(temp_dir) / "visibility-report.md").exists())


if __name__ == "__main__":
    unittest.main()
