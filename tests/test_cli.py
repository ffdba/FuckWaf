from __future__ import annotations

import contextlib
import io
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wafprobe.cli import main


class CliWafHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if "%253Cscript%253E" in self.path:
            self._reply(200, b"double encoded request accepted")
        elif "q=%3Cscript%3E" in self.path:
            self._reply(403, b"Request blocked by MockWAF")
        else:
            self._reply(200, b"normal response body")

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), CliWafHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_raw_request_cli_returns_candidate_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            request_path = root / "request.txt"
            request_path.write_bytes(
                (
                    "GET /search?q=hello HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.port}\r\n"
                    "User-Agent: WAFProbe-Test\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = main(
                    [
                        "scan",
                        "--request",
                        str(request_path),
                        "--scheme",
                        "http",
                        "--param",
                        "q",
                        "--payload",
                        "<script>alert(1)</script>",
                        "--profile",
                        "quick",
                        "--authorized",
                        "--delay",
                        "0",
                        "--output",
                        str(root / "report"),
                        "--json",
                    ]
                )
            self.assertEqual(exit_code, 10)
            self.assertIn('"candidates"', output.getvalue())
            self.assertTrue((root / "report" / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
