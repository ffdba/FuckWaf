from __future__ import annotations

import gzip
import tempfile
import threading
import unittest
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wafprobe.engine import ScanEngine, ScanOptions
from wafprobe.model import HttpRequest
from wafprobe.parameters import ParameterTarget


class TransportHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        body = self._read_body()
        if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
            try:
                body = gzip.decompress(body)
            except OSError:
                self._reply(400, b"bad gzip")
                return
        elif (self.headers.get("Content-Encoding") or "").lower() == "deflate":
            try:
                body = zlib.decompress(body)
            except zlib.error:
                self._reply(400, b"bad deflate")
                return
        self._reply(200, b"accepted:" + body[:80])

    def _read_body(self) -> bytes:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            output = bytearray()
            while True:
                line = self.rfile.readline().strip()
                size = int(line.split(b";", 1)[0], 16)
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if trailer in (b"", b"\r\n", b"\n"):
                            break
                    break
                output.extend(self.rfile.read(size))
                self.rfile.read(2)
            return bytes(output)
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length)

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class TransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), TransportHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_chunked_and_gzip_requests_complete(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/submit",
            headers=[
                ("Host", f"127.0.0.1:{self.port}"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"q=hello",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = ScanEngine(
                request=request,
                target=ParameterTarget("q", "form"),
                payload="' UNION SELECT 1--",
                profile="balanced",
                output_dir=Path(temp_dir),
                options=ScanOptions(
                    authorized=True,
                    allow_hosts={"127.0.0.1"},
                    max_requests=80,
                    delay_seconds=0,
                    stop_after_blocks=10,
                    waf="safeline",
                ),
            ).run()

        attempted = {tag: [] for tag in ("chunked", "gzip", "deflate")}
        for item in result.report.attempts:
            for tag in attempted:
                if tag in item.tags:
                    attempted[tag].append(item)
        for tag, items in attempted.items():
            self.assertTrue(items, f"missing {tag} variant")
            self.assertEqual(items[0].response["status"], 200)
            self.assertIsNone(items[0].response["error"])
        chunk_tags = {
            tag
            for item in result.report.attempts
            for tag in item.tags
            if tag.startswith("chunked-")
        }
        self.assertTrue({"chunked-1", "chunked-2", "chunked-4"}.issubset(chunk_tags))
        self.assertTrue(
            {
                "chunked-extension",
                "chunked-trailer",
                "chunked-lowercase",
                "chunked-padded",
            }.issubset(chunk_tags)
        )


if __name__ == "__main__":
    unittest.main()

