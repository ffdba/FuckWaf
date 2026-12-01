from __future__ import annotations

import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote_plus

from wafprobe.evolve import detect_payload_type, evolve_payload, generate_mutations
from wafprobe.model import HttpRequest
from wafprobe.parameters import ParameterTarget


class EvolveHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        text = unquote_plus(body.decode("utf-8", errors="replace"))
        if "WAFLAB_EVOLVE_TEST" in text:
            if "O/**/R" in text:
                self._reply(200, b"executed:WAFLAB_EVOLVE_TEST")
                return
            self._reply(403, b"request blocked")
            return
        self._reply(200, b"ok")

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class EvolveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), EvolveHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_mutations_include_keyword_split(self) -> None:
        mutations = dict(generate_mutations("WAFLAB_X' OR 1=1#"))
        self.assertIn("or-comment-split", mutations)
        self.assertIn("O/**/R", mutations["or-comment-split"])
        self.assertIn("hex-equality", mutations)

    def test_payload_type_specific_mutations(self) -> None:
        xss = dict(
            generate_mutations(
                "WAFLAB_XSS<svg/onload=alert('WAFLAB_XSS')>",
                payload_type="auto",
            )
        )
        self.assertIn("img-onerror", xss)
        cmd = dict(
            generate_mutations(
                "WAFLAB_CMD; echo WAFLAB_CMD",
                payload_type="auto",
            )
        )
        self.assertIn("and-separator", cmd)
        traversal = dict(
            generate_mutations(
                "WAFLAB_TRAV../../secret.txt",
                payload_type="auto",
            )
        )
        self.assertIn("encoded-slash", traversal)
        ssti = dict(
            generate_mutations(
                "WAFLAB_SSTI{{7*7}}",
                payload_type="auto",
            )
        )
        self.assertIn("dollar-brace", ssti)
        self.assertEqual(
            detect_payload_type("WAFLAB_CMD; echo WAFLAB_CMD"),
            "cmd",
        )

    def test_evolve_finds_bypass_after_blocked_seed(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/login",
            headers=[
                ("Host", f"127.0.0.1:{self.port}"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"user_name=1",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = evolve_payload(
                request=request,
                target=ParameterTarget("user_name", "form"),
                seed_payload="WAFLAB_EVOLVE_TEST' OR 1=1#",
                marker="WAFLAB_EVOLVE_TEST",
                output_dir=Path(temp_dir),
                authorized=True,
                allow_hosts={"127.0.0.1"},
                strategies=["header-case"],
                max_attempts=8,
                beam_width=2,
                delay_seconds=0,
                waf="safeline",
            )
            self.assertEqual(len(result.verified), 1)
            self.assertIn("O/**/R", result.verified[0].payload)
            self.assertTrue((Path(temp_dir) / "evolution-report.md").exists())


if __name__ == "__main__":
    unittest.main()
