from __future__ import annotations

import gzip
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wafprobe.model import HttpRequest
from wafprobe.mutators import VariantFactory
from wafprobe.parameters import (
    ParameterTarget,
    duplicate_json_key_escaped,
    duplicate_parameter_across_locations,
    replace_content_as_multipart_duplicate,
)
from wafprobe.send import send_strategy


class SendHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
            body = gzip.decompress(body)
        if b"WAFLAB_SEND_TEST" in body and (self.headers.get("Content-Encoding") or "").lower() != "gzip":
            self._reply(403, b"request blocked by test waf")
            return
        if self.path == "/cookie":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "probe=WAFLAB_COOKIE_ONLY; Path=/")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.path == "/unauth":
            self._reply(401, b"error: WAFLAB_ECHOED")
            return
        self._reply(200, b"accepted:" + body)

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class StrategyTests(unittest.TestCase):
    def test_cross_location_keeps_safe_value_and_puts_attack_in_body(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="GET",
            target="/product?id=1",
            headers=[("Host", "example.com")],
        )
        mutated = duplicate_parameter_across_locations(
            request,
            ParameterTarget("id", "query"),
            "1 AND 1=1",
            payload_location="form",
        )
        self.assertIsNotNone(mutated)
        self.assertEqual(mutated.method, "POST")
        self.assertIn("id=1", mutated.target)
        self.assertNotIn("AND", mutated.target)
        self.assertIn(b"AND", mutated.body)

    def test_escaped_json_key_is_last_and_decodes_to_original_name(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/product",
            headers=[("Host", "example.com"), ("Content-Type", "application/json")],
            body=b'{"id":"1"}',
        )
        mutated = duplicate_json_key_escaped(request, "id", "1 AND 1=1")
        self.assertIsNotNone(mutated)
        self.assertIn(b"\\u0069\\u0064", mutated.body)
        decoded = json.loads(mutated.body)
        self.assertEqual(decoded["id"], "1 AND 1=1")

    def test_multipart_duplicate_has_attack_part_last(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/product",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"id=1",
        )
        mutated = replace_content_as_multipart_duplicate(
            request,
            ParameterTarget("id", "form"),
            "1 AND 1=1",
            boundary="BOUNDARY",
        )
        self.assertIsNotNone(mutated)
        self.assertEqual(mutated.body.count(b'name="id"'), 2)
        self.assertTrue(mutated.body.rstrip().endswith(b"--BOUNDARY--"))
        self.assertGreater(
            mutated.body.find(b"1 AND 1=1"),
            mutated.body.find(b'name="id"'),
        )

    def test_strategy_chain_sets_compression_and_header_case(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/product",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"id=1",
        )
        variant = VariantFactory("balanced", waf="safeline").build_strategy(
            request,
            ParameterTarget("id", "form"),
            "1 UNION SELECT 4,'X',9",
            "gzip+header-case",
        )
        self.assertTrue(variant.gzip_body)
        content_type_names = [
            name for name, _ in variant.request.headers if name.lower() == "content-type"
        ]
        self.assertEqual(content_type_names, ["CoNtEnT-TyPe"])


class SendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), SendHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_send_strategy_verifies_backend_marker(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/product",
            headers=[
                ("Host", f"127.0.0.1:{self.port}"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"id=1",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = send_strategy(
                request=request,
                target=ParameterTarget("id", "form"),
                payload="1 AND 'WAFLAB_SEND_TEST'='WAFLAB_SEND_TEST'",
                strategy="auto",
                output_dir=Path(temp_dir),
                authorized=True,
                allow_hosts={"127.0.0.1"},
                waf="safeline",
                expect_marker="WAFLAB_SEND_TEST",
                redact=False,
            )
            request_bytes = result.request_file.read_bytes()
            report_text = result.report_paths["json"].read_text(encoding="utf-8")

        self.assertTrue(result.control_blocked)
        self.assertTrue(result.verified)
        self.assertTrue(result.waf_bypassed)
        self.assertTrue(result.marker_found)
        self.assertEqual(result.strategy, "gzip")
        self.assertIn(b"Content-Encoding: gzip", request_bytes)
        self.assertIn('"wire_request_base64"', report_text)

    def test_send_without_marker_is_not_verified(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/product",
            headers=[
                ("Host", f"127.0.0.1:{self.port}"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"id=1",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = send_strategy(
                request=request,
                target=ParameterTarget("id", "form"),
                payload="1 AND 'WAFLAB_SEND_TEST'='WAFLAB_SEND_TEST'",
                strategy="gzip",
                output_dir=Path(temp_dir),
                authorized=True,
                allow_hosts={"127.0.0.1"},
                waf="safeline",
                redact=False,
            )
        self.assertFalse(result.verified)
        self.assertTrue(result.waf_bypassed)
        self.assertFalse(result.marker_found)

    def test_cookie_reflection_marks_backend_observed_not_verified(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/cookie",
            headers=[
                ("Host", f"127.0.0.1:{self.port}"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"id=1",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = send_strategy(
                request=request,
                target=ParameterTarget("id", "form"),
                payload="1 AND 'WAFLAB_SEND_TEST'='WAFLAB_SEND_TEST'",
                strategy="gzip",
                output_dir=Path(temp_dir),
                authorized=True,
                allow_hosts={"127.0.0.1"},
                waf="safeline",
                expect_marker="WAFLAB_COOKIE_ONLY",
                redact=False,
            )
        self.assertTrue(result.waf_bypassed)
        self.assertTrue(result.backend_observed)
        self.assertIn("cookie", result.marker_locations)
        self.assertFalse(result.verified)

    def test_non_2xx_body_reflection_is_not_verified(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/unauth",
            headers=[
                ("Host", f"127.0.0.1:{self.port}"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"id=1",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = send_strategy(
                request=request,
                target=ParameterTarget("id", "form"),
                payload="1 AND 'WAFLAB_SEND_TEST'='WAFLAB_SEND_TEST'",
                strategy="gzip",
                output_dir=Path(temp_dir),
                authorized=True,
                allow_hosts={"127.0.0.1"},
                waf="safeline",
                expect_marker="WAFLAB_ECHOED",
                redact=False,
            )
        self.assertTrue(result.waf_bypassed)
        self.assertTrue(result.backend_observed)
        self.assertIn("body", result.marker_locations)
        self.assertFalse(result.verified)


if __name__ == "__main__":
    unittest.main()
