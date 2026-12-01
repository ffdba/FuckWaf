from __future__ import annotations

import unittest

from wafprobe.model import HttpRequest
from wafprobe.semantics import analyze_request_semantics


class SemanticTests(unittest.TestCase):
    def test_form_semantics_detects_high_value_csrf_and_duplicates(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/login?id=1",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cookie", "session=abc; csrf_token=xyz"),
            ],
            body=b"user_name=alice&password=secret&_csrf=abc&id=2&id=3",
        )
        semantics = analyze_request_semantics(request)
        names = {(item.name, item.location) for item in semantics.fields}
        self.assertIn(("user_name", "form"), names)
        self.assertIn(("_csrf", "form"), names)
        self.assertIn(("session", "cookie"), names)
        self.assertTrue(
            any(item["name"] == "id" and item["count"] == 2 for item in semantics.duplicate_names)
        )
        self.assertTrue(any("csrf" in item.tags for item in semantics.fields))
        self.assertTrue(any(item.priority >= 80 for item in semantics.candidates))

    def test_json_semantics_flattens_nested_fields(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/api",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/json"),
            ],
            body=b'{"filter":{"id":"1"},"items":[{"url":"http://x"}]}',
        )
        semantics = analyze_request_semantics(request)
        names = {item.name for item in semantics.fields}
        self.assertIn("filter.id", names)
        self.assertIn("items[0].url", names)

    def test_protocol_notes_include_compression_and_proxy_headers(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/api",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Content-Encoding", "gzip"),
                ("X-Forwarded-For", "127.0.0.1"),
            ],
            body=b"x",
        )
        semantics = analyze_request_semantics(request)
        self.assertEqual(semantics.content_encoding, "gzip")
        self.assertTrue(any("Content-Encoding" in item for item in semantics.protocol_notes))
        self.assertTrue(any("代理来源" in item for item in semantics.protocol_notes))


if __name__ == "__main__":
    unittest.main()
