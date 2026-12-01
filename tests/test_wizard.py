from __future__ import annotations

import unittest

from wafprobe.model import HttpRequest
from wafprobe.wizard import build_vuln_payload, discover_parameters


class WizardTests(unittest.TestCase):
    def test_discovers_query_form_cookie_and_header_parameters(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/api?id=1",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cookie", "session=abc; probe=hello"),
                ("X-Test", "value"),
            ],
            body=b"q=hello&page=1",
        )
        found = discover_parameters(request)
        self.assertIn(("id", "query"), found)
        self.assertIn(("q", "form"), found)
        self.assertIn(("probe", "cookie"), found)
        self.assertIn(("X-Test", "header"), found)

    def test_discovers_json_parameters(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/api",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/json"),
            ],
            body=b'{"id":1,"name":"demo"}',
        )
        found = discover_parameters(request)
        self.assertIn(("id", "json"), found)
        self.assertIn(("name", "json"), found)

    def test_payload_presets_include_marker(self) -> None:
        payload, marker = build_vuln_payload("xss", "WAFLAB_TEST")
        self.assertIn("WAFLAB_TEST", payload)
        self.assertEqual(marker, "WAFLAB_TEST")
        union, union_marker = build_vuln_payload("sqli-union", "WAFLAB_UNION")
        self.assertIn("UNION SELECT", union)
        self.assertEqual(union_marker, "WAFLAB_UNION")


if __name__ == "__main__":
    unittest.main()
