from __future__ import annotations

import unittest

from wafprobe.model import HttpRequest
from wafprobe.parameters import ParameterTarget, detect_parameter_location, set_parameter


class ParameterTests(unittest.TestCase):
    def test_detects_and_replaces_query_parameter(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="GET",
            target="/search?q=hello&page=1",
            headers=[("Host", "example.com")],
        )
        location = detect_parameter_location(request, "q")
        self.assertEqual(location, "query")
        mutated = set_parameter(
            request,
            ParameterTarget("q", location),
            "<script>",
            encoding="double",
        )
        self.assertIn("q=%253Cscript%253E", mutated.target)
        self.assertIn("page=1", mutated.target)

    def test_replaces_json_string(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/api",
            headers=[("Host", "example.com"), ("Content-Type", "application/json")],
            body=b'{"q":"hello","page":1}',
        )
        mutated = set_parameter(
            request,
            ParameterTarget("q", "json"),
            "' OR 1=1--",
        )
        self.assertIn(b"' OR 1=1--", mutated.body)
        self.assertIn(b'"page":1', mutated.body)

    def test_rejects_missing_parameter(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="GET",
            target="/search?q=hello",
            headers=[("Host", "example.com")],
        )
        with self.assertRaises(ValueError):
            detect_parameter_location(request, "missing")

    def test_raw_body_placeholder_replacement(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/xml",
            headers=[("Host", "example.com"), ("Content-Type", "application/xml")],
            body=b"PAYLOAD<root>&xxe;</root>",
        )
        mutated = set_parameter(
            request,
            ParameterTarget("PAYLOAD", "raw"),
            '<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
        )
        self.assertIn(b"<!DOCTYPE root", mutated.body)
        self.assertTrue(mutated.body.endswith(b"<root>&xxe;</root>"))


if __name__ == "__main__":
    unittest.main()

