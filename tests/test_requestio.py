from __future__ import annotations

import unittest

from wafprobe.requestio import parse_curl_command


class CurlImportTests(unittest.TestCase):
    def test_parses_burp_style_ansi_c_curl(self) -> None:
        request = parse_curl_command(
            "curl -X $'POST' "
            "$'http://127.0.0.1:19082/product?id=1' "
            "-H $'Host: 127.0.0.1:19082' "
            "-H $'Content-Type: application/x-www-form-urlencoded' "
            "--data-binary $'id=1%20AND%201%3D1'"
        )
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.host, "127.0.0.1")
        self.assertEqual(request.port, 19082)
        self.assertEqual(request.target, "/product?id=1")
        self.assertEqual(request.body, b"id=1%20AND%201%3D1")
        self.assertEqual(
            request.get_header("content-type"),
            "application/x-www-form-urlencoded",
        )

    def test_parses_cookie_json_and_line_continuations(self) -> None:
        request = parse_curl_command(
            "curl 'https://example.com/api' \\\n"
            "  -H 'X-Test: value' \\\n"
            "  -b 'session=abc' \\\n"
            "  --json '{\"id\":1}'"
        )
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.get_header("cookie"), "session=abc")
        self.assertEqual(request.get_header("content-type"), "application/json")
        self.assertEqual(request.body, b'{"id":1}')

    def test_get_moves_data_to_query(self) -> None:
        request = parse_curl_command(
            "curl --get 'https://example.com/search?page=1' --data 'q=hello'"
        )
        self.assertEqual(request.method, "GET")
        self.assertTrue(request.target.endswith("page=1&q=hello"))
        self.assertEqual(request.body, b"")


if __name__ == "__main__":
    unittest.main()
