from __future__ import annotations

import unittest

from wafprobe.model import HttpRequest
from wafprobe.parameters import ParameterTarget
from wafprobe.windowscan import _padded_request


class WindowScanTests(unittest.TestCase):
    def test_query_payload_moves_to_padded_post_body(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="GET",
            target="/product?id=1",
            headers=[("Host", "example.com")],
        )
        padded = _padded_request(
            request,
            ParameterTarget("id", "query"),
            "1 AND 1=1",
            1024,
        )
        self.assertEqual(padded.method, "POST")
        self.assertTrue(padded.body.startswith(b"__wafprobe_window_pad="))
        self.assertIn(b"id=1+AND+1%3D1", padded.body)


if __name__ == "__main__":
    unittest.main()
