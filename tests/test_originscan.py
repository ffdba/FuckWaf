from __future__ import annotations

import unittest

from wafprobe.originscan import _parse_candidate


class OriginScanTests(unittest.TestCase):
    def test_parses_ipv4_and_default_port(self) -> None:
        self.assertEqual(
            _parse_candidate("192.0.2.10:8443", 443),
            ("192.0.2.10", 8443),
        )
        self.assertEqual(
            _parse_candidate("192.0.2.10", 443),
            ("192.0.2.10", 443),
        )


if __name__ == "__main__":
    unittest.main()
