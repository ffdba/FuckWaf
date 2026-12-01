from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wafprobe.preflight import preflight_campaign


class PreflightTests(unittest.TestCase):
    def test_valid_plan_estimates_requests_and_writes_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "request.http").write_bytes(
                "POST /product HTTP/1.1\r\n"
                "Host: example.com\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n"
                "Content-Length: 4\r\n\r\n"
                "id=1".encode("ascii")
            )
            plan = root / "plan.json"
            plan.write_text(
                json.dumps(
                    {
                        "defaults": {
                            "scheme": "https",
                            "waf": "safeline",
                            "strategy": "gzip",
                            "repeat": 2,
                            "required_successes": 2,
                        },
                        "jobs": [
                            {
                                "name": "sqli",
                                "request": "request.http",
                                "param": "id",
                                "payload": "1 AND 1=1",
                                "expect_marker": "WAFLAB",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            output = root / "preflight"
            result = preflight_campaign(plan, output_dir=output)
            self.assertTrue(result.valid)
            self.assertEqual(result.hosts, ["example.com"])
            self.assertEqual(result.min_requests, 6)
            self.assertEqual(result.max_requests, 6)
            self.assertTrue((output / "preflight.json").exists())
            self.assertTrue((output / "preflight.md").exists())

    def test_invalid_strategy_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "request.http").write_bytes(
                "POST /product HTTP/1.1\r\n"
                "Host: example.com\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n"
                "Content-Length: 4\r\n\r\n"
                "id=1".encode("ascii")
            )
            plan = root / "plan.json"
            plan.write_text(
                json.dumps(
                    {
                        "defaults": {
                            "scheme": "https",
                            "strategy": "not-a-strategy",
                        },
                        "jobs": [
                            {
                                "name": "bad",
                                "request": "request.http",
                                "param": "id",
                                "payload": "1 AND 1=1",
                                "expect_marker": "WAFLAB",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            result = preflight_campaign(plan)
            self.assertFalse(result.valid)
            self.assertEqual(result.issues[0].code, "job-invalid")


if __name__ == "__main__":
    unittest.main()
