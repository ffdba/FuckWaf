from __future__ import annotations

import gzip
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wafprobe.campaign import run_campaign


class CampaignHandler(BaseHTTPRequestHandler):
    request_count = 0

    def do_POST(self) -> None:  # noqa: N802
        type(self).request_count += 1
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        compressed = (self.headers.get("Content-Encoding") or "").lower() == "gzip"
        if compressed:
            body = gzip.decompress(body)
        if b"WAFLAB_CAMPAIGN_TEST" in body and not compressed:
            self._reply(403, b"request blocked")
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


class CampaignTests(unittest.TestCase):
    def setUp(self) -> None:
        CampaignHandler.request_count = 0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), CampaignHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_campaign_repeats_and_resumes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            request_path = root / "request.http"
            request_path.write_bytes(
                (
                    "POST /product HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.port}\r\n"
                    "Content-Type: application/x-www-form-urlencoded\r\n"
                    "Content-Length: 4\r\n\r\n"
                    "id=1"
                ).encode("ascii")
            )
            plan_path = root / "campaign.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "defaults": {
                            "scheme": "http",
                            "waf": "safeline",
                            "strategy": "auto",
                            "repeat": 2,
                            "required_successes": 2,
                            "timeout": 5,
                        },
                        "jobs": [
                            {
                                "name": "sqli",
                                "request": "request.http",
                                "param": "id",
                                "payload": "1 AND 'WAFLAB_CAMPAIGN_TEST'='WAFLAB_CAMPAIGN_TEST'",
                                "expect_marker": "WAFLAB_CAMPAIGN_TEST",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            output = root / "runs"
            result = run_campaign(
                plan_path=plan_path,
                output_dir=output,
                authorized=True,
                allow_hosts={"127.0.0.1"},
                delay_seconds=0,
                redact=False,
            )
            self.assertEqual(len(result.jobs), 1)
            self.assertEqual(result.jobs[0].status, "VERIFIED_STABLE")
            self.assertEqual(result.jobs[0].successes, 2)
            self.assertTrue((output / "campaign-report.json").exists())
            self.assertTrue((output / "evidence-manifest.json").exists())

            count_before_resume = CampaignHandler.request_count
            resumed = run_campaign(
                plan_path=plan_path,
                output_dir=output,
                authorized=True,
                allow_hosts={"127.0.0.1"},
                resume=True,
                delay_seconds=0,
                redact=False,
            )
            self.assertEqual(resumed.jobs[0].status, "VERIFIED_STABLE")
            self.assertEqual(CampaignHandler.request_count, count_before_resume)

            request_path.write_bytes(
                (
                    "POST /product HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.port}\r\n"
                    "Content-Type: application/x-www-form-urlencoded\r\n"
                    "Content-Length: 4\r\n\r\n"
                    "id=2"
                ).encode("ascii")
            )
            with self.assertRaisesRegex(ValueError, "input hash"):
                run_campaign(
                    plan_path=plan_path,
                    output_dir=output,
                    authorized=True,
                    allow_hosts={"127.0.0.1"},
                    resume=True,
                    delay_seconds=0,
                    redact=False,
                )


if __name__ == "__main__":
    unittest.main()
