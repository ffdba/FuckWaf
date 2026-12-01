from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wafprobe.dashboard import create_dashboard_server, int_option, resolve_payload


class DashboardTargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = f"target response {self.path}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Server", "MockWAF")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = ThreadingHTTPServer(("127.0.0.1", 0), DashboardTargetHandler)
        self.target_thread = threading.Thread(
            target=self.target.serve_forever,
            daemon=True,
        )
        self.target_thread.start()
        self.target_port = self.target.server_address[1]

        self.temp = tempfile.TemporaryDirectory()
        self.dashboard = create_dashboard_server(
            port=0,
            token="test-dashboard-token",
            output_root=Path(self.temp.name),
        )
        self.dashboard_thread = threading.Thread(
            target=self.dashboard.serve_forever,
            daemon=True,
        )
        self.dashboard_thread.start()
        self.dashboard_port = self.dashboard.server_address[1]
        self.base = f"http://127.0.0.1:{self.dashboard_port}"
        self.headers = {
            "X-FuckWaf-Token": "test-dashboard-token",
            "Content-Type": "application/json",
        }

    def tearDown(self) -> None:
        self.dashboard.shutdown()
        self.dashboard.server_close()
        self.dashboard_thread.join(timeout=2)
        self.target.shutdown()
        self.target.server_close()
        self.target_thread.join(timeout=2)
        self.temp.cleanup()

    def _request(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.base + path,
            data=data,
            method=method,
            headers=self.headers if headers is None else headers,
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read()

    def test_static_page_loads_and_api_rejects_missing_token(self) -> None:
        status, page = self._request("/", headers={})
        self.assertEqual(status, 200)
        self.assertIn(b"FuckWaf", page)

        status, body = self._request(
            "/?token=test-dashboard-token",
            headers={},
        )
        self.assertEqual(status, 200)
        self.assertIn("FuckWaf 工作台".encode("utf-8"), body)

        request = urllib.request.Request(
            self.base + "/api/inspect",
            data=b"{}",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(context.exception.code, 401)

    def test_inspect_and_fingerprint_job(self) -> None:
        target_url = f"http://127.0.0.1:{self.target_port}/login?id=1"
        status, body = self._request(
            "/api/inspect",
            method="POST",
            payload={
                "type": "url",
                "method": "GET",
                "url": target_url,
            },
        )
        self.assertEqual(status, 200)
        inspected = json.loads(body)
        self.assertEqual(inspected["fields"][0]["name"], "id")

        status, body = self._request(
            "/api/jobs",
            method="POST",
            payload={
                "input": {
                    "type": "url",
                    "method": "GET",
                    "url": target_url,
                },
                "action": "fingerprint",
                "authorized": True,
                "options": {
                    "timeout": 3,
                    "max_requests": 3,
                    "delay": 0,
                },
            },
        )
        self.assertEqual(status, 202)
        job_id = json.loads(body)["job_id"]
        deadline = time.time() + 8
        job = None
        while time.time() < deadline:
            status, body = self._request(f"/api/jobs/{job_id}")
            job = json.loads(body)
            if job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.1)
        self.assertIsNotNone(job)
        self.assertEqual(job["status"], "completed", job)
        self.assertEqual(job["result"]["baseline"]["response"]["status"], 200)
        self.assertEqual(
            job["result"]["baseline"]["request"]["method"],
            "GET",
        )
        response_events = [
            item for item in job["events"] if item["type"] == "response"
        ]
        self.assertTrue(response_events)
        self.assertIn("request", response_events[0]["data"])
        self.assertTrue(any(item["type"] == "fingerprint" for item in job["events"]))

    def test_reserved_host_ports_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            create_dashboard_server(port=8788, output_root=Path(self.temp.name))

    def test_zero_valued_scan_options_are_preserved(self) -> None:
        self.assertEqual(int_option(0, 5), 0)
        self.assertEqual(int_option(None, 5), 5)

    def test_user_payload_is_not_changed_without_marker(self) -> None:
        payload, marker = resolve_payload(
            {
                "payload": "1'/**/OR/**/1=1--",
                "payload_type": "sqli",
            },
            None,
        )
        self.assertEqual(payload, "1'/**/OR/**/1=1--")
        self.assertEqual(marker, "")


if __name__ == "__main__":
    unittest.main()
