from __future__ import annotations

import unittest
from unittest.mock import patch

import httpx

from wafprobe.httpx_transport import Http2Client
from wafprobe.model import HttpRequest


class FakeClient:
    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def request(self, method, url, headers, content):
        return httpx.Response(
            status_code=200,
            headers=[("x-wafprobe-h2", "1")],
            content=b'{"http_version":"2"}',
            extensions={"http_version": b"HTTP/2"},
            request=httpx.Request(method, url, headers=headers, content=content),
        )


class H2TransportTests(unittest.TestCase):
    def test_maps_http2_response(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="GET",
            target="/echo?q=hello",
            headers=[("Host", "127.0.0.1:19084")],
        )
        with patch("wafprobe.httpx_transport.httpx.Client", FakeClient):
            response = Http2Client(timeout=5, insecure=True).send(request)
        self.assertEqual(response.status, 200)
        self.assertEqual(response.http_version, "HTTP/2")
        self.assertIn(b"http_version", response.body)


if __name__ == "__main__":
    unittest.main()
