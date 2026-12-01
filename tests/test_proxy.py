from __future__ import annotations

import threading
import unittest
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wafprobe.model import HttpRequest
from wafprobe.proxy import ProxyPool, parse_proxy_line
from wafprobe.rawhttp import RawHttpClient, RawHttpOptions


class HttpProxyHandler(BaseHTTPRequestHandler):
    records: list[dict[str, str]] = []

    def do_GET(self) -> None:  # noqa: N802
        self.records.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Proxy-Authorization") or "",
            }
        )
        body = b"proxy response"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class SocksProxyHandler(socketserver.BaseRequestHandler):
    target: tuple[str, int] | None = None

    def handle(self) -> None:
        version, method_count = self._read(2)
        self._read(method_count)
        if version != 5:
            return
        self.request.sendall(b"\x05\x00")
        version, command, _reserved, address_type = self._read(4)
        if version != 5 or command != 1:
            return
        if address_type == 1:
            host = ".".join(str(item) for item in self._read(4))
        elif address_type == 3:
            host = self._read(self._read(1)[0]).decode("idna")
        elif address_type == 4:
            self._read(16)
            host = "ipv6"
        else:
            return
        port = int.from_bytes(self._read(2), "big")
        SocksProxyHandler.target = (host, port)
        self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        request = b""
        while b"\r\n\r\n" not in request:
            request += self.request.recv(4096)
        body = b"socks response"
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Content-Type: text/plain\r\nConnection: close\r\n\r\n"
            + body
        )

    def _read(self, size: int) -> bytes:
        output = b""
        while len(output) < size:
            chunk = self.request.recv(size - len(output))
            if not chunk:
                break
            output += chunk
        return output


class ProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        HttpProxyHandler.records = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), HttpProxyHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_proxy_pool_parser_and_rotation(self) -> None:
        pool = ProxyPool.from_values(
            [
                "127.0.0.1:8080",
                "http://user:pass@127.0.0.1:8081",
                "127.0.0.1:8080",
            ]
        )
        self.assertEqual(len(pool), 2)
        self.assertEqual(pool.next().label, "http://127.0.0.1:8080")
        second = pool.next()
        self.assertEqual(second.label, "http://127.0.0.1:8081")
        self.assertNotIn("user", second.label)
        self.assertTrue(second.proxy_authorization.startswith("Basic "))
        self.assertEqual(pool.next().label, "http://127.0.0.1:8080")

    def test_http_proxy_uses_absolute_form_and_basic_auth(self) -> None:
        proxy = parse_proxy_line(f"http://user:pass@127.0.0.1:{self.port}")
        request = HttpRequest(
            scheme="http",
            method="GET",
            target="/probe?id=1",
            headers=[("Host", "target.invalid"), ("Connection", "close")],
        )
        response = RawHttpClient(
            RawHttpOptions(
                timeout=3,
                proxy_pool=ProxyPool([proxy]),
            )
        ).send(request)

        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b"proxy response")
        self.assertEqual(response.via_proxy, f"http://127.0.0.1:{self.port}")
        self.assertEqual(HttpProxyHandler.records[0]["path"], "http://target.invalid/probe?id=1")
        self.assertTrue(
            HttpProxyHandler.records[0]["authorization"].startswith("Basic ")
        )

    def test_socks5_proxy_tunnel(self) -> None:
        SocksProxyHandler.target = None
        server = socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0),
            SocksProxyHandler,
        )
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            proxy = parse_proxy_line(
                f"socks5://127.0.0.1:{server.server_address[1]}"
            )
            request = HttpRequest(
                scheme="http",
                method="GET",
                target="/through-socks",
                headers=[("Host", "socks-target.invalid")],
            )
            response = RawHttpClient(
                RawHttpOptions(
                    timeout=3,
                    proxy_pool=ProxyPool([proxy]),
                )
            ).send(request)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b"socks response")
        self.assertEqual(SocksProxyHandler.target, ("socks-target.invalid", 80))


if __name__ == "__main__":
    unittest.main()
