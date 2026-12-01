from __future__ import annotations

import gzip
import time
import zlib
from typing import Iterable

import httpx

from .model import HttpRequest, HttpResponse
from .proxy import ProxyPool


class Http2Client:
    def __init__(
        self,
        *,
        timeout: float = 12.0,
        insecure: bool = False,
        max_response_bytes: int = 2 * 1024 * 1024,
        proxy_pool: ProxyPool | None = None,
    ) -> None:
        self.timeout = timeout
        self.insecure = insecure
        self.max_response_bytes = max_response_bytes
        self.proxy_pool = proxy_pool

    def send(
        self,
        request: HttpRequest,
        *,
        gzip_body: bool = False,
        deflate_body: bool = False,
        extra_headers: Iterable[tuple[str, str]] | None = None,
    ) -> HttpResponse:
        started = time.perf_counter()
        proxy = self.proxy_pool.next() if self.proxy_pool else None
        proxy_label = proxy.label if proxy else None
        if proxy and proxy.scheme.startswith("socks5"):
            return HttpResponse(
                status=None,
                reason="",
                headers=[],
                body=b"",
                elapsed_ms=(time.perf_counter() - started) * 1000,
                error="SOCKS5 proxy is not supported with HTTP/2; use HTTP/1.1",
                via_proxy=proxy_label,
            )
        body = request.body
        headers: dict[str, str] = {}
        for name, value in request.headers:
            if name.lower() in {"connection", "transfer-encoding", "content-length"}:
                continue
            headers[name] = value
        for name, value in extra_headers or []:
            headers[name] = value
        if gzip_body:
            body = gzip.compress(body, mtime=0)
            headers["Content-Encoding"] = "gzip"
        elif deflate_body:
            body = zlib.compress(body)
            headers["Content-Encoding"] = "deflate"

        try:
            with httpx.Client(
                http2=True,
                verify=not self.insecure,
                follow_redirects=False,
                timeout=self.timeout,
                proxy=proxy.httpx_url if proxy else None,
                trust_env=False,
            ) as client:
                response = client.request(
                    request.method,
                    request.url,
                    headers=headers,
                    content=body,
                )
            elapsed = (time.perf_counter() - started) * 1000
            return HttpResponse(
                status=response.status_code,
                reason=response.reason_phrase,
                headers=list(response.headers.multi_items()),
                body=response.content[: self.max_response_bytes],
                elapsed_ms=elapsed,
                http_version=response.http_version,
                via_proxy=proxy_label,
            )
        except (httpx.HTTPError, OSError) as exc:
            return HttpResponse(
                status=None,
                reason="",
                headers=[],
                body=b"",
                elapsed_ms=(time.perf_counter() - started) * 1000,
                error=f"{type(exc).__name__}: {exc}",
                via_proxy=proxy_label,
            )
