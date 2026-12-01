from __future__ import annotations

import gzip
import time
import zlib
from typing import Iterable

import httpx

from .model import HttpRequest, HttpResponse


class Http2Client:
    def __init__(
        self,
        *,
        timeout: float = 12.0,
        insecure: bool = False,
        max_response_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        self.timeout = timeout
        self.insecure = insecure
        self.max_response_bytes = max_response_bytes

    def send(
        self,
        request: HttpRequest,
        *,
        gzip_body: bool = False,
        deflate_body: bool = False,
        extra_headers: Iterable[tuple[str, str]] | None = None,
    ) -> HttpResponse:
        started = time.perf_counter()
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
            )
        except (httpx.HTTPError, OSError) as exc:
            return HttpResponse(
                status=None,
                reason="",
                headers=[],
                body=b"",
                elapsed_ms=(time.perf_counter() - started) * 1000,
                error=f"{type(exc).__name__}: {exc}",
            )
