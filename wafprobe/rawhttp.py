from __future__ import annotations

import gzip
import socket
import ssl
import time
import zlib
from dataclasses import dataclass
from typing import Iterable

from .model import HttpRequest, HttpResponse


class RawHttpError(RuntimeError):
    pass


@dataclass
class RawHttpOptions:
    timeout: float = 12.0
    insecure: bool = False
    max_response_bytes: int = 2 * 1024 * 1024
    chunk_size: int = 3


class RawHttpClient:
    def __init__(self, options: RawHttpOptions | None = None) -> None:
        self.options = options or RawHttpOptions()

    def send(
        self,
        request: HttpRequest,
        *,
        chunked: bool = False,
        gzip_body: bool = False,
        deflate_body: bool = False,
        chunk_size: int | None = None,
        chunk_style: str = "standard",
        extra_headers: Iterable[tuple[str, str]] | None = None,
        connect_host: str | None = None,
        connect_port: int | None = None,
    ) -> HttpResponse:
        started = time.perf_counter()
        wire = self.render(
            request,
            chunked=chunked,
            gzip_body=gzip_body,
            deflate_body=deflate_body,
            chunk_size=chunk_size,
            chunk_style=chunk_style,
            extra_headers=extra_headers,
        )

        sock: socket.socket | None = None
        try:
            raw_sock = socket.create_connection(
                (
                    connect_host or request.host,
                    connect_port or request.port,
                ),
                timeout=self.options.timeout,
            )
            if request.scheme.lower() == "https":
                context = ssl.create_default_context()
                if self.options.insecure:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(raw_sock, server_hostname=request.host)
            else:
                sock = raw_sock

            sock.settimeout(self.options.timeout)
            sock.sendall(wire)
            response = read_response(sock, self.options.max_response_bytes)
            response.elapsed_ms = (time.perf_counter() - started) * 1000
            return response
        except (OSError, ssl.SSLError, RawHttpError) as exc:
            elapsed = (time.perf_counter() - started) * 1000
            return HttpResponse(
                status=None,
                reason="",
                headers=[],
                body=b"",
                elapsed_ms=elapsed,
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def render(
        self,
        request: HttpRequest,
        *,
        chunked: bool = False,
        gzip_body: bool = False,
        deflate_body: bool = False,
        chunk_size: int | None = None,
        chunk_style: str = "standard",
        extra_headers: Iterable[tuple[str, str]] | None = None,
    ) -> bytes:
        body = request.body
        send_request = request.clone()

        for name, value in extra_headers or []:
            send_request.set_header(name, value)

        if gzip_body:
            body = gzip.compress(body, mtime=0)
            send_request.set_header("Content-Encoding", "gzip")
        elif deflate_body:
            body = zlib.compress(body)
            send_request.set_header("Content-Encoding", "deflate")

        return build_request_bytes(
            send_request,
            body=body,
            chunked=chunked,
            chunk_size=chunk_size or self.options.chunk_size,
            chunk_style=chunk_style,
        )


def build_request_bytes(
    request: HttpRequest,
    *,
    body: bytes | None = None,
    chunked: bool = False,
    chunk_size: int = 3,
    chunk_style: str = "standard",
) -> bytes:
    body = request.body if body is None else body
    builder = request.clone()
    builder.remove_header("Content-Length")
    builder.remove_header("Transfer-Encoding")
    builder.set_header("Connection", "close")
    builder.set_header("Accept-Encoding", "identity")

    if chunked:
        if not body:
            raise RawHttpError("chunked body requires a non-empty body")
        builder.set_header("Transfer-Encoding", "chunked")
        if chunk_style == "trailer":
            builder.set_header("Trailer", "X-WAFProbe-Chunked")
        body_bytes = _chunk_body(body, max(1, chunk_size), chunk_style=chunk_style)
    else:
        builder.set_header("Content-Length", str(len(body)))
        body_bytes = body

    head = bytearray(builder.request_line())
    for name, value in builder.headers:
        head.extend(f"{name}: {value}\r\n".encode("latin-1", errors="replace"))
    head.extend(b"\r\n")
    return bytes(head) + body_bytes


def _chunk_body(body: bytes, chunk_size: int, *, chunk_style: str = "standard") -> bytes:
    chunks = []
    for index, offset in enumerate(range(0, len(body), chunk_size), start=1):
        piece = body[offset : offset + chunk_size]
        size = f"{len(piece):X}"
        if chunk_style == "lowercase":
            size = size.lower()
        elif chunk_style == "padded":
            size = size.zfill(8)
        elif chunk_style == "extension":
            size = f"{size};wafprobe={index}"
        chunks.append(f"{size}\r\n".encode("ascii"))
        chunks.append(piece)
        chunks.append(b"\r\n")
    if chunk_style == "trailer":
        chunks.append(b"0\r\nX-WAFProbe-Chunked: 1\r\n\r\n")
    else:
        chunks.append(b"0\r\n\r\n")
    return b"".join(chunks)


def read_response(sock: socket.socket, max_bytes: int) -> HttpResponse:
    data = bytearray()
    header_end = -1
    while len(data) <= max_bytes:
        chunk = sock.recv(min(65536, max_bytes + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        header_end = data.find(b"\r\n\r\n")
        if header_end >= 0:
            break

    if header_end < 0:
        raise RawHttpError("response headers incomplete")

    raw_headers = bytes(data[:header_end])
    remainder = bytes(data[header_end + 4 :])
    lines = raw_headers.split(b"\r\n")
    if not lines:
        raise RawHttpError("empty response")

    status_line = lines[0].decode("latin-1", errors="replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise RawHttpError(f"invalid status line: {status_line!r}")
    try:
        status = int(parts[1])
    except ValueError as exc:
        raise RawHttpError(f"invalid status code: {status_line!r}") from exc
    reason = parts[2] if len(parts) > 2 else ""

    headers: list[tuple[str, str]] = []
    for raw_line in lines[1:]:
        if not raw_line:
            continue
        if raw_line[:1] in (b" ", b"\t") and headers:
            name, value = headers[-1]
            headers[-1] = (name, value + " " + raw_line.decode("latin-1").strip())
            continue
        if b":" not in raw_line:
            continue
        raw_name, raw_value = raw_line.split(b":", 1)
        headers.append(
            (
                raw_name.decode("latin-1").strip(),
                raw_value.decode("latin-1").strip(),
            )
        )

    lower_headers = {name.lower(): value for name, value in headers}
    transfer_encoding = lower_headers.get("transfer-encoding", "").lower()
    content_length = lower_headers.get("content-length")

    if "chunked" in transfer_encoding:
        body = _read_chunked_body(sock, remainder, max_bytes)
    elif content_length:
        try:
            expected = int(content_length)
        except ValueError:
            expected = 0
        body = _read_exact_body(sock, remainder, expected, max_bytes)
    else:
        body = _read_to_eof(sock, remainder, max_bytes)

    content_encoding = lower_headers.get("content-encoding", "").lower()
    if "gzip" in content_encoding:
        try:
            body = gzip.decompress(body)
        except (OSError, EOFError):
            pass

    return HttpResponse(
        status=status,
        reason=reason,
        headers=headers,
        body=body[:max_bytes],
        elapsed_ms=0.0,
        http_version=parts[0],
    )


def _read_exact_body(
    sock: socket.socket, initial: bytes, expected: int, max_bytes: int
) -> bytes:
    data = bytearray(initial)
    target = min(expected, max_bytes)
    while len(data) < target:
        chunk = sock.recv(min(65536, target - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data[:target])


def _read_to_eof(sock: socket.socket, initial: bytes, max_bytes: int) -> bytes:
    data = bytearray(initial)
    while len(data) <= max_bytes:
        try:
            chunk = sock.recv(min(65536, max_bytes + 1 - len(data)))
        except socket.timeout:
            break
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data[:max_bytes])


def _read_chunked_body(sock: socket.socket, initial: bytes, max_bytes: int) -> bytes:
    buffer = bytearray(initial)
    output = bytearray()
    while len(output) <= max_bytes:
        line_end = buffer.find(b"\r\n")
        while line_end < 0:
            chunk = sock.recv(65536)
            if not chunk:
                raise RawHttpError("chunked response ended before size line")
            buffer.extend(chunk)
            line_end = buffer.find(b"\r\n")
        size_line = bytes(buffer[:line_end]).split(b";", 1)[0]
        del buffer[: line_end + 2]
        try:
            size = int(size_line, 16)
        except ValueError as exc:
            raise RawHttpError(f"invalid chunk size: {size_line!r}") from exc
        if size == 0:
            break
        while len(buffer) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                raise RawHttpError("chunked response ended inside a chunk")
            buffer.extend(chunk)
        output.extend(buffer[:size])
        del buffer[: size + 2]
    return bytes(output[:max_bytes])

