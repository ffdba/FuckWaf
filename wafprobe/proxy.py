from __future__ import annotations

import base64
import ipaddress
import random
import socket
import threading
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit


SUPPORTED_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}


class ProxyError(RuntimeError):
    pass


@dataclass(frozen=True)
class ProxyEndpoint:
    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None

    @property
    def label(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"

    @property
    def httpx_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        auth = ""
        if self.username is not None:
            username = quote(self.username, safe="")
            password = quote(self.password or "", safe="")
            auth = f"{username}:{password}@"
        return f"{self.scheme}://{auth}{host}:{self.port}"

    @property
    def proxy_authorization(self) -> str | None:
        if self.username is None:
            return None
        value = f"{self.username}:{self.password or ''}".encode("utf-8")
        return "Basic " + base64.b64encode(value).decode("ascii")

    def public_dict(self) -> dict[str, object]:
        return {
            "label": self.label,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "authenticated": self.username is not None,
        }


class ProxyPool:
    def __init__(
        self,
        endpoints: list[ProxyEndpoint],
        *,
        mode: str = "round_robin",
        random_seed: int | None = None,
    ) -> None:
        if mode not in {"round_robin", "random"}:
            raise ValueError("proxy mode must be round_robin or random")
        self.endpoints = list(endpoints)
        self.mode = mode
        self._index = 0
        self._lock = threading.Lock()
        self._random = random.Random(random_seed)

    def __len__(self) -> int:
        return len(self.endpoints)

    @classmethod
    def from_values(
        cls,
        values: list[str] | tuple[str, ...] | str,
        *,
        mode: str = "round_robin",
    ) -> "ProxyPool":
        if isinstance(values, str):
            values = values.splitlines()
        endpoints: list[ProxyEndpoint] = []
        seen: set[tuple[str, str, int, str | None, str | None]] = set()
        for index, raw in enumerate(values, start=1):
            value = raw.strip()
            if not value or value.startswith("#"):
                continue
            endpoint = parse_proxy_line(value, line_number=index)
            key = (
                endpoint.scheme,
                endpoint.host,
                endpoint.port,
                endpoint.username,
                endpoint.password,
            )
            if key not in seen:
                seen.add(key)
                endpoints.append(endpoint)
        return cls(endpoints, mode=mode)

    def next(self) -> ProxyEndpoint | None:
        if not self.endpoints:
            return None
        with self._lock:
            if self.mode == "random":
                return self._random.choice(self.endpoints)
            endpoint = self.endpoints[self._index % len(self.endpoints)]
            self._index += 1
            return endpoint


def parse_proxy_line(value: str, *, line_number: int = 1) -> ProxyEndpoint:
    raw = value.strip()
    if not raw:
        raise ValueError(f"proxy line {line_number} is empty")
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"proxy line {line_number} has an invalid port") from exc
    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_PROXY_SCHEMES:
        raise ValueError(
            f"proxy line {line_number} uses unsupported scheme {scheme!r}; "
            "supported: http, https, socks5, socks5h"
        )
    if not parsed.hostname:
        raise ValueError(f"proxy line {line_number} has no host")
    if port is None:
        port = 1080 if scheme.startswith("socks5") else 8080
    if not 1 <= port <= 65535:
        raise ValueError(f"proxy line {line_number} has an invalid port")
    return ProxyEndpoint(
        scheme=scheme,
        host=parsed.hostname,
        port=port,
        username=parsed.username,
        password=parsed.password,
    )


def load_proxy_pool(
    *,
    proxy_values: list[str] | None = None,
    proxy_file: str | Path | None = None,
    mode: str = "round_robin",
) -> ProxyPool:
    values = list(proxy_values or [])
    if proxy_file:
        values.extend(Path(proxy_file).read_text(encoding="utf-8").splitlines())
    return ProxyPool.from_values(values, mode=mode)


def http_proxy_connect(
    sock: socket.socket,
    proxy: ProxyEndpoint,
    target_host: str,
    target_port: int,
) -> None:
    host = f"[{target_host}]" if ":" in target_host else target_host
    authority = f"{host}:{target_port}"
    lines = [
        f"CONNECT {authority} HTTP/1.1",
        f"Host: {authority}",
        "Proxy-Connection: keep-alive",
        "Connection: keep-alive",
    ]
    authorization = proxy.proxy_authorization
    if authorization:
        lines.append(f"Proxy-Authorization: {authorization}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
    response = _read_until(sock, b"\r\n\r\n", limit=65536)
    first_line = response.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    parts = first_line.split()
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise ProxyError(f"invalid proxy CONNECT response: {first_line!r}")
    try:
        status = int(parts[1])
    except ValueError as exc:
        raise ProxyError(f"invalid proxy CONNECT status: {first_line!r}") from exc
    if status != 200:
        raise ProxyError(f"proxy CONNECT failed with HTTP {status}")


def socks5_connect(
    sock: socket.socket,
    proxy: ProxyEndpoint,
    target_host: str,
    target_port: int,
) -> None:
    use_auth = proxy.username is not None
    methods = b"\x00\x02" if use_auth else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    version, method = _recv_exact(sock, 2)
    if version != 5:
        raise ProxyError("invalid SOCKS5 negotiation response")
    if method == 0x02:
        username = (proxy.username or "").encode("utf-8")
        password = (proxy.password or "").encode("utf-8")
        if len(username) > 255 or len(password) > 255:
            raise ProxyError("SOCKS5 credentials are too long")
        sock.sendall(
            b"\x01"
            + bytes([len(username)])
            + username
            + bytes([len(password)])
            + password
        )
        auth_version, auth_status = _recv_exact(sock, 2)
        if auth_version != 1 or auth_status != 0:
            raise ProxyError("SOCKS5 username/password authentication failed")
    elif method != 0x00:
        raise ProxyError(f"SOCKS5 proxy selected unsupported auth method {method}")

    address = _socks_address(target_host)
    sock.sendall(b"\x05\x01\x00" + address + target_port.to_bytes(2, "big"))
    version, reply, _reserved, atyp = _recv_exact(sock, 4)
    if version != 5 or reply != 0:
        raise ProxyError(_socks_reply_message(reply))
    if atyp == 1:
        _recv_exact(sock, 4)
    elif atyp == 4:
        _recv_exact(sock, 16)
    elif atyp == 3:
        length = _recv_exact(sock, 1)[0]
        _recv_exact(sock, length)
    else:
        raise ProxyError(f"SOCKS5 proxy returned invalid address type {atyp}")
    _recv_exact(sock, 2)


def _socks_address(host: str) -> bytes:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        encoded = host.encode("idna")
        if len(encoded) > 255:
            raise ProxyError("target hostname is too long for SOCKS5") from None
        return b"\x03" + bytes([len(encoded)]) + encoded
    if address.version == 4:
        return b"\x01" + address.packed
    return b"\x04" + address.packed


def _socks_reply_message(reply: int) -> str:
    messages = {
        1: "general SOCKS server failure",
        2: "connection not allowed by ruleset",
        3: "network unreachable",
        4: "host unreachable",
        5: "connection refused",
        6: "TTL expired",
        7: "command not supported",
        8: "address type not supported",
    }
    return f"SOCKS5 connect failed: {messages.get(reply, f'reply code {reply}')}"


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    output = bytearray()
    while len(output) < size:
        chunk = sock.recv(size - len(output))
        if not chunk:
            raise ProxyError("proxy closed the connection unexpectedly")
        output.extend(chunk)
    return bytes(output)


def _read_until(sock: socket.socket, marker: bytes, *, limit: int) -> bytes:
    output = bytearray()
    while marker not in output and len(output) <= limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        output.extend(chunk)
    if marker not in output:
        raise ProxyError("proxy response headers are incomplete")
    return bytes(output)
