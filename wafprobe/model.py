from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlsplit


SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}


def _decode_header_bytes(value: str) -> str:
    """Translate surrogate-escaped bytes when callers used latin-1 decoding."""
    try:
        return value.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value


@dataclass
class HttpRequest:
    scheme: str
    method: str
    target: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    version: str = "HTTP/1.1"

    def clone(self) -> "HttpRequest":
        return HttpRequest(
            scheme=self.scheme,
            method=self.method,
            target=self.target,
            headers=list(self.headers),
            body=self.body,
            version=self.version,
        )

    def header_values(self, name: str) -> list[str]:
        lower = name.lower()
        return [value for key, value in self.headers if key.lower() == lower]

    def get_header(self, name: str, default: str | None = None) -> str | None:
        values = self.header_values(name)
        return values[0] if values else default

    def set_header(self, name: str, value: str) -> None:
        lower = name.lower()
        first_index: int | None = None
        updated: list[tuple[str, str]] = []
        for key, current in self.headers:
            if key.lower() == lower:
                if first_index is None:
                    first_index = len(updated)
                continue
            updated.append((key, current))
        if first_index is None:
            updated.append((name, value))
        else:
            updated.insert(first_index, (name, value))
        self.headers = updated

    def add_header(self, name: str, value: str) -> None:
        self.headers.append((name, value))

    def remove_header(self, name: str) -> None:
        lower = name.lower()
        self.headers = [(key, value) for key, value in self.headers if key.lower() != lower]

    def header_items(
        self, *, redact: bool = False, include: Iterable[str] | None = None
    ) -> list[tuple[str, str]]:
        allowed = {item.lower() for item in include} if include else None
        items: list[tuple[str, str]] = []
        for key, value in self.headers:
            lower = key.lower()
            if allowed is not None and lower not in allowed:
                continue
            if redact and lower in SENSITIVE_HEADERS:
                value = "<redacted>"
            items.append((key, value))
        return items

    @property
    def host_header(self) -> str:
        value = self.get_header("host")
        if not value:
            raise ValueError("request has no Host header")
        return value.strip()

    @property
    def host(self) -> str:
        parsed = urlsplit(f"//{self.host_header}")
        if not parsed.hostname:
            raise ValueError(f"invalid Host header: {self.host_header!r}")
        return _decode_header_bytes(parsed.hostname)

    @property
    def port(self) -> int:
        parsed = urlsplit(f"//{self.host_header}")
        if parsed.port:
            return parsed.port
        return 443 if self.scheme.lower() == "https" else 80

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host_header}{self.target}"

    @property
    def content_type(self) -> str:
        return (self.get_header("content-type") or "").split(";", 1)[0].strip().lower()

    @property
    def method_upper(self) -> str:
        return self.method.upper()

    def request_line(self) -> bytes:
        return f"{self.method} {self.target} {self.version}\r\n".encode("latin-1")


@dataclass
class HttpResponse:
    status: int | None
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    elapsed_ms: float
    error: str | None = None
    http_version: str = "HTTP/1.1"
    via_proxy: str | None = None

    def header_values(self, name: str) -> list[str]:
        lower = name.lower()
        return [value for key, value in self.headers if key.lower() == lower]

    def get_header(self, name: str, default: str | None = None) -> str | None:
        values = self.header_values(name)
        return values[0] if values else default

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def content_type(self) -> str:
        return (self.get_header("content-type") or "").split(";", 1)[0].strip().lower()

