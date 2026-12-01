from __future__ import annotations

import ast
import base64
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import __version__
from .model import HttpRequest


def parse_raw_request(
    data: bytes,
    *,
    scheme: str = "https",
    default_host: str | None = None,
) -> HttpRequest:
    normalized = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    head, separator, body = normalized.partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("raw request is missing the blank line before the body")

    lines = head.split(b"\r\n")
    if not lines:
        raise ValueError("raw request is empty")

    request_line = lines[0].decode("latin-1", errors="replace").strip()
    parts = request_line.split()
    if len(parts) != 3:
        raise ValueError(f"invalid request line: {request_line!r}")
    method, target, version = parts

    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if line[:1] in (b" ", b"\t") and headers:
            name, value = headers[-1]
            headers[-1] = (
                name,
                value + " " + line.decode("latin-1", errors="replace").strip(),
            )
            continue
        if b":" not in line:
            raise ValueError(f"invalid header line: {line!r}")
        raw_name, raw_value = line.split(b":", 1)
        headers.append(
            (
                raw_name.decode("latin-1", errors="replace").strip(),
                raw_value.decode("latin-1", errors="replace").strip(),
            )
        )

    request = HttpRequest(
        scheme=scheme,
        method=method,
        target=target,
        headers=headers,
        body=body,
        version=version,
    )
    if not request.get_header("host"):
        if not default_host:
            raise ValueError("raw request has no Host header; pass --host")
        request.set_header("Host", default_host)
    return request


def load_request_file(
    path: str | Path,
    *,
    scheme: str = "https",
    default_host: str | None = None,
) -> HttpRequest:
    data = Path(path).read_bytes()
    return parse_raw_request(data, scheme=scheme, default_host=default_host)


def request_from_url(url: str, *, method: str = "GET") -> HttpRequest:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("URL scheme must be http or https")
    if not parsed.hostname:
        raise ValueError("URL has no hostname")
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if parsed.port:
        host = f"{host}:{parsed.port}"
    target = parsed.path or "/"
    if parsed.query:
        target += f"?{parsed.query}"
    return HttpRequest(
        scheme=parsed.scheme,
        method=method,
        target=target,
        headers=[
            ("Host", host),
            ("User-Agent", f"FuckWaf/{__version__}"),
            ("Accept", "*/*"),
            ("Connection", "close"),
        ],
        body=b"",
    )


def parse_curl_command(
    command: str,
    *,
    default_host: str | None = None,
) -> HttpRequest:
    tokens = _curl_tokens(command)
    if not tokens or tokens[0].lower() not in {"curl", "curl.exe"}:
        raise ValueError("cURL command must start with curl")
    tokens = tokens[1:]

    url: str | None = None
    method: str | None = None
    headers: list[tuple[str, str]] = []
    data_parts: list[str] = []
    form_parts: list[str] = []
    use_get = False
    json_mode = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.startswith(("http://", "https://")):
            url = token
            index += 1
            continue
        if token in {"-X", "--request"}:
            method = _next_value(tokens, index, token)
            index += 2
            continue
        if token.startswith("--request="):
            method = token.split("=", 1)[1]
            index += 1
            continue
        if token in {"-H", "--header"}:
            raw = _next_value(tokens, index, token)
            if ":" not in raw:
                raise ValueError(f"invalid curl header: {raw!r}")
            name, value = raw.split(":", 1)
            headers.append((name.strip(), value.strip()))
            index += 2
            continue
        if token.startswith("--header="):
            raw = token.split("=", 1)[1]
            if ":" not in raw:
                raise ValueError(f"invalid curl header: {raw!r}")
            name, value = raw.split(":", 1)
            headers.append((name.strip(), value.strip()))
            index += 1
            continue
        if token in {
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "--data-ascii",
        }:
            data_parts.append(_next_value(tokens, index, token))
            index += 2
            continue
        if token.startswith(("--data=", "--data-raw=", "--data-binary=", "--data-ascii=")):
            data_parts.append(token.split("=", 1)[1])
            index += 1
            continue
        if token == "--json":
            data_parts.append(_next_value(tokens, index, token))
            json_mode = True
            index += 2
            continue
        if token.startswith("--json="):
            data_parts.append(token.split("=", 1)[1])
            json_mode = True
            index += 1
            continue
        if token in {"-F", "--form"}:
            form_parts.append(_next_value(tokens, index, token))
            index += 2
            continue
        if token.startswith("--form="):
            form_parts.append(token.split("=", 1)[1])
            index += 1
            continue
        if token in {"--url"}:
            url = _next_value(tokens, index, token)
            index += 2
            continue
        if token.startswith("--url="):
            url = token.split("=", 1)[1]
            index += 1
            continue
        if token in {"-b", "--cookie"}:
            headers.append(("Cookie", _next_value(tokens, index, token)))
            index += 2
            continue
        if token.startswith("--cookie="):
            headers.append(("Cookie", token.split("=", 1)[1]))
            index += 1
            continue
        if token in {"-A", "--user-agent"}:
            headers.append(("User-Agent", _next_value(tokens, index, token)))
            index += 2
            continue
        if token.startswith("--user-agent="):
            headers.append(("User-Agent", token.split("=", 1)[1]))
            index += 1
            continue
        if token in {"-e", "--referer"}:
            headers.append(("Referer", _next_value(tokens, index, token)))
            index += 2
            continue
        if token.startswith("--referer="):
            headers.append(("Referer", token.split("=", 1)[1]))
            index += 1
            continue
        if token in {"-u", "--user"}:
            credentials = _next_value(tokens, index, token)
            encoded = base64.b64encode(credentials.encode("utf-8")).decode("ascii")
            headers.append(("Authorization", f"Basic {encoded}"))
            index += 2
            continue
        if token.startswith("--user="):
            credentials = token.split("=", 1)[1]
            encoded = base64.b64encode(credentials.encode("utf-8")).decode("ascii")
            headers.append(("Authorization", f"Basic {encoded}"))
            index += 1
            continue
        if token in {"-G", "--get"}:
            use_get = True
            index += 1
            continue
        if token in {"-I", "--head"}:
            method = "HEAD"
            index += 1
            continue
        if token in _CURL_IGNORE_FLAGS:
            index += 1
            continue
        if token in _CURL_IGNORE_VALUE_FLAGS:
            _next_value(tokens, index, token)
            index += 2
            continue
        raise ValueError(f"unsupported curl argument: {token!r}")

    if not url:
        raise ValueError("curl command has no URL")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("curl URL must use http or https")

    body = b""
    content_type: str | None = None
    if form_parts:
        body, content_type = _curl_multipart(form_parts)
    elif data_parts:
        joined = "&".join(data_parts)
        body = joined.encode("utf-8")
    if use_get and body:
        query = parsed.query
        data_text = body.decode("utf-8", errors="replace")
        query = f"{query}&{data_text}" if query else data_text
        parsed = parsed._replace(query=query)
        body = b""
        method = method or "GET"
    if json_mode:
        content_type = "application/json"
    if content_type:
        headers.append(("Content-Type", content_type))
    if method is None:
        method = "POST" if body else "GET"

    request = request_from_url(urlunsplit(parsed), method=method.upper())
    for name, value in headers:
        request.set_header(name, value)
    if default_host:
        request.set_header("Host", default_host)
    request.body = body
    return request


_CURL_IGNORE_FLAGS = {
    "-k",
    "--insecure",
    "--compressed",
    "-s",
    "--silent",
    "-S",
    "--show-error",
    "-i",
    "--include",
    "-v",
    "--verbose",
    "--http2",
    "--http2-prior-knowledge",
    "--http1.1",
    "-L",
    "--location",
    "-f",
    "--fail",
    "--globoff",
    "-g",
    "--path-as-is",
}

_CURL_IGNORE_VALUE_FLAGS = {
    "--connect-timeout",
    "-m",
    "--max-time",
    "--retry",
    "--retry-delay",
    "--resolve",
    "--proxy",
    "-x",
    "--cert",
    "--key",
    "--cacert",
}


def _curl_tokens(command: str) -> list[str]:
    normalized = re.sub(r"\\\r?\n", " ", command)
    normalized = re.sub(r"\^\r?\n", " ", normalized)
    normalized = re.sub(r"`\r?\n", " ", normalized)

    def replace_ansi(match: re.Match[str]) -> str:
        content = match.group(1)
        try:
            value = ast.literal_eval("'" + content + "'")
        except (SyntaxError, ValueError) as exc:
            raise ValueError(f"invalid ANSI-C quoted curl argument: {content!r}") from exc
        return shlex.quote(str(value))

    normalized = re.sub(r"\$'((?:\\.|[^'])*)'", replace_ansi, normalized)
    return shlex.split(normalized, posix=True)


def _next_value(tokens: list[str], index: int, flag: str) -> str:
    if index + 1 >= len(tokens):
        raise ValueError(f"curl argument {flag} is missing a value")
    return tokens[index + 1]


def _curl_multipart(parts: list[str]) -> tuple[bytes, str]:
    boundary = "----WAFProbeCurlBoundary"
    fields: list[bytes] = []
    for part in parts:
        name, separator, value = part.partition("=")
        if not separator or not name:
            raise ValueError(f"invalid curl form field: {part!r}")
        if value.startswith("@"):
            path = Path(value[1:])
            content = path.read_bytes()
            filename = path.name
            fields.append(f"--{boundary}\r\n".encode("ascii"))
            fields.append(
                (
                    f'Content-Disposition: form-data; name="{name}"; '
                    f'filename="{filename}"\r\n'
                    "Content-Type: application/octet-stream\r\n\r\n"
                ).encode("utf-8")
            )
            fields.append(content)
            fields.append(b"\r\n")
        else:
            fields.append(f"--{boundary}\r\n".encode("ascii"))
            fields.append(
                (
                    f'Content-Disposition: form-data; name="{name}"'
                    "\r\n\r\n"
                ).encode("utf-8")
            )
            fields.append(value.encode("utf-8"))
            fields.append(b"\r\n")
    fields.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(fields), f"multipart/form-data; boundary={boundary}"

