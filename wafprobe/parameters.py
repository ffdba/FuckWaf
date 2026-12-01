from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import quote, quote_plus, unquote_plus, urlsplit

from .model import HttpRequest


ParameterLocation = Literal["query", "form", "json", "cookie", "header", "raw"]


@dataclass(frozen=True)
class ParameterTarget:
    name: str
    location: ParameterLocation


def detect_parameter_location(request: HttpRequest, name: str) -> ParameterLocation:
    parsed = urlsplit(request.target)
    if any(_decode_key(pair.split("=", 1)[0]) == name for pair in parsed.query.split("&") if pair):
        return "query"

    content_type = request.content_type
    if content_type == "application/x-www-form-urlencoded":
        body = request.body.decode("latin-1", errors="replace")
        if any(_decode_key(pair.split("=", 1)[0]) == name for pair in body.split("&") if pair):
            return "form"
    elif content_type == "application/json":
        try:
            value = json.loads(request.body.decode("utf-8"))
            if isinstance(value, dict) and name in value:
                return "json"
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass

    for key, value in request.headers:
        if key.lower() == "cookie":
            if any(part.split("=", 1)[0].strip() == name for part in value.split(";") if "=" in part):
                return "cookie"
    if request.get_header(name) is not None:
        return "header"
    raise ValueError(f"parameter {name!r} was not found; pass --location")


def set_parameter(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
    *,
    encoding: str = "once",
) -> HttpRequest:
    if target.location == "query":
        return _set_query_parameter(request, target.name, payload, encoding=encoding)
    if target.location == "form":
        return _set_form_parameter(request, target.name, payload, encoding=encoding)
    if target.location == "json":
        return _set_json_parameter(request, target.name, payload)
    if target.location == "cookie":
        return _set_cookie_parameter(request, target.name, payload, encoding=encoding)
    if target.location == "header":
        result = request.clone()
        result.set_header(target.name, _wire_value(payload, encoding, plus_space=False))
        return result
    if target.location == "raw":
        result = request.clone()
        placeholder = target.name.encode("utf-8")
        if placeholder not in result.body:
            raise ValueError(f"raw body placeholder {target.name!r} was not found")
        result.body = result.body.replace(placeholder, payload.encode("utf-8"))
        return result
    raise ValueError(f"unsupported parameter location: {target.location}")


def duplicate_parameter(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
    *,
    first: bool,
) -> HttpRequest:
    encoded = _wire_value(payload, "once")
    if target.location == "query":
        parsed = urlsplit(request.target)
        pair = f"{quote_plus(target.name)}={encoded}"
        query = _insert_pair(parsed.query, pair, first=first)
        return _replace_url_query(request, query)
    if target.location == "form":
        body = request.body.decode("latin-1", errors="replace")
        pair = f"{quote_plus(target.name)}={encoded}"
        result = request.clone()
        result.body = _insert_pair(body, pair, first=first).encode("latin-1")
        return result
    if target.location == "json":
        return _duplicate_json_key(request, target.name, payload, first=first)
    if target.location == "cookie":
        result = request.clone()
        cookie = result.get_header("cookie") or ""
        pair = f"{target.name}={encoded}"
        result.set_header("Cookie", f"{pair}; {cookie}" if first else f"{cookie}; {pair}")
        return result
    raise ValueError("duplicate parameter is only supported for query/form/json/cookie")


def replace_content_as_form(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
) -> HttpRequest | None:
    values = _extract_scalar_fields(request)
    if values is None:
        return None
    values[target.name] = payload
    result = request.clone()
    result.set_header("Content-Type", "application/x-www-form-urlencoded")
    result.body = "&".join(
        f"{quote_plus(str(key))}={quote_plus(str(value))}" for key, value in values.items()
    ).encode("ascii")
    return result


def replace_content_as_json(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
) -> HttpRequest | None:
    values = _extract_scalar_fields(request)
    if values is None:
        return None
    values[target.name] = payload
    result = request.clone()
    result.set_header("Content-Type", "application/json")
    result.body = json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return result


def replace_content_as_multipart(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
    *,
    boundary: str,
) -> HttpRequest | None:
    values = _extract_scalar_fields(request)
    if values is None:
        return None
    values[target.name] = payload
    fields: list[bytes] = []
    for key, value in values.items():
        fields.append(f"--{boundary}\r\n".encode("ascii"))
        fields.append(
            f'Content-Disposition: form-data; name="{_escape_multipart_name(str(key))}"\r\n\r\n'.encode(
                "utf-8"
            )
        )
        fields.append(str(value).encode("utf-8"))
        fields.append(b"\r\n")
    fields.append(f"--{boundary}--\r\n".encode("ascii"))
    result = request.clone()
    result.set_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    result.body = b"".join(fields)
    return result


def duplicate_parameter_across_locations(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
    *,
    payload_location: str = "both",
) -> HttpRequest | None:
    """Split one parameter across URL query and form body."""
    if target.location not in {"query", "form"}:
        return None
    if payload_location not in {"query", "form", "both"}:
        raise ValueError(f"unsupported cross-location payload location: {payload_location}")

    original_value = get_parameter_value(request, target)
    if original_value is None:
        return None
    query_value = payload if payload_location in {"query", "both"} else original_value
    form_value = payload if payload_location in {"form", "both"} else original_value

    result = request.clone()
    query_result = _set_query_parameter(result, target.name, query_value, encoding="once")
    result.target = query_result.target
    result.method = "POST"

    if result.body and result.content_type not in {
        "",
        "application/x-www-form-urlencoded",
    }:
        return None

    result.set_header("Content-Type", "application/x-www-form-urlencoded")
    body_result = _set_form_parameter(result, target.name, form_value, encoding="once")
    result.body = body_result.body
    return result


def get_parameter_value(request: HttpRequest, target: ParameterTarget) -> str | None:
    if target.location == "query":
        parsed = urlsplit(request.target)
        for pair in parsed.query.split("&"):
            raw_key, separator, raw_value = pair.partition("=")
            if separator and _decode_key(raw_key) == target.name:
                return unquote_plus(raw_value)
        return None
    if target.location == "form":
        body = request.body.decode("latin-1", errors="replace")
        for pair in body.split("&"):
            raw_key, separator, raw_value = pair.partition("=")
            if separator and _decode_key(raw_key) == target.name:
                return unquote_plus(raw_value)
        return None
    if target.location == "json":
        value = json_parse_object(request.body)
        if value is not None and target.name in value:
            return str(value[target.name])
        return None
    if target.location == "cookie":
        cookie = request.get_header("cookie") or ""
        for part in cookie.split(";"):
            key, separator, value = part.strip().partition("=")
            if separator and key == target.name:
                return value
        return None
    if target.location == "header":
        return request.get_header(target.name)
    return None


def duplicate_json_key_escaped(
    request: HttpRequest,
    name: str,
    payload: str,
) -> HttpRequest | None:
    """Append an escaped duplicate JSON key; common parsers use the last value."""
    if request.content_type != "application/json":
        return None
    original = request.body.decode("utf-8", errors="replace").rstrip()
    if not original.startswith("{") or not original.endswith("}"):
        return None

    escaped_name = "".join(f"\\u{ord(char):04x}" for char in name)
    pair = f'"{escaped_name}":{json.dumps(payload, ensure_ascii=True)}'
    inner = original[1:-1].strip()
    body = "{" + (inner + "," if inner else "") + pair + "}"
    result = request.clone()
    result.body = body.encode("utf-8")
    return result


def replace_content_as_multipart_duplicate(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
    *,
    boundary: str,
) -> HttpRequest | None:
    """Send a benign field first and the attack value as a duplicate field last."""
    values = _extract_scalar_fields(request)
    if values is None or target.name not in values:
        return None

    fields: list[bytes] = []
    for key, value in values.items():
        fields.extend(_multipart_part(boundary, key, str(value)))
    fields.extend(_multipart_part(boundary, target.name, payload))
    fields.append(f"--{boundary}--\r\n".encode("ascii"))

    result = request.clone()
    result.set_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    result.body = b"".join(fields)
    return result


def remove_parameter(request: HttpRequest, target: ParameterTarget) -> HttpRequest:
    if target.location == "query":
        parsed = urlsplit(request.target)
        pairs = [
            pair
            for pair in parsed.query.split("&")
            if not pair or _decode_key(pair.split("=", 1)[0]) != target.name
        ]
        return _replace_url_query(request, "&".join(pairs))
    if target.location == "form":
        body = request.body.decode("latin-1", errors="replace")
        pairs = [
            pair
            for pair in body.split("&")
            if not pair or _decode_key(pair.split("=", 1)[0]) != target.name
        ]
        result = request.clone()
        result.body = "&".join(pairs).encode("latin-1")
        return result
    if target.location == "json":
        result = request.clone()
        try:
            value = json.loads(result.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return result
        if isinstance(value, dict):
            value.pop(target.name, None)
            result.body = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        return result
    if target.location == "cookie":
        result = request.clone()
        cookie = result.get_header("cookie") or ""
        pairs = [
            part.strip()
            for part in cookie.split(";")
            if part.strip() and part.split("=", 1)[0].strip() != target.name
        ]
        result.set_header("Cookie", "; ".join(pairs))
        return result
    if target.location == "header":
        result = request.clone()
        result.remove_header(target.name)
        return result
    if target.location == "raw":
        result = request.clone()
        result.body = result.body.replace(target.name.encode("utf-8"), b"")
        return result
    return request.clone()


def move_query_parameter_to_body(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
    *,
    body_format: str,
) -> HttpRequest | None:
    if target.location != "query":
        return None
    result = remove_parameter(request, target)
    result.method = "POST"
    if body_format == "form":
        result.set_header("Content-Type", "application/x-www-form-urlencoded")
        result.body = f"{quote_plus(target.name)}={quote_plus(payload)}".encode("ascii")
    elif body_format == "json":
        result.set_header("Content-Type", "application/json")
        result.body = json.dumps(
            {target.name: payload},
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
    else:
        raise ValueError(f"unsupported body format: {body_format}")
    return result


def with_content_type(request: HttpRequest, content_type: str) -> HttpRequest:
    result = request.clone()
    result.set_header("Content-Type", content_type)
    return result


def append_padding_parameter(request: HttpRequest, *, size: int = 8192) -> HttpRequest:
    result = request.clone()
    blocked_headers = {"content-length", "transfer-encoding"}
    for name, value in result.headers:
        if name.lower() not in blocked_headers:
            result.set_header("X-WAFProbe-Padding", "A" * min(size, 4096))
            break
    parsed = urlsplit(result.target)
    pad = "P" * max(0, size)
    pair = f"__wafprobe_pad={pad}"
    query = f"{parsed.query}&{pair}" if parsed.query else pair
    return _replace_url_query(result, query)


def append_body_padding(
    request: HttpRequest,
    *,
    size: int = 8192,
    position: str = "after",
) -> HttpRequest | None:
    pad = "P" * max(0, size)
    result = request.clone()
    if request.content_type == "application/x-www-form-urlencoded":
        body = request.body.decode("latin-1", errors="replace")
        pair = f"__wafprobe_body_pad={pad}"
        result.body = (
            f"{pair}&{body}" if position == "before" else f"{body}&{pair}"
        ).encode("latin-1")
        return result
    if request.content_type == "application/json":
        value = json_parse_object(request.body)
        if value is None:
            return None
        if position == "before":
            value = {"__wafprobe_body_pad": pad, **value}
        else:
            value["__wafprobe_body_pad"] = pad
        result.body = json.dumps(
            value, ensure_ascii=True, separators=(",", ":")
        ).encode("utf-8")
        return result
    return None


def set_absolute_target(request: HttpRequest) -> HttpRequest:
    parsed = urlsplit(request.target)
    if parsed.scheme:
        return request.clone()
    result = request.clone()
    result.target = f"{request.scheme}://{request.host_header}{request.target}"
    return result


def json_parse_object(body: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _set_query_parameter(
    request: HttpRequest, name: str, payload: str, *, encoding: str
) -> HttpRequest:
    parsed = urlsplit(request.target)
    pairs = parsed.query.split("&") if parsed.query else []
    found = False
    updated: list[str] = []
    for pair in pairs:
        raw_key, separator, _ = pair.partition("=")
        if _decode_key(raw_key) == name:
            raw_value = _wire_value(payload, encoding)
            updated.append(f"{raw_key}={raw_value}")
            found = True
        else:
            updated.append(pair)
    if not found:
        updated.append(f"{quote_plus(name)}={_wire_value(payload, encoding)}")
    return _replace_url_query(request, "&".join(updated))


def _set_form_parameter(
    request: HttpRequest, name: str, payload: str, *, encoding: str
) -> HttpRequest:
    body = request.body.decode("latin-1", errors="replace")
    pairs = body.split("&") if body else []
    found = False
    updated: list[str] = []
    for pair in pairs:
        raw_key, separator, _ = pair.partition("=")
        if _decode_key(raw_key) == name:
            raw_value = _wire_value(payload, encoding, plus_space=True)
            updated.append(f"{raw_key}={raw_value}")
            found = True
        else:
            updated.append(pair)
    if not found:
        updated.append(f"{quote_plus(name)}={_wire_value(payload, encoding, plus_space=True)}")
    result = request.clone()
    result.body = "&".join(updated).encode("latin-1")
    return result


def _set_json_parameter(request: HttpRequest, name: str, payload: str) -> HttpRequest:
    result = request.clone()
    value = json_parse_object(request.body)
    if value is None:
        raise ValueError("JSON body is not a top-level object")
    value[name] = payload
    result.body = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return result


def _set_cookie_parameter(
    request: HttpRequest, name: str, payload: str, *, encoding: str
) -> HttpRequest:
    result = request.clone()
    cookie = result.get_header("cookie") or ""
    parts = [part.strip() for part in cookie.split(";") if part.strip()]
    found = False
    updated: list[str] = []
    for part in parts:
        key, separator, _ = part.partition("=")
        if key.strip() == name:
            updated.append(f"{key.strip()}={_wire_value(payload, encoding, plus_space=False)}")
            found = True
        else:
            updated.append(part)
    if not found:
        updated.append(f"{name}={_wire_value(payload, encoding, plus_space=False)}")
    result.set_header("Cookie", "; ".join(updated))
    return result


def _duplicate_json_key(
    request: HttpRequest, name: str, payload: str, *, first: bool
) -> HttpRequest:
    original = request.body.decode("utf-8")
    stripped = original.rstrip()
    if not stripped.startswith("{") or not stripped.endswith("}"):
        raise ValueError("JSON body must be a top-level object")
    pair = f"{json.dumps(name)}:{json.dumps(payload, ensure_ascii=True)}"
    inner = stripped[1:-1].strip()
    if first:
        body = "{" + pair + ("," + inner if inner else "") + "}"
    else:
        body = "{" + (inner + "," if inner else "") + pair + "}"
    result = request.clone()
    result.body = body.encode("utf-8")
    return result


def _wire_value(payload: str, encoding: str, *, plus_space: bool = True) -> str:
    if encoding == "already":
        return payload
    if encoding == "encoded-sequences":
        safe = "%ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
        return quote(payload, safe=safe)
    if encoding == "json-unicode":
        return "".join(
            char if ord(char) < 128 else f"\\u{ord(char):04x}" for char in payload
        )
    if encoding == "raw":
        safe = "<>'\"=/;:()[]{}:$@!*,-._~"
        return quote(payload, safe=safe)
    if encoding == "double":
        once = quote(payload, safe="")
        return quote(once, safe="")
    if encoding == "triple":
        once = quote(payload, safe="")
        twice = quote(once, safe="")
        return quote(twice, safe="")
    if plus_space:
        return quote_plus(payload, safe="")
    return quote(payload, safe="")


def _extract_scalar_fields(request: HttpRequest) -> dict[str, Any] | None:
    if request.content_type == "application/x-www-form-urlencoded":
        body = request.body.decode("latin-1", errors="replace")
        return {
            unquote_plus(key): unquote_plus(value)
            for key, _, value in (pair.partition("=") for pair in body.split("&"))
            if key
        }
    if request.content_type == "application/json":
        value = json_parse_object(request.body)
        if value is None:
            return None
        if any(isinstance(item, (dict, list)) for item in value.values()):
            return None
        return dict(value)
    return None


def _replace_url_query(request: HttpRequest, query: str) -> HttpRequest:
    parsed = urlsplit(request.target)
    result = request.clone()
    result.target = f"{parsed.path or '/'}?{query}" if query else (parsed.path or "/")
    return result


def _insert_pair(value: str, pair: str, *, first: bool) -> str:
    if first:
        return f"{pair}&{value}" if value else pair
    return f"{value}&{pair}" if value else pair


def _decode_key(raw: str) -> str:
    return unquote_plus(raw.replace("+", "%2B"))


def _escape_multipart_name(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


def _multipart_part(boundary: str, name: str, value: str) -> list[bytes]:
    return [
        f"--{boundary}\r\n".encode("ascii"),
        (
            f'Content-Disposition: form-data; name="{_escape_multipart_name(name)}"'
            "\r\n\r\n"
        ).encode("utf-8"),
        value.encode("utf-8"),
        b"\r\n",
    ]

