from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .model import HttpRequest


HIGH_VALUE_NAMES = {
    "id",
    "q",
    "query",
    "search",
    "name",
    "user",
    "username",
    "user_name",
    "email",
    "url",
    "uri",
    "path",
    "file",
    "filename",
    "cmd",
    "command",
    "exec",
    "template",
    "tpl",
    "redirect",
    "callback",
    "next",
    "return",
}
CSRF_NAMES = {"csrf", "_csrf", "token", "_token", "nonce", "authenticity_token"}
AUTH_NAMES = {"password", "passwd", "pwd", "secret", "api_key", "apikey"}


@dataclass
class SemanticField:
    name: str
    location: str
    value_preview: str
    priority: int
    tags: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class RequestSemantics:
    method: str
    scheme: str
    host: str
    path: str
    query: str
    url: str
    content_type: str
    content_encoding: str
    body_kind: str
    body_length: int
    fields: list[SemanticField] = field(default_factory=list)
    headers: list[dict[str, str]] = field(default_factory=list)
    cookies: list[SemanticField] = field(default_factory=list)
    duplicate_names: list[dict[str, str]] = field(default_factory=list)
    protocol_notes: list[str] = field(default_factory=list)

    @property
    def candidates(self) -> list[SemanticField]:
        return sorted(
            [item for item in self.fields if item.priority >= 50],
            key=lambda item: item.priority,
            reverse=True,
        )


def analyze_request_semantics(request: HttpRequest) -> RequestSemantics:
    parsed = urlsplit(request.target)
    fields: list[SemanticField] = []
    duplicate_keys: dict[tuple[str, str], int] = {}

    def add_field(name: str, location: str, value: Any) -> None:
        text = str(value)
        key = (name, location)
        duplicate_keys[key] = duplicate_keys.get(key, 0) + 1
        fields.append(
            SemanticField(
                name=name,
                location=location,
                value_preview=text[:300],
                priority=_priority(name, location),
                tags=_tags(name, location),
                reason=_reason(name, location),
            )
        )

    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        add_field(name, "query", value)

    body_kind = _body_kind(request)
    if body_kind == "form":
        body = request.body.decode("latin-1", errors="replace")
        for name, value in parse_qsl(body, keep_blank_values=True):
            add_field(name, "form", value)
    elif body_kind == "json":
        try:
            value = json.loads(request.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            value = None
        for path, item in _flatten_json(value):
            add_field(path, "json", item)
    elif body_kind == "multipart":
        text = request.body.decode("latin-1", errors="replace")
        for match in re.finditer(
            r'Content-Disposition:\s*form-data;\s*name="([^"]+)"',
            text,
            flags=re.IGNORECASE,
        ):
            add_field(match.group(1), "multipart", "<multipart field>")

    cookies: list[SemanticField] = []
    cookie_header = request.get_header("cookie") or ""
    for part in cookie_header.split(";"):
        name, separator, value = part.strip().partition("=")
        if separator and name:
            field = SemanticField(
                name=name,
                location="cookie",
                value_preview=value[:300],
                priority=_priority(name, "cookie"),
                tags=_tags(name, "cookie"),
                reason=_reason(name, "cookie"),
            )
            cookies.append(field)
            fields.append(field)

    duplicates = [
        {"name": name, "location": location, "count": count}
        for (name, location), count in duplicate_keys.items()
        if count > 1
    ]
    notes = _protocol_notes(request)
    header_payload = [
        {
            "name": name,
            "value_preview": value[:200],
            "category": _header_category(name),
        }
        for name, value in request.headers
    ]
    return RequestSemantics(
        method=request.method,
        scheme=request.scheme,
        host=request.host,
        path=parsed.path or "/",
        query=parsed.query,
        url=request.url,
        content_type=request.content_type,
        content_encoding=(request.get_header("content-encoding") or "").lower(),
        body_kind=body_kind,
        body_length=len(request.body),
        fields=fields,
        headers=header_payload,
        cookies=cookies,
        duplicate_names=duplicates,
        protocol_notes=notes,
    )


def write_semantic_report(
    semantics: RequestSemantics,
    output_dir: str | Path,
) -> dict[str, Path]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    json_path = output / "request-semantics.json"
    markdown_path = output / "request-semantics.md"
    json_path.write_text(
        json.dumps(asdict(semantics), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    lines = [
        "# 请求语义分析",
        "",
        f"- URL：`{semantics.url}`",
        f"- 方法：`{semantics.method}`",
        f"- Host：`{semantics.host}`",
        f"- Body 类型：`{semantics.body_kind}`",
        f"- Content-Type：`{semantics.content_type or '-'}`",
        f"- Content-Encoding：`{semantics.content_encoding or '-'}`",
        f"- Body 长度：{semantics.body_length}",
        "",
        "## 候选参数",
        "",
        "| 参数 | 位置 | 优先级 | 标签 | 值预览 |",
        "|---|---|---:|---|---|",
    ]
    for item in semantics.candidates:
        lines.append(
            f"| {item.name} | {item.location} | {item.priority} | "
            f"{', '.join(item.tags) or '-'} | `{item.value_preview}` |"
        )
    if not semantics.candidates:
        lines.append("| - | - | - | - | no high-priority fields |")
    lines.extend(["", "## 重复参数", ""])
    if semantics.duplicate_names:
        for item in semantics.duplicate_names:
            lines.append(
                f"- `{item['name']}` ({item['location']}) x{item['count']}"
            )
    else:
        lines.append("- 无")
    lines.extend(["", "## 协议观察", ""])
    lines.extend(f"- {item}" for item in semantics.protocol_notes)
    if not semantics.protocol_notes:
        lines.append("- 无")
    lines.append("")
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return {"json": json_path, "markdown": markdown_path}


def _body_kind(request: HttpRequest) -> str:
    content_type = request.content_type
    if content_type == "application/x-www-form-urlencoded":
        return "form"
    if content_type == "application/json":
        return "json"
    if content_type == "multipart/form-data":
        return "multipart"
    if not request.body:
        return "empty"
    return "raw"


def _priority(name: str, location: str) -> int:
    lower = name.lower()
    if lower in CSRF_NAMES or lower in AUTH_NAMES:
        return 10
    if lower in HIGH_VALUE_NAMES:
        return 90
    if location in {"query", "form", "json", "raw"}:
        return 60
    if location in {"cookie", "header"}:
        return 45
    return 30


def _tags(name: str, location: str) -> list[str]:
    lower = name.lower()
    tags = [location]
    if lower in CSRF_NAMES:
        tags.append("csrf")
    if lower in AUTH_NAMES:
        tags.append("auth")
    if lower in HIGH_VALUE_NAMES:
        tags.append("high-value")
    if location in {"cookie", "header"}:
        tags.append("secondary")
    return tags


def _reason(name: str, location: str) -> str:
    lower = name.lower()
    if lower in CSRF_NAMES:
        return "通常用于请求完整性，不建议作为业务注入点"
    if lower in AUTH_NAMES:
        return "认证或敏感字段，测试时注意账号锁定和凭据安全"
    if lower in HIGH_VALUE_NAMES:
        return "常见业务查询或注入候选参数"
    return f"{location} 参数"


def _flatten_json(value: Any, prefix: str = "") -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        output: list[tuple[str, Any]] = []
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            output.extend(_flatten_json(item, path))
        return output
    if isinstance(value, list):
        output = []
        for index, item in enumerate(value):
            output.extend(_flatten_json(item, f"{prefix}[{index}]"))
        return output
    return [(prefix, value)] if prefix else []


def _protocol_notes(request: HttpRequest) -> list[str]:
    notes: list[str] = []
    transfer = (request.get_header("transfer-encoding") or "").lower()
    if "chunked" in transfer:
        notes.append("使用 Transfer-Encoding: chunked")
    if request.get_header("content-encoding"):
        notes.append(
            f"使用 Content-Encoding: {request.get_header('content-encoding')}"
        )
    content_types = request.header_values("content-type")
    if len(content_types) > 1:
        notes.append(f"存在 {len(content_types)} 个 Content-Type Header")
    content_lengths = request.header_values("content-length")
    if len(content_lengths) > 1:
        notes.append(f"存在 {len(content_lengths)} 个 Content-Length Header")
    if request.get_header("x-forwarded-for") or request.get_header("forwarded"):
        notes.append("存在代理来源 IP Header")
    if not notes:
        notes.append("未发现特殊传输或解析 Header")
    return notes


def _header_category(name: str) -> str:
    lower = name.lower()
    if lower in {"authorization", "proxy-authorization", "x-api-key"}:
        return "auth"
    if lower in {
        "x-forwarded-for",
        "x-real-ip",
        "true-client-ip",
        "forwarded",
    }:
        return "proxy"
    if lower in {"content-type", "content-length", "transfer-encoding", "content-encoding"}:
        return "parser"
    return "normal"
