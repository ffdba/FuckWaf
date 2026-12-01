from __future__ import annotations

import re
from dataclasses import dataclass

from .model import HttpRequest
from .semantics import RequestSemantics, SemanticField
from .vulnplugins import build_plugin


ATTACK_NAMES = {
    "sqli": "SQL 注入",
    "xss": "反射型 XSS",
    "cmd": "命令注入",
    "traversal": "路径穿越",
    "ssrf": "SSRF",
    "ssti": "服务端模板注入",
}


@dataclass(frozen=True)
class AttackHypothesis:
    vuln: str
    field: str
    location: str
    confidence: int
    reason: str


@dataclass(frozen=True)
class AttackPlan:
    hypotheses: list[AttackHypothesis]
    fields: list[str]


def plan_attacks(
    request: HttpRequest,
    semantics: RequestSemantics,
    *,
    requested_field: str | None = None,
    requested_type: str = "auto",
    max_fields: int = 2,
    max_families_per_field: int = 3,
) -> AttackPlan:
    fields = select_fields(semantics, requested_field, max_fields=max_fields)
    hypotheses: list[AttackHypothesis] = []
    seen: set[tuple[str, str, str]] = set()
    for field in fields:
        families = (
            [(requested_type, 100, "用户指定漏洞类型")]
            if requested_type != "auto"
            else infer_families(request, field)
        )
        for vuln, confidence, reason in families[:max_families_per_field]:
            if vuln not in ATTACK_NAMES:
                continue
            key = (vuln, field.name, field.location)
            if key in seen:
                continue
            seen.add(key)
            hypotheses.append(
                AttackHypothesis(
                    vuln=vuln,
                    field=field.name,
                    location=field.location,
                    confidence=confidence,
                    reason=reason,
                )
            )
    return AttackPlan(
        hypotheses=hypotheses,
        fields=[field.name for field in fields],
    )


def select_fields(
    semantics: RequestSemantics,
    requested_field: str | None,
    *,
    max_fields: int,
) -> list[SemanticField]:
    if requested_field:
        for field in semantics.fields:
            if field.name == requested_field:
                return [field]
        return [
            SemanticField(
                name=requested_field,
                location=_guess_location(semantics, requested_field),
                value_preview="",
                priority=80,
                tags=["manual"],
                reason="用户指定参数",
            )
        ]
    candidates = [
        field
        for field in semantics.candidates
        if not ({"csrf", "auth"} & set(field.tags))
        and field.location in {"query", "form", "json", "cookie", "header"}
    ]
    return candidates[: max(1, max_fields)]


def infer_families(
    request: HttpRequest,
    field: SemanticField,
) -> list[tuple[str, int, str]]:
    name = field.name.lower()
    tokens = set(filter(None, re.split(r"[^a-z0-9]+", name)))
    path = request.target.split("?", 1)[0].lower()
    candidates: list[tuple[str, int, str]] = []

    def add(vuln: str, confidence: int, reason: str) -> None:
        if all(item[0] != vuln for item in candidates):
            candidates.append((vuln, confidence, reason))

    if path.endswith("/file") or "/file/" in path:
        add("traversal", 99, "Endpoint 是文件读取接口")
    if path.endswith("/fetch") or "/proxy" in path:
        add("ssrf", 98, "Endpoint 具有服务端抓取特征")
    if path.endswith("/cmd") or "/exec" in path or "/shell" in path:
        add("cmd", 99, "Endpoint 具有命令执行特征")
    if path.endswith("/render") or "/template" in path:
        add("ssti", 98, "Endpoint 具有模板渲染特征")
    if path.endswith("/search") or "/search/" in path:
        add("xss", 96, "搜索接口通常反射输入")
        add("sqli", 78, "搜索接口可能使用 SQL 查询")
    if path.endswith("/product") or "/product/" in path:
        add("sqli", 88, "商品查询接口常见 SQL 参数")

    if tokens & {"file", "filename", "filepath", "path", "folder", "dir"}:
        add("traversal", 98, "参数名表示文件或路径")
    if tokens & {"url", "uri", "callback", "redirect", "target", "webhook"}:
        add("ssrf", 96, "参数名表示外部 URL 或回调地址")
    if tokens & {"cmd", "command", "exec", "execute", "shell"}:
        add("cmd", 98, "参数名表示命令")
    if tokens & {"tpl", "template", "view", "theme"}:
        add("ssti", 98, "参数名表示模板")
    if tokens & {"q", "query", "search", "keyword", "filter"}:
        add("xss", 92, "搜索参数通常会反射到响应")
        add("sqli", 76, "查询参数可能进入 SQL 语句")
    if (
        tokens & {"id", "uid", "pid", "gid"}
        or name.endswith("_id")
        or name.endswith("id")
    ):
        add("sqli", 94, "参数名具有数据库标识符特征")
    if name == "name" or tokens & {"name", "title", "label"}:
        add("traversal", 82, "name 参数常用于文件或业务对象名称")
        add("xss", 68, "name 参数可能反射到 HTML")

    if not candidates:
        add("xss", 58, "通用输入反射测试")
        add("sqli", 55, "通用数据库查询测试")
    return candidates


def plugin_probes(vuln: str, marker: str):
    if vuln not in ATTACK_NAMES or vuln == "sqli":
        raise ValueError(f"no generic plugin for {vuln}")
    return build_plugin(vuln, marker).payloads


def verify_xss_in_browser(
    url: str,
    marker: str,
    *,
    timeout_seconds: float = 8.0,
    method: str = "GET",
    html: str | None = None,
) -> dict[str, object]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {
            "executed": False,
            "available": False,
            "error": "Playwright Python package is not installed",
        }

    dialogs: list[str] = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()

            def handle_dialog(dialog) -> None:
                dialogs.append(dialog.message)
                dialog.dismiss()

            page.on("dialog", handle_dialog)
            if method.upper() == "GET" and url:
                page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=timeout_seconds * 1000,
                )
            elif html is not None:
                page.set_content(html, wait_until="domcontentloaded")
            else:
                raise ValueError("XSS browser oracle requires a GET URL or response HTML")
            page.wait_for_timeout(800)
            title = page.title()
            body = page.content()
            browser.close()
        executed = bool(dialogs) or marker in title or marker in body
        return {
            "executed": executed,
            "available": True,
            "dialogs": dialogs,
            "title": title,
            "error": None,
        }
    except Exception as exc:
        return {
            "executed": False,
            "available": False,
            "dialogs": dialogs,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _guess_location(semantics: RequestSemantics, name: str) -> str:
    for field in semantics.fields:
        if field.name == name:
            return field.location
    return "query"
