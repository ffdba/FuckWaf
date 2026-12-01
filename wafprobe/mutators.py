from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from itertools import count
from urllib.parse import quote, quote_plus, urlsplit

from .model import HttpRequest
from .parameters import (
    ParameterTarget,
    append_body_padding,
    append_padding_parameter,
    duplicate_json_key_escaped,
    duplicate_parameter,
    duplicate_parameter_across_locations,
    move_query_parameter_to_body,
    replace_content_as_form,
    replace_content_as_json,
    replace_content_as_multipart,
    replace_content_as_multipart_duplicate,
    set_absolute_target,
    set_parameter,
    with_content_type,
)
from .transforms import TRANSFORM_BY_NAME, PayloadTransform
from .wafprofiles import WAF_PROFILES, WafProfile, order_transforms


PROFILE_TRANSFORMS = {
    "quick": (
        "identity",
        "raw-syntax",
        "double-url",
        "html-hex",
        "mixed-case",
    ),
    "balanced": (
        "identity",
        "raw-syntax",
        "double-url",
        "html-decimal",
        "html-hex",
        "fullwidth",
        "js-unicode",
        "unicode-percent",
        "mixed-case",
        "sql-comments",
    ),
    "deep": tuple(TRANSFORM_BY_NAME.keys()),
}


@dataclass
class Variant:
    id: str
    category: str
    description: str
    request: HttpRequest
    payload_text: str
    tags: tuple[str, ...] = ()
    chunked: bool = False
    chunk_size: int | None = None
    chunk_style: str = "standard"
    gzip_body: bool = False
    deflate_body: bool = False
    extra_headers: tuple[tuple[str, str], ...] = field(default_factory=tuple)


class VariantFactory:
    def __init__(
        self,
        profile: str = "balanced",
        waf: str = "generic",
        *,
        include_padding: bool = True,
    ) -> None:
        if profile not in PROFILE_TRANSFORMS:
            raise ValueError(f"unknown profile: {profile}")
        self.profile = profile
        self.waf_profile: WafProfile = WAF_PROFILES.get(waf, WAF_PROFILES["generic"])
        self.include_padding = include_padding
        self.transform_names = order_transforms(
            PROFILE_TRANSFORMS[profile], self.waf_profile
        )

    def build(
        self,
        request: HttpRequest,
        target: ParameterTarget,
        payload: str,
    ) -> list[Variant]:
        ids = count(1)
        variants: list[Variant] = []
        # Positive control: exact payload in its original parameter and format.
        control = set_parameter(request, target, payload, encoding="once")
        variants.append(
            Variant(
                id=f"v{next(ids):03d}",
                category="control",
                description="未变异 payload，用作 WAF 阳性对照",
                request=control,
                payload_text=payload,
                tags=("control",),
            )
        )

        if self.include_padding and self.waf_profile.key in {"ai", "ml"}:
            variants.extend(self._ai_context_variants(request, target, payload, ids))

        for name in self.transform_names:
            transform = TRANSFORM_BY_NAME[name]
            transformed = self._render(transform, payload, target)
            if transformed is None:
                continue
            text, encoding = transformed
            mutated = set_parameter(request, target, text, encoding=encoding)
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category=transform.category,
                    description=transform.description,
                    request=mutated,
                    payload_text=text,
                    tags=(transform.name, target.location),
                )
            )

        variants.extend(self._placement_variants(request, target, payload, ids))
        variants.extend(self._transport_variants(request, target, payload, ids))
        variants.extend(self._product_variants(request, target, payload, ids))

        if self.profile == "deep":
            variants.extend(self._deep_variants(request, target, payload, ids))
        if not self.include_padding:
            variants = [
                variant
                for variant in variants
                if variant.category != "size"
                and "padding" not in variant.tags
                and "body-window" not in variant.tags
                and "ai-context-window" not in variant.tags
                and "ml-context-window" not in variant.tags
            ]
        for variant in variants:
            variant.tags = variant.tags + (f"waf:{self.waf_profile.key}",)
        return prioritize_variants(variants, self.waf_profile.key)

    def _ai_context_variants(
        self,
        request: HttpRequest,
        target: ParameterTarget,
        payload: str,
        ids: object,
    ) -> list[Variant]:
        base = set_parameter(request, target, payload, encoding="once")
        if target.location == "query":
            moved = move_query_parameter_to_body(
                request,
                target,
                payload,
                body_format="form",
            )
            if moved is None:
                return []
            base = moved

        variants: list[Variant] = []
        sizes = self.waf_profile.context_window_sizes
        category = (
            "ml-context-window"
            if self.waf_profile.key == "ml"
            else "ai-context-window"
        )
        for size in sizes:
            pad = "A" * size
            if base.content_type == "application/x-www-form-urlencoded":
                padded = base.clone()
                padded.body = (
                    f"__wafprobe_ai_pad={pad}&".encode("ascii")
                    + base.body
                )
            elif base.content_type == "application/json":
                padded = append_body_padding(base, size=size, position="before")
                if padded is None:
                    continue
            else:
                continue
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category=category,
                    description=(
                        f"在 payload 前放置 {size // 1024}KB 良性填充，"
                        "测试 AI 检查窗口截断"
                    ),
                    request=padded,
                    payload_text=payload,
                    tags=(
                        category,
                        "body-padding-before",
                        f"{size // 1024}kb",
                        target.location,
                    ),
                )
            )
        return variants

    def combine(
        self,
        bases: list[Variant],
        *,
        max_variants: int = 12,
    ) -> list[Variant]:
        if max_variants <= 0 or not bases:
            return []

        sequences: list[tuple[str, ...]] = []
        first_ops = self.waf_profile.combo_priority[:4]
        for first in first_ops:
            for second in self.waf_profile.combo_priority:
                if first != second:
                    sequences.append((first, second))
        sequences.extend(
            (operation,) for operation in self.waf_profile.combo_priority
        )

        ids = count(1)
        variants: list[Variant] = []
        seen: set[str] = set()
        for base in bases[:3]:
            for sequence in sequences:
                composed = base
                for operation in sequence:
                    composed = self._apply_operation(composed, operation, ids)
                    if composed is None:
                        break
                if composed is None:
                    continue
                composed.tags = composed.tags + ("adaptive", f"base:{base.id}")
                key = variant_fingerprint(composed)
                if key in seen:
                    continue
                seen.add(key)
                variants.append(composed)
                if len(variants) >= max_variants:
                    return variants
        return variants

    def build_strategy(
        self,
        request: HttpRequest,
        target: ParameterTarget,
        payload: str,
        strategy: str,
    ) -> Variant:
        operations = [part.strip().lower() for part in strategy.split("+") if part.strip()]
        if not operations:
            raise ValueError("strategy must contain at least one operation")

        ids = count(1)
        variant = Variant(
            id="s000",
            category="strategy",
            description="request with original safe value",
            request=request.clone(),
            payload_text=payload,
        )
        for operation in operations:
            if operation in {"cross-body", "cross-query", "cross-location"}:
                location = {
                    "cross-body": "form",
                    "cross-query": "query",
                    "cross-location": "both",
                }[operation]
                mutated = duplicate_parameter_across_locations(
                    request,
                    target,
                    payload,
                    payload_location=location,
                )
                if mutated is None:
                    raise ValueError(
                        f"strategy {operation!r} requires a query or form parameter"
                    )
                variant = Variant(
                    id=f"s{next(ids):03d}",
                    category="parser-differential",
                    description=f"duplicate parameter across containers ({location})",
                    request=mutated,
                    payload_text=payload,
                    tags=(operation, "cross-location", target.location),
                )
                continue

            if operation == "json-escaped-key":
                mutated = duplicate_json_key_escaped(request, target.name, payload)
                if mutated is None:
                    raise ValueError("json-escaped-key requires a JSON object body")
                variant = Variant(
                    id=f"s{next(ids):03d}",
                    category="parser-differential",
                    description="append escaped duplicate JSON key",
                    request=mutated,
                    payload_text=payload,
                    tags=("json-escaped-key", "duplicate-key", "json"),
                )
                continue

            if operation == "multipart-duplicate":
                boundary = "----WAFProbeStrategyBoundary"
                mutated = replace_content_as_multipart_duplicate(
                    request,
                    target,
                    payload,
                    boundary=boundary,
                )
                if mutated is None:
                    raise ValueError(
                        "multipart-duplicate requires form or scalar JSON input"
                    )
                variant = Variant(
                    id=f"s{next(ids):03d}",
                    category="parser-differential",
                    description="send attack value in duplicate multipart field",
                    request=mutated,
                    payload_text=payload,
                    tags=("multipart-duplicate", "duplicate-field", "multipart"),
                )
                continue

            if operation in {"query-to-form", "query-to-json"}:
                body_format = operation.removeprefix("query-to-")
                mutated = move_query_parameter_to_body(
                    request,
                    target,
                    payload,
                    body_format=body_format,
                )
                if mutated is None:
                    raise ValueError(f"{operation} requires a query parameter")
                variant = Variant(
                    id=f"s{next(ids):03d}",
                    category="method-conversion",
                    description=f"move query parameter into POST {body_format} body",
                    request=mutated,
                    payload_text=payload,
                    tags=("method-conversion", operation, body_format),
                )
                continue

            if operation in {"form", "json", "multipart"}:
                if operation == "form":
                    mutated = replace_content_as_form(request, target, payload)
                elif operation == "json":
                    mutated = replace_content_as_json(request, target, payload)
                else:
                    mutated = replace_content_as_multipart(
                        request,
                        target,
                        payload,
                        boundary="----WAFProbeStrategyBoundary",
                    )
                if mutated is None:
                    raise ValueError(f"strategy {operation!r} requires structured body input")
                variant = Variant(
                    id=f"s{next(ids):03d}",
                    category="content-type",
                    description=f"switch parameter container to {operation}",
                    request=mutated,
                    payload_text=payload,
                    tags=(operation, "content-type"),
                )
                continue

            base = variant.request if variant.id != "s000" else set_parameter(
                variant.request,
                target,
                payload,
                encoding="once",
            )
            base_variant = Variant(
                id=variant.id,
                category=variant.category,
                description=variant.description,
                request=base,
                payload_text=payload,
                tags=variant.tags,
                chunked=variant.chunked,
                chunk_size=variant.chunk_size,
                chunk_style=variant.chunk_style,
                gzip_body=variant.gzip_body,
                deflate_body=variant.deflate_body,
                extra_headers=variant.extra_headers,
            )
            mutated = self._apply_operation(base_variant, operation, ids)
            if mutated is None:
                raise ValueError(f"strategy operation {operation!r} is not applicable")
            variant = mutated

        variant.id = "s999"
        variant.description = f"strategy {strategy}"
        return variant

    def _render(
        self,
        transform: PayloadTransform,
        payload: str,
        target: ParameterTarget,
    ) -> tuple[str, str] | None:
        if target.location == "json":
            if transform.name in {"raw-syntax", "double-url", "sql-comments"}:
                if transform.name != "sql-comments":
                    return None
            if transform.name == "js-unicode":
                return transform.apply(payload)
        return transform.apply(payload)

    def _placement_variants(
        self,
        request: HttpRequest,
        target: ParameterTarget,
        payload: str,
        ids: object,
    ) -> list[Variant]:
        variants: list[Variant] = []
        if target.location in {"query", "form", "json", "cookie"}:
            for first, label in ((False, "append"), (True, "prepend")):
                try:
                    mutated = duplicate_parameter(request, target, payload, first=first)
                except ValueError:
                    continue
                variants.append(
                    Variant(
                        id=f"v{next(ids):03d}",
                        category="hpp",
                        description=f"重复参数/HPP：payload {label}",
                        request=mutated,
                        payload_text=payload,
                        tags=("hpp", label, target.location),
                    )
                )

        json_variant = replace_content_as_json(request, target, payload)
        if json_variant is not None:
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="content-type",
                    description="将参数容器切换为 application/json",
                    request=json_variant,
                    payload_text=payload,
                    tags=("content-type", "json"),
                )
            )

        form_variant = replace_content_as_form(request, target, payload)
        if form_variant is not None:
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="content-type",
                    description="将参数容器切换为 application/x-www-form-urlencoded",
                    request=form_variant,
                    payload_text=payload,
                    tags=("content-type", "form"),
                )
            )

        boundary = "----WAFProbe7MA4YWxkTrZu0gW"
        multipart_variant = replace_content_as_multipart(
            request, target, payload, boundary=boundary
        )
        if multipart_variant is not None:
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="content-type",
                    description="将参数容器切换为 multipart/form-data",
                    request=multipart_variant,
                    payload_text=payload,
                    tags=("content-type", "multipart"),
                )
            )

        if target.location == "query":
            for body_format in ("form", "json"):
                moved = move_query_parameter_to_body(
                    request,
                    target,
                    payload,
                    body_format=body_format,
                )
                if moved is None:
                    continue
                for encoding in ("identity", "gzip", "deflate"):
                    variants.append(
                        Variant(
                            id=f"v{next(ids):03d}",
                            category="method-conversion",
                            description=(
                                f"将 GET 查询参数迁移到 POST {body_format} 正文"
                                + (f"，并使用 {encoding}" if encoding != "identity" else "")
                            ),
                            request=moved,
                            payload_text=payload,
                            tags=(
                                "method-conversion",
                                f"query-to-{body_format}",
                                "post",
                                encoding,
                            ),
                            gzip_body=encoding == "gzip",
                            deflate_body=encoding == "deflate",
                        )
                    )

        if request.body:
            text_plain = with_content_type(
                set_parameter(request, target, payload, encoding="once"),
                "text/plain",
            )
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="content-type",
                    description="保留原正文格式但声明为 text/plain",
                    request=text_plain,
                    payload_text=payload,
                    tags=("content-type", "text-plain"),
                )
            )
            if target.location == "form":
                charset_form = with_content_type(
                    set_parameter(request, target, payload, encoding="once"),
                    "application/x-www-form-urlencoded; charset=UTF-8",
                )
                variants.append(
                    Variant(
                        id=f"v{next(ids):03d}",
                        category="content-type",
                        description="为表单正文添加 charset=UTF-8",
                        request=charset_form,
                        payload_text=payload,
                        tags=("content-type", "form-charset"),
                    )
                )
        return variants

    def _transport_variants(
        self,
        request: HttpRequest,
        target: ParameterTarget,
        payload: str,
        ids: object,
    ) -> list[Variant]:
        variants: list[Variant] = []
        body_variant = set_parameter(request, target, payload, encoding="once")
        if body_variant.body:
            chunk_sizes = self.waf_profile.chunk_sizes
            if self.profile == "quick":
                chunk_sizes = chunk_sizes[:1]
            elif self.profile == "balanced":
                chunk_sizes = chunk_sizes[:3]
            for chunk_size in chunk_sizes:
                variants.append(
                    Variant(
                        id=f"v{next(ids):03d}",
                        category="transport",
                        description=(
                            "HTTP/1.1 Transfer-Encoding: chunked "
                            f"分块发送，每块 {chunk_size} 字节"
                        ),
                        request=body_variant,
                        payload_text=payload,
                        tags=("chunked", f"chunked-{chunk_size}"),
                        chunked=True,
                        chunk_size=chunk_size,
                    )
                )
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="transport",
                    description="gzip 压缩请求体并设置 Content-Encoding",
                    request=body_variant,
                    payload_text=payload,
                    tags=("gzip",),
                    gzip_body=True,
                )
            )
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="transport",
                    description="deflate 压缩请求体并设置 Content-Encoding",
                    request=body_variant,
                    payload_text=payload,
                    tags=("deflate",),
                    deflate_body=True,
                )
            )
            chunk_size = self.waf_profile.chunk_sizes[0]
            for style, description in (
                ("extension", "Chunk 扩展参数"),
                ("trailer", "Chunk Trailer"),
                ("lowercase", "小写 Chunk 长度"),
                ("padded", "前导零 Chunk 长度"),
            ):
                variants.append(
                    Variant(
                        id=f"v{next(ids):03d}",
                        category="transport",
                        description=(
                            f"HTTP/1.1 chunked {description}，每块 {chunk_size} 字节"
                        ),
                        request=body_variant,
                        payload_text=payload,
                        tags=("chunked", f"chunked-{style}", f"chunk-size-{chunk_size}"),
                        chunked=True,
                        chunk_size=chunk_size,
                        chunk_style=style,
                    )
                )

        ip_headers = (
            ("X-Forwarded-For", "127.0.0.1"),
            ("X-Real-IP", "127.0.0.1"),
            ("True-Client-IP", "127.0.0.1"),
            ("Forwarded", "for=127.0.0.1"),
        )
        for header, value in ip_headers[: 2 if self.profile == "quick" else 4]:
            source_ip_request = body_variant.clone()
            source_ip_request.set_header(header, value)
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="source-ip",
                    description=f"添加 {header} 测试来源 IP 规则差异",
                    request=source_ip_request,
                    payload_text=payload,
                    tags=("source-ip", header.lower()),
                )
            )
        return variants

    def _deep_variants(
        self,
        request: HttpRequest,
        target: ParameterTarget,
        payload: str,
        ids: object,
    ) -> list[Variant]:
        variants: list[Variant] = []
        base = set_parameter(request, target, payload, encoding="once")
        padded = append_padding_parameter(base, size=8192)
        variants.append(
            Variant(
                id=f"v{next(ids):03d}",
                category="size",
                description="追加 8KB 参数，测试 WAF 正文/URL 长度检查窗口",
                request=padded,
                payload_text=payload,
                tags=("padding", "8kb"),
            )
        )

        for label, mutate in (
            ("insert-double-slash", lambda path: "/" + path if path.startswith("/") else "/" + path),
            ("insert-dot-segment", lambda path: "/." + path if path.startswith("/") else "/." + path),
            ("trailing-dot", lambda path: path + "."),
            ("semicolon-tail", lambda path: path + ";wafprobe"),
        ):
            variant = base.clone()
            parsed = urlsplit(variant.target)
            path = mutate(parsed.path or "/")
            variant.target = f"{path}?{parsed.query}" if parsed.query else path
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="path",
                    description=f"路径规范化差异：{label}",
                    request=variant,
                    payload_text=payload,
                    tags=("path", label),
                )
            )

        override = base.clone()
        override.set_header("X-HTTP-Method-Override", "PUT")
        variants.append(
            Variant(
                id=f"v{next(ids):03d}",
                category="method",
                description="添加 X-HTTP-Method-Override 测试方法规则差异",
                request=override,
                payload_text=payload,
                tags=("method-override",),
            )
        )
        return variants

    def _product_variants(
        self,
        request: HttpRequest,
        target: ParameterTarget,
        payload: str,
        ids: object,
    ) -> list[Variant]:
        variants: list[Variant] = []
        base = set_parameter(request, target, payload, encoding="once")

        case_variant = _alternate_parser_header_case(base)
        variants.append(
            Variant(
                id=f"v{next(ids):03d}",
                category="header-parser",
                description="交替修改 Content-Type 等解析关键 Header 的大小写",
                request=case_variant,
                payload_text=payload,
                tags=("header-case", self.waf_profile.key),
            )
        )

        if target.location in {"form", "json"} and base.body:
            padding_sizes = self.waf_profile.body_padding_sizes
            for size in padding_sizes:
                padded = append_body_padding(base, size=size)
                if padded is None:
                    continue
                variants.append(
                    Variant(
                        id=f"v{next(ids):03d}",
                        category="size",
                        description=f"追加 {size // 1024}KB 正文噪声，测试正文检查窗口",
                        request=padded,
                        payload_text=payload,
                        tags=("body-padding", f"{size // 1024}kb", "body-window"),
                    )
                )
            if self.profile == "deep":
                padded_before = append_body_padding(
                    base, size=padding_sizes[0], position="before"
                )
                if padded_before is not None:
                    variants.append(
                        Variant(
                            id=f"v{next(ids):03d}",
                            category="size",
                            description=(
                                f"在 payload 前插入 {padding_sizes[0] // 1024}KB "
                                "正文噪声，测试前置窗口"
                            ),
                            request=padded_before,
                            payload_text=payload,
                            tags=(
                                "body-padding",
                                "body-padding-before",
                                f"{padding_sizes[0] // 1024}kb",
                            ),
                        )
                    )

        if target.location == "json" and self.profile != "quick":
            utf16 = base.clone()
            utf16.set_header("Content-Type", "application/json; charset=utf-16le")
            utf16.body = b"\xff\xfe" + base.body.decode("utf-8").encode("utf-16-le")
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="charset",
                    description="将 JSON 正文改为带 BOM 的 UTF-16LE",
                    request=utf16,
                    payload_text=payload,
                    tags=("charset", "utf-16le", "json"),
                )
            )

        if self.profile == "deep" and self.waf_profile.key in {
            "safeline",
            "aliyun",
            "tencent",
            "huawei",
        }:
            absolute = set_absolute_target(base)
            variants.append(
                Variant(
                    id=f"v{next(ids):03d}",
                    category="request-line",
                    description="使用 absolute-form 请求目标测试代理/WAF 路径解析差异",
                    request=absolute,
                    payload_text=payload,
                    tags=("absolute-uri", "request-target"),
                )
            )
        return variants

    def _apply_operation(
        self,
        variant: Variant,
        operation: str,
        ids: object,
    ) -> Variant | None:
        if not _operation_applicable(variant, operation):
            return None

        request = variant.request.clone()
        chunked = variant.chunked
        chunk_size = variant.chunk_size
        chunk_style = variant.chunk_style
        gzip_body = variant.gzip_body
        deflate_body = variant.deflate_body

        if operation == "header-case":
            request = _alternate_parser_header_case(request)
        elif operation == "source-ip":
            request.set_header("X-Forwarded-For", "127.0.0.1")
        elif operation.startswith("body-padding-"):
            size_kb = int(operation.rsplit("-", 1)[1].rstrip("k"))
            padded = append_body_padding(request, size=size_kb * 1024)
            if padded is None:
                return None
            request = padded
        elif operation.startswith("prefix-"):
            size_kb = int(operation.rsplit("-", 1)[1].rstrip("k"))
            padded = append_body_padding(
                request,
                size=size_kb * 1024,
                position="before",
            )
            if padded is None:
                return None
            request = padded
        elif operation.startswith("chunked-"):
            parts = operation.split("-")
            if len(parts) == 3 and parts[1] in {"extension", "trailer", "lowercase", "padded"}:
                chunk_style = parts[1]
                size = int(parts[2])
            else:
                chunk_style = "standard"
                size = int(parts[-1])
            chunked = True
            chunk_size = size
        elif operation == "gzip":
            gzip_body = True
        elif operation == "deflate":
            deflate_body = True
        elif operation == "absolute-uri":
            request = set_absolute_target(request)
        else:
            return None

        return Variant(
            id=f"a{next(ids):03d}",
            category="adaptive-combo",
            description=f"{variant.description} + {operation}",
            request=request,
            payload_text=variant.payload_text,
            tags=variant.tags + (operation,),
            chunked=chunked,
            chunk_size=chunk_size,
            chunk_style=chunk_style,
            gzip_body=gzip_body,
            deflate_body=deflate_body,
            extra_headers=variant.extra_headers,
        )


def _alternate_parser_header_case(request: HttpRequest) -> HttpRequest:
    result = request.clone()
    parser_headers = {
        "content-type",
        "content-length",
        "transfer-encoding",
        "cookie",
        "authorization",
        "x-forwarded-for",
    }
    headers: list[tuple[str, str]] = []
    for name, value in result.headers:
        if name.lower() in parser_headers:
            name = "".join(
                char.upper() if char_index % 2 == 0 else char.lower()
                for char_index, char in enumerate(name)
            )
        headers.append((name, value))
    result.headers = headers
    return result


def _operation_applicable(variant: Variant, operation: str) -> bool:
    tags = set(variant.tags)
    has_body = bool(variant.request.body)
    if operation == "header-case":
        return "header-case" not in tags
    if operation == "source-ip":
        return "source-ip" not in tags
    if operation.startswith("body-padding-"):
        return has_body and not any(tag.startswith("body-padding") for tag in tags)
    if operation.startswith("prefix-"):
        return has_body and not any(
            tag.startswith(("body-padding", "body-prefix")) for tag in tags
        )
    if operation.startswith("chunked-"):
        return has_body and not variant.chunked
    if operation == "gzip":
        return has_body and not variant.gzip_body and not variant.deflate_body
    if operation == "deflate":
        return has_body and not variant.gzip_body and not variant.deflate_body
    if operation == "absolute-uri":
        return "absolute-uri" not in tags
    return False


def variant_fingerprint(variant: Variant) -> str:
    digest = hashlib.sha256()
    digest.update(variant.request.method.encode("utf-8"))
    digest.update(b"\0")
    digest.update(variant.request.target.encode("utf-8", errors="replace"))
    digest.update(b"\0")
    for name, value in variant.request.headers:
        digest.update(name.lower().encode("latin-1", errors="replace"))
        digest.update(b":")
        digest.update(value.encode("latin-1", errors="replace"))
        digest.update(b"\0")
    for name, value in variant.extra_headers:
        digest.update(name.lower().encode("latin-1", errors="replace"))
        digest.update(b":")
        digest.update(value.encode("latin-1", errors="replace"))
        digest.update(b"\0")
    digest.update(variant.request.body)
    digest.update(
        (
            f"\0{int(variant.chunked)}\0{variant.chunk_size}\0{variant.chunk_style}"
            f"\0{int(variant.gzip_body)}\0{int(variant.deflate_body)}"
        ).encode()
    )
    return digest.hexdigest()


def prioritize_variants(variants: list[Variant], waf_key: str) -> list[Variant]:
    """Put execution-capable chains ahead of low-value encoding noise."""
    if not variants:
        return variants
    control = [item for item in variants if item.category == "control"]
    remaining = [item for item in variants if item.category != "control"]
    remaining.sort(key=lambda item: _variant_priority(item, waf_key))
    return control + remaining


def _variant_priority(variant: Variant, waf_key: str) -> int:
    tags = set(variant.tags)
    if waf_key in {"ai", "ml"} and variant.category in {
        "ai-context-window",
        "ml-context-window",
    }:
        return 0
    if variant.gzip_body or variant.deflate_body:
        return 1
    if variant.category == "parser-differential":
        return 2
    if "chunked" in tags:
        return 3
    if variant.category == "method-conversion":
        return 4
    if variant.category == "content-type":
        return 5
    if variant.category in {"encoding", "semantic", "nested-encoding"}:
        return 6
    if variant.category in {"size", "ai-context-window", "ml-context-window"}:
        return 8
    return 7

