from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Callable
from urllib.parse import quote


@dataclass(frozen=True)
class PayloadTransform:
    name: str
    description: str
    category: str
    encoder: str
    render: Callable[[str], str]

    def apply(self, payload: str) -> tuple[str, str]:
        return self.render(payload), self.encoder


def identity(payload: str) -> str:
    return payload


def raw_syntax(payload: str) -> str:
    return payload


def double_url(payload: str) -> str:
    return quote(quote(payload, safe=""), safe="")


def triple_url(payload: str) -> str:
    return quote(quote(quote(payload, safe=""), safe=""), safe="")


def quad_url(payload: str) -> str:
    return quote(quote(quote(quote(payload, safe=""), safe=""), safe=""), safe="")


def mixed_case(payload: str) -> str:
    output = []
    upper = True
    for char in payload:
        if char.isalpha():
            output.append(char.upper() if upper else char.lower())
            upper = not upper
        else:
            output.append(char)
    return "".join(output)


def sql_comments(payload: str) -> str:
    keywords = {
        "UNION",
        "SELECT",
        "FROM",
        "WHERE",
        "AND",
        "OR",
        "SLEEP",
        "BENCHMARK",
        "INFORMATION_SCHEMA",
    }

    def replace(match: re.Match[str]) -> str:
        value = match.group(0)
        if value.upper() not in keywords:
            return value
        if len(value) < 2:
            return value
        return value[0] + "/**/" + value[1:]

    return re.sub(r"[A-Za-z_]+", replace, payload)


def whitespace_comments(payload: str) -> str:
    return re.sub(r"\s+", "/**/", payload)


def html_decimal(payload: str) -> str:
    replacements = {
        "<": "&#60;",
        ">": "&#62;",
        "'": "&#39;",
        '"': "&#34;",
        "(": "&#40;",
        ")": "&#41;",
        "/": "&#47;",
        "=": "&#61;",
        "&": "&#38;",
    }
    return "".join(replacements.get(char, char) for char in payload)


def html_hex(payload: str) -> str:
    replacements = {
        "<": "&#x3c;",
        ">": "&#x3e;",
        "'": "&#x27;",
        '"': "&#x22;",
        "(": "&#x28;",
        ")": "&#x29;",
        "/": "&#x2f;",
        "=": "&#x3d;",
        "&": "&#x26;",
    }
    return "".join(replacements.get(char, char) for char in payload)


def fullwidth(payload: str) -> str:
    replacements = {
        "<": "＜",
        ">": "＞",
        "'": "＇",
        '"': "＂",
        "(": "（",
        ")": "）",
        "/": "／",
        "=": "＝",
        "&": "＆",
        ";": "；",
    }
    return "".join(replacements.get(char, char) for char in payload)


def js_unicode(payload: str) -> str:
    special = set("<>'\"()/=&;")
    return "".join(f"\\u{ord(char):04x}" if char in special else char for char in payload)


def unicode_percent(payload: str) -> str:
    special = set("<>'\"()/=&;")
    return "".join(f"%u{ord(char):04x}" if char in special else char for char in payload)


def overlong_utf8(payload: str) -> str:
    return payload.replace(".", "%c0%ae").replace("/", "%c0%af")


def base64_once(payload: str) -> str:
    return base64.b64encode(payload.encode("utf-8")).decode("ascii")


def base64_twice(payload: str) -> str:
    once = base64.b64encode(payload.encode("utf-8"))
    return base64.b64encode(once).decode("ascii")


def hex_encoded(payload: str) -> str:
    return payload.encode("utf-8").hex()


TRANSFORMS: tuple[PayloadTransform, ...] = (
    PayloadTransform(
        "identity",
        "未改写 payload，仅按目标位置的正常规则编码",
        "baseline",
        "once",
        identity,
    ),
    PayloadTransform(
        "raw-syntax",
        "保留尖括号、引号、等号等危险字符，仅保护参数分隔符",
        "encoding",
        "raw",
        raw_syntax,
    ),
    PayloadTransform(
        "double-url",
        "对 payload 做两次 URL 编码",
        "encoding",
        "already",
        double_url,
    ),
    PayloadTransform(
        "triple-url",
        "对 payload 做三次 URL 编码",
        "encoding",
        "already",
        triple_url,
    ),
    PayloadTransform(
        "quad-url",
        "对 payload 做四次 URL 编码",
        "encoding",
        "already",
        quad_url,
    ),
    PayloadTransform(
        "html-decimal",
        "将特殊字符改写为十进制 HTML 实体",
        "encoding",
        "once",
        html_decimal,
    ),
    PayloadTransform(
        "html-hex",
        "将特殊字符改写为十六进制 HTML 实体",
        "encoding",
        "once",
        html_hex,
    ),
    PayloadTransform(
        "fullwidth",
        "将 ASCII 特殊字符替换为全角形式",
        "encoding",
        "once",
        fullwidth,
    ),
    PayloadTransform(
        "js-unicode",
        "将特殊字符改写为 JavaScript Unicode 转义",
        "encoding",
        "once",
        js_unicode,
    ),
    PayloadTransform(
        "unicode-percent",
        "将特殊字符改写为 %uXXXX 形式",
        "encoding",
        "encoded-sequences",
        unicode_percent,
    ),
    PayloadTransform(
        "mixed-case",
        "交替切换关键字字母大小写",
        "semantic",
        "once",
        mixed_case,
    ),
    PayloadTransform(
        "sql-comments",
        "在 SQL 关键字内部插入注释",
        "semantic",
        "once",
        sql_comments,
    ),
    PayloadTransform(
        "whitespace-comments",
        "把空白替换为 SQL 注释",
        "semantic",
        "once",
        whitespace_comments,
    ),
    PayloadTransform(
        "overlong-utf8",
        "将点和斜杠替换为旧式 overlong UTF-8 表示",
        "encoding",
        "encoded-sequences",
        overlong_utf8,
    ),
    PayloadTransform(
        "base64",
        "将整个 payload 做一次 Base64 编码",
        "nested-encoding",
        "once",
        base64_once,
    ),
    PayloadTransform(
        "base64-double",
        "将整个 payload 做两次 Base64 编码",
        "nested-encoding",
        "once",
        base64_twice,
    ),
    PayloadTransform(
        "hex-encoded",
        "将整个 payload 转为十六进制字符串",
        "nested-encoding",
        "once",
        hex_encoded,
    ),
)


TRANSFORM_BY_NAME = {item.name: item for item in TRANSFORMS}

