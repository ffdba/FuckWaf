from __future__ import annotations

from dataclasses import dataclass

from .model import HttpResponse


@dataclass(frozen=True)
class Fingerprint:
    key: str
    name: str
    confidence: str
    evidence: str


HEADER_SIGNATURES = (
    (
        "ai",
        "AI / LLM 语义 WAF",
        "high",
        ("x-wafprobe-ai", "x-ai-waf", "llm-waf"),
    ),
    (
        "ml",
        "轻量 ML / ONNX WAF",
        "high",
        ("x-wafprobe-ml", "x-ml-waf", "onnx-waf"),
    ),
    (
        "safeline",
        "长亭雷池 SafeLine",
        "high",
        ("sl-ce-suid", "x-safe-line", "server:safeline", "server: safeline"),
    ),
    (
        "safeline",
        "长亭雷池 SafeLine",
        "high",
        (
            "/.safeline/static/",
            '"name_en":"safeline"',
            "waf-ce.chaitin.cn",
            "blocked by chaitin safeline web application firewall",
        ),
    ),
    (
        "generic",
        "自定义 WAF / 反自动化",
        "high",
        (
            "blockedurl",
            "blockeddomain",
            "/navigator?info=",
            "访问行为可能造成威胁",
        ),
    ),
    (
        "safeline",
        "长亭雷池 SafeLine",
        "medium",
        ("chaitin", "t1k_", "safeline"),
    ),
    (
        "aliyun",
        "阿里云 WAF / 云盾",
        "high",
        ("aliyungf", "aliyundun", "errors.aliyun.com", "x-swift-error"),
    ),
    (
        "aliyun",
        "阿里云 WAF / 云盾",
        "medium",
        ("acw_sc__v2", "acw_tc", "yundun", "aliyun waf"),
    ),
    (
        "tencent",
        "腾讯云 WAF",
        "high",
        ("x-waf-uuid", "x-waf-error", "tencentcloudwaf", "waf.tencentcloud"),
    ),
    ("tencent", "腾讯云 WAF", "medium", ("qcloud", "stgw")),
    (
        "huawei",
        "华为云 WAF",
        "high",
        ("huaweicloudwaf", "hwcloudwaf", "x-huawei-waf"),
    ),
    ("huawei", "华为云 WAF", "medium", ("hwaf", "huawei cloud waf")),
    ("dbapp", "安恒明御 WAF", "high", ("dbappsecurity", "dbapp", "明御")),
    ("nsfocus", "绿盟 WAF", "high", ("nsfocus", "ns-focus", "绿盟")),
    ("sangfor", "深信服 WAF / AF", "high", ("sangfor", "深信服")),
    ("venustech", "启明星辰 WAF", "high", ("venustech", "天清", "启明星辰")),
    ("topsec", "天融信 WAF", "high", ("topsec", "天融信")),
    ("knownsec", "知道创宇创宇盾", "high", ("knownsec", "yunaq", "创宇盾")),
    ("qianxin", "奇安信网站卫士", "high", ("qianxin", "网站卫士", "qaxwaf")),
    ("360", "360 网站卫士", "high", ("360waf", "wangzhan.360.cn")),
    ("wangsu", "网宿云安全", "medium", ("wscloud", "wangsu", "网宿")),
    ("baidu", "百度云加速", "medium", ("yunjiasu", "baidu waf")),
    ("cloudflare", "Cloudflare", "high", ("cf-ray", "cf-mitigated")),
    ("cloudflare", "Cloudflare", "medium", ("server:cloudflare", "__cf_bm", "__cfduid")),
    ("akamai", "Akamai", "high", ("akamai", "x-akamai-")),
    (
        "imperva",
        "Imperva / Incapsula",
        "high",
        ("incap_ses", "visid_incap", "x-cdn:imperva"),
    ),
    ("sucuri", "Sucuri", "high", ("x-sucuri-id", "sucuri/cloudproxy")),
    ("f5", "F5 BIG-IP ASM", "high", ("bigipserver", "big-ip", "x-waf-event-info")),
    ("aws", "AWS WAF", "medium", ("x-amzn-waf-action", "awswaf")),
    ("modsecurity", "ModSecurity", "high", ("mod_security", "modsecurity")),
)


BODY_SIGNATURES = (
    (
        "ai",
        "AI / LLM 语义 WAF",
        ("semantic attack detected", "semantic waf", "ai waf"),
    ),
    (
        "safeline",
        "长亭雷池 SafeLine",
        ("blocked by chaitin safeline web application firewall", "safe line waf"),
    ),
    ("safeline", "长亭雷池 SafeLine", ("雷池", "safeline", "长亭")),
    ("aliyun", "阿里云 WAF / 云盾", ("阿里云盾", "aliyun waf", "云盾")),
    ("tencent", "腾讯云 WAF", ("腾讯云 waf", "tencentcloudwaf")),
    ("huawei", "华为云 WAF", ("华为云 waf", "huaweicloudwaf")),
    ("dbapp", "安恒明御 WAF", ("dbappsecurity", "安恒", "明御")),
    ("nsfocus", "绿盟 WAF", ("nsfocus", "绿盟")),
    ("sangfor", "深信服 WAF / AF", ("sangfor", "深信服")),
    ("venustech", "启明星辰 WAF", ("venustech", "天清", "启明星辰")),
    ("topsec", "天融信 WAF", ("topsec", "天融信")),
    ("knownsec", "知道创宇创宇盾", ("yunaq", "创宇盾", "知道创宇")),
    ("qianxin", "奇安信网站卫士", ("qianxin", "网站卫士", "奇安信")),
    (
        "cloudflare",
        "Cloudflare",
        ("sorry, you have been blocked", "attention required", "cloudflare ray id"),
    ),
    ("imperva", "Imperva / Incapsula", ("incapsula incident id", "powered by incapsula")),
    ("sucuri", "Sucuri", ("sucuri website firewall", "access denied - sucuri")),
    ("f5", "F5 BIG-IP ASM", ("the requested url was rejected", "support id")),
    ("modsecurity", "ModSecurity", ("modsecurity", "not acceptable", "reference #")),
    (
        "generic",
        "通用 WAF",
        ("web application firewall", "request blocked", "access denied"),
    ),
    (
        "domestic-generic",
        "国内云 WAF",
        ("请求被拦截", "访问被拦截", "安全拦截", "非法请求", "web应用防火墙"),
    ),
)


BLOCK_STATUSES = {403, 406, 409, 418, 451}
SOFT_BLOCK_STATUSES = {429, 503}


def fingerprint_response(response: HttpResponse) -> list[Fingerprint]:
    haystack_parts = [
        f"{name}:{value}".lower() for name, value in response.headers
    ]
    for name, value in response.headers:
        if name.lower() == "set-cookie":
            haystack_parts.append(value.lower())
    haystack_parts.append(response.text[:262144].lower())
    haystack = "\n".join(haystack_parts)

    found: dict[str, Fingerprint] = {}
    for key, name, confidence, needles in HEADER_SIGNATURES:
        for needle in needles:
            if needle.lower() in haystack:
                existing = found.get(name)
                rank = {"low": 1, "medium": 2, "high": 3}
                if existing is None or rank[confidence] > rank[existing.confidence]:
                    found[name] = Fingerprint(key, name, confidence, needle)
                break

    for key, name, needles in BODY_SIGNATURES:
        for needle in needles:
            if needle in haystack:
                existing = found.get(name)
                if existing is None:
                    found[name] = Fingerprint(key, name, "medium", needle)
                break
    if any(item.key not in {"generic", "domestic-generic"} for item in found.values()):
        found = {
            name: item
            for name, item in found.items()
            if item.key not in {"generic", "domestic-generic"}
        }
    return sorted(found.values(), key=lambda item: item.name)


def deduplicate_fingerprints(items: list[Fingerprint]) -> list[Fingerprint]:
    selected: dict[str, Fingerprint] = {}
    rank = {"low": 1, "medium": 2, "high": 3}
    for item in items:
        existing = selected.get(item.name)
        if existing is None or rank[item.confidence] > rank[existing.confidence]:
            selected[item.name] = item
    return sorted(selected.values(), key=lambda item: item.name)


def is_blocked(response: HttpResponse) -> bool:
    if response.error:
        return False
    text = response.text[:262144].lower()
    if response.status in BLOCK_STATUSES:
        return True
    if response.status in SOFT_BLOCK_STATUSES:
        return True
    needles = (
        "request blocked",
        "access denied",
        "web application firewall",
        "modsecurity",
        "incapsula incident id",
        "the requested url was rejected",
        "sorry, you have been blocked",
        "blocked by chaitin safeline web application firewall",
        "/.safeline/static/",
        '"name_en":"safeline"',
        "waf-ce.chaitin.cn",
        "blockedurl",
        "blockeddomain",
        "/navigator?info=",
        "访问行为可能造成威胁",
        "请求被拦截",
        "访问被拦截",
        "安全拦截",
        "非法请求",
    )
    return any(needle in text for needle in needles)


def is_rate_limited(response: HttpResponse) -> bool:
    if response.status == 429:
        return True
    text = response.text[:262144].lower()
    return any(
        needle in text
        for needle in ("too many requests", "rate limit", "请求过于频繁", "访问频率")
    )


def is_challenge(response: HttpResponse) -> bool:
    if (response.get_header("cf-mitigated") or "").lower() == "challenge":
        return True
    text = response.text[:262144].lower()
    return any(
        needle in text
        for needle in (
            "checking your browser",
            "verify you are human",
            "captcha",
            "challenge-platform",
            "安全验证",
            "人机验证",
        )
    )

