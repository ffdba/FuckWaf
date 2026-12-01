from __future__ import annotations

from dataclasses import dataclass

from .fingerprint import Fingerprint


@dataclass(frozen=True)
class WafProfile:
    key: str
    name: str
    transform_priority: tuple[str, ...]
    notes: tuple[str, ...]
    body_padding_sizes: tuple[int, ...] = (8192,)
    context_window_sizes: tuple[int, ...] = (8192, 16384)
    chunk_sizes: tuple[int, ...] = (3,)
    combo_priority: tuple[str, ...] = (
        "header-case",
        "source-ip",
        "body-padding-8k",
        "chunked-3",
        "gzip",
    )


DOMESTIC_PRIORITY = (
    "safeline",
    "aliyun",
    "tencent",
    "huawei",
    "dbapp",
    "nsfocus",
    "sangfor",
    "venustech",
    "topsec",
    "knownsec",
    "qianxin",
    "360",
    "wangsu",
    "baidu",
)


WAF_PROFILES: dict[str, WafProfile] = {
    "generic": WafProfile(
        key="generic",
        name="通用策略",
        transform_priority=(
            "double-url",
            "raw-syntax",
            "mixed-case",
            "html-hex",
            "fullwidth",
            "js-unicode",
            "sql-comments",
            "whitespace-comments",
            "triple-url",
            "quad-url",
        ),
        notes=("未确认厂商，使用通用解析差异策略。",),
    ),
    "safeline": WafProfile(
        key="safeline",
        name="长亭雷池 SafeLine",
        transform_priority=(
            "double-url",
            "triple-url",
            "quad-url",
            "html-hex",
            "html-decimal",
            "fullwidth",
            "js-unicode",
            "mixed-case",
            "whitespace-comments",
            "sql-comments",
            "base64",
            "base64-double",
            "hex-encoded",
            "unicode-percent",
            "raw-syntax",
            "overlong-utf8",
        ),
        notes=(
            "优先测试多层编码、JSON/Form/Multipart 解析差异和 HPP。",
            "优先测试 chunked、正文长度窗口和路径规范化。",
            "默认策略常关闭 HTTP 解析告警和扫描器模块，但是否启用必须以现场为准。",
        ),
        body_padding_sizes=(4096, 16384),
        context_window_sizes=(8192, 16384),
        chunk_sizes=(1, 2, 4, 8, 16),
        combo_priority=(
            "header-case",
            "source-ip",
            "body-padding-4k",
            "chunked-1",
            "chunked-2",
            "body-padding-16k",
            "chunked-4",
            "gzip",
            "deflate",
            "chunked-extension-1",
            "chunked-trailer-1",
            "absolute-uri",
        ),
    ),
    "aliyun": WafProfile(
        key="aliyun",
        name="阿里云 WAF / 云盾",
        transform_priority=(
            "double-url",
            "fullwidth",
            "js-unicode",
            "html-hex",
            "html-decimal",
            "mixed-case",
            "triple-url",
            "quad-url",
            "sql-comments",
            "base64",
            "base64-double",
            "hex-encoded",
            "raw-syntax",
        ),
        notes=(
            "优先测试编码链、JSON 嵌套和参数污染。",
            "对带多个 Header/参数入口的请求优先做位置切换。",
        ),
        body_padding_sizes=(8192, 16384),
        chunk_sizes=(2, 4, 8),
        combo_priority=(
            "header-case",
            "source-ip",
            "body-padding-8k",
            "chunked-4",
            "body-padding-16k",
            "gzip",
            "deflate",
            "chunked-extension-2",
            "chunked-trailer-2",
            "absolute-uri",
        ),
    ),
    "tencent": WafProfile(
        key="tencent",
        name="腾讯云 WAF",
        transform_priority=(
            "double-url",
            "raw-syntax",
            "html-hex",
            "js-unicode",
            "mixed-case",
            "whitespace-comments",
            "triple-url",
            "fullwidth",
            "base64",
            "base64-double",
        ),
        notes=("优先测试 Content-Type 切换、JSON 重复 key 和 HPP。",),
        body_padding_sizes=(8192, 16384),
        chunk_sizes=(2, 4, 8),
        combo_priority=(
            "header-case",
            "source-ip",
            "body-padding-8k",
            "chunked-2",
            "gzip",
            "deflate",
            "chunked-extension-2",
            "absolute-uri",
        ),
    ),
    "huawei": WafProfile(
        key="huawei",
        name="华为云 WAF",
        transform_priority=(
            "double-url",
            "js-unicode",
            "fullwidth",
            "html-hex",
            "mixed-case",
            "triple-url",
            "sql-comments",
            "base64",
            "base64-double",
            "hex-encoded",
        ),
        notes=("优先测试多层编码、结构化正文和长度窗口。",),
        body_padding_sizes=(8192, 16384),
        chunk_sizes=(2, 4, 8),
    ),
    "dbapp": WafProfile(
        key="dbapp",
        name="安恒明御 WAF",
        transform_priority=(
            "double-url",
            "raw-syntax",
            "html-decimal",
            "html-hex",
            "mixed-case",
            "fullwidth",
            "overlong-utf8",
        ),
        notes=("优先测试传统规则型 WAF 的编码和关键字拆分类差异。",),
    ),
    "nsfocus": WafProfile(
        key="nsfocus",
        name="绿盟 WAF",
        transform_priority=(
            "double-url",
            "html-hex",
            "mixed-case",
            "whitespace-comments",
            "fullwidth",
            "overlong-utf8",
        ),
        notes=("优先测试解析规范化、编码和协议层差异。",),
    ),
    "sangfor": WafProfile(
        key="sangfor",
        name="深信服 WAF / AF",
        transform_priority=(
            "double-url",
            "html-decimal",
            "mixed-case",
            "fullwidth",
            "js-unicode",
            "triple-url",
        ),
        notes=("优先测试编码、正文格式切换和长请求。",),
    ),
    "venustech": WafProfile(
        key="venustech",
        name="启明星辰 WAF",
        transform_priority=(
            "double-url",
            "html-hex",
            "mixed-case",
            "sql-comments",
            "overlong-utf8",
        ),
        notes=("优先测试通用编码链和路径规范化。",),
    ),
    "topsec": WafProfile(
        key="topsec",
        name="天融信 WAF",
        transform_priority=(
            "double-url",
            "html-hex",
            "mixed-case",
            "fullwidth",
            "whitespace-comments",
        ),
        notes=("优先测试编码、参数位置和协议解析差异。",),
    ),
    "knownsec": WafProfile(
        key="knownsec",
        name="知道创宇创宇盾",
        transform_priority=(
            "double-url",
            "fullwidth",
            "js-unicode",
            "html-hex",
            "mixed-case",
            "triple-url",
        ),
        notes=("优先测试云 WAF 的编码链、HPP 和结构变化。",),
    ),
    "qianxin": WafProfile(
        key="qianxin",
        name="奇安信网站卫士",
        transform_priority=(
            "double-url",
            "html-hex",
            "mixed-case",
            "js-unicode",
            "fullwidth",
        ),
        notes=("优先测试编码链、参数位置和请求格式切换。",),
    ),
    "360": WafProfile(
        key="360",
        name="360 网站卫士",
        transform_priority=(
            "double-url",
            "html-hex",
            "mixed-case",
            "fullwidth",
            "js-unicode",
        ),
        notes=("优先测试编码链、HPP 和结构化正文。",),
    ),
    "wangsu": WafProfile(
        key="wangsu",
        name="网宿云安全",
        transform_priority=("double-url", "html-hex", "mixed-case", "fullwidth"),
        notes=("优先测试编码链和请求格式切换。",),
    ),
    "baidu": WafProfile(
        key="baidu",
        name="百度云加速",
        transform_priority=("double-url", "html-hex", "mixed-case", "js-unicode"),
        notes=("优先测试编码链和参数位置变化。",),
    ),
    "ai": WafProfile(
        key="ai",
        name="AI / LLM 语义 WAF",
        transform_priority=(
            "mixed-case",
            "sql-comments",
            "whitespace-comments",
            "fullwidth",
            "html-hex",
            "html-decimal",
            "double-url",
            "triple-url",
            "js-unicode",
            "base64",
            "hex-encoded",
        ),
        notes=(
            "AI WAF 通常按语义而不是单条签名判定，单纯编码可能继续被拦截。",
            "优先使用语义等价 payload、替代语法、参数位置变化和请求结构差异。",
            "记录同一语义请求的重复结果，区分稳定放行与模型判断抖动。",
            "AI 推理延迟较高，应降低请求速率并提高单请求超时。",
        ),
        body_padding_sizes=(8192,),
        chunk_sizes=(2, 4, 8),
        combo_priority=(
            "header-case",
            "source-ip",
            "body-padding-8k",
            "chunked-4",
            "gzip",
            "deflate",
            "absolute-uri",
        ),
    ),
    "ml": WafProfile(
        key="ml",
        name="轻量 ML / ONNX WAF",
        transform_priority=(
            "double-url",
            "fullwidth",
            "html-hex",
            "html-decimal",
            "mixed-case",
            "sql-comments",
            "whitespace-comments",
            "base64",
            "hex-encoded",
        ),
        notes=(
            "轻量模型通常依赖字符 n-gram、词法特征和固定输入窗口。",
            "优先测试检查窗口前后的语义差异，以及训练分布之外的等价表示。",
            "模型推理极快，但输入截断和特征哈希碰撞可能形成稳定绕过。",
        ),
        body_padding_sizes=(4096, 8192),
        context_window_sizes=(1024, 2048, 4096, 8192, 16384),
        chunk_sizes=(2, 4, 8),
        combo_priority=(
            "header-case",
            "source-ip",
            "body-padding-4k",
            "chunked-2",
            "gzip",
            "deflate",
            "absolute-uri",
        ),
    ),
}


def select_waf_profile(requested: str, fingerprints: list[Fingerprint]) -> WafProfile:
    if requested != "auto":
        return WAF_PROFILES.get(requested, WAF_PROFILES["generic"])

    rank = {"low": 1, "medium": 2, "high": 3}
    candidates = [item for item in fingerprints if item.key in WAF_PROFILES]
    if not candidates:
        return WAF_PROFILES["generic"]
    candidates.sort(
        key=lambda item: (
            rank.get(item.confidence, 0),
            -DOMESTIC_PRIORITY.index(item.key)
            if item.key in DOMESTIC_PRIORITY
            else -len(DOMESTIC_PRIORITY),
        ),
        reverse=True,
    )
    return WAF_PROFILES[candidates[0].key]


def order_transforms(
    base_names: tuple[str, ...], waf_profile: WafProfile
) -> tuple[str, ...]:
    allowed = set(base_names)
    preferred = [name for name in waf_profile.transform_priority if name in allowed]
    remainder = [name for name in base_names if name not in preferred]
    return tuple(preferred + remainder)

