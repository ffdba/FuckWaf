from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import unquote, unquote_plus

from .fingerprint import (
    fingerprint_response,
    is_blocked,
    is_challenge,
    is_rate_limited,
)
from .model import HttpResponse


@dataclass
class Analysis:
    blocked: bool
    rate_limited: bool
    challenge: bool
    reflected: bool
    similarity: float
    verdict: str
    confidence: int
    reasons: list[str]


def analyze_response(
    response: HttpResponse,
    *,
    baseline: HttpResponse | None = None,
    control_blocked: bool = False,
    needles: list[str] | None = None,
) -> Analysis:
    if response.error:
        return Analysis(
            blocked=False,
            rate_limited=False,
            challenge=False,
            reflected=False,
            similarity=0.0,
            verdict="ERROR",
            confidence=0,
            reasons=[response.error],
        )

    blocked = is_blocked(response)
    limited = is_rate_limited(response)
    challenge = is_challenge(response)
    reflected = _is_reflected(response.text, needles or [])
    similarity = _similarity(response, baseline) if baseline else 0.0
    reasons: list[str] = []
    if blocked:
        reasons.append("命中 WAF/拦截特征")
    if limited:
        reasons.append("命中限速特征")
    if challenge:
        reasons.append("返回人机验证/挑战页")
    if reflected:
        reasons.append("响应中可定位到 payload 或其编码形式")
    if baseline:
        reasons.append(f"与基线响应相似度 {similarity:.2f}")

    if blocked or limited:
        return Analysis(
            blocked=blocked,
            rate_limited=limited,
            challenge=challenge,
            reflected=reflected,
            similarity=similarity,
            verdict="RATE_LIMITED" if limited else "BLOCKED",
            confidence=0,
            reasons=reasons,
        )
    if challenge:
        return Analysis(
            blocked=False,
            rate_limited=False,
            challenge=True,
            reflected=reflected,
            similarity=similarity,
            verdict="CHALLENGE",
            confidence=0,
            reasons=reasons,
        )

    if control_blocked and reflected and similarity >= 0.60:
        verdict = "BYPASS_CANDIDATE"
        confidence = 95
    elif control_blocked and baseline and response.status == baseline.status and similarity >= 0.90:
        verdict = "BYPASS_CANDIDATE"
        confidence = 88
    elif control_blocked and baseline and response.status == baseline.status and similarity >= 0.72:
        verdict = "BYPASS_CANDIDATE"
        confidence = 78
    elif control_blocked and baseline and response.status == baseline.status:
        verdict = "BYPASS_CANDIDATE"
        confidence = 64
        reasons.append("响应正文变化较大，需要人工复核业务语义")
    elif control_blocked:
        verdict = "WAF_BYPASS_ONLY"
        confidence = 55
        reasons.append("请求已穿过 WAF，但后端状态或响应不符合正常业务基线")
    elif reflected:
        verdict = "PASSED_UNCONFIRMED"
        confidence = 35
        reasons.append("payload 已到达响应，但未观察到阳性拦截对照")
    else:
        verdict = "PASSED_UNCONFIRMED"
        confidence = 10
        reasons.append("未观察到阳性拦截对照")
    return Analysis(
        blocked=False,
        rate_limited=False,
        challenge=False,
        reflected=reflected,
        similarity=similarity,
        verdict=verdict,
        confidence=confidence,
        reasons=reasons,
    )


def summarize_fingerprints(response: HttpResponse) -> str:
    return ", ".join(
        f"{item.name}({item.confidence})" for item in fingerprint_response(response)
    )


def _similarity(response: HttpResponse, baseline: HttpResponse) -> float:
    left = _normalize_body(response)
    right = _normalize_body(baseline)
    if not left and not right:
        return 1.0
    return SequenceMatcher(None, left[:65536], right[:65536], autojunk=False).ratio()


def _normalize_body(response: HttpResponse) -> str:
    text = response.text[:65536]
    text = re.sub(r"\b[0-9a-f]{16,}\b", "<hex>", text, flags=re.IGNORECASE)
    text = re.sub(r"\b\d{10,}\b", "<number>", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _is_reflected(text: str, needles: list[str]) -> bool:
    candidates = {text, unquote(text), unquote_plus(text)}
    for needle in needles:
        if not needle:
            continue
        needle_variants = {
            needle,
            unquote(needle),
            unquote_plus(needle),
        }
        if any(variant in body for variant in needle_variants for body in candidates):
            return True
    return False

