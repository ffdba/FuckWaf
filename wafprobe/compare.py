from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from difflib import SequenceMatcher
from pathlib import Path

from .engine import ScanEngine, ScanOptions, ScanResult
from .model import HttpRequest
from .parameters import ParameterTarget
from .report import AttemptReport


PASS_VERDICTS = {"BYPASS_CANDIDATE", "PASSED_UNCONFIRMED"}


@dataclass
class PairComparison:
    strategy_key: str
    true_id: str
    false_id: str
    category: str
    tags: list[str]
    true_verdict: str
    false_verdict: str
    true_status: int | None
    false_status: int | None
    similarity: float
    length_delta_ratio: float
    elapsed_delta_ms: float
    differential: bool
    confidence: int
    reasons: list[str]
    true_request_file: str | None
    false_request_file: str | None


@dataclass
class CompareResult:
    output_dir: Path
    true_scan: ScanResult
    false_scan: ScanResult
    pairs: list[PairComparison]
    best: PairComparison | None
    report_paths: dict[str, Path]


def run_comparison(
    *,
    request: HttpRequest,
    target: ParameterTarget,
    true_payload: str,
    false_payload: str,
    profile: str,
    output_dir: str | Path,
    options: ScanOptions,
) -> CompareResult:
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)

    # Early stopping would leave unmatched request strategies between the two runs.
    compare_options = replace(options, stop_on_confidence=0)
    true_scan = ScanEngine(
        request=request,
        target=target,
        payload=true_payload,
        profile=profile,
        output_dir=root / "true",
        options=compare_options,
    ).run()
    false_scan = ScanEngine(
        request=request,
        target=target,
        payload=false_payload,
        profile=profile,
        output_dir=root / "false",
        options=compare_options,
    ).run()

    pairs = compare_attempts(
        true_scan.report.attempts,
        false_scan.report.attempts,
        true_paths=true_scan.report_paths,
        false_paths=false_scan.report_paths,
        time_based=_time_based_payloads(true_payload, false_payload),
    )
    best = next((item for item in pairs if item.differential), None)
    report_paths = _write_comparison(
        root,
        true_payload=true_payload,
        false_payload=false_payload,
        true_scan=true_scan,
        false_scan=false_scan,
        pairs=pairs,
        best=best,
    )
    return CompareResult(
        output_dir=root,
        true_scan=true_scan,
        false_scan=false_scan,
        pairs=pairs,
        best=best,
        report_paths=report_paths,
    )


def compare_attempts(
    true_attempts: list[AttemptReport],
    false_attempts: list[AttemptReport],
    *,
    true_paths: dict[str, Path] | None = None,
    false_paths: dict[str, Path] | None = None,
    time_based: bool = False,
) -> list[PairComparison]:
    true_paths = true_paths or {}
    false_paths = false_paths or {}
    false_by_key: dict[str, list[AttemptReport]] = {}
    for attempt in false_attempts:
        false_by_key.setdefault(_strategy_key(attempt), []).append(attempt)

    comparisons: list[PairComparison] = []
    for true_attempt in true_attempts:
        key = _strategy_key(true_attempt)
        candidates = false_by_key.get(key)
        if not candidates:
            continue
        false_attempt = candidates.pop(0)
        similarity = _similarity(
            true_attempt.response.get("body_preview", ""),
            false_attempt.response.get("body_preview", ""),
        )
        length_delta = _length_delta(
            true_attempt.response.get("body_length", 0),
            false_attempt.response.get("body_length", 0),
        )
        elapsed_delta = (
            float(true_attempt.response.get("elapsed_ms", 0) or 0)
            - float(false_attempt.response.get("elapsed_ms", 0) or 0)
        )
        true_pass = true_attempt.analysis.get("verdict") in PASS_VERDICTS
        false_pass = false_attempt.analysis.get("verdict") in PASS_VERDICTS
        reasons: list[str] = []
        if not true_pass or not false_pass:
            reasons.append("至少一侧仍被 WAF 拦截或请求失败")
            differential = False
            confidence = 0
        else:
            status_changed = (
                true_attempt.response.get("status")
                != false_attempt.response.get("status")
            )
            if status_changed:
                reasons.append("真/假 payload 的状态码不同")
            if similarity < 0.85:
                reasons.append(f"真/假 payload 响应相似度较低 {similarity:.2f}")
            if length_delta >= 0.20:
                reasons.append(f"响应长度差异 {length_delta:.0%}")
            differential = status_changed or similarity < 0.85 or length_delta >= 0.25
            time_differential = time_based and elapsed_delta >= 700
            if time_differential:
                reasons.append(f"真/假 payload 延迟差 {elapsed_delta:.0f} ms")
                differential = True
            confidence = _confidence(
                status_changed=status_changed,
                similarity=similarity,
                length_delta=length_delta,
            )
            if time_differential:
                confidence = max(confidence, 85)

        comparisons.append(
            PairComparison(
                strategy_key=key,
                true_id=true_attempt.variant_id,
                false_id=false_attempt.variant_id,
                category=true_attempt.category,
                tags=true_attempt.tags,
                true_verdict=true_attempt.analysis.get("verdict", "ERROR"),
                false_verdict=false_attempt.analysis.get("verdict", "ERROR"),
                true_status=true_attempt.response.get("status"),
                false_status=false_attempt.response.get("status"),
                similarity=similarity,
                length_delta_ratio=length_delta,
                elapsed_delta_ms=round(elapsed_delta, 2),
                differential=differential,
                confidence=confidence,
                reasons=reasons,
                true_request_file=_request_file(
                    true_paths, true_attempt.variant_id
                ),
                false_request_file=_request_file(
                    false_paths, false_attempt.variant_id
                ),
            )
        )
    comparisons.sort(
        key=lambda item: (item.differential, item.confidence, -item.similarity),
        reverse=True,
    )
    return comparisons


def _strategy_key(attempt: AttemptReport) -> str:
    tags = sorted(
        tag
        for tag in attempt.tags
        if tag != "adaptive"
        and not tag.startswith("base:")
        and not tag.startswith("waf:")
    )
    return f"{attempt.category}|{'&'.join(tags)}"


def _similarity(left_text: str, right_text: str) -> float:
    left = _normalize(left_text)
    right = _normalize(right_text)
    if not left and not right:
        return 1.0
    return SequenceMatcher(None, left[:16384], right[:16384], autojunk=False).ratio()


def _normalize(text: str) -> str:
    text = re.sub(r"\b[0-9a-f]{16,}\b", "<hex>", text, flags=re.IGNORECASE)
    text = re.sub(r"\b\d{10,}\b", "<number>", text)
    return re.sub(r"\s+", " ", text).strip()


def _length_delta(left: int, right: int) -> float:
    base = max(1, left, right)
    return abs(left - right) / base


def _time_based_payloads(true_payload: str, false_payload: str) -> bool:
    lowered = f"{true_payload} {false_payload}".lower()
    return any(
        token in lowered
        for token in (
            "sleep(",
            "pg_sleep(",
            "waitfor delay",
            "dbms_pipe.receive_message",
        )
    )


def _confidence(*, status_changed: bool, similarity: float, length_delta: float) -> int:
    if status_changed:
        return 90
    if similarity < 0.55:
        return 94
    if similarity < 0.70:
        return 88
    if similarity < 0.85:
        return 80
    if length_delta >= 0.40:
        return 72
    if length_delta >= 0.25:
        return 62
    return 20


def _request_file(paths: dict[str, Path], variant_id: str) -> str | None:
    path = paths.get(f"request:{variant_id}")
    return str(path) if path else None


def _write_comparison(
    root: Path,
    *,
    true_payload: str,
    false_payload: str,
    true_scan: ScanResult,
    false_scan: ScanResult,
    pairs: list[PairComparison],
    best: PairComparison | None,
) -> dict[str, Path]:
    json_path = root / "comparison.json"
    markdown_path = root / "comparison.md"
    payload = {
        "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "true_payload": true_payload,
        "false_payload": false_payload,
        "waf_profile": true_scan.report.waf_profile,
        "best": asdict(best) if best else None,
        "pairs": [asdict(item) for item in pairs],
        "true_scan": str(root / "true" / "report.json"),
        "false_scan": str(root / "false" / "report.json"),
    }
    json_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    markdown_path.write_text(
        _markdown(
            true_payload=true_payload,
            false_payload=false_payload,
            true_scan=true_scan,
            false_scan=false_scan,
            pairs=pairs,
            best=best,
        ),
        encoding="utf-8",
    )
    return {"json": json_path, "markdown": markdown_path}


def _markdown(
    *,
    true_payload: str,
    false_payload: str,
    true_scan: ScanResult,
    false_scan: ScanResult,
    pairs: list[PairComparison],
    best: PairComparison | None,
) -> str:
    lines = [
        "# FuckWaf 真/假 Payload 差分报告",
        "",
        f"- 目标：`{true_scan.report.target}`",
        f"- WAF 策略：{true_scan.report.waf_profile_name}",
        f"- True payload：`{true_payload}`",
        f"- False payload：`{false_payload}`",
        f"- 可比较策略：{len(pairs)}",
        f"- 差分候选：{sum(1 for item in pairs if item.differential)}",
        "",
    ]
    if best:
        lines.extend(
            [
                "## 最佳差分候选",
                "",
                f"- 策略：`{best.strategy_key}`",
                f"- 置信度：{best.confidence}",
                f"- True 状态：{best.true_status}",
                f"- False 状态：{best.false_status}",
                f"- 相似度：{best.similarity:.2f}",
                f"- 长度差异：{best.length_delta_ratio:.0%}",
                f"- True 请求：`{best.true_request_file or '未导出'}`",
                f"- False 请求：`{best.false_request_file or '未导出'}`",
                "",
            ]
        )
    lines.extend(
        [
            "## 策略对比",
            "",
            "| 策略 | True | False | 相似度 | 长度差异 | 差分 | 置信度 |",
            "|---|---|---|---:|---:|---|---:|",
        ]
    )
    for item in pairs:
        lines.append(
            "| {key} | {tv} | {fv} | {sim:.2f} | {delta:.0%} | {diff} | {conf} |".format(
                key=item.strategy_key.replace("|", "\\|"),
                tv=item.true_verdict,
                fv=item.false_verdict,
                sim=item.similarity,
                delta=item.length_delta_ratio,
                diff="YES" if item.differential else "no",
                conf=item.confidence,
            )
        )
    lines.extend(
        [
            "",
            "> 该结果只证明黑盒响应存在差分，仍需在授权范围内确认差异来自目标漏洞语义，而不是动态页面、缓存或业务状态变化。",
            "",
        ]
    )
    return "\n".join(lines)
