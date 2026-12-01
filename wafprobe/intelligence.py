from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass
class Finding:
    category: str
    title: str
    evidence: list[str] = field(default_factory=list)
    confidence: str = "medium"


@dataclass
class IntelligenceResult:
    inputs: list[str]
    waf_profiles: list[str]
    parser_divergences: list[dict[str, Any]]
    waf_bypasses: list[dict[str, Any]]
    verified: list[dict[str, Any]]
    findings: list[Finding]
    blue_recommendations: list[str]
    report_paths: dict[str, Path] = field(default_factory=dict)


def build_intelligence_report(
    *,
    visibility_path: str | Path | None,
    evolution_paths: list[str | Path],
    send_paths: list[str | Path],
    output_dir: str | Path,
) -> IntelligenceResult:
    inputs: list[str] = []
    waf_profiles: list[str] = []
    parser_divergences: list[dict[str, Any]] = []
    waf_bypasses: list[dict[str, Any]] = []
    verified: list[dict[str, Any]] = []
    findings: list[Finding] = []

    if visibility_path:
        path = Path(visibility_path)
        data = json.loads(path.read_text(encoding="utf-8"))
        inputs.append(str(path))
        profile = data.get("waf_profile")
        if profile:
            waf_profiles.append(profile)
        for item in data.get("measurements", []):
            if item.get("verdict") == "PARSER_DIVERGENCE":
                parser_divergences.append(
                    {
                        "strategy": item.get("strategy"),
                        "status": item.get("status"),
                        "marker_locations": item.get("marker_locations", []),
                        "request_file": item.get("request_file"),
                        "response_file": item.get("response_file"),
                    }
                )

    for raw_path in evolution_paths:
        path = Path(raw_path)
        data = json.loads(path.read_text(encoding="utf-8"))
        inputs.append(str(path))
        profile = data.get("waf_profile")
        if profile and profile not in waf_profiles:
            waf_profiles.append(profile)
        for item in data.get("attempts", []):
            if item.get("waf_bypassed") and not item.get("waf_blocked"):
                waf_bypasses.append(_evolution_evidence(item, path))
            if item.get("verified"):
                verified.append(_evolution_evidence(item, path))

    for raw_path in send_paths:
        path = Path(raw_path)
        data = json.loads(path.read_text(encoding="utf-8"))
        inputs.append(str(path))
        profile = data.get("waf_profile")
        if profile and profile not in waf_profiles:
            waf_profiles.append(profile)
        attack = data.get("attack") or {}
        if data.get("waf_bypassed"):
            waf_bypasses.append(
                {
                    "source": str(path),
                    "strategy": data.get("strategy"),
                    "payload": data.get("payload"),
                    "status": attack.get("response", {}).get("status"),
                    "marker_locations": data.get("marker_locations", []),
                    "request_file": data.get("request_file"),
                    "response_file": data.get("response_file"),
                }
            )
        if data.get("verified"):
            verified.append(
                {
                    "source": str(path),
                    "strategy": data.get("strategy"),
                    "payload": data.get("payload"),
                    "status": attack.get("response", {}).get("status"),
                    "marker_locations": data.get("marker_locations", []),
                }
            )

    if any(
        "O/**/R" in str(item.get("payload", ""))
        or "comment" in str(item.get("mutation", ""))
        for item in waf_bypasses
    ):
        findings.append(
            Finding(
                category="TOKEN_NORMALIZATION_GAP",
                title="WAF 未把注释拆分后的 SQL 关键字还原为等价的 OR/AND/UNION",
                evidence=[
                    str(item.get("payload"))
                    for item in waf_bypasses
                    if "O/**/R" in str(item.get("payload", ""))
                ][:5],
                confidence="high",
            )
        )
    if parser_divergences:
        findings.append(
            Finding(
                category="PARSER_VISIBILITY_MISMATCH",
                title="WAF 放行且后端观察到了同一 marker，存在解析可见性差异",
                evidence=[
                    str(item.get("strategy")) for item in parser_divergences[:10]
                ],
                confidence="high",
            )
        )
    if any(
        str(item.get("strategy", "")).startswith(("gzip", "deflate"))
        and item.get("status") in {400, 415}
        for item in waf_bypasses
    ):
        findings.append(
            Finding(
                category="COMPRESSION_DECODE_MISMATCH",
                title="WAF 未拦截压缩正文，但后端未按同一方式解码",
                evidence=[
                    str(item.get("strategy"))
                    for item in waf_bypasses
                    if str(item.get("strategy", "")).startswith(("gzip", "deflate"))
                ],
                confidence="medium",
            )
        )
    reflected_but_not_verified = [
        item
        for item in waf_bypasses
        if item.get("marker_locations") and item not in verified
    ]
    if reflected_but_not_verified:
        findings.append(
            Finding(
                category="REFLECTION_NOT_EXECUTION",
                title="后端反射或记录了 marker，但没有证明危险语义执行",
                evidence=[
                    f"{item.get('strategy')} / {item.get('payload')}"
                    for item in reflected_but_not_verified[:5]
                ],
                confidence="high",
            )
        )

    recommendations = _blue_recommendations(findings, parser_divergences)
    result = IntelligenceResult(
        inputs=inputs,
        waf_profiles=waf_profiles,
        parser_divergences=parser_divergences,
        waf_bypasses=waf_bypasses,
        verified=verified,
        findings=findings,
        blue_recommendations=recommendations,
    )
    result.report_paths = _write_reports(result, output_dir)
    return result


def _evolution_evidence(item: dict[str, Any], path: Path) -> dict[str, Any]:
    return {
        "source": str(path),
        "attempt_id": item.get("attempt_id"),
        "mutation": item.get("mutation"),
        "strategy": item.get("strategy"),
        "payload": item.get("payload"),
        "status": item.get("status"),
        "marker_locations": item.get("marker_locations", []),
        "request_file": item.get("request_file"),
        "response_file": item.get("response_file"),
    }


def _blue_recommendations(
    findings: list[Finding],
    divergences: list[dict[str, Any]],
) -> list[str]:
    recommendations = [
        "对 URL 编码、gzip/deflate、Chunked、Multipart 和重复参数使用与后端一致的规范化结果进行检测。",
        "记录 WAF 解析结果与应用解析结果，出现字段数量、字段值或正文化解差异时告警。",
    ]
    categories = {item.category for item in findings}
    if "TOKEN_NORMALIZATION_GAP" in categories:
        recommendations.append(
            "在规则匹配前删除 SQL 注释、折叠关键字中的注释分隔，并对规范化后的 AST 或 token 流检测。"
        )
    if "PARSER_VISIBILITY_MISMATCH" in categories:
        strategies = ", ".join(
            str(item.get("strategy")) for item in divergences[:8]
        )
        recommendations.append(
            f"针对出现差异的解析策略（{strategies}）建立专门回归样本，确保 WAF 与后端采用相同解析器规则。"
        )
    if "COMPRESSION_DECODE_MISMATCH" in categories:
        recommendations.append(
            "不要在 WAF 未成功解码压缩正文时直接转发；解码失败或编码不支持时应拒绝请求。"
        )
    if "REFLECTION_NOT_EXECUTION" in categories:
        recommendations.append(
            "报告系统必须区分反射、存储和真实执行，避免错误页回显被误判为漏洞利用。"
        )
    recommendations.append(
        "对重复参数、重复 Header、Content-Type/Transfer-Encoding 冲突建立统一拒绝策略。"
    )
    return recommendations


def _write_reports(
    result: IntelligenceResult,
    output_dir: str | Path,
) -> dict[str, Path]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    json_path = output / "intelligence-report.json"
    markdown_path = output / "intelligence-report.md"
    json_path.write_text(
        json.dumps(asdict(result), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    lines = [
        "# WAF Differential Intelligence 报告",
        "",
        f"- 生成时间：{datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"- 输入报告：{len(result.inputs)}",
        f"- WAF：{', '.join(result.waf_profiles) or '未识别'}",
        f"- 解析差异：{len(result.parser_divergences)}",
        f"- WAF 绕过：{len(result.waf_bypasses)}",
        f"- 严格验证：{len(result.verified)}",
        "",
        "## 根因判断",
        "",
        "| 类别 | 置信度 | 说明 |",
        "|---|---|---|",
    ]
    for item in result.findings:
        lines.append(f"| `{item.category}` | {item.confidence} | {item.title} |")
    if not result.findings:
        lines.append("| `NONE` | low | 当前证据未形成稳定根因 |")
    lines.extend(["", "## 蓝队修复建议", ""])
    lines.extend(f"- {item}" for item in result.blue_recommendations)
    lines.extend(["", "## 关键证据", ""])
    for item in result.waf_bypasses[:20]:
        lines.append(
            f"- `{item.get('strategy')}` / `{item.get('payload')}` / "
            f"HTTP {item.get('status')} / marker={','.join(item.get('marker_locations', [])) or '-'}"
        )
    lines.append("")
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return {"json": json_path, "markdown": markdown_path}
