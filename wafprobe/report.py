from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .detector import Analysis
from .fingerprint import Fingerprint
from .model import HttpRequest, HttpResponse


@dataclass
class AttemptReport:
    variant_id: str
    category: str
    description: str
    tags: list[str]
    request: dict[str, Any]
    response: dict[str, Any]
    analysis: dict[str, Any]


@dataclass
class ScanReport:
    started_at: str
    target: str
    method: str
    parameter: str
    location: str
    payload: str
    profile: str
    waf_profile: str
    waf_profile_name: str
    strategy_notes: list[str]
    adaptive_rounds_planned: int
    adaptive_rounds_run: int
    stop_reason: str | None
    fingerprints: list[dict[str, str]]
    baseline: dict[str, Any]
    control: dict[str, Any]
    attempts: list[AttemptReport] = field(default_factory=list)

    @property
    def candidates(self) -> list[AttemptReport]:
        return [
            item
            for item in self.attempts
            if item.analysis.get("verdict") == "BYPASS_CANDIDATE"
        ]


class ReportWriter:
    def __init__(self, output_dir: str | Path, *, redact: bool = True) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.redact = redact

    def request_payload(self, request: HttpRequest) -> dict[str, Any]:
        body_preview = request.body[:4096].decode("latin-1", errors="replace")
        return {
            "method": request.method,
            "url": request.url,
            "headers": request.header_items(redact=self.redact),
            "body_preview": body_preview,
            "body_length": len(request.body),
        }

    def response_payload(self, response: HttpResponse) -> dict[str, Any]:
        headers = []
        for name, value in response.headers:
            lower = name.lower()
            if self.redact and lower in {"set-cookie", "server-timing", "x-amz-cf-id"}:
                value = "<redacted>"
            headers.append((name, value))
        return {
            "status": response.status,
            "reason": response.reason,
            "headers": headers,
            "body_preview": response.text[:4096],
            "body_length": len(response.body),
            "elapsed_ms": round(response.elapsed_ms, 2),
            "error": response.error,
            "http_version": response.http_version,
            "via_proxy": response.via_proxy,
        }

    def attempt(
        self,
        variant_id: str,
        category: str,
        description: str,
        tags: tuple[str, ...],
        request: HttpRequest,
        response: HttpResponse,
        analysis: Analysis,
    ) -> AttemptReport:
        return AttemptReport(
            variant_id=variant_id,
            category=category,
            description=description,
            tags=list(tags),
            request=self.request_payload(request),
            response=self.response_payload(response),
            analysis=asdict(analysis),
        )

    def write(
        self,
        report: ScanReport,
        *,
        raw_requests: dict[str, bytes] | None = None,
    ) -> dict[str, Path]:
        json_path = self.output_dir / "report.json"
        jsonl_path = self.output_dir / "attempts.jsonl"
        markdown_path = self.output_dir / "summary.md"

        json_path.write_text(
            json.dumps(asdict(report), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        with jsonl_path.open("w", encoding="utf-8") as handle:
            for attempt in report.attempts:
                handle.write(json.dumps(asdict(attempt), ensure_ascii=False) + "\n")
        markdown_path.write_text(self._markdown(report), encoding="utf-8")
        paths = {
            "json": json_path,
            "jsonl": jsonl_path,
            "markdown": markdown_path,
        }
        if raw_requests:
            request_dir = self.output_dir / "requests"
            request_dir.mkdir(parents=True, exist_ok=True)
            for variant_id, raw in raw_requests.items():
                safe_id = "".join(
                    char for char in variant_id if char.isalnum() or char in "-_"
                )
                if not safe_id:
                    continue
                request_path = request_dir / f"{safe_id}.http"
                request_path.write_bytes(raw)
                paths[f"request:{safe_id}"] = request_path
        return paths

    def _markdown(self, report: ScanReport) -> str:
        lines = [
            "# FuckWaf 扫描报告",
            "",
            f"- 时间：{report.started_at}",
            f"- 目标：`{report.target}`",
            f"- 方法：`{report.method}`",
            f"- 参数：`{report.parameter}` ({report.location})",
            f"- 配置档：`{report.profile}`",
            f"- WAF 策略：{report.waf_profile_name} (`{report.waf_profile}`)",
            f"- 自适应轮次：{report.adaptive_rounds_run}/{report.adaptive_rounds_planned}",
            f"- 停止原因：`{report.stop_reason or '变异已执行完毕'}`",
            f"- WAF 指纹：{', '.join(item['name'] + '/' + item['confidence'] for item in report.fingerprints) or '未识别'}",
            f"- 基线：HTTP {report.baseline.get('response', {}).get('status')}",
            f"- 阳性对照：{report.control.get('analysis', {}).get('verdict')}",
            f"- 绕过候选：{len(report.candidates)}",
            "",
        ]
        if report.strategy_notes:
            lines.extend(["## 策略说明", ""])
            lines.extend(f"- {note}" for note in report.strategy_notes)
            lines.append("")
        if report.candidates:
            lines.extend(
                [
                    "## 绕过候选",
                    "",
                    "| ID | 类别 | 说明 | 置信度 | 状态码 | 相似度 |",
                    "|---|---|---|---:|---:|---:|",
                ]
            )
            for item in report.candidates:
                lines.append(
                    "| {id} | {category} | {description} | {confidence} | {status} | {similarity:.2f} |".format(
                        id=item.variant_id,
                        category=item.category,
                        description=item.description.replace("|", "\\|"),
                        confidence=item.analysis.get("confidence", 0),
                        status=item.response.get("status"),
                        similarity=item.analysis.get("similarity", 0.0),
                    )
                )
            lines.append("")
        lines.extend(
            [
                "## 全部请求",
                "",
                "| ID | 类别 | 判定 | 置信度 | 状态 | 耗时(ms) | 说明 |",
                "|---|---|---|---:|---:|---:|---|",
            ]
        )
        for item in report.attempts:
            lines.append(
                "| {id} | {category} | {verdict} | {confidence} | {status} | {elapsed} | {description} |".format(
                    id=item.variant_id,
                    category=item.category,
                    verdict=item.analysis.get("verdict"),
                    confidence=item.analysis.get("confidence", 0),
                    status=item.response.get("status"),
                    elapsed=item.response.get("elapsed_ms"),
                    description=item.description.replace("|", "\\|"),
                )
            )
        lines.extend(
            [
                "",
                "> `BYPASS_CANDIDATE` 只表示请求绕过了本次识别到的拦截逻辑并与基线行为接近。",
                "> 仍需在授权范围内用目标漏洞的语义验证 payload 是否真正被后端执行。",
                "",
            ]
        )
        return "\n".join(lines)


def default_output_dir(base: str | Path = ".") -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path(base) / "wafprobe-results" / stamp


def fingerprint_dicts(items: list[Fingerprint]) -> list[dict[str, str]]:
    return [asdict(item) for item in items]

