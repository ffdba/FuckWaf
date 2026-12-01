from __future__ import annotations

import json
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path

from .engine import ScanEngine, ScanOptions, ScanResult
from .model import HttpRequest
from .parameters import ParameterTarget
from .report import AttemptReport
from .vulnplugins import VulnPlugin, build_plugin


@dataclass
class PayloadRun:
    label: str
    payload: str
    success: bool
    best_attempt: dict | None
    scan_report: str
    request_file: str | None


@dataclass
class VerificationResult:
    vuln: str
    vuln_name: str
    success: bool
    payload: str | None
    label: str | None
    best_attempt: dict | None
    request_file: str | None
    runs: list[PayloadRun]
    report_paths: dict[str, Path]


def run_verification(
    *,
    request: HttpRequest,
    target: ParameterTarget,
    vuln: str,
    marker: str,
    profile: str,
    output_dir: str | Path,
    options: ScanOptions,
    max_payloads: int | None = None,
) -> VerificationResult:
    plugin = build_plugin(vuln, marker)
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    runs: list[PayloadRun] = []
    winner: tuple[PayloadRun, AttemptReport] | None = None
    scan_options = replace(
        options,
        stop_on_confidence=0,
        emit_passed_requests=options.emit_raw_requests,
    )

    probes = plugin.payloads[:max_payloads] if max_payloads else plugin.payloads
    for index, probe in enumerate(probes, start=1):
        payload_dir = root / f"payload-{index:02d}-{probe.label}"
        scan = ScanEngine(
            request=request,
            target=target,
            payload=probe.value,
            profile=profile,
            output_dir=payload_dir,
            options=scan_options,
        ).run()
        success_attempt = _find_success_attempt(plugin, scan, probe.value)
        request_file = None
        if success_attempt is not None:
            path = scan.report_paths.get(f"request:{success_attempt.variant_id}")
            request_file = str(path) if path else None
        run = PayloadRun(
            label=probe.label,
            payload=probe.value,
            success=success_attempt is not None,
            best_attempt=asdict(success_attempt) if success_attempt else None,
            scan_report=str(payload_dir / "report.json"),
            request_file=request_file,
        )
        runs.append(run)
        if success_attempt is not None:
            winner = (run, success_attempt)
            break

    json_path = root / "verification.json"
    markdown_path = root / "verification.md"
    report_paths = {"json": json_path, "markdown": markdown_path}
    result = VerificationResult(
        vuln=plugin.key,
        vuln_name=plugin.name,
        success=winner is not None,
        payload=winner[0].payload if winner else None,
        label=winner[0].label if winner else None,
        best_attempt=winner[0].best_attempt if winner else None,
        request_file=winner[0].request_file if winner else None,
        runs=runs,
        report_paths=report_paths,
    )
    json_path.write_text(
        json.dumps(asdict(result), ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    markdown_path.write_text(_markdown(result, request, target), encoding="utf-8")
    return result


def _find_success_attempt(
    plugin: VulnPlugin,
    scan: ScanResult,
    payload: str,
) -> AttemptReport | None:
    eligible = []
    for attempt in scan.report.attempts:
        verdict = attempt.analysis.get("verdict")
        if verdict in {"BLOCKED", "RATE_LIMITED", "CHALLENGE", "ERROR"}:
            continue
        body = attempt.response.get("body_preview", "")
        if plugin.success(body, payload):
            eligible.append(attempt)
    if not eligible:
        return None
    return max(
        eligible,
        key=lambda item: (
            item.analysis.get("confidence", 0),
            item.analysis.get("similarity", 0.0),
        ),
    )


def _markdown(
    result: VerificationResult,
    request: HttpRequest,
    target: ParameterTarget,
) -> str:
    lines = [
        "# FuckWaf 漏洞验证报告",
        "",
        f"- 时间：{datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"- 目标：`{request.url}`",
        f"- 漏洞类型：{result.vuln_name} (`{result.vuln}`)",
        f"- 参数：`{target.name}` ({target.location})",
        f"- 结果：{'VERIFIED' if result.success else 'NOT VERIFIED'}",
        "",
    ]
    if result.success:
        lines.extend(
            [
                "## 成功请求",
                "",
                f"- Payload：`{result.payload}`",
                f"- 变体：`{result.best_attempt.get('variant_id')}`",
                f"- 判定：`{result.best_attempt.get('analysis', {}).get('verdict')}`",
                f"- 置信度：{result.best_attempt.get('analysis', {}).get('confidence')}",
                f"- 原始请求：`{result.request_file or '未导出'}`",
                "",
            ]
        )
    lines.extend(
        [
            "## Payload 运行记录",
            "",
            "| # | 标签 | Payload | 成功 | Scan Report |",
            "|---|---|---|---|---|",
        ]
    )
    for index, run in enumerate(result.runs, start=1):
        lines.append(
            f"| {index} | {run.label} | `{run.payload.replace('|', '\\|')}` | "
            f"{'YES' if run.success else 'no'} | `{run.scan_report}` |"
        )
    lines.extend(
        [
            "",
            "> VERIFIED 表示响应中存在该漏洞插件的唯一成功标志；仍需结合业务上下文完成人工复核。",
            "",
        ]
    )
    return "\n".join(lines)
