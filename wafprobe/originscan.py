from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import urlsplit

from .fingerprint import is_blocked
from .model import HttpRequest, HttpResponse
from .parameters import ParameterTarget, set_parameter
from .rawhttp import RawHttpClient, RawHttpOptions


@dataclass
class OriginMeasurement:
    candidate: str
    connect_host: str
    connect_port: int
    baseline_status: int | None
    true_status: int | None
    false_status: int | None
    blocked: bool
    differential: bool
    similarity: float
    length_delta: float
    error: str | None


@dataclass
class OriginScanResult:
    target: str
    control_blocked: bool
    measurements: list[OriginMeasurement]
    best_candidate: str | None
    report_paths: dict[str, str]
    true_request_file: str | None
    false_request_file: str | None


def scan_origins(
    *,
    request: HttpRequest,
    target: ParameterTarget,
    true_payload: str,
    false_payload: str,
    candidates: list[str],
    output_dir: str | Path,
    timeout: float,
    insecure: bool,
) -> OriginScanResult:
    client = RawHttpClient(
        RawHttpOptions(timeout=timeout, insecure=insecure)
    )
    true_request = set_parameter(request, target, true_payload, encoding="once")
    false_request = set_parameter(request, target, false_payload, encoding="once")
    control_response = client.send(true_request)
    control_blocked = is_blocked(control_response)

    measurements: list[OriginMeasurement] = []
    winner: tuple[OriginMeasurement, HttpRequest, HttpRequest] | None = None
    for candidate in candidates:
        connect_host, connect_port = _parse_candidate(candidate, request.port)
        baseline = client.send(
            request,
            connect_host=connect_host,
            connect_port=connect_port,
        )
        true_response = client.send(
            true_request,
            connect_host=connect_host,
            connect_port=connect_port,
        )
        false_response = client.send(
            false_request,
            connect_host=connect_host,
            connect_port=connect_port,
        )
        blocked = (
            is_blocked(baseline)
            or is_blocked(true_response)
            or is_blocked(false_response)
        )
        similarity = _similarity(true_response, false_response)
        length_delta = _length_delta(
            len(true_response.body),
            len(false_response.body),
        )
        differential = (
            control_blocked
            and not blocked
            and not true_response.error
            and not false_response.error
            and (
                true_response.status != false_response.status
                or similarity < 0.85
                or length_delta >= 0.25
            )
        )
        measurement = OriginMeasurement(
            candidate=candidate,
            connect_host=connect_host,
            connect_port=connect_port,
            baseline_status=baseline.status,
            true_status=true_response.status,
            false_status=false_response.status,
            blocked=blocked,
            differential=differential,
            similarity=similarity,
            length_delta=length_delta,
            error=baseline.error or true_response.error or false_response.error,
        )
        measurements.append(measurement)
        if differential and winner is None:
            winner = (measurement, true_request, false_request)

    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    request_dir = root / "requests"
    true_path = None
    false_path = None
    if winner:
        request_dir.mkdir(parents=True, exist_ok=True)
        true_path_obj = request_dir / "origin-true.http"
        false_path_obj = request_dir / "origin-false.http"
        true_path_obj.write_bytes(client.render(winner[1]))
        false_path_obj.write_bytes(client.render(winner[2]))
        true_path = str(true_path_obj)
        false_path = str(false_path_obj)
        (root / "origin-candidate.txt").write_text(
            winner[0].candidate,
            encoding="utf-8",
        )

    json_path = root / "origin-scan.json"
    markdown_path = root / "origin-scan.md"
    result = OriginScanResult(
        target=request.url,
        control_blocked=control_blocked,
        measurements=measurements,
        best_candidate=winner[0].candidate if winner else None,
        report_paths={"json": str(json_path), "markdown": str(markdown_path)},
        true_request_file=true_path,
        false_request_file=false_path,
    )
    json_path.write_text(
        json.dumps(asdict(result), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    markdown_path.write_text(_markdown(result), encoding="utf-8")
    return result


def _parse_candidate(candidate: str, default_port: int) -> tuple[str, int]:
    parsed = urlsplit(f"//{candidate}")
    if not parsed.hostname:
        raise ValueError(f"invalid origin candidate: {candidate}")
    return parsed.hostname, parsed.port or default_port


def _similarity(left: HttpResponse, right: HttpResponse) -> float:
    left_text = left.text[:65536]
    right_text = right.text[:65536]
    if not left_text and not right_text:
        return 1.0
    return SequenceMatcher(None, left_text, right_text, autojunk=False).ratio()


def _length_delta(left: int, right: int) -> float:
    return abs(left - right) / max(1, left, right)


def _markdown(result: OriginScanResult) -> str:
    lines = [
        "# WAF 源站直连检测",
        "",
        f"- 时间：{datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"- 目标：`{result.target}`",
        f"- WAF 阳性对照被拦截：{'YES' if result.control_blocked else 'no'}",
        f"- 最佳源站：`{result.best_candidate or '未找到'}`",
        "",
        "| 候选 | 基线 | True | False | 拦截 | 差分 | 相似度 | 错误 |",
        "|---|---:|---:|---:|---|---|---:|---|",
    ]
    for item in result.measurements:
        lines.append(
            f"| {item.candidate} | {item.baseline_status} | {item.true_status} | "
            f"{item.false_status} | {'YES' if item.blocked else 'no'} | "
            f"{'YES' if item.differential else 'no'} | "
            f"{item.similarity:.2f} | {item.error or '-'} |"
        )
    lines.extend(
        [
            "",
            f"- True 请求：`{result.true_request_file or '未找到'}`",
            f"- False 请求：`{result.false_request_file or '未找到'}`",
            "",
            "> 候选必须由测试人员明确提供；工具不会自动扫描或猜测源站。",
            "",
        ]
    )
    return "\n".join(lines)
