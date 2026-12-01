from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from difflib import SequenceMatcher
from pathlib import Path

from .fingerprint import is_blocked
from .httpx_transport import Http2Client
from .model import HttpRequest, HttpResponse
from .parameters import (
    ParameterTarget,
    move_query_parameter_to_body,
    set_parameter,
)
from .rawhttp import RawHttpClient, RawHttpOptions


DISCOVERY_SIZES = (0, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)


@dataclass
class WindowMeasurement:
    size: int
    true_status: int | None
    false_status: int | None
    true_blocked: bool
    false_blocked: bool
    differential: bool
    similarity: float
    length_delta: float


@dataclass
class WindowScanResult:
    target: str
    parameter: str
    true_payload: str
    false_payload: str
    estimated_threshold: int | None
    measurements: list[WindowMeasurement]
    report_paths: dict[str, str]
    true_request_file: str | None
    false_request_file: str | None


def scan_window(
    *,
    request: HttpRequest,
    target: ParameterTarget,
    true_payload: str,
    false_payload: str,
    output_dir: str | Path,
    timeout: float,
    insecure: bool,
    delay: float,
    http_version: str,
) -> WindowScanResult:
    raw_client = RawHttpClient(
        RawHttpOptions(timeout=timeout, insecure=insecure)
    )
    h2_client = Http2Client(
        timeout=timeout,
        insecure=insecure,
    )

    def send(candidate: HttpRequest) -> HttpResponse:
        if http_version == "2":
            return h2_client.send(candidate)
        return raw_client.send(candidate)

    measurements: list[WindowMeasurement] = []
    successful: tuple[int, HttpRequest, HttpRequest] | None = None
    last_failed_size: int | None = None

    for size in DISCOVERY_SIZES:
        true_request = _padded_request(request, target, true_payload, size)
        false_request = _padded_request(request, target, false_payload, size)
        measurement, ok = _measure(send, true_request, false_request, size)
        measurements.append(measurement)
        if ok:
            successful = (size, true_request, false_request)
            break
        if measurement.true_blocked or measurement.false_blocked:
            last_failed_size = size
        if delay > 0:
            import time

            time.sleep(delay)

    if successful is not None and last_failed_size is not None:
        low = last_failed_size
        high, best_true, best_false = successful
        while high - low > 256:
            middle = (low + high) // 2
            true_request = _padded_request(request, target, true_payload, middle)
            false_request = _padded_request(request, target, false_payload, middle)
            measurement, ok = _measure(send, true_request, false_request, middle)
            measurements.append(measurement)
            if ok:
                high = middle
                best_true, best_false = true_request, false_request
            else:
                low = middle
            if delay > 0:
                import time

                time.sleep(delay)
        successful = (high, best_true, best_false)

    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    request_dir = root / "requests"
    true_path = None
    false_path = None
    if successful is not None:
        request_dir.mkdir(parents=True, exist_ok=True)
        true_path_obj = request_dir / "window-true.http"
        false_path_obj = request_dir / "window-false.http"
        true_path_obj.write_bytes(raw_client.render(successful[1]))
        false_path_obj.write_bytes(raw_client.render(successful[2]))
        true_path = str(true_path_obj)
        false_path = str(false_path_obj)

    json_path = root / "window-scan.json"
    markdown_path = root / "window-scan.md"
    result = WindowScanResult(
        target=request.url,
        parameter=target.name,
        true_payload=true_payload,
        false_payload=false_payload,
        estimated_threshold=successful[0] if successful else None,
        measurements=sorted(measurements, key=lambda item: item.size),
        report_paths={
            "json": str(json_path),
            "markdown": str(markdown_path),
        },
        true_request_file=true_path,
        false_request_file=false_path,
    )
    json_path.write_text(
        json.dumps(asdict(result), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    markdown_path.write_text(_markdown(result), encoding="utf-8")
    return result


def _padded_request(
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
    size: int,
) -> HttpRequest:
    if target.location == "query":
        moved = move_query_parameter_to_body(
            request,
            target,
            payload,
            body_format="form",
        )
        if moved is None:
            raise ValueError("could not move query parameter to form body")
        base = moved
    elif target.location == "form":
        base = set_parameter(request, target, payload, encoding="once")
    else:
        raise ValueError("window scan supports query or form parameters")
    if size <= 0:
        return base
    result = base.clone()
    result.body = (
        f"__wafprobe_window_pad={'A' * size}&".encode("ascii")
        + result.body
    )
    return result


def _measure(send, true_request: HttpRequest, false_request: HttpRequest, size: int):
    true_response = send(true_request)
    false_response = send(false_request)
    true_blocked = is_blocked(true_response)
    false_blocked = is_blocked(false_response)
    similarity = _similarity(true_response, false_response)
    length_delta = _length_delta(
        len(true_response.body),
        len(false_response.body),
    )
    differential = (
        not true_response.error
        and not false_response.error
        and not true_blocked
        and not false_blocked
        and (
            true_response.status != false_response.status
            or similarity < 0.85
            or length_delta >= 0.25
        )
    )
    measurement = WindowMeasurement(
        size=size,
        true_status=true_response.status,
        false_status=false_response.status,
        true_blocked=true_blocked,
        false_blocked=false_blocked,
        differential=differential,
        similarity=similarity,
        length_delta=length_delta,
    )
    return measurement, differential


def _similarity(left: HttpResponse, right: HttpResponse) -> float:
    left_text = left.text[:65536]
    right_text = right.text[:65536]
    if not left_text and not right_text:
        return 1.0
    return SequenceMatcher(None, left_text, right_text, autojunk=False).ratio()


def _length_delta(left: int, right: int) -> float:
    return abs(left - right) / max(1, left, right)


def _markdown(result: WindowScanResult) -> str:
    lines = [
        "# WAF 模型窗口现场探测",
        "",
        f"- 时间：{datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"- 目标：`{result.target}`",
        f"- 参数：`{result.parameter}`",
        f"- 估算窗口边界：`{result.estimated_threshold}` bytes",
        "",
        "| 填充大小 | True 状态 | False 状态 | True 拦截 | False 拦截 | 差分 | 相似度 |",
        "|---:|---:|---:|---|---|---|---:|",
    ]
    for item in result.measurements:
        lines.append(
            f"| {item.size} | {item.true_status} | {item.false_status} | "
            f"{'YES' if item.true_blocked else 'no'} | "
            f"{'YES' if item.false_blocked else 'no'} | "
            f"{'YES' if item.differential else 'no'} | {item.similarity:.2f} |"
        )
    lines.extend(
        [
            "",
            f"- True 请求：`{result.true_request_file or '未找到'}`",
            f"- False 请求：`{result.false_request_file or '未找到'}`",
            "",
            "> 窗口边界是黑盒估计值，可能受模型字段权重、分块和动态规则影响。",
            "",
        ]
    )
    return "\n".join(lines)
