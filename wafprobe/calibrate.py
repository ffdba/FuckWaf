from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from .fingerprint import is_blocked
from .httpx_transport import Http2Client
from .model import HttpRequest, HttpResponse
from .parameters import ParameterTarget, move_query_parameter_to_body, set_parameter
from .rawhttp import RawHttpClient, RawHttpOptions


CALIBRATION_SIZES = (1024, 4096, 8192, 16384)


@dataclass
class ProbeSnapshot:
    name: str
    status: int | None
    blocked: bool
    body_sha256: str
    body_length: int
    elapsed_ms: float
    model_headers: dict[str, str]
    error: str | None


@dataclass
class CalibrationResult:
    generated_at: str
    target: str
    probes: list[ProbeSnapshot]
    drift_detected: bool
    changed_probes: list[str]
    header_drift: dict[str, dict[str, str | None]]
    report_paths: dict[str, str]


def calibrate_model(
    *,
    request: HttpRequest,
    target: ParameterTarget,
    true_payload: str,
    false_payload: str,
    output_dir: str | Path,
    baseline_path: str | Path | None,
    timeout: float,
    insecure: bool,
    http_version: str,
) -> CalibrationResult:
    raw_client = RawHttpClient(
        RawHttpOptions(timeout=timeout, insecure=insecure)
    )
    h2_client = Http2Client(timeout=timeout, insecure=insecure)

    def send(candidate: HttpRequest) -> HttpResponse:
        if http_version == "2":
            return h2_client.send(candidate)
        return raw_client.send(candidate)

    named_requests: list[tuple[str, HttpRequest]] = [
        ("benign", request),
        ("true", set_parameter(request, target, true_payload, encoding="once")),
        ("false", set_parameter(request, target, false_payload, encoding="once")),
    ]
    for size in CALIBRATION_SIZES:
        named_requests.append(
            (
                f"true-pad-{size}",
                _padded_request(request, target, true_payload, size),
            )
        )

    probes = [
        _snapshot(name, send(candidate))
        for name, candidate in named_requests
    ]
    drift_detected = False
    changed_probes: list[str] = []
    header_drift: dict[str, dict[str, str | None]] = {}
    if baseline_path:
        baseline = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        previous = {
            item["name"]: item for item in baseline.get("probes", [])
        }
        for current in probes:
            old = previous.get(current.name)
            if old is None:
                drift_detected = True
                changed_probes.append(current.name)
                continue
            if (
                current.status != old.get("status")
                or current.blocked != old.get("blocked")
                or current.body_sha256 != old.get("body_sha256")
            ):
                drift_detected = True
                changed_probes.append(current.name)
            for key in sorted(set(current.model_headers) | set(old.get("model_headers", {}))):
                before = old.get("model_headers", {}).get(key)
                after = current.model_headers.get(key)
                if before != after:
                    header_drift[key] = {"before": before, "after": after}

    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    json_path = root / "calibration.json"
    markdown_path = root / "calibration.md"
    result = CalibrationResult(
        generated_at=datetime.now().astimezone().isoformat(timespec="seconds"),
        target=request.url,
        probes=probes,
        drift_detected=drift_detected,
        changed_probes=sorted(set(changed_probes)),
        header_drift=header_drift,
        report_paths={"json": str(json_path), "markdown": str(markdown_path)},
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
        raise ValueError("calibration supports query or form parameters")
    result = base.clone()
    result.body = (
        f"__wafprobe_calibration_pad={'A' * size}&".encode("ascii")
        + result.body
    )
    return result


def _snapshot(name: str, response: HttpResponse) -> ProbeSnapshot:
    headers = {
        key: value
        for key, value in response.headers
        if key.lower().startswith(("x-waf", "x-ml", "x-ai", "server"))
        or key.lower() in {"cf-ray", "x-amzn-waf-action"}
    }
    return ProbeSnapshot(
        name=name,
        status=response.status,
        blocked=is_blocked(response),
        body_sha256=hashlib.sha256(response.body).hexdigest(),
        body_length=len(response.body),
        elapsed_ms=round(response.elapsed_ms, 3),
        model_headers=headers,
        error=response.error,
    )


def _markdown(result: CalibrationResult) -> str:
    lines = [
        "# WAF 模型校准",
        "",
        f"- 时间：{result.generated_at}",
        f"- 目标：`{result.target}`",
        f"- 检测到漂移：{'YES' if result.drift_detected else 'no'}",
        f"- 变化探针：{', '.join(result.changed_probes) or '-'}",
        "",
        "| 探针 | 状态 | 拦截 | 长度 | 延迟 ms |",
        "|---|---:|---|---:|---:|",
    ]
    for item in result.probes:
        lines.append(
            f"| {item.name} | {item.status} | {'YES' if item.blocked else 'no'} | "
            f"{item.body_length} | {item.elapsed_ms} |"
        )
    if result.header_drift:
        lines.extend(["", "## Header 漂移", ""])
        for key, change in result.header_drift.items():
            lines.append(
                f"- `{key}`: `{change['before']}` -> `{change['after']}`"
            )
    lines.extend(
        [
            "",
            "> 校准结果用于发现模型/规则版本变化，不单独作为漏洞结论。",
            "",
        ]
    )
    return "\n".join(lines)
