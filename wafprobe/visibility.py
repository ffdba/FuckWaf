from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from .detector import analyze_response
from .fingerprint import (
    deduplicate_fingerprints,
    fingerprint_response,
    is_blocked,
    is_challenge,
    is_rate_limited,
)
from .model import HttpRequest, HttpResponse
from .mutators import Variant, VariantFactory
from .parameters import ParameterTarget, set_parameter
from .rawhttp import RawHttpClient, RawHttpOptions
from .report import ReportWriter, fingerprint_dicts
from .scope import ScopeGuard
from .send import _marker_locations, _render_request, _render_response
from .wafprofiles import select_waf_profile


@dataclass
class VisibilityMeasurement:
    strategy: str
    status: int | None
    waf_blocked: bool
    waf_bypassed: bool
    marker_locations: list[str]
    backend_observed: bool
    response_length: int
    verdict: str
    request_file: str
    response_file: str
    error: str | None = None


@dataclass
class VisibilityResult:
    target: str
    marker: str
    waf_profile: str
    waf_profile_name: str
    measurements: list[VisibilityMeasurement] = field(default_factory=list)
    report_paths: dict[str, Path] = field(default_factory=dict)

    @property
    def divergences(self) -> list[VisibilityMeasurement]:
        return [
            item for item in self.measurements if item.verdict == "PARSER_DIVERGENCE"
        ]


def map_visibility(
    *,
    request: HttpRequest,
    target: ParameterTarget,
    marker: str,
    output_dir: str | Path,
    authorized: bool,
    allow_hosts: set[str],
    waf: str = "auto",
    strategies: list[str] | None = None,
    timeout: float = 12.0,
    insecure: bool = False,
    redact: bool = True,
) -> VisibilityResult:
    if not authorized:
        raise PermissionError("visibility mapping requires --authorized")
    guard = ScopeGuard(allow_hosts or {request.host})
    guard.check(request)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    writer = ReportWriter(output, redact=redact)
    raw_client = RawHttpClient(
        RawHttpOptions(timeout=timeout, insecure=insecure)
    )

    baseline = raw_client.send(request)
    if baseline.error:
        raise RuntimeError(f"baseline request failed: {baseline.error}")
    control_request = set_parameter(request, target, marker, encoding="once")
    control = raw_client.send(control_request)
    control_blocked = (
        is_blocked(control)
        or is_rate_limited(control)
        or is_challenge(control)
    )
    fingerprints = deduplicate_fingerprints(
        fingerprint_response(baseline) + fingerprint_response(control)
    )
    profile = select_waf_profile(waf, fingerprints)
    factory = VariantFactory("balanced", waf=profile.key)
    selected_strategies = strategies or _default_strategies(target.location, profile.key)

    result = VisibilityResult(
        target=request.url,
        marker=marker,
        waf_profile=profile.key,
        waf_profile_name=profile.name,
    )
    request_dir = output / "requests"
    response_dir = output / "responses"
    request_dir.mkdir(exist_ok=True)
    response_dir.mkdir(exist_ok=True)

    for index, strategy in enumerate(dict.fromkeys(selected_strategies), start=1):
        safe_name = _safe_name(strategy)
        request_path = request_dir / f"{index:02d}-{safe_name}.http"
        response_path = response_dir / f"{index:02d}-{safe_name}.http"
        try:
            variant = factory.build_strategy(
                request,
                target,
                marker,
                strategy,
            )
            guard.check(variant.request)
            response = _send_variant(raw_client, variant)
            analysis = analyze_response(
                response,
                baseline=baseline,
                control_blocked=control_blocked,
                needles=[marker],
            )
            blocked = analysis.verdict in {
                "BLOCKED",
                "RATE_LIMITED",
                "CHALLENGE",
            }
            locations = _marker_locations(response, marker)
            backend_observed = bool(locations)
            if response.error:
                verdict = "ERROR"
            elif blocked:
                verdict = "WAF_BLOCKED"
            elif backend_observed:
                verdict = "PARSER_DIVERGENCE"
            else:
                verdict = "WAF_BYPASS_NOT_OBSERVED"
            request_path.write_bytes(_render_request(raw_client, variant))
            response_path.write_bytes(_render_response(response))
            measurement = VisibilityMeasurement(
                strategy=strategy,
                status=response.status,
                waf_blocked=blocked,
                waf_bypassed=not blocked and not response.error,
                marker_locations=locations,
                backend_observed=backend_observed,
                response_length=len(response.body),
                verdict=verdict,
                request_file=str(request_path),
                response_file=str(response_path),
                error=response.error,
            )
        except (ValueError, OSError) as exc:
            measurement = VisibilityMeasurement(
                strategy=strategy,
                status=None,
                waf_blocked=False,
                waf_bypassed=False,
                marker_locations=[],
                backend_observed=False,
                response_length=0,
                verdict="ERROR",
                request_file=str(request_path),
                response_file=str(response_path),
                error=f"{type(exc).__name__}: {exc}",
            )
        result.measurements.append(measurement)

    json_path = output / "visibility-report.json"
    markdown_path = output / "visibility-report.md"
    payload = {
        "started_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "target": result.target,
        "marker": marker,
        "waf_profile": profile.key,
        "waf_profile_name": profile.name,
        "fingerprints": fingerprint_dicts(fingerprints),
        "baseline": writer.response_payload(baseline),
        "control": {
            "request": writer.request_payload(control_request),
            "response": writer.response_payload(control),
        },
        "measurements": [asdict(item) for item in result.measurements],
    }
    json_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    markdown_path.write_text(_markdown(result), encoding="utf-8")
    result.report_paths = {"json": json_path, "markdown": markdown_path}
    return result


def _default_strategies(location: str, waf_key: str) -> list[str]:
    if location == "query":
        strategies = [
            "query-to-form",
            "query-to-form+gzip",
            "query-to-form+deflate",
            "query-to-json+gzip",
            "cross-body",
            "cross-query",
        ]
    elif location in {"form", "json"}:
        strategies = [
            "gzip",
            "gzip+header-case",
            "deflate",
            "chunked-1",
            "chunked-2",
            "chunked-4",
            "cross-body",
            "cross-query",
            "multipart-duplicate",
            "header-case",
        ]
        if location == "json":
            strategies[0:0] = ["json-escaped-key", "json-escaped-key+gzip"]
    elif location == "raw":
        strategies = ["gzip", "deflate", "chunked-2", "header-case"]
    else:
        strategies = ["header-case", "source-ip"]
    if waf_key in {"ai", "ml"}:
        strategies[0:0] = ["prefix-1k", "prefix-4k", "prefix-8k"]
    return strategies


def _send_variant(
    raw_client: RawHttpClient,
    variant: Variant,
) -> HttpResponse:
    return raw_client.send(
        variant.request,
        chunked=variant.chunked,
        chunk_size=variant.chunk_size,
        chunk_style=variant.chunk_style,
        gzip_body=variant.gzip_body,
        deflate_body=variant.deflate_body,
        extra_headers=variant.extra_headers,
    )


def _markdown(result: VisibilityResult) -> str:
    lines = [
        "# WAF / 后端解析可见性矩阵",
        "",
        f"- 目标：`{result.target}`",
        f"- Marker：`{result.marker}`",
        f"- WAF：{result.waf_profile_name} (`{result.waf_profile}`)",
        f"- 确认解析差异：{len(result.divergences)}",
        "",
        "| 策略 | HTTP | WAF 拦截 | WAF 绕过 | Marker 位置 | 判定 |",
        "|---|---:|---|---|---|---|",
    ]
    for item in result.measurements:
        lines.append(
            f"| `{item.strategy}` | {item.status} | "
            f"{'YES' if item.waf_blocked else 'no'} | "
            f"{'YES' if item.waf_bypassed else 'no'} | "
            f"{', '.join(item.marker_locations) or '-'} | "
            f"{item.verdict} |"
        )
    lines.extend(
        [
            "",
            "`PARSER_DIVERGENCE` 表示 WAF 未拦截，同时后端观察到了 marker。",
            "这比单纯的 200 响应更有价值，但仍需使用真实漏洞 payload 验证。",
            "",
        ]
    )
    return "\n".join(lines)


def _safe_name(value: str) -> str:
    return "".join(
        char for char in value if char.isalnum() or char in "-_"
    )[:80] or "strategy"
