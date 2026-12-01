from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, unquote_plus

from .detector import Analysis, analyze_response
from .engine import request_payload
from .fingerprint import (
    deduplicate_fingerprints,
    fingerprint_response,
    is_blocked,
    is_challenge,
    is_rate_limited,
)
from .httpx_transport import Http2Client
from .model import HttpRequest, HttpResponse
from .mutators import Variant, VariantFactory
from .parameters import ParameterTarget, set_parameter
from .proxy import ProxyPool
from .rawhttp import RawHttpClient, RawHttpOptions
from .report import ReportWriter, fingerprint_dicts
from .scope import ScopeGuard
from .wafprofiles import select_waf_profile


@dataclass
class SendResult:
    target: str
    strategy: str
    payload: str
    waf_profile: str
    waf_profile_name: str
    control_blocked: bool
    attack_status: int | None
    attack_verdict: str
    waf_bypassed: bool
    marker: str | None
    marker_found: bool
    marker_locations: list[str]
    backend_observed: bool
    verified: bool
    request_file: Path
    response_file: Path
    report_paths: dict[str, Path]


def send_strategy(
    *,
    request: HttpRequest,
    target: ParameterTarget,
    payload: str,
    strategy: str = "auto",
    output_dir: str | Path,
    authorized: bool,
    allow_hosts: set[str],
    waf: str = "auto",
    expect_marker: str | None = None,
    timeout: float = 12.0,
    insecure: bool = False,
    http_version: str = "1.1",
    redact: bool = True,
    proxy_pool: ProxyPool | None = None,
    progress_callback: Callable[[str, str, dict[str, Any]], None] | None = None,
) -> SendResult:
    if not authorized:
        raise PermissionError("network sending requires --authorized")
    if strategy.strip().lower() != "auto":
        VariantFactory("balanced", waf="generic").build_strategy(
            request,
            target,
            payload,
            strategy,
        )

    guard = ScopeGuard(allow_hosts or {request.host})
    guard.check(request)
    raw_client = RawHttpClient(
        RawHttpOptions(
            timeout=timeout,
            insecure=insecure,
            proxy_pool=proxy_pool,
        )
    )
    h2_client = Http2Client(
        timeout=timeout,
        insecure=insecure,
        proxy_pool=proxy_pool,
    )

    def emit(event_type: str, message: str, data: dict[str, Any]) -> None:
        if progress_callback is None:
            return
        try:
            progress_callback(event_type, message, data)
        except Exception:
            return

    def send(candidate: HttpRequest, variant: Variant | None = None) -> HttpResponse:
        if http_version == "2":
            return h2_client.send(
                candidate,
                gzip_body=bool(variant and variant.gzip_body),
                deflate_body=bool(variant and variant.deflate_body),
                extra_headers=variant.extra_headers if variant else (),
            )
        return raw_client.send(
            candidate,
            chunked=bool(variant and variant.chunked),
            chunk_size=variant.chunk_size if variant else None,
            chunk_style=variant.chunk_style if variant else "standard",
            gzip_body=bool(variant and variant.gzip_body),
            deflate_body=bool(variant and variant.deflate_body),
            extra_headers=variant.extra_headers if variant else (),
        )

    emit("phase", "发送正常请求基线", {"phase": "baseline", "url": request.url})
    baseline = send(request)
    if baseline.error:
        raise RuntimeError(f"baseline request failed: {baseline.error}")
    emit(
        "response",
        f"基线响应 HTTP {baseline.status}",
        {
            "phase": "baseline",
            "request": _ui_request(
                request,
                raw_client=raw_client,
                http_version=http_version,
            ),
            "response": _ui_response(baseline),
        },
    )

    control_request = set_parameter(request, target, payload, encoding="once")
    emit("phase", "发送未变异阳性对照", {"phase": "control"})
    control = send(control_request)
    emit(
        "response",
        f"阳性对照响应 HTTP {control.status}",
        {
            "phase": "control",
            "request": _ui_request(
                control_request,
                raw_client=raw_client,
                http_version=http_version,
            ),
            "response": _ui_response(control),
        },
    )
    control_blocked = (
        is_blocked(control)
        or is_rate_limited(control)
        or is_challenge(control)
    )
    fingerprints = deduplicate_fingerprints(
        fingerprint_response(baseline) + fingerprint_response(control)
    )
    profile = select_waf_profile(waf, fingerprints)
    emit(
        "profile",
        f"识别策略：{profile.name}",
        {
            "profile": profile.key,
            "profile_name": profile.name,
            "fingerprints": fingerprint_dicts(fingerprints),
            "control_blocked": control_blocked,
        },
    )
    factory = VariantFactory("balanced", waf=profile.key)
    attempts: list[dict[str, Any]] = []
    selected: dict[str, Any] | None = None
    for strategy_name in _strategy_candidates(
        strategy,
        profile.key,
        target.location,
    ):
        try:
            variant = factory.build_strategy(
                request,
                target,
                payload,
                strategy_name,
            )
        except ValueError:
            continue
        guard.check(variant.request)
        attack = send(variant.request, variant)
        analysis = analyze_response(
            attack,
            baseline=baseline,
            control_blocked=control_blocked,
            needles=[payload],
        )
        marker_locations = _marker_locations(attack, expect_marker)
        marker_found = bool(marker_locations)
        body_marker_found = "body" in marker_locations
        backend_observed = bool(marker_locations)
        waf_bypassed = analysis.verdict not in {
            "BLOCKED",
            "RATE_LIMITED",
            "CHALLENGE",
            "ERROR",
        }
        verified = _is_verified(
            attack=attack,
            analysis=analysis,
            body_marker_found=body_marker_found,
            expect_marker=expect_marker,
        )
        item = {
            "strategy": strategy_name,
            "variant": variant,
            "attack": attack,
            "analysis": analysis,
            "waf_bypassed": waf_bypassed,
            "marker_found": marker_found,
            "marker_locations": marker_locations,
            "backend_observed": backend_observed,
            "verified": verified,
            "wire_request": _render_request(raw_client, variant),
        }
        attempts.append(item)
        emit(
            "attempt",
            f"{strategy_name} · {analysis.verdict}",
            {
                "phase": "send",
                "strategy": strategy_name,
                "analysis": asdict(analysis),
                "request": _ui_request(
                    variant.request,
                    variant=variant,
                    raw_client=raw_client,
                    http_version=http_version,
                ),
                "response": _ui_response(attack),
                "waf_bypassed": waf_bypassed,
                "backend_observed": backend_observed,
                "verified": verified,
            },
        )
        if verified:
            selected = item
            break

    if not attempts:
        raise ValueError(f"no applicable strategy: {strategy}")
    if selected is None:
        viable = [
            item
            for item in attempts
            if item["analysis"].verdict
            not in {"BLOCKED", "RATE_LIMITED", "CHALLENGE", "ERROR"}
        ]
        selected = max(
            viable or attempts,
            key=lambda item: (
                item["marker_found"],
                item["analysis"].confidence,
            ),
        )

    variant = selected["variant"]
    attack = selected["attack"]
    analysis = selected["analysis"]
    marker_found = selected["marker_found"]
    marker_locations = selected["marker_locations"]
    backend_observed = selected["backend_observed"]
    waf_bypassed = selected["waf_bypassed"]
    verified = selected["verified"]
    selected_strategy = selected["strategy"]
    wire_request = selected["wire_request"]

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    request_file = output / "request-attack.http"
    response_file = output / "response-attack.http"
    control_request_file = output / "request-control.http"
    control_response_file = output / "response-control.http"
    wire_control = raw_client.render(control_request)
    request_file.write_bytes(wire_request)
    response_file.write_bytes(_render_response(attack))
    control_request_file.write_bytes(wire_control)
    control_response_file.write_bytes(_render_response(control))

    writer = ReportWriter(output, redact=redact)
    attempt_dir = output / "attempts"
    attempt_payloads: list[dict[str, Any]] = []
    for index, item in enumerate(attempts, start=1):
        item_variant: Variant = item["variant"]
        item_attack: HttpResponse = item["attack"]
        item_dir = attempt_dir / f"{index:02d}-{_safe_name(item['strategy'])}"
        item_dir.mkdir(parents=True, exist_ok=True)
        item_request = item_dir / "request.http"
        item_response = item_dir / "response.http"
        item_request.write_bytes(item["wire_request"])
        item_response.write_bytes(_render_response(item_attack))
        attempt_payloads.append(
            {
                "strategy": item["strategy"],
                "variant_id": item_variant.id,
                "tags": list(item_variant.tags),
                "transport": _transport_payload(item_variant),
                "wire_request_preview": _summarize_request_bytes(
                    item["wire_request"]
                ),
                "wire_request_base64": base64.b64encode(
                    item["wire_request"]
                ).decode("ascii"),
                "response": writer.response_payload(item_attack),
                "analysis": asdict(item["analysis"]),
                "waf_bypassed": item["waf_bypassed"],
                "marker_found": item["marker_found"],
                "marker_locations": item["marker_locations"],
                "backend_observed": item["backend_observed"],
                "verified": item["verified"],
                "request_file": str(item_request),
                "response_file": str(item_response),
            }
        )
    report_payload: dict[str, Any] = {
        "started_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "target": request.url,
        "strategy": selected_strategy,
        "strategy_requested": strategy,
        "payload": payload,
        "parameter": target.name,
        "location": target.location,
        "waf_profile": profile.key,
        "waf_profile_name": profile.name,
        "fingerprints": fingerprint_dicts(fingerprints),
        "control_blocked": control_blocked,
        "marker": expect_marker,
        "waf_bypassed": waf_bypassed,
        "marker_found": marker_found,
        "marker_locations": marker_locations,
        "backend_observed": backend_observed,
        "verified": verified,
        "baseline": {
            "request": writer.request_payload(request),
            "response": writer.response_payload(baseline),
        },
        "control": {
            "request": writer.request_payload(control_request),
            "wire_request_preview": _summarize_request_bytes(wire_control),
            "wire_request_base64": base64.b64encode(wire_control).decode("ascii"),
            "response": writer.response_payload(control),
        },
        "attack": {
            "variant_id": variant.id,
            "tags": list(variant.tags),
            "request": writer.request_payload(variant.request),
            "transport": _transport_payload(variant),
            "wire_request_preview": _summarize_request_bytes(wire_request),
            "wire_request_base64": base64.b64encode(wire_request).decode("ascii"),
            "response": writer.response_payload(attack),
            "analysis": asdict(analysis),
        },
        "attempts": attempt_payloads,
    }
    json_path = output / "send-report.json"
    json_path.write_text(
        json.dumps(report_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    markdown_path = output / "send-report.md"
    markdown_path.write_text(_markdown(report_payload), encoding="utf-8")
    emit(
        "complete",
        f"发送完成：{selected_strategy} · {analysis.verdict}",
        {
            "strategy": selected_strategy,
            "waf_profile": profile.key,
            "waf_profile_name": profile.name,
            "waf_bypassed": waf_bypassed,
            "backend_observed": backend_observed,
            "verified": verified,
            "reports": {
                "json": str(json_path),
                "markdown": str(markdown_path),
                "request": str(request_file),
                "response": str(response_file),
            },
        },
    )

    return SendResult(
        target=request.url,
        strategy=selected_strategy,
        payload=payload,
        waf_profile=profile.key,
        waf_profile_name=profile.name,
        control_blocked=control_blocked,
        attack_status=attack.status,
        attack_verdict=analysis.verdict,
        waf_bypassed=waf_bypassed,
        marker=expect_marker,
        marker_found=marker_found,
        marker_locations=marker_locations,
        backend_observed=backend_observed,
        verified=verified,
        request_file=request_file,
        response_file=response_file,
        report_paths={
            "json": json_path,
            "markdown": markdown_path,
            "request": request_file,
            "response": response_file,
            "control_request": control_request_file,
            "control_response": control_response_file,
        },
    )


def _ui_response(response: HttpResponse) -> dict[str, Any]:
    sensitive = {"authorization", "cookie", "proxy-authorization", "set-cookie"}
    return {
        "status": response.status,
        "reason": response.reason,
        "http_version": response.http_version,
        "elapsed_ms": round(response.elapsed_ms, 2),
        "headers": [
            {
                "name": name,
                "value": "<redacted>" if name.lower() in sensitive else value[:1000],
            }
            for name, value in response.headers[:80]
        ],
        "body_preview": response.text[:16000],
        "body_length": len(response.body),
        "error": response.error,
        "via_proxy": response.via_proxy,
    }


def _ui_request(
    request: HttpRequest,
    *,
    variant: Variant | None = None,
    raw_client: RawHttpClient,
    http_version: str,
) -> dict[str, Any]:
    payload = request_payload(request, variant)
    if http_version == "2":
        return payload
    try:
        if variant is None:
            wire = raw_client.render(request)
        else:
            wire = _render_request(raw_client, variant)
        payload["wire_preview"] = _summarize_request_bytes(wire)
    except Exception:
        pass
    return payload


def _is_verified(
    *,
    attack: HttpResponse,
    analysis: Analysis,
    body_marker_found: bool,
    expect_marker: str | None,
) -> bool:
    if attack.error or analysis.verdict in {"BLOCKED", "RATE_LIMITED", "CHALLENGE", "ERROR"}:
        return False
    return bool(
        expect_marker
        and body_marker_found
        and attack.status is not None
        and 200 <= attack.status < 300
    )


def _marker_locations(response: HttpResponse, marker: str | None) -> list[str]:
    if not marker or response.error:
        return []
    candidates = {marker, unquote(marker), unquote_plus(marker)}
    locations: list[str] = []
    body = response.text
    if any(value in body for value in candidates):
        locations.append("body")

    header_text = "\n".join(f"{name}: {value}" for name, value in response.headers)
    decoded_headers = "\n".join(
        (
            header_text,
            unquote(header_text),
            unquote_plus(header_text),
        )
    )
    if any(value in decoded_headers for value in candidates):
        locations.append("header")

    cookie_text = "\n".join(
        value for name, value in response.headers if name.lower() == "set-cookie"
    )
    decoded_cookies = "\n".join(
        (
            cookie_text,
            unquote(cookie_text),
            unquote_plus(cookie_text),
        )
    )
    if any(value in decoded_cookies for value in candidates):
        locations.append("cookie")
    return locations


def _strategy_candidates(
    requested: str,
    waf_key: str,
    location: str,
) -> list[str]:
    if requested.strip().lower() != "auto":
        return [requested.strip().lower()]

    candidates: list[str] = []
    if location == "query":
        candidates.extend(
            (
                "query-to-form+gzip",
                "query-to-json+gzip",
                "query-to-form+deflate",
                "cross-body",
                "cross-query",
            )
        )
    elif location in {"form", "json"}:
        if location == "json":
            candidates.extend(
                ("json-escaped-key+gzip", "json-escaped-key")
            )
        candidates.extend(
            (
                "gzip",
                "gzip+header-case",
                "deflate",
                "chunked-1",
                "chunked-2",
                "gzip+source-ip",
                "cross-body+gzip",
                "multipart-duplicate+gzip",
            )
        )
    else:
        candidates.extend(("header-case", "source-ip"))

    if waf_key == "ai":
        if location == "query":
            candidates[0:0] = [
                "query-to-form+prefix-8k",
                "query-to-form+prefix-16k",
                "query-to-form+prefix-8k+gzip",
            ]
        else:
            candidates[0:0] = ["prefix-8k", "prefix-16k", "prefix-8k+gzip"]
    elif waf_key == "ml":
        if location == "query":
            candidates[0:0] = [
                "query-to-form+prefix-1k",
                "query-to-form+prefix-4k",
                "query-to-form+prefix-8k",
            ]
        else:
            candidates[0:0] = [
                "prefix-1k",
                "prefix-4k",
                "prefix-8k",
                "prefix-4k+gzip",
            ]
    return list(dict.fromkeys(candidates))[:12]


def _transport_payload(variant: Variant) -> dict[str, Any]:
    return {
        "chunked": variant.chunked,
        "chunk_size": variant.chunk_size,
        "chunk_style": variant.chunk_style,
        "gzip_body": variant.gzip_body,
        "deflate_body": variant.deflate_body,
        "extra_headers": list(variant.extra_headers),
    }


def _safe_name(value: str) -> str:
    return "".join(
        char for char in value if char.isalnum() or char in "-_"
    )[:80] or "strategy"


def _render_request(client: RawHttpClient, variant: Variant) -> bytes:
    return client.render(
        variant.request,
        chunked=variant.chunked,
        gzip_body=variant.gzip_body,
        deflate_body=variant.deflate_body,
        chunk_size=variant.chunk_size,
        chunk_style=variant.chunk_style,
        extra_headers=variant.extra_headers,
    )


def _render_response(response: HttpResponse) -> bytes:
    lines = [
        f"{response.http_version} {response.status or ''} {response.reason}".rstrip()
    ]
    for name, value in response.headers:
        lines.append(f"{name}: {value}")
    body = response.body[:4096]
    return (
        "\r\n".join(lines).encode("latin-1", errors="replace")
        + b"\r\n\r\n"
        + body
    )


def _markdown(report: dict[str, Any]) -> str:
    attack = report["attack"]
    response = attack["response"]
    analysis = attack["analysis"]
    lines = [
        "# FuckWaf 指定策略发送结果",
        "",
        f"- 时间：{report['started_at']}",
        f"- 目标：`{report['target']}`",
        f"- 参数：`{report['parameter']}` ({report['location']})",
        f"- 策略：`{report['strategy']}`",
        f"- WAF 策略：{report['waf_profile_name']} (`{report['waf_profile']}`)",
        f"- 阳性对照被拦截：{'YES' if report['control_blocked'] else 'no'}",
        f"- 攻击请求状态：HTTP {response['status']}",
        f"- WAF 判定：{analysis['verdict']} / 置信度 {analysis['confidence']}",
        f"- WAF 绕过：{'YES' if report['waf_bypassed'] else 'no'}",
        f"- 后端观察到 marker：{'YES' if report['backend_observed'] else 'no'} "
        f"({', '.join(report['marker_locations']) or '-'})",
        f"- Marker：`{report['marker'] or '-'}`",
        f"- Marker 命中：{'YES' if report['marker_found'] else 'no'}",
        f"- 验证结果：{'VERIFIED' if report['verified'] else 'NOT VERIFIED'}",
        "",
        "## 策略尝试",
        "",
        "| # | 策略 | 状态 | 判定 | Marker | 结果 |",
        "|---:|---|---:|---|---|---|",
    ]
    for index, item in enumerate(report.get("attempts", []), start=1):
        lines.append(
            "| {index} | `{strategy}` | {status} | {verdict} | {marker} | {result} |".format(
                index=index,
                strategy=item["strategy"],
                status=item["response"]["status"],
                verdict=item["analysis"]["verdict"],
                marker="YES" if item["marker_found"] else "no",
                result="VERIFIED" if item["verified"] else "-",
            )
        )
    lines.extend(
        [
            "",
        "## 攻击请求",
        "",
        "```http",
        attack["wire_request_preview"],
        "```",
        "",
        "## 攻击响应",
        "",
        "```http",
        _response_text(response),
        "```",
        "",
        "- 完整请求：`request-attack.http`",
        "- 完整响应预览：`response-attack.http`",
        "- 未变异对照：`request-control.http` / `response-control.http`",
        "",
        ]
    )
    return "\n".join(lines)


def _summarize_request_bytes(raw: bytes) -> str:
    head, separator, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", errors="replace").split("\r\n")
    if not separator:
        return "\n".join(lines)
    is_binary = b"\x00" in body or any(byte < 9 for byte in body[:200])
    if is_binary:
        body_text = (
            f"<binary body: {len(body)} bytes, Base64 follows>\n"
            + base64.b64encode(body).decode("ascii")
        )
    else:
        body_text = body.decode("utf-8", errors="replace")[:4000]
        if len(body) > 4000:
            body_text += f"\n<request body truncated: total {len(body)} bytes>"
    return "\n".join(lines) + "\n\n" + body_text


def _response_text(response: dict[str, Any]) -> str:
    lines = [
        f"{response.get('http_version') or 'HTTP/1.1'} "
        f"{response['status'] or ''} {response['reason']}".rstrip()
    ]
    lines.extend(f"{name}: {value}" for name, value in response["headers"])
    return "\n".join(lines) + "\n\n" + response["body_preview"]
