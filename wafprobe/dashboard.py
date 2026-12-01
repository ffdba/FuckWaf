from __future__ import annotations

import hmac
import json
import mimetypes
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__
from .engine import ScanEngine, ScanOptions, _response_payload, request_payload
from .fingerprint import (
    deduplicate_fingerprints,
    fingerprint_response,
    is_blocked,
    is_challenge,
    is_rate_limited,
)
from .httpx_transport import Http2Client
from .model import HttpRequest, HttpResponse
from .parameters import ParameterTarget, detect_parameter_location
from .proxy import ProxyPool, parse_proxy_line
from .rawhttp import RawHttpClient, RawHttpOptions
from .report import default_output_dir, fingerprint_dicts
from .requestio import parse_curl_command, parse_raw_request, request_from_url
from .scope import ScopeGuard
from .semantics import analyze_request_semantics
from .send import send_strategy
from .wafprofiles import select_waf_profile


WEB_ROOT = Path(__file__).with_name("webui")
DEFAULT_PAYLOADS = {
    "sqli": "' OR '1'='1' -- ",
    "xss": "<svg/onload=alert(1)>",
    "cmd": ";id;echo ",
    "traversal": "../../../../etc/passwd",
    "ssti": "${7*7}",
    "generic": "WAFLAB_PROBE",
}
RESERVED_HOST_PORTS = {8788, 57321, 11432, 11433}


@dataclass
class JobEvent:
    seq: int
    type: str
    message: str
    data: dict[str, Any]
    created_at: str = field(
        default_factory=lambda: datetime.now().astimezone().isoformat(timespec="seconds")
    )

    def as_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "type": self.type,
            "message": self.message,
            "data": self.data,
            "created_at": self.created_at,
        }


@dataclass
class JobRecord:
    job_id: str
    action: str
    status: str = "queued"
    created_at: str = field(
        default_factory=lambda: datetime.now().astimezone().isoformat(timespec="seconds")
    )
    updated_at: str = field(default="")
    result: dict[str, Any] | None = None
    error: str | None = None
    events: list[JobEvent] = field(default_factory=list)
    condition: threading.Condition = field(default_factory=threading.Condition)

    def emit(self, event_type: str, message: str, data: dict[str, Any] | None = None) -> None:
        with self.condition:
            event = JobEvent(
                seq=len(self.events) + 1,
                type=event_type,
                message=message,
                data=data or {},
            )
            self.events.append(event)
            self.updated_at = event.created_at
            self.condition.notify_all()

    def summary(self) -> dict[str, Any]:
        with self.condition:
            return {
                "id": self.job_id,
                "action": self.action,
                "status": self.status,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "result": self.result,
                "error": self.error,
                "events": [item.as_dict() for item in self.events],
            }


class JobManager:
    def __init__(self, output_root: Path) -> None:
        self.output_root = output_root
        self.jobs: dict[str, JobRecord] = {}
        self._lock = threading.Lock()

    def submit(self, payload: dict[str, Any]) -> JobRecord:
        action = str(payload.get("action") or "auto")
        job = JobRecord(job_id=secrets.token_hex(6), action=action)
        with self._lock:
            self.jobs[job.job_id] = job
        thread = threading.Thread(
            target=self._run,
            args=(job, payload),
            name=f"fuckwaf-job-{job.job_id}",
            daemon=True,
        )
        thread.start()
        return job

    def get(self, job_id: str) -> JobRecord | None:
        with self._lock:
            return self.jobs.get(job_id)

    def _run(self, job: JobRecord, payload: dict[str, Any]) -> None:
        job.status = "running"
        job.emit("status", "任务已启动", {"status": "running"})
        try:
            result = run_job(job, payload, self.output_root / job.job_id)
            job.result = result
            job.status = "completed"
            job.emit("status", "任务完成", {"status": "completed"})
        except Exception as exc:
            job.status = "failed"
            job.error = f"{type(exc).__name__}: {exc}"
            job.emit(
                "error",
                "任务失败",
                {"error": job.error, "status": "failed"},
            )


def run_job(
    job: JobRecord,
    payload: dict[str, Any],
    output_dir: Path,
) -> dict[str, Any]:
    if payload.get("authorized") is not True:
        raise PermissionError("必须确认目标已获授权")
    request = parse_web_request(payload.get("input") or {})
    options = payload.get("options") or {}
    if not isinstance(options, dict):
        raise ValueError("options must be an object")
    proxy_pool = build_proxy_pool(options)
    job.emit(
        "request",
        f"已解析 {request.method} {request.host}",
        {
            "method": request.method,
            "url": request.url,
            "content_type": request.content_type,
            "body_length": len(request.body),
            "proxies": len(proxy_pool),
        },
    )
    semantics = analyze_request_semantics(request)
    job.emit(
        "inspect",
        f"发现 {len(semantics.fields)} 个参数字段",
        {
            "url": semantics.url,
            "body_kind": semantics.body_kind,
            "fields": [
                {
                    "name": item.name,
                    "location": item.location,
                    "priority": item.priority,
                    "tags": item.tags,
                    "value_preview": item.value_preview[:120],
                    "reason": item.reason,
                }
                for item in semantics.fields[:80]
            ],
            "protocol_notes": semantics.protocol_notes,
            "duplicate_names": semantics.duplicate_names,
        },
    )
    action = str(payload.get("action") or "auto")
    if action == "auto":
        fingerprint_result = run_fingerprint(
            request,
            options,
            proxy_pool,
            job,
        )
        target = choose_target(request, semantics, options.get("parameter"))
        if target is None:
            return {
                "mode": "fingerprint",
                "fingerprint": fingerprint_result,
                "message": "请求中没有可用于主动变异的参数",
            }
        payload_text, marker = resolve_payload(options, semantics)
        scan_result = run_scan(
            request,
            target,
            payload_text,
            marker,
            options,
            proxy_pool,
            job,
            output_dir / "scan",
        )
        return {
            "mode": "auto",
            "fingerprint": fingerprint_result,
            "scan": scan_result,
        }
    if action == "fingerprint":
        return run_fingerprint(request, options, proxy_pool, job)
    if action == "scan":
        target = choose_target(request, semantics, options.get("parameter"))
        if target is None:
            raise ValueError("请求中没有可用参数，请手工填写参数名")
        payload_text, marker = resolve_payload(options, semantics)
        return run_scan(
            request,
            target,
            payload_text,
            marker,
            options,
            proxy_pool,
            job,
            output_dir,
        )
    if action == "send":
        target = choose_target(request, semantics, options.get("parameter"))
        if target is None:
            raise ValueError("请求中没有可用参数，请手工填写参数名")
        payload_text, marker = resolve_payload(options, semantics)
        return run_send(
            request,
            target,
            payload_text,
            marker,
            options,
            proxy_pool,
            job,
            output_dir,
        )
    raise ValueError(f"unsupported action: {action}")


def run_fingerprint(
    request: HttpRequest,
    options: dict[str, Any],
    proxy_pool: ProxyPool,
    job: JobRecord,
) -> dict[str, Any]:
    guard = ScopeGuard({request.host, *string_list(options.get("allow_hosts"))})
    guard.check(request)
    timeout = clamp_float(options.get("timeout"), 1.0, 120.0, 12.0)
    insecure = bool(options.get("insecure", False))
    http_version = str(options.get("http_version") or "1.1")
    if http_version == "2":
        client = Http2Client(
            timeout=timeout,
            insecure=insecure,
            proxy_pool=proxy_pool,
        )
        send = client.send
    else:
        client = RawHttpClient(
            RawHttpOptions(
                timeout=timeout,
                insecure=insecure,
                proxy_pool=proxy_pool,
            )
        )
        send = client.send

    job.emit("phase", "发送正常请求基线", {"phase": "baseline"})
    baseline = send(request)
    if baseline.error:
        raise RuntimeError(f"基线请求失败：{baseline.error}")
    job.emit(
        "response",
        f"基线响应 HTTP {baseline.status}",
        {
            "phase": "baseline",
            "request": _fingerprint_request_payload(
                request,
                client=client,
                http_version=http_version,
            ),
            "response": _response_payload(baseline),
        },
    )

    marker = "WAFLAB_" + secrets.token_hex(4).upper()
    probe = add_probe_parameter(request, marker)
    job.emit("phase", "发送良性探测请求", {"phase": "probe"})
    probe_response = send(probe)
    job.emit(
        "response",
        f"探测响应 HTTP {probe_response.status}",
        {
            "phase": "probe",
            "request": _fingerprint_request_payload(
                probe,
                client=client,
                http_version=http_version,
            ),
            "response": _response_payload(probe_response),
        },
    )
    fingerprints = deduplicate_fingerprints(
        fingerprint_response(baseline) + fingerprint_response(probe_response)
    )
    profile = select_waf_profile(str(options.get("waf") or "auto"), fingerprints)
    result = {
        "url": request.url,
        "marker": marker,
        "baseline": {
            "request": _fingerprint_request_payload(
                request,
                client=client,
                http_version=http_version,
            ),
            "response": _response_payload(baseline),
        },
        "probe": {
            "request": _fingerprint_request_payload(
                probe,
                client=client,
                http_version=http_version,
            ),
            "response": _response_payload(probe_response),
        },
        "blocked": any(
            is_blocked(item) or is_rate_limited(item) or is_challenge(item)
            for item in (baseline, probe_response)
        ),
        "waf_profile": profile.key,
        "waf_profile_name": profile.name,
        "fingerprints": fingerprint_dicts(fingerprints),
        "proxy_count": len(proxy_pool),
    }
    job.emit(
        "fingerprint",
        f"WAF 策略：{profile.name}",
        result,
    )
    return result


def run_scan(
    request: HttpRequest,
    target: ParameterTarget,
    payload_text: str,
    marker: str,
    options: dict[str, Any],
    proxy_pool: ProxyPool,
    job: JobRecord,
    output_dir: Path,
) -> dict[str, Any]:
    timeout = clamp_float(options.get("timeout"), 1.0, 120.0, 12.0)
    scan_options = ScanOptions(
        authorized=True,
        allow_hosts={request.host, *string_list(options.get("allow_hosts"))},
        max_requests=max(3, int_option(options.get("max_requests"), 40)),
        delay_seconds=clamp_float(options.get("delay"), 0.0, 10.0, 0.2),
        stop_after_blocks=max(0, int_option(options.get("stop_after_blocks"), 5)),
        insecure=bool(options.get("insecure", False)),
        timeout=timeout,
        redact=True,
        waf=str(options.get("waf") or "auto"),
        adaptive_rounds=max(1, min(3, int_option(options.get("adaptive_rounds"), 2))),
        adaptive_max_variants=max(
            0,
            int_option(options.get("adaptive_max_variants"), 12),
        ),
        stop_on_confidence=max(
            0,
            min(100, int_option(options.get("stop_on_confidence"), 90)),
        ),
        http_version=str(options.get("http_version") or "1.1"),
        proxy_pool=proxy_pool,
        progress_callback=job.emit,
    )
    result = ScanEngine(
        request=request,
        target=target,
        payload=payload_text,
        profile=str(options.get("profile") or "balanced"),
        output_dir=output_dir,
        options=scan_options,
    ).run()
    return {
        "target": result.report.target,
        "parameter": target.name,
        "location": target.location,
        "payload": payload_text,
        "marker": marker,
        "profile": result.report.profile,
        "waf_profile": result.report.waf_profile,
        "waf_profile_name": result.report.waf_profile_name,
        "adaptive_rounds": result.report.adaptive_rounds_run,
        "stop_reason": result.report.stop_reason,
        "fingerprints": result.report.fingerprints,
        "control": result.report.control.get("analysis"),
        "attempts": [
            {
                "id": item.variant_id,
                "category": item.category,
                "description": item.description,
                "tags": item.tags,
                "status": item.response.get("status"),
                "elapsed_ms": item.response.get("elapsed_ms"),
                "via_proxy": item.response.get("via_proxy"),
                "analysis": item.analysis,
                "request": item.request,
                "response": item.response,
            }
            for item in result.report.attempts
        ],
        "candidates": [
            {
                "id": item.variant_id,
                "category": item.category,
                "description": item.description,
                "confidence": item.analysis.get("confidence"),
                "status": item.response.get("status"),
                "analysis": item.analysis,
                "request": item.request,
                "response": item.response,
            }
            for item in result.report.candidates
        ],
        "reports": {key: str(path) for key, path in result.report_paths.items()},
        "proxy_count": len(proxy_pool),
    }


def run_send(
    request: HttpRequest,
    target: ParameterTarget,
    payload_text: str,
    marker: str,
    options: dict[str, Any],
    proxy_pool: ProxyPool,
    job: JobRecord,
    output_dir: Path,
) -> dict[str, Any]:
    result = send_strategy(
        request=request,
        target=target,
        payload=payload_text,
        strategy=str(options.get("strategy") or "auto"),
        output_dir=output_dir,
        authorized=True,
        allow_hosts={request.host, *string_list(options.get("allow_hosts"))},
        waf=str(options.get("waf") or "auto"),
        expect_marker=marker,
        timeout=clamp_float(options.get("timeout"), 1.0, 120.0, 12.0),
        insecure=bool(options.get("insecure", False)),
        http_version=str(options.get("http_version") or "1.1"),
        redact=True,
        proxy_pool=proxy_pool,
        progress_callback=job.emit,
    )
    report_payload = json.loads(
        result.report_paths["json"].read_text(encoding="utf-8")
    )
    return {
        "target": result.target,
        "strategy": result.strategy,
        "payload": result.payload,
        "waf_profile": result.waf_profile,
        "waf_profile_name": result.waf_profile_name,
        "control_blocked": result.control_blocked,
        "attack_status": result.attack_status,
        "attack_verdict": result.attack_verdict,
        "waf_bypassed": result.waf_bypassed,
        "marker": result.marker,
        "marker_found": result.marker_found,
        "marker_locations": result.marker_locations,
        "backend_observed": result.backend_observed,
        "verified": result.verified,
        "baseline": report_payload.get("baseline"),
        "control": report_payload.get("control"),
        "attack": report_payload.get("attack"),
        "attempts": report_payload.get("attempts", []),
        "reports": {key: str(path) for key, path in result.report_paths.items()},
        "proxy_count": len(proxy_pool),
    }


def parse_web_request(payload: dict[str, Any]) -> HttpRequest:
    input_type = str(payload.get("type") or "url")
    scheme = str(payload.get("scheme") or "https")
    if scheme not in {"http", "https"}:
        raise ValueError("scheme must be http or https")
    if input_type == "url":
        url = str(payload.get("url") or "").strip()
        if not url:
            raise ValueError("URL is required")
        method = str(payload.get("method") or "GET").upper()
        request = request_from_url(url, method=method)
        for line in str(payload.get("headers") or "").splitlines():
            if not line.strip():
                continue
            name, separator, value = line.partition(":")
            if not separator or not name.strip():
                raise ValueError(f"invalid header line: {line!r}")
            request.set_header(name.strip(), value.strip())
        body = str(payload.get("body") or "")
        if body:
            request.body = body.encode("utf-8")
            if request.get_header("content-type") is None:
                stripped = body.lstrip()
                if stripped.startswith(("{", "[")):
                    request.set_header("Content-Type", "application/json")
                elif "=" in body:
                    request.set_header(
                        "Content-Type",
                        "application/x-www-form-urlencoded",
                    )
        return request
    if input_type == "raw":
        raw = str(payload.get("raw") or "")
        if not raw:
            raise ValueError("raw HTTP request is required")
        return parse_raw_request(raw.encode("utf-8"), scheme=scheme)
    if input_type == "curl":
        command = str(payload.get("curl") or "").strip()
        if not command:
            raise ValueError("cURL command is required")
        return parse_curl_command(command)
    raise ValueError(f"unsupported input type: {input_type}")


def choose_target(
    request: HttpRequest,
    semantics: Any,
    requested: Any,
) -> ParameterTarget | None:
    name = str(requested or "").strip()
    if name:
        location = detect_parameter_location(request, name)
        return ParameterTarget(name, location)
    for item in semantics.candidates:
        if item.location == "multipart":
            continue
        try:
            location = detect_parameter_location(request, item.name)
        except ValueError:
            continue
        return ParameterTarget(item.name, location)
    return None


def resolve_payload(
    options: dict[str, Any],
    semantics: Any,
) -> tuple[str, str]:
    marker = str(options.get("marker") or "").strip()
    payload_type = str(options.get("payload_type") or "sqli")
    payload_text = str(options.get("payload") or "").strip()
    if payload_text:
        return payload_text, marker
    if not marker:
        marker = "WAFLAB_" + secrets.token_hex(4).upper()
    base = DEFAULT_PAYLOADS.get(payload_type, DEFAULT_PAYLOADS["generic"])
    return base + marker, marker


def build_proxy_pool(options: dict[str, Any]) -> ProxyPool:
    values = options.get("proxy_pool") or []
    if not isinstance(values, list):
        raise ValueError("proxy_pool must be an array")
    mode = str(options.get("proxy_mode") or "round_robin")
    return ProxyPool.from_values([str(item) for item in values], mode=mode)


def add_probe_parameter(request: HttpRequest, marker: str) -> HttpRequest:
    probe = request.clone()
    parsed = urlsplit(probe.target)
    separator = "&" if parsed.query else "?"
    probe.target = f"{probe.target}{separator}wafprobe={marker}"
    if "?" not in probe.target:
        probe.target = "/?" + f"wafprobe={marker}"
    return probe


def _fingerprint_request_payload(
    request: HttpRequest,
    *,
    client: Any,
    http_version: str,
) -> dict[str, Any]:
    payload = request_payload(request)
    if http_version != "1.1":
        return payload
    try:
        payload["wire_preview"] = client.render(request).decode(
            "utf-8",
            errors="replace",
        )[:16000]
    except Exception:
        pass
    return payload


def string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item).strip()]


def clamp_float(
    value: Any,
    minimum: float,
    maximum: float,
    default: float,
) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return min(maximum, max(minimum, parsed))


def int_option(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        token: str,
        output_root: Path,
    ) -> None:
        self.token = token
        self.output_root = output_root
        self.jobs = JobManager(output_root)
        super().__init__(server_address, DashboardHandler)


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == "/":
            self._static("index.html")
            return
        if parsed.path in {"/app.js", "/styles.css"}:
            self._static(parsed.path.lstrip("/"))
            return
        if parsed.path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return
        if parsed.path == "/api/health":
            self._json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "version": __version__,
                    "time": datetime.now().astimezone().isoformat(timespec="seconds"),
                },
            )
            return
        if not self._check_api_token(parsed):
            return
        parts = [unquote(item) for item in parsed.path.split("/") if item]
        if len(parts) == 3 and parts[:2] == ["api", "jobs"]:
            job = self.server.jobs.get(parts[2])
            if job is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "job not found"})
                return
            self._json(HTTPStatus.OK, job.summary())
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "events":
            job = self.server.jobs.get(parts[2])
            if job is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "job not found"})
                return
            self._stream_events(job, parsed)
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if not self._check_api_token(parsed):
            return
        try:
            payload = self._read_json()
            if parsed.path == "/api/inspect":
                request = parse_web_request(payload)
                semantics = analyze_request_semantics(request)
                self._json(
                    HTTPStatus.OK,
                    {
                        "method": request.method,
                        "url": request.url,
                        "host": request.host,
                        "content_type": request.content_type,
                        "body_kind": semantics.body_kind,
                        "fields": [
                            {
                                "name": item.name,
                                "location": item.location,
                                "priority": item.priority,
                                "tags": item.tags,
                                "value_preview": item.value_preview[:120],
                                "reason": item.reason,
                            }
                            for item in semantics.fields[:80]
                        ],
                        "protocol_notes": semantics.protocol_notes,
                        "duplicate_names": semantics.duplicate_names,
                    },
                )
                return
            if parsed.path == "/api/proxies/check":
                self._check_proxies(payload)
                return
            if parsed.path == "/api/jobs":
                job = self.server.jobs.submit(payload)
                self._json(
                    HTTPStatus.ACCEPTED,
                    {"job_id": job.job_id, "status": job.status},
                )
                return
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        except (ValueError, PermissionError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"{type(exc).__name__}: {exc}"},
            )

    def _check_proxies(self, payload: dict[str, Any]) -> None:
        values = payload.get("proxies") or []
        timeout = clamp_float(payload.get("timeout"), 0.2, 10.0, 3.0)
        if not isinstance(values, list):
            raise ValueError("proxies must be an array")
        output: list[dict[str, Any]] = []
        seen: set[str] = set()
        for index, raw in enumerate(values, start=1):
            try:
                endpoint = parse_proxy_line(str(raw), line_number=index)
            except ValueError as exc:
                output.append(
                    {
                        "label": str(raw)[:180],
                        "ok": False,
                        "error": str(exc),
                        "elapsed_ms": None,
                    }
                )
                continue
            if endpoint.label in seen:
                continue
            seen.add(endpoint.label)
            started = time.perf_counter()
            try:
                sock = socket.create_connection(
                    (endpoint.host, endpoint.port),
                    timeout=timeout,
                )
                sock.close()
                item = endpoint.public_dict()
                item.update(
                    {
                        "ok": True,
                        "elapsed_ms": round(
                            (time.perf_counter() - started) * 1000,
                            1,
                        ),
                        "error": None,
                    }
                )
            except OSError as exc:
                item = endpoint.public_dict()
                item.update(
                    {
                        "ok": False,
                        "elapsed_ms": round(
                            (time.perf_counter() - started) * 1000,
                            1,
                        ),
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
            output.append(item)
        self._json(HTTPStatus.OK, {"proxies": output})

    def _stream_events(self, job: JobRecord, parsed: Any) -> None:
        query = parse_qs(parsed.query)
        try:
            after = int(query.get("after", ["0"])[0])
        except ValueError:
            after = 0
        last_event_id = self.headers.get("Last-Event-ID")
        if last_event_id:
            try:
                after = max(after, int(last_event_id))
            except ValueError:
                pass
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            while True:
                with job.condition:
                    pending = [item for item in job.events if item.seq > after]
                    if not pending and job.status in {"completed", "failed"}:
                        pending = []
                    if not pending:
                        job.condition.wait(timeout=15.0)
                        pending = [item for item in job.events if item.seq > after]
                if pending:
                    for event in pending:
                        payload = json.dumps(event.as_dict(), ensure_ascii=False)
                        self.wfile.write(
                            f"id: {event.seq}\ndata: {payload}\n\n".encode("utf-8")
                        )
                        self.wfile.flush()
                        after = event.seq
                else:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                if job.status in {"completed", "failed"} and not any(
                    item.seq > after for item in job.events
                ):
                    break
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _check_api_token(self, parsed: Any) -> bool:
        token = self.headers.get("X-FuckWaf-Token", "")
        if not token:
            token = parse_qs(parsed.query).get("token", [""])[0]
        if not token or not hmac.compare_digest(token, self.server.token):
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "invalid API token"})
            return False
        return True

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise ValueError("request body is empty")
        if length > 2 * 1024 * 1024:
            raise ValueError("request body exceeds 2 MiB")
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("request body must be valid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        return payload

    def _static(self, name: str) -> None:
        path = (WEB_ROOT / name).resolve()
        if not path.is_file() or WEB_ROOT.resolve() not in path.parents:
            self._text(HTTPStatus.NOT_FOUND, "not found")
            return
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _text(self, status: HTTPStatus, text: str) -> None:
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt: str, *args: Any) -> None:
        return


def create_dashboard_server(
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    output_root: str | Path | None = None,
    token: str | None = None,
) -> DashboardServer:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("dashboard must bind to a loopback address")
    if int(port) in RESERVED_HOST_PORTS:
        raise ValueError(f"port {port} is reserved by a host service")
    output = Path(output_root) if output_root else default_output_dir(base="web-runs")
    output.mkdir(parents=True, exist_ok=True)
    return DashboardServer(
        (host, int(port)),
        token=token or secrets.token_urlsafe(24),
        output_root=output,
    )


def serve_dashboard(
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    output_root: str | Path | None = None,
) -> int:
    server = create_dashboard_server(
        host=host,
        port=port,
        output_root=output_root,
    )
    actual_host, actual_port = server.server_address[:2]
    print(
        f"READY url=http://{actual_host}:{actual_port}/?token={server.token} "
        f"port={actual_port}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0
