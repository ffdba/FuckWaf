from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .detector import Analysis, analyze_response
from .fingerprint import (
    deduplicate_fingerprints,
    fingerprint_response,
    is_blocked,
    is_challenge,
    is_rate_limited,
)
from .httpx_transport import Http2Client
from .model import HttpRequest, HttpResponse
from .mutators import Variant, VariantFactory, variant_fingerprint
from .parameters import ParameterTarget, set_parameter
from .rawhttp import RawHttpClient, RawHttpOptions
from .report import ReportWriter, ScanReport, fingerprint_dicts
from .scope import ScopeGuard
from .wafprofiles import select_waf_profile


@dataclass
class ScanOptions:
    authorized: bool
    allow_hosts: set[str]
    max_requests: int = 80
    delay_seconds: float = 0.35
    stop_after_blocks: int = 5
    insecure: bool = False
    timeout: float = 12.0
    max_response_bytes: int = 2 * 1024 * 1024
    redact: bool = True
    waf: str = "auto"
    adaptive_rounds: int = 2
    adaptive_max_variants: int = 12
    stop_on_confidence: int = 90
    emit_raw_requests: bool = False
    emit_passed_requests: bool = False
    http_version: str = "1.1"
    include_padding: bool = True


@dataclass
class ScanResult:
    report: ScanReport
    report_paths: dict[str, Path]


class ScanEngine:
    def __init__(
        self,
        *,
        request: HttpRequest,
        target: ParameterTarget,
        payload: str,
        profile: str,
        output_dir: str | Path,
        options: ScanOptions,
    ) -> None:
        if not options.authorized:
            raise PermissionError("network scanning requires --authorized")
        self.request = request
        self.target = target
        self.payload = payload
        self.profile = profile
        self.output_dir = Path(output_dir)
        self.options = options
        self.guard = ScopeGuard(options.allow_hosts or {request.host})
        self.client = RawHttpClient(
            RawHttpOptions(
                timeout=options.timeout,
                insecure=options.insecure,
                max_response_bytes=options.max_response_bytes,
            )
        )
        self.httpx_client = Http2Client(
            timeout=options.timeout,
            insecure=options.insecure,
            max_response_bytes=options.max_response_bytes,
        )
        self.writer = ReportWriter(self.output_dir, redact=options.redact)

    def run(self) -> ScanResult:
        self.guard.check(self.request)
        started_at = datetime.now().astimezone().isoformat(timespec="seconds")
        baseline = self._send_request(self.request)
        if baseline.error:
            raise RuntimeError(f"baseline request failed: {baseline.error}")
        if is_blocked(baseline):
            raise RuntimeError("baseline request is already blocked; stop to avoid noise")

        fingerprints = fingerprint_response(baseline)
        control_variant = Variant(
            id="control",
            category="control",
            description="未变异 payload，用作 WAF 阳性对照",
            request=set_parameter(self.request, self.target, self.payload, encoding="once"),
            payload_text=self.payload,
            tags=("control",),
        )
        self._sleep()
        control_response = self._send_variant(control_variant)
        control_analysis = analyze_response(
            control_response,
            baseline=baseline,
            control_blocked=False,
            needles=[self.payload],
        )
        fingerprints.extend(fingerprint_response(control_response))

        fingerprints = deduplicate_fingerprints(fingerprints)
        selected_profile = select_waf_profile(self.options.waf, fingerprints)
        factory = VariantFactory(
            self.profile,
            waf=selected_profile.key,
            include_padding=self.options.include_padding,
        )
        variants = factory.build(self.request, self.target, self.payload)
        if len(variants) + 1 > self.options.max_requests:
            variants = variants[: max(0, self.options.max_requests - 1)]
        control_blocked = (
            is_blocked(control_response)
            or is_rate_limited(control_response)
            or is_challenge(control_response)
        )

        report = ScanReport(
            started_at=started_at,
            target=self.request.url,
            method=self.request.method,
            parameter=self.target.name,
            location=self.target.location,
            payload=self.payload,
            profile=self.profile,
            waf_profile=selected_profile.key,
            waf_profile_name=selected_profile.name,
            strategy_notes=list(selected_profile.notes),
            adaptive_rounds_planned=max(1, self.options.adaptive_rounds),
            adaptive_rounds_run=1,
            stop_reason=None,
            fingerprints=fingerprint_dicts(fingerprints),
            baseline={
                "request": self.writer.request_payload(self.request),
                "response": self.writer.response_payload(baseline),
            },
            control={
                "request": self.writer.request_payload(control_variant.request),
                "response": self.writer.response_payload(control_response),
                "analysis": control_analysis.__dict__,
            },
        )

        sent = 2
        block_streak = 0
        records: list[tuple[Variant, HttpResponse, Analysis]] = []
        seen_variants = {
            variant_fingerprint(variant)
            for variant in variants
        }
        stop_reason: str | None = None

        def execute_variant(variant: Variant) -> bool:
            nonlocal sent, block_streak, stop_reason
            if sent >= self.options.max_requests:
                stop_reason = "request_budget"
                return False
            self._sleep()
            self.guard.check(variant.request)
            response = self._send_variant(variant)
            sent += 1
            analysis = analyze_response(
                response,
                baseline=baseline,
                control_blocked=control_blocked,
                needles=[self.payload, variant.payload_text],
            )
            report.attempts.append(
                self.writer.attempt(
                    variant_id=variant.id,
                    category=variant.category,
                    description=variant.description,
                    tags=variant.tags,
                    request=variant.request,
                    response=response,
                    analysis=analysis,
                )
            )
            records.append((variant, response, analysis))
            if analysis.verdict in {"BLOCKED", "RATE_LIMITED", "CHALLENGE"}:
                block_streak += 1
            else:
                block_streak = 0
            if (
                self.options.stop_after_blocks > 0
                and block_streak >= self.options.stop_after_blocks
            ):
                stop_reason = "block_burst"
                return False
            if (
                self.options.stop_on_confidence > 0
                and analysis.verdict == "BYPASS_CANDIDATE"
                and analysis.confidence >= self.options.stop_on_confidence
            ):
                stop_reason = "candidate_confidence"
                return False
            return True

        for variant in variants[1:]:
            if not execute_variant(variant):
                break

        for adaptive_round in range(2, self.options.adaptive_rounds + 1):
            if (
                stop_reason is not None
                or not control_blocked
                or sent >= self.options.max_requests
            ):
                break
            stepstones = [
                variant
                for variant, _, analysis in sorted(
                    records,
                    key=lambda item: item[2].confidence,
                    reverse=True,
                )
                if analysis.verdict in {"BYPASS_CANDIDATE", "PASSED_UNCONFIRMED"}
                and analysis.confidence >= 35
            ]
            remaining = self.options.max_requests - sent
            combo_limit = min(
                self.options.adaptive_max_variants,
                remaining,
            )
            candidate_combos = factory.combine(
                stepstones,
                max_variants=max(combo_limit * 3, combo_limit),
            )
            combos = [
                variant
                for variant in candidate_combos
                if variant_fingerprint(variant) not in seen_variants
            ][:combo_limit]
            for variant in combos:
                seen_variants.add(variant_fingerprint(variant))
            if combos:
                report.adaptive_rounds_run = adaptive_round
                for variant in combos:
                    if not execute_variant(variant):
                        break

        report.stop_reason = stop_reason
        raw_requests: dict[str, bytes] = {}
        export_verdicts = {"BYPASS_CANDIDATE", "WAF_BYPASS_ONLY"}
        if self.options.emit_passed_requests:
            export_verdicts.add("PASSED_UNCONFIRMED")
        exportable = [
            item
            for item in report.attempts
            if item.analysis.get("verdict") in export_verdicts
        ]
        if self.options.emit_raw_requests and exportable:
            record_map = {variant.id: variant for variant, _, _ in records}
            for candidate in exportable:
                variant = record_map.get(candidate.variant_id)
                if variant is None:
                    continue
                raw_requests[variant.id] = self.client.render(
                    variant.request,
                    chunked=variant.chunked,
                    gzip_body=variant.gzip_body,
                    deflate_body=variant.deflate_body,
                    chunk_size=variant.chunk_size,
                    chunk_style=variant.chunk_style,
                    extra_headers=variant.extra_headers,
                )
        paths = self.writer.write(report, raw_requests=raw_requests)
        return ScanResult(report=report, report_paths=paths)

    def _send_variant(self, variant: Variant) -> HttpResponse:
        return self._send_request(
            variant.request,
            chunked=variant.chunked,
            chunk_size=variant.chunk_size,
            chunk_style=variant.chunk_style,
            gzip_body=variant.gzip_body,
            deflate_body=variant.deflate_body,
            extra_headers=variant.extra_headers,
        )

    def _send_request(
        self,
        request: HttpRequest,
        *,
        chunked: bool = False,
        chunk_size: int | None = None,
        chunk_style: str = "standard",
        gzip_body: bool = False,
        deflate_body: bool = False,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> HttpResponse:
        if self.options.http_version == "2":
            return self.httpx_client.send(
                request,
                gzip_body=gzip_body,
                deflate_body=deflate_body,
                extra_headers=extra_headers,
            )
        return self.client.send(
            request,
            chunked=chunked,
            chunk_size=chunk_size,
            chunk_style=chunk_style,
            gzip_body=gzip_body,
            deflate_body=deflate_body,
            extra_headers=extra_headers,
        )

    def _sleep(self) -> None:
        if self.options.delay_seconds > 0:
            time.sleep(self.options.delay_seconds)

