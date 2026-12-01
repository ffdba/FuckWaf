from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import __version__
from .calibrate import calibrate_model
from .campaign import run_campaign
from .compare import run_comparison
from .compare_matrix import SQLI_PAIR_SETS, run_semantic_matrix
from .engine import ScanEngine, ScanOptions
from .evolve import evolve_payload, load_divergent_strategies
from .fingerprint import deduplicate_fingerprints, fingerprint_response, is_blocked
from .httpx_transport import Http2Client
from .intelligence import build_intelligence_report
from .originscan import scan_origins
from .model import HttpRequest
from .preflight import preflight_campaign
from .proxy import load_proxy_pool
from .parameters import (
    ParameterTarget,
    detect_parameter_location,
)
from .rawhttp import RawHttpClient, RawHttpOptions
from .report import default_output_dir, fingerprint_dicts
from .requestio import load_request_file, parse_curl_command, request_from_url
from .send import send_strategy
from .semantics import analyze_request_semantics, write_semantic_report
from .wafprofiles import WAF_PROFILES, select_waf_profile
from .verify import run_verification
from .visibility import map_visibility
from .windowscan import scan_window


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fuckwaf",
        description="授权 WAF 差分探测与请求变异工具",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    wizard = subparsers.add_parser("wizard", help="启动逐步提示的交互式测试向导")
    wizard.set_defaults(handler=handle_wizard)

    dashboard = subparsers.add_parser(
        "dashboard",
        help="启动本地 Web 可视化测试工作台",
    )
    dashboard.add_argument(
        "--host",
        default="127.0.0.1",
        help="监听地址，仅允许回环地址，默认 127.0.0.1",
    )
    dashboard.add_argument(
        "--port",
        type=int,
        default=0,
        help="监听端口，默认 0（由系统分配空闲端口）",
    )
    dashboard.add_argument("--output", help="Web 任务报告输出根目录")
    dashboard.set_defaults(handler=handle_dashboard)

    scan = subparsers.add_parser("scan", help="执行基线、阳性对照和绕过候选扫描")
    _add_request_input(scan)
    _add_proxy_options(scan)
    scan.add_argument("--param", required=True, help="目标参数名")
    scan.add_argument("--payload", required=True, help="用于授权的测试 payload")
    scan.add_argument(
        "--location",
        choices=["query", "form", "json", "cookie", "header", "raw"],
        help="参数位置；省略时自动识别",
    )
    scan.add_argument(
        "--profile",
        choices=["quick", "balanced", "deep"],
        default="balanced",
        help="变异深度，默认 balanced",
    )
    scan.add_argument(
        "--waf",
        choices=["auto", *sorted(WAF_PROFILES)],
        default="auto",
        help="指定 WAF 产品策略；默认自动识别",
    )
    scan.add_argument("--output", help="报告输出目录")
    scan.add_argument("--authorized", action="store_true", help="确认目标已获授权")
    scan.add_argument("--allow-host", action="append", default=[], help="额外允许的 Host")
    scan.add_argument("--max-requests", type=int, default=80, help="最大请求数")
    scan.add_argument(
        "--adaptive-rounds",
        type=int,
        choices=[1, 2, 3],
        default=2,
        help="自适应轮数；1 表示只做单项变异",
    )
    scan.add_argument(
        "--adaptive-max-variants",
        type=int,
        default=12,
        help="第二轮最多生成的组合变异数",
    )
    scan.add_argument(
        "--stop-on-confidence",
        type=int,
        default=90,
        help="发现达到该置信度的候选后停止；0 表示不早停",
    )
    scan.add_argument("--delay", type=float, default=0.35, help="请求间隔秒数")
    scan.add_argument("--stop-after-blocks", type=int, default=5, help="连续拦截多少次后停止")
    scan.add_argument("--timeout", type=float, default=12.0, help="单请求超时秒数")
    scan.add_argument("--http-version", choices=["1.1", "2"], default="1.1")
    scan.add_argument("--no-padding-variants", action="store_true")
    scan.add_argument("--insecure", action="store_true", help="跳过 TLS 证书校验")
    scan.add_argument("--include-secrets", action="store_true", help="报告中保留敏感 Header")
    scan.add_argument(
        "--emit-raw-requests",
        action="store_true",
        help="将绕过候选导出为可导入 Burp 的原始 .http 请求",
    )
    scan.add_argument("--json", action="store_true", help="向 stdout 输出机器可读摘要")
    scan.set_defaults(handler=handle_scan)

    send = subparsers.add_parser(
        "send",
        help="按指定的已发现绕过链直接发送危险 payload",
    )
    _add_request_input(send)
    _add_proxy_options(send)
    send.add_argument("--param", required=True, help="目标参数名")
    send.add_argument("--payload", required=True, help="要交给后端执行的 payload")
    send.add_argument(
        "--strategy",
        default="auto",
        help=(
            "绕过链，使用 + 连接；默认 auto。例如 gzip、gzip+header-case、"
            "prefix-4k+gzip、chunked-1、query-to-form+deflate、"
            "cross-body、cross-query、json-escaped-key、multipart-duplicate"
        ),
    )
    send.add_argument(
        "--location",
        choices=["query", "form", "json", "cookie", "header", "raw"],
        help="参数位置；省略时自动识别",
    )
    send.add_argument(
        "--waf",
        choices=["auto", *sorted(WAF_PROFILES)],
        default="auto",
        help="指定 WAF 策略；默认自动识别",
    )
    send.add_argument("--expect-marker", help="响应中出现该 marker 时判定成功")
    send.add_argument("--output", help="发送证据输出目录")
    send.add_argument("--authorized", action="store_true", help="确认目标已获授权")
    send.add_argument("--allow-host", action="append", default=[], help="额外允许的 Host")
    send.add_argument("--timeout", type=float, default=12.0)
    send.add_argument("--http-version", choices=["1.1", "2"], default="1.1")
    send.add_argument("--insecure", action="store_true", help="跳过 TLS 证书校验")
    send.add_argument("--include-secrets", action="store_true", help="报告中保留敏感 Header")
    send.add_argument("--json", action="store_true")
    send.set_defaults(handler=handle_send)

    campaign = subparsers.add_parser(
        "campaign",
        help="按 JSON 计划批量执行多任务、重复验证并支持断点恢复",
    )
    campaign.add_argument("--plan", required=True, help="campaign JSON 计划文件")
    campaign.add_argument("--output", required=True, help="campaign 输出目录")
    campaign.add_argument("--authorized", action="store_true")
    campaign.add_argument("--resume", action="store_true", help="按 checkpoint 跳过已完成任务")
    campaign.add_argument("--max-jobs", type=int, default=0, help="本次最多运行多少个未完成任务")
    campaign.add_argument("--delay", type=float, default=0.5, help="任务间隔秒数")
    campaign.add_argument("--allow-host", action="append", default=[])
    campaign.add_argument("--include-secrets", action="store_true")
    campaign.add_argument("--json", action="store_true")
    campaign.set_defaults(handler=handle_campaign)

    preflight = subparsers.add_parser(
        "preflight",
        help="本地校验 campaign 计划、请求文件、参数和策略，不发送网络请求",
    )
    preflight.add_argument("--plan", required=True)
    preflight.add_argument("--output", help="可选，预检报告输出目录")
    preflight.add_argument("--json", action="store_true")
    preflight.set_defaults(handler=handle_preflight)

    inspect_cmd = subparsers.add_parser(
        "inspect",
        help="本地解析请求语义、参数、CSRF、认证字段和协议特征",
    )
    _add_request_input(inspect_cmd)
    inspect_cmd.add_argument("--output", help="可选，语义分析报告输出目录")
    inspect_cmd.add_argument("--json", action="store_true")
    inspect_cmd.set_defaults(handler=handle_inspect)

    intelligence = subparsers.add_parser(
        "intelligence",
        help="融合 visibility/evolve/send 报告，输出红蓝共用根因结论和修复建议",
    )
    intelligence.add_argument("--visibility", help="visibility-report.json")
    intelligence.add_argument("--evolution", action="append", default=[])
    intelligence.add_argument("--send", action="append", default=[])
    intelligence.add_argument("--output", required=True)
    intelligence.add_argument("--json", action="store_true")
    intelligence.set_defaults(handler=handle_intelligence)

    visibility = subparsers.add_parser(
        "visibility",
        help="用良性 marker 探测 WAF 与后端对请求结构的可见性差异",
    )
    _add_request_input(visibility)
    visibility.add_argument("--param", required=True)
    visibility.add_argument(
        "--location",
        choices=["query", "form", "json", "cookie", "header", "raw"],
    )
    visibility.add_argument("--marker", help="良性探测 marker；默认自动生成")
    visibility.add_argument(
        "--strategy",
        action="append",
        default=[],
        help="只测试指定策略，可重复传入",
    )
    visibility.add_argument(
        "--waf",
        choices=["auto", *sorted(WAF_PROFILES)],
        default="auto",
    )
    visibility.add_argument("--output", required=True)
    visibility.add_argument("--authorized", action="store_true")
    visibility.add_argument("--allow-host", action="append", default=[])
    visibility.add_argument("--timeout", type=float, default=12.0)
    visibility.add_argument("--insecure", action="store_true")
    visibility.add_argument("--include-secrets", action="store_true")
    visibility.add_argument("--json", action="store_true")
    visibility.set_defaults(handler=handle_visibility)

    evolve = subparsers.add_parser(
        "evolve",
        help="从种子 payload 自适应生成语法变体，并根据 WAF/后端信号继续搜索",
    )
    _add_request_input(evolve)
    evolve.add_argument("--param", required=True)
    evolve.add_argument(
        "--location",
        choices=["query", "form", "json", "cookie", "header", "raw"],
    )
    evolve.add_argument("--seed-payload", required=True)
    evolve.add_argument("--marker", help="必须出现在 seed payload 中；默认尝试从 seed 提取")
    evolve.add_argument(
        "--payload-type",
        choices=["auto", "sqli", "xss", "cmd", "traversal", "ssti", "generic"],
        default="auto",
    )
    evolve.add_argument(
        "--visibility-report",
        help="使用 visibility-report.json 中 PARSER_DIVERGENCE 的策略",
    )
    evolve.add_argument("--strategy", action="append", default=[])
    evolve.add_argument("--max-attempts", type=int, default=16)
    evolve.add_argument("--beam-width", type=int, default=4)
    evolve.add_argument(
        "--strategy-limit",
        type=int,
        default=1,
        help="每个 payload 最多尝试多少个解析策略；默认 1，优先深入变异 payload",
    )
    evolve.add_argument("--delay", type=float, default=0.25)
    evolve.add_argument(
        "--waf",
        choices=["auto", *sorted(WAF_PROFILES)],
        default="auto",
    )
    evolve.add_argument("--output", required=True)
    evolve.add_argument("--authorized", action="store_true")
    evolve.add_argument("--allow-host", action="append", default=[])
    evolve.add_argument("--timeout", type=float, default=12.0)
    evolve.add_argument("--insecure", action="store_true")
    evolve.add_argument("--json", action="store_true")
    evolve.set_defaults(handler=handle_evolve)

    fingerprint = subparsers.add_parser("fingerprint", help="识别响应和拦截页中的 WAF 指纹")
    _add_request_input(fingerprint)
    _add_proxy_options(fingerprint)
    fingerprint.add_argument("--authorized", action="store_true", help="确认目标已获授权")
    fingerprint.add_argument("--timeout", type=float, default=12.0)
    fingerprint.add_argument("--http-version", choices=["1.1", "2"], default="1.1")
    fingerprint.add_argument("--insecure", action="store_true")
    fingerprint.add_argument(
        "--passive",
        action="store_true",
        help="只请求原始 URL，不发送主动 WAF 探测参数",
    )
    fingerprint.add_argument("--json", action="store_true")
    fingerprint.set_defaults(handler=handle_fingerprint)

    compare = subparsers.add_parser(
        "compare",
        help="对真/假 payload 使用相同 WAF 绕过链并比较黑盒响应",
    )
    _add_request_input(compare)
    compare.add_argument("--param", required=True, help="目标参数名")
    compare.add_argument(
        "--true-payload",
        help="语义为真的 payload，如 1 AND 1=1",
    )
    compare.add_argument(
        "--false-payload",
        help="语义为假的 payload，如 1 AND 1=2",
    )
    compare.add_argument(
        "--pair-set",
        choices=sorted(SQLI_PAIR_SETS),
        help="自动尝试一组语义等价 SQL 真/假 payload",
    )
    compare.add_argument(
        "--location",
        choices=["query", "form", "json", "cookie", "header", "raw"],
        help="参数位置；省略时自动识别",
    )
    compare.add_argument(
        "--profile",
        choices=["quick", "balanced", "deep"],
        default="balanced",
    )
    compare.add_argument(
        "--waf",
        choices=["auto", *sorted(WAF_PROFILES)],
        default="auto",
    )
    compare.add_argument("--output", help="比较报告输出目录")
    compare.add_argument("--authorized", action="store_true")
    compare.add_argument("--allow-host", action="append", default=[])
    compare.add_argument("--max-requests", type=int, default=80)
    compare.add_argument("--delay", type=float, default=0.35)
    compare.add_argument("--stop-after-blocks", type=int, default=5)
    compare.add_argument("--timeout", type=float, default=12.0)
    compare.add_argument("--http-version", choices=["1.1", "2"], default="1.1")
    compare.add_argument("--no-padding-variants", action="store_true")
    compare.add_argument("--insecure", action="store_true")
    compare.add_argument("--include-secrets", action="store_true")
    compare.add_argument(
        "--emit-raw-requests",
        action="store_true",
        help="导出真/假两侧的候选原始 .http 请求",
    )
    compare.add_argument("--adaptive-rounds", type=int, choices=[1, 2, 3], default=2)
    compare.add_argument("--adaptive-max-variants", type=int, default=12)
    compare.add_argument("--json", action="store_true")
    compare.set_defaults(handler=handle_compare)

    verify = subparsers.add_parser(
        "verify",
        help="对 XSS、命令注入、穿越、SSRF、SSTI、XXE、GraphQL 或上传执行验证",
    )
    _add_request_input(verify)
    verify.add_argument("--param", required=True, help="目标参数名")
    verify.add_argument(
        "--vuln",
        required=True,
        choices=["xss", "cmd", "traversal", "ssrf", "ssti", "xxe", "graphql", "upload"],
    )
    verify.add_argument("--marker", help="唯一测试 marker；默认自动生成")
    verify.add_argument(
        "--location",
        choices=["query", "form", "json", "cookie", "header", "raw"],
    )
    verify.add_argument(
        "--profile",
        choices=["quick", "balanced", "deep"],
        default="balanced",
    )
    verify.add_argument(
        "--waf",
        choices=["auto", *sorted(WAF_PROFILES)],
        default="auto",
    )
    verify.add_argument("--output", help="验证报告输出目录")
    verify.add_argument("--authorized", action="store_true")
    verify.add_argument("--allow-host", action="append", default=[])
    verify.add_argument("--max-requests", type=int, default=80)
    verify.add_argument("--delay", type=float, default=0.35)
    verify.add_argument("--stop-after-blocks", type=int, default=5)
    verify.add_argument("--timeout", type=float, default=12.0)
    verify.add_argument("--http-version", choices=["1.1", "2"], default="1.1")
    verify.add_argument("--no-padding-variants", action="store_true")
    verify.add_argument("--insecure", action="store_true")
    verify.add_argument("--include-secrets", action="store_true")
    verify.add_argument("--emit-raw-requests", action="store_true")
    verify.add_argument("--adaptive-rounds", type=int, choices=[1, 2, 3], default=2)
    verify.add_argument("--adaptive-max-variants", type=int, default=12)
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(handler=handle_verify)

    window_scan = subparsers.add_parser(
        "window-scan",
        help="黑盒二分探测 WAF/ML 模型特征窗口边界",
    )
    _add_request_input(window_scan)
    window_scan.add_argument("--param", required=True)
    window_scan.add_argument("--true-payload", required=True)
    window_scan.add_argument("--false-payload", required=True)
    window_scan.add_argument(
        "--location",
        choices=["query", "form"],
        help="窗口扫描支持 query 或 form 参数",
    )
    window_scan.add_argument("--output", required=True)
    window_scan.add_argument("--authorized", action="store_true")
    window_scan.add_argument("--allow-host", action="append", default=[])
    window_scan.add_argument("--timeout", type=float, default=10.0)
    window_scan.add_argument("--http-version", choices=["1.1", "2"], default="1.1")
    window_scan.add_argument("--insecure", action="store_true")
    window_scan.add_argument("--delay", type=float, default=0.05)
    window_scan.add_argument("--json", action="store_true")
    window_scan.set_defaults(handler=handle_window_scan)

    calibrate = subparsers.add_parser(
        "calibrate",
        help="记录或对比 WAF 模型决策，检测版本漂移",
    )
    _add_request_input(calibrate)
    calibrate.add_argument("--param", required=True)
    calibrate.add_argument("--true-payload", required=True)
    calibrate.add_argument("--false-payload", required=True)
    calibrate.add_argument("--location", choices=["query", "form"])
    calibrate.add_argument("--output", required=True)
    calibrate.add_argument("--baseline", help="上一次 calibration.json")
    calibrate.add_argument("--authorized", action="store_true")
    calibrate.add_argument("--timeout", type=float, default=10.0)
    calibrate.add_argument("--http-version", choices=["1.1", "2"], default="1.1")
    calibrate.add_argument("--insecure", action="store_true")
    calibrate.add_argument("--json", action="store_true")
    calibrate.set_defaults(handler=handle_calibrate)

    origin_scan = subparsers.add_parser(
        "origin-scan",
        help="对明确提供的源站候选执行 WAF 直连绕过验证",
    )
    _add_request_input(origin_scan)
    origin_scan.add_argument("--param", required=True)
    origin_scan.add_argument("--true-payload", required=True)
    origin_scan.add_argument("--false-payload", required=True)
    origin_scan.add_argument("--location", choices=["query", "form"])
    origin_scan.add_argument("--origin", action="append", default=[])
    origin_scan.add_argument("--origin-file")
    origin_scan.add_argument("--output", required=True)
    origin_scan.add_argument("--authorized", action="store_true")
    origin_scan.add_argument("--timeout", type=float, default=10.0)
    origin_scan.add_argument("--insecure", action="store_true")
    origin_scan.add_argument("--json", action="store_true")
    origin_scan.set_defaults(handler=handle_origin_scan)
    return parser


def _add_request_input(parser: argparse.ArgumentParser) -> None:
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--request", help="Burp/原始 HTTP 请求文件")
    source.add_argument("--url", help="目标 URL")
    source.add_argument("--curl", help="直接粘贴 curl 命令")
    source.add_argument("--curl-file", help="包含 curl 命令的文本文件")
    parser.add_argument("--method", default="GET", help="使用 --url 时的 HTTP 方法")
    parser.add_argument(
        "--scheme",
        choices=["http", "https"],
        default="https",
        help="原始请求默认协议，默认 https",
    )
    parser.add_argument("--host", help="原始请求缺少 Host 时使用")


def _add_proxy_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--proxy",
        action="append",
        default=[],
        help="代理地址，可重复传入；支持 http、https、socks5",
    )
    parser.add_argument("--proxy-file", help="代理池文本文件，每行一个代理")
    parser.add_argument(
        "--proxy-mode",
        choices=["round_robin", "random"],
        default="round_robin",
        help="代理选择方式，默认轮询",
    )


def handle_scan(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        proxy_pool = load_proxy_pool(
            proxy_values=args.proxy,
            proxy_file=args.proxy_file,
            mode=args.proxy_mode,
        )
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        output = Path(args.output) if args.output else default_output_dir()
        options = ScanOptions(
            authorized=args.authorized,
            allow_hosts={request.host, *args.allow_host},
            max_requests=max(3, args.max_requests),
            delay_seconds=max(0.0, args.delay),
            stop_after_blocks=max(0, args.stop_after_blocks),
            insecure=args.insecure,
            timeout=max(1.0, args.timeout),
            redact=not args.include_secrets,
            waf=args.waf,
            adaptive_rounds=args.adaptive_rounds,
            adaptive_max_variants=max(0, args.adaptive_max_variants),
            stop_on_confidence=max(0, min(100, args.stop_on_confidence)),
            emit_raw_requests=args.emit_raw_requests,
            http_version=args.http_version,
            include_padding=not args.no_padding_variants,
            proxy_pool=proxy_pool,
        )
        result = ScanEngine(
            request=request,
            target=target,
            payload=args.payload,
            profile=args.profile,
            output_dir=output,
            options=options,
        ).run()
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        print(f"扫描失败：{exc}", file=sys.stderr)
        return 1

    candidates = len(result.report.candidates)
    if args.json:
        print(
            json.dumps(
                {
                    "target": result.report.target,
                    "waf_profile": result.report.waf_profile,
                    "waf_profile_name": result.report.waf_profile_name,
                    "adaptive_rounds": result.report.adaptive_rounds_run,
                    "stop_reason": result.report.stop_reason,
                    "fingerprints": result.report.fingerprints,
                    "control": result.report.control["analysis"],
                    "attempts": len(result.report.attempts),
                    "candidates": [
                        {
                            "id": item.variant_id,
                            "category": item.category,
                            "description": item.description,
                            "confidence": item.analysis["confidence"],
                            "status": item.response["status"],
                        }
                        for item in result.report.candidates
                    ],
                    "reports": {key: str(path) for key, path in result.report_paths.items()},
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        _print_scan_summary(result.report, result.report_paths)
    return 10 if candidates else 0


def handle_wizard(args: argparse.Namespace) -> int:
    from .wizard import interactive_main

    return interactive_main()


def handle_dashboard(args: argparse.Namespace) -> int:
    from .dashboard import serve_dashboard

    try:
        return serve_dashboard(
            host=args.host,
            port=max(0, args.port),
            output_root=args.output,
        )
    except (ValueError, OSError) as exc:
        print(f"工作台启动失败：{exc}", file=sys.stderr)
        return 1


def handle_fingerprint(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        proxy_pool = load_proxy_pool(
            proxy_values=args.proxy,
            proxy_file=args.proxy_file,
            mode=args.proxy_mode,
        )
        if args.http_version == "2":
            client = Http2Client(
                timeout=max(1.0, args.timeout),
                insecure=args.insecure,
                proxy_pool=proxy_pool,
            )
            response = client.send(request)
        else:
            client = RawHttpClient(
                RawHttpOptions(
                    timeout=max(1.0, args.timeout),
                    insecure=args.insecure,
                    proxy_pool=proxy_pool,
                )
            )
            response = client.send(request)
        responses = [response]
        if not args.passive:
            probe_request = _with_probe_parameter(request)
            responses.append(client.send(probe_request))
    except (ValueError, OSError) as exc:
        print(f"请求失败：{exc}", file=sys.stderr)
        return 1
    if response.error:
        print(f"请求失败：{response.error}", file=sys.stderr)
        return 1

    fingerprints = deduplicate_fingerprints(
        [item for item in responses for item in fingerprint_response(item)]
    )
    profile = select_waf_profile("auto", fingerprints)
    payload = {
        "url": request.url,
        "status": response.status,
        "blocked": any(is_blocked(item) for item in responses),
        "probe_sent": not args.passive,
        "probe_status": responses[1].status if len(responses) > 1 else None,
        "waf_profile": profile.key,
        "waf_profile_name": profile.name,
        "fingerprints": fingerprint_dicts(fingerprints),
        "summary": ", ".join(
            f"{item.name}({item.confidence})" for item in fingerprints
        ),
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"目标: {request.url}")
        print(f"状态: {response.status}")
        print(f"WAF 判定: {'已拦截/疑似拦截' if payload['blocked'] else '未命中明显拦截特征'}")
        print(f"建议策略: {profile.name} ({profile.key})")
        print(f"指纹: {payload['summary'] or '未识别'}")
    return 0


def handle_visibility(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        marker = args.marker or ("WAFLAB_VIS_" + secrets.token_hex(4).upper())
        result = map_visibility(
            request=request,
            target=target,
            marker=marker,
            output_dir=args.output,
            authorized=args.authorized,
            allow_hosts={request.host, *args.allow_host},
            waf=args.waf,
            strategies=list(args.strategy),
            timeout=max(1.0, args.timeout),
            insecure=args.insecure,
            redact=not args.include_secrets,
        )
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        print(f"可见性探测失败：{exc}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                {
                    "target": result.target,
                    "marker": result.marker,
                    "waf_profile": result.waf_profile,
                    "waf_profile_name": result.waf_profile_name,
                    "measurements": [item.__dict__ for item in result.measurements],
                    "divergences": [item.__dict__ for item in result.divergences],
                    "reports": {
                        key: str(path) for key, path in result.report_paths.items()
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"目标: {result.target}")
        print(f"WAF: {result.waf_profile_name} ({result.waf_profile})")
        print(f"确认解析差异: {len(result.divergences)}")
        for item in result.measurements:
            print(
                f"  {item.verdict} {item.strategy} / HTTP {item.status} / "
                f"marker={','.join(item.marker_locations) or '-'}"
            )
        print(f"JSON 报告: {result.report_paths['json']}")
        print(f"Markdown 摘要: {result.report_paths['markdown']}")
    return 10 if result.divergences else 0


def handle_evolve(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        marker = args.marker
        if not marker:
            matches = re.findall(
                r"WAFLAB_[A-Z0-9_]+",
                args.seed_payload,
                flags=re.IGNORECASE,
            )
            if not matches:
                raise ValueError("--marker is required when seed payload has no WAFLAB marker")
            marker = matches[0].upper()
        strategies = list(args.strategy)
        if args.visibility_report:
            for item in load_divergent_strategies(args.visibility_report):
                if item not in strategies:
                    strategies.append(item)
        if not strategies:
            raise ValueError(
                "provide --strategy or --visibility-report with parser divergences"
            )
        result = evolve_payload(
            request=request,
            target=target,
            seed_payload=args.seed_payload,
            marker=marker,
            output_dir=args.output,
            authorized=args.authorized,
            allow_hosts={request.host, *args.allow_host},
            strategies=strategies,
            max_attempts=max(1, args.max_attempts),
            beam_width=max(1, args.beam_width),
            strategy_limit=max(1, args.strategy_limit),
            delay_seconds=max(0.0, args.delay),
            timeout=max(1.0, args.timeout),
            insecure=args.insecure,
            waf=args.waf,
            payload_type=args.payload_type,
        )
    except (ValueError, PermissionError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(f"自适应演化失败：{exc}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                {
                    "target": result.target,
                    "seed_payload": result.seed_payload,
                    "marker": result.marker,
                    "payload_type": result.payload_type,
                    "attempts": [item.__dict__ for item in result.attempts],
                    "bypasses": [item.__dict__ for item in result.bypasses],
                    "verified": [item.__dict__ for item in result.verified],
                    "reports": {
                        key: str(path) for key, path in result.report_paths.items()
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"目标: {result.target}")
        print(f"尝试数: {len(result.attempts)}")
        print(f"WAF 绕过: {len(result.bypasses)}")
        print(f"严格验证: {len(result.verified)}")
        if result.best:
            print(
                f"最佳结果: {result.best.attempt_id} / "
                f"{result.best.mutation} / {result.best.strategy} / "
                f"score {result.best.score}"
            )
            print(f"Payload: {result.best.payload}")
        print(f"JSON 报告: {result.report_paths['json']}")
        print(f"Markdown 摘要: {result.report_paths['markdown']}")
    return 10 if result.verified or result.bypasses else 0


def handle_send(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        proxy_pool = load_proxy_pool(
            proxy_values=args.proxy,
            proxy_file=args.proxy_file,
            mode=args.proxy_mode,
        )
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        output = (
            Path(args.output)
            if args.output
            else default_output_dir(base="send-runs")
        )
        result = send_strategy(
            request=request,
            target=target,
            payload=args.payload,
            strategy=args.strategy,
            output_dir=output,
            authorized=args.authorized,
            allow_hosts={request.host, *args.allow_host},
            waf=args.waf,
            expect_marker=args.expect_marker,
            timeout=max(1.0, args.timeout),
            insecure=args.insecure,
            http_version=args.http_version,
            redact=not args.include_secrets,
            proxy_pool=proxy_pool,
        )
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        print(f"发送失败：{exc}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                {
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
                    "reports": {
                        key: str(path) for key, path in result.report_paths.items()
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"目标: {result.target}")
        print(f"策略: {result.strategy}")
        print(f"WAF: {result.waf_profile_name} ({result.waf_profile})")
        print(f"阳性对照被拦截: {'YES' if result.control_blocked else 'no'}")
        print(f"攻击请求: HTTP {result.attack_status} / {result.attack_verdict}")
        print(f"WAF 绕过: {'YES' if result.waf_bypassed else 'no'}")
        print(f"Marker: {result.marker or '-'} / {'命中' if result.marker_found else '未命中'}")
        print(f"后端观察到输入: {'YES' if result.backend_observed else 'no'}")
        if result.marker_locations:
            print(f"Marker 位置: {', '.join(result.marker_locations)}")
        print(f"验证结果: {'VERIFIED' if result.verified else 'NOT VERIFIED'}")
        print(f"攻击请求文件: {result.request_file}")
        print(f"攻击响应文件: {result.response_file}")
        print(f"发送报告: {result.report_paths['markdown']}")
    return 10 if result.verified else 0


def handle_campaign(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        result = run_campaign(
            plan_path=args.plan,
            output_dir=args.output,
            authorized=args.authorized,
            allow_hosts=set(args.allow_host),
            resume=args.resume,
            max_jobs=max(0, args.max_jobs),
            delay_seconds=max(0.0, args.delay),
            redact=not args.include_secrets,
        )
    except (ValueError, PermissionError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(f"批量测试失败：{exc}", file=sys.stderr)
        return 1

    verified = sum(
        1 for item in result.jobs if item.status.startswith("VERIFIED")
    )
    stable = result.stable_count
    if args.json:
        print(
            json.dumps(
                {
                    "plan": result.plan,
                    "jobs": [item.__dict__ for item in result.jobs],
                    "verified": verified,
                    "stable": stable,
                    "reports": {
                        key: str(path) for key, path in result.report_paths.items()
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"计划: {result.plan}")
        print(f"任务: {len(result.jobs)} / 验证: {verified} / 稳定: {stable}")
        for item in result.jobs:
            print(
                f"  {item.status} {item.name} / "
                f"{item.selected_strategy or '-'} / "
                f"{item.successes}/{item.runs}"
            )
        print(f"Campaign JSON: {result.report_paths['json']}")
        print(f"Campaign 摘要: {result.report_paths['markdown']}")
        print(f"证据清单: {result.report_paths['manifest']}")
    return 10 if verified else 0


def handle_preflight(args: argparse.Namespace) -> int:
    try:
        result = preflight_campaign(args.plan, output_dir=args.output)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"预检失败：{exc}", file=sys.stderr)
        return 1
    if args.json:
        print(
            json.dumps(
                {
                    "plan": result.plan,
                    "plan_sha256": result.plan_sha256,
                    "jobs": result.jobs,
                    "hosts": result.hosts,
                    "min_requests": result.min_requests,
                    "max_requests": result.max_requests,
                    "valid": result.valid,
                    "issues": [item.__dict__ for item in result.issues],
                    "reports": {
                        key: str(path) for key, path in result.report_paths.items()
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"计划: {result.plan}")
        print(f"任务: {result.jobs}")
        print(f"Host: {', '.join(result.hosts) or '-'}")
        print(f"预估请求数: {result.min_requests} - {result.max_requests}")
        print(f"结果: {'VALID' if result.valid else 'INVALID'}")
        for issue in result.issues:
            print(f"  {issue.level.upper()} [{issue.code}] {issue.job or '-'}: {issue.message}")
        for key, path in result.report_paths.items():
            print(f"{key}: {path}")
    return 0 if result.valid else 1


def handle_inspect(args: argparse.Namespace) -> int:
    try:
        request = _load_request(args)
        semantics = analyze_request_semantics(request)
        paths = write_semantic_report(semantics, args.output) if args.output else {}
    except (ValueError, OSError) as exc:
        print(f"请求分析失败：{exc}", file=sys.stderr)
        return 1
    if args.json:
        from dataclasses import asdict

        payload = asdict(semantics)
        payload["reports"] = {key: str(path) for key, path in paths.items()}
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"URL: {semantics.url}")
        print(f"方法: {semantics.method}")
        print(f"Body 类型: {semantics.body_kind}")
        print(f"候选参数: {len(semantics.candidates)}")
        for item in semantics.candidates:
            print(
                f"  [{item.priority}] {item.name} ({item.location}) "
                f"{', '.join(item.tags)}"
            )
        for item in semantics.protocol_notes:
            print(f"  协议: {item}")
        for key, path in paths.items():
            print(f"{key}: {path}")
    return 0


def handle_intelligence(args: argparse.Namespace) -> int:
    if not args.visibility and not args.evolution and not args.send:
        print("情报汇总失败：至少提供 visibility、evolution 或 send 报告。", file=sys.stderr)
        return 2
    try:
        result = build_intelligence_report(
            visibility_path=args.visibility,
            evolution_paths=args.evolution,
            send_paths=args.send,
            output_dir=args.output,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"情报汇总失败：{exc}", file=sys.stderr)
        return 1
    if args.json:
        from dataclasses import asdict

        payload = asdict(result)
        payload["report_paths"] = {
            key: str(path) for key, path in result.report_paths.items()
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"WAF: {', '.join(result.waf_profiles) or '未识别'}")
        print(f"解析差异: {len(result.parser_divergences)}")
        print(f"WAF 绕过: {len(result.waf_bypasses)}")
        print(f"严格验证: {len(result.verified)}")
        for item in result.findings:
            print(f"  {item.category} / {item.confidence}: {item.title}")
        print(f"JSON 报告: {result.report_paths['json']}")
        print(f"Markdown 摘要: {result.report_paths['markdown']}")
    return 0


def handle_compare(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    if not args.pair_set and (not args.true_payload or not args.false_payload):
        print(
            "比较失败：请提供 --true-payload 和 --false-payload，"
            "或使用 --pair-set semantic。",
            file=sys.stderr,
        )
        return 2
    try:
        request = _load_request(args)
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        output = (
            Path(args.output)
            if args.output
            else default_output_dir(base="comparison-runs")
        )
        options = ScanOptions(
            authorized=args.authorized,
            allow_hosts={request.host, *args.allow_host},
            max_requests=max(4, args.max_requests),
            delay_seconds=max(0.0, args.delay),
            stop_after_blocks=max(0, args.stop_after_blocks),
            insecure=args.insecure,
            timeout=max(1.0, args.timeout),
            redact=not args.include_secrets,
            waf=args.waf,
            adaptive_rounds=args.adaptive_rounds,
            adaptive_max_variants=max(0, args.adaptive_max_variants),
            stop_on_confidence=0,
            emit_raw_requests=args.emit_raw_requests,
            http_version=args.http_version,
            include_padding=not args.no_padding_variants,
        )
        if args.pair_set:
            matrix = run_semantic_matrix(
                request=request,
                target=target,
                pair_set=args.pair_set,
                profile=args.profile,
                output_dir=output,
                options=options,
            )
            result = None
        else:
            result = run_comparison(
                request=request,
                target=target,
                true_payload=args.true_payload,
                false_payload=args.false_payload,
                profile=args.profile,
                output_dir=output,
                options=options,
            )
            matrix = None
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        print(f"比较失败：{exc}", file=sys.stderr)
        return 1

    if matrix is not None:
        if args.json:
            print(json.dumps(matrix.__dict__, ensure_ascii=False, indent=2))
        else:
            print(f"目标: {request.url}")
            print(f"SQLi 语义矩阵: {matrix.pair_set}")
            print(f"验证结果: {'VERIFIED' if matrix.success else 'NOT VERIFIED'}")
            if matrix.best:
                print(
                    f"最佳组合: {matrix.best.label} / "
                    f"{matrix.best.true_payload} / "
                    f"{matrix.best.false_payload}"
                )
                print(
                    f"绕过策略: {matrix.best.strategy} / "
                    f"置信度 {matrix.best.confidence}"
                )
                print(f"比较报告: {matrix.best.comparison_report}")
            print(f"矩阵 JSON: {matrix.report_paths['json']}")
            print(f"矩阵摘要: {matrix.report_paths['markdown']}")
        return 10 if matrix.success else 0

    if args.json:
        print(
            json.dumps(
                {
                    "best": result.best.__dict__ if result.best else None,
                    "pairs": len(result.pairs),
                    "differentials": sum(
                        1 for item in result.pairs if item.differential
                    ),
                    "reports": {
                        key: str(path) for key, path in result.report_paths.items()
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        _print_compare_summary(result)
    return 10 if result.best else 0


def handle_verify(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        marker = (args.marker or secrets.token_hex(4)).upper()
        output = (
            Path(args.output)
            if args.output
            else default_output_dir(base="verify-runs")
        )
        options = ScanOptions(
            authorized=args.authorized,
            allow_hosts={request.host, *args.allow_host},
            max_requests=max(4, args.max_requests),
            delay_seconds=max(0.0, args.delay),
            stop_after_blocks=max(0, args.stop_after_blocks),
            insecure=args.insecure,
            timeout=max(1.0, args.timeout),
            redact=not args.include_secrets,
            waf=args.waf,
            adaptive_rounds=args.adaptive_rounds,
            adaptive_max_variants=max(0, args.adaptive_max_variants),
            stop_on_confidence=90,
            emit_raw_requests=args.emit_raw_requests,
            http_version=args.http_version,
            include_padding=not args.no_padding_variants,
        )
        result = run_verification(
            request=request,
            target=target,
            vuln=args.vuln,
            marker=marker,
            profile=args.profile,
            output_dir=output,
            options=options,
        )
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        print(f"验证失败：{exc}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                {
                    "vuln": result.vuln,
                    "success": result.success,
                    "payload": result.payload,
                    "request_file": result.request_file,
                    "reports": {
                        key: str(path) for key, path in result.report_paths.items()
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"目标: {request.url}")
        print(f"漏洞类型: {result.vuln_name}")
        print(f"验证结果: {'VERIFIED' if result.success else 'NOT VERIFIED'}")
        if result.success:
            print(f"Payload: {result.payload}")
            print(f"请求变体: {result.best_attempt['variant_id']}")
            print(
                "WAF 判定: "
                f"{result.best_attempt['analysis']['verdict']} "
                f"/ 置信度 {result.best_attempt['analysis']['confidence']}"
            )
            if result.request_file:
                print(f"原始请求: {result.request_file}")
        print(f"验证 JSON: {result.report_paths['json']}")
        print(f"验证摘要: {result.report_paths['markdown']}")
    return 10 if result.success else 0


def handle_window_scan(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        result = scan_window(
            request=request,
            target=target,
            true_payload=args.true_payload,
            false_payload=args.false_payload,
            output_dir=args.output,
            timeout=max(1.0, args.timeout),
            insecure=args.insecure,
            delay=max(0.0, args.delay),
            http_version=args.http_version,
        )
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        print(f"窗口扫描失败：{exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result.__dict__, ensure_ascii=False, indent=2))
    else:
        print(f"目标: {result.target}")
        print(f"估算窗口边界: {result.estimated_threshold} bytes")
        print(f"True 请求: {result.true_request_file or '未找到'}")
        print(f"False 请求: {result.false_request_file or '未找到'}")
        print(f"JSON 报告: {result.report_paths['json']}")
        print(f"Markdown 摘要: {result.report_paths['markdown']}")
    return 10 if result.estimated_threshold is not None else 0


def handle_calibrate(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        result = calibrate_model(
            request=request,
            target=target,
            true_payload=args.true_payload,
            false_payload=args.false_payload,
            output_dir=args.output,
            baseline_path=args.baseline,
            timeout=max(1.0, args.timeout),
            insecure=args.insecure,
            http_version=args.http_version,
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"模型校准失败：{exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result.__dict__, ensure_ascii=False, indent=2))
    else:
        print(f"目标: {result.target}")
        print(f"检测到漂移: {'YES' if result.drift_detected else 'no'}")
        print(f"变化探针: {', '.join(result.changed_probes) or '-'}")
        print(f"校准 JSON: {result.report_paths['json']}")
        print(f"校准摘要: {result.report_paths['markdown']}")
    return 10 if result.drift_detected else 0


def handle_origin_scan(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("拒绝联网：请确认授权后显式传入 --authorized。", file=sys.stderr)
        return 2
    candidates = list(args.origin)
    if args.origin_file:
        try:
            candidates.extend(
                line.strip()
                for line in Path(args.origin_file).read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
        except OSError as exc:
            print(f"源站文件读取失败：{exc}", file=sys.stderr)
            return 1
    if not candidates:
        print("源站扫描失败：请提供 --origin 或 --origin-file。", file=sys.stderr)
        return 2
    try:
        request = _load_request(args)
        location = args.location or detect_parameter_location(request, args.param)
        target = ParameterTarget(args.param, location)
        result = scan_origins(
            request=request,
            target=target,
            true_payload=args.true_payload,
            false_payload=args.false_payload,
            candidates=candidates,
            output_dir=args.output,
            timeout=max(1.0, args.timeout),
            insecure=args.insecure,
        )
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        print(f"源站扫描失败：{exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result.__dict__, ensure_ascii=False, indent=2))
    else:
        print(f"目标: {result.target}")
        print(f"最佳源站: {result.best_candidate or '未找到'}")
        print(f"True 请求: {result.true_request_file or '未找到'}")
        print(f"False 请求: {result.false_request_file or '未找到'}")
        print(f"JSON 报告: {result.report_paths['json']}")
        print(f"Markdown 摘要: {result.report_paths['markdown']}")
    return 10 if result.best_candidate else 0


def _load_request(args: argparse.Namespace):
    if args.request:
        return load_request_file(
            args.request,
            scheme=args.scheme,
            default_host=args.host,
        )
    if args.curl:
        return parse_curl_command(args.curl, default_host=args.host)
    if args.curl_file:
        command = Path(args.curl_file).read_text(encoding="utf-8")
        return parse_curl_command(command, default_host=args.host)
    request = request_from_url(args.url, method=args.method.upper())
    if args.host:
        request.set_header("Host", args.host)
    return request


def _with_probe_parameter(request: HttpRequest) -> HttpRequest:
    encoded = quote("<script>alert(1)</script>", safe="")
    probe = request.clone()
    parsed = urlsplit(probe.target)
    pair = f"__wafprobe_probe={encoded}"
    query = f"{parsed.query}&{pair}" if parsed.query else pair
    probe.target = f"{parsed.path or '/'}?{query}"
    return probe


def _print_scan_summary(report, paths) -> None:
    print(f"目标: {report.target}")
    print(
        "WAF 指纹: "
        + (
            ", ".join(f"{item['name']}({item['confidence']})" for item in report.fingerprints)
            or "未识别"
        )
    )
    print(f"WAF 策略: {report.waf_profile_name} ({report.waf_profile})")
    print(
        f"自适应轮次: {report.adaptive_rounds_run}/{report.adaptive_rounds_planned} "
        f"/ 停止原因: {report.stop_reason or '执行完毕'}"
    )
    print(
        f"基线: HTTP {report.baseline['response']['status']} "
        f"{report.baseline['response']['body_length']} bytes"
    )
    print(
        f"阳性对照: {report.control['analysis']['verdict']} "
        f"HTTP {report.control['response']['status']}"
    )
    print(f"已发送变异请求: {len(report.attempts)}")
    if report.candidates:
        print(f"绕过候选: {len(report.candidates)}")
        for item in report.candidates:
            print(
                f"  [{item.analysis['confidence']}] {item.variant_id} "
                f"{item.category} / {item.description} / "
                f"HTTP {item.response['status']}"
            )
    else:
        print("绕过候选: 0")
    print(f"JSON 报告: {paths['json']}")
    print(f"Markdown 摘要: {paths['markdown']}")


def _print_compare_summary(result) -> None:
    print(f"目标: {result.true_scan.report.target}")
    print(f"WAF 策略: {result.true_scan.report.waf_profile_name}")
    print(f"可比较策略: {len(result.pairs)}")
    print(f"差分候选: {sum(1 for item in result.pairs if item.differential)}")
    if result.best:
        print(
            f"最佳证据: [{result.best.confidence}] {result.best.strategy_key} / "
            f"true HTTP {result.best.true_status} / false HTTP {result.best.false_status} / "
            f"similarity {result.best.similarity:.2f}"
        )
        if result.best.true_request_file:
            print(f"True 请求: {result.best.true_request_file}")
        if result.best.false_request_file:
            print(f"False 请求: {result.best.false_request_file}")
    else:
        print("最佳证据: 未发现稳定差分")
    print(f"比较 JSON: {result.report_paths['json']}")
    print(f"比较摘要: {result.report_paths['markdown']}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())

