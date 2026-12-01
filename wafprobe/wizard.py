from __future__ import annotations

import json
import re
import secrets
import shlex
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl, urlsplit

from .model import HttpRequest
from .requestio import load_request_file, parse_curl_command, request_from_url


ROOT = Path(__file__).resolve().parent.parent
RUNS = ROOT / "runs"

STANDARD_HEADERS = {
    "host",
    "user-agent",
    "accept",
    "accept-encoding",
    "connection",
    "content-length",
    "content-type",
    "content-encoding",
    "cookie",
    "authorization",
    "referer",
}


@dataclass
class InputSource:
    label: str
    args: list[str]
    request: HttpRequest
    suggested_waf: str = "auto"


def interactive_main() -> int:
    _banner()
    if not _ask_yes_no("目标是否已获得明确测试授权", default=False):
        print("\n已取消：未确认授权。")
        return 2

    source = _choose_source()
    print(f"\n已加载请求：{source.request.url}")
    print(f"方法：{source.request.method}  主机：{source.request.host}")

    action = _choose_action()
    if action == "exit":
        print("已退出。")
        return 0
    if action == "fingerprint":
        return _run_fingerprint(source)
    if action == "scan":
        return _run_scan(source)
    if action == "compare":
        return _run_compare(source)
    if action == "verify":
        return _run_verify(source)
    if action == "send":
        return _run_send(source)
    if action == "campaign":
        return _run_campaign()
    return 1


def discover_parameters(request: HttpRequest) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, location: str) -> None:
        item = (name, location)
        if item not in seen:
            seen.add(item)
            found.append(item)

    parsed = urlsplit(request.target)
    for name, _ in parse_qsl(parsed.query, keep_blank_values=True):
        add(name, "query")
    if request.content_type == "application/x-www-form-urlencoded":
        body = request.body.decode("latin-1", errors="replace")
        for name, _ in parse_qsl(body, keep_blank_values=True):
            add(name, "form")
    elif request.content_type == "application/json":
        try:
            value = json.loads(request.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            value = None
        if isinstance(value, dict):
            for name in value:
                add(str(name), "json")
    cookie = request.get_header("cookie") or ""
    for part in cookie.split(";"):
        name, separator, _ = part.strip().partition("=")
        if separator and name:
            add(name.strip(), "cookie")
    for name, _ in request.headers:
        if name.lower() not in STANDARD_HEADERS:
            add(name, "header")
    return found


def build_vuln_payload(kind: str, marker: str | None = None) -> tuple[str, str | None]:
    marker = marker or generate_marker()
    presets = {
        "sqli-bool": ("1 AND 1=1", None),
        "sqli-union": (f"1 UNION SELECT 4,'{marker}',99", marker),
        "xss": (f"<svg/onload=alert('{marker}')>", marker),
        "cmd": (f"& echo {marker} &", marker),
        "traversal": ("../../secret.txt", None),
        "ssrf": ("http://127.0.0.1:19080/health", "WAFLAB_OK"),
        "ssti": ("{{7*7}}", None),
    }
    if kind not in presets:
        raise ValueError(f"unsupported payload kind: {kind}")
    return presets[kind]


def generate_marker() -> str:
    return "WAFLAB_" + secrets.token_hex(4).upper()


def _banner() -> None:
    print("=" * 68)
    print("FuckWaf 交互式测试向导")
    print("=" * 68)
    print("本向导只用于已授权测试。每一步都会先说明再执行。")
    print()


def _choose_source() -> InputSource:
    print("[步骤 1] 选择请求来源")
    print("  1. 本机练习站，带 ML WAF")
    print("  2. 原始 HTTP 请求文件 .http")
    print("  3. cURL 文件 request.curl")
    print("  4. 手动输入 URL")
    choice = _ask_choice("请输入编号", ["1", "2", "3", "4"], default="1")

    if choice == "1":
        url = "http://127.0.0.1:19082/search?q=hello"
        request = request_from_url(url)
        return InputSource(
            label="本机 ML WAF 练习站",
            args=["--url", url],
            request=request,
            suggested_waf="ml",
        )

    if choice == "2":
        path = _ask_path("请输入 .http 文件路径", must_exist=True)
        scheme = _ask_choice("协议是 http 还是 https", ["http", "https"], default="https")
        request = load_request_file(path, scheme=scheme)
        return InputSource(
            label=str(path),
            args=["--request", str(path), "--scheme", scheme],
            request=request,
        )

    if choice == "3":
        path = _ask_path("请输入 cURL 文件路径", must_exist=True)
        command = path.read_text(encoding="utf-8")
        request = parse_curl_command(command)
        return InputSource(
            label=str(path),
            args=["--curl-file", str(path)],
            request=request,
        )

    url = _ask_text("请输入完整 URL")
    if not url.startswith(("http://", "https://")):
        raise ValueError("URL 必须以 http:// 或 https:// 开头")
    request = request_from_url(url)
    return InputSource(label=url, args=["--url", url], request=request)


def _choose_action() -> str:
    print("\n[步骤 2] 选择要做什么")
    print("  1. 识别 WAF")
    print("  2. 自动扫描绕过候选")
    print("  3. SQL 注入 true/false 差分")
    print("  4. 验证具体漏洞")
    print("  5. 直接发送危险 payload")
    print("  6. 运行 campaign 批量计划")
    print("  0. 退出")
    choice = _ask_choice("请输入编号", ["0", "1", "2", "3", "4", "5", "6"], default="5")
    return {
        "0": "exit",
        "1": "fingerprint",
        "2": "scan",
        "3": "compare",
        "4": "verify",
        "5": "send",
        "6": "campaign",
    }[choice]


def _run_fingerprint(source: InputSource) -> int:
    print("\n[步骤 3] 指纹请求")
    print("工具会发送一次正常基线和一次无害探测参数。")
    args = ["fingerprint", *source.args, "--authorized"]
    return _execute(args, success_message="WAF 指纹识别完成")


def _run_scan(source: InputSource) -> int:
    param, location = _choose_parameter(source.request)
    payload, _ = _choose_payload("扫描")
    waf = _choose_waf(source.suggested_waf)
    profile = _ask_choice("扫描深度 quick/balanced/deep", ["quick", "balanced", "deep"], default="balanced")
    output = _output_dir("scan")
    args = [
        "scan",
        *source.args,
        "--param",
        param,
        "--location",
        location,
        "--payload",
        payload,
        "--profile",
        profile,
        "--waf",
        waf,
        "--output",
        str(output),
        "--authorized",
        "--emit-raw-requests",
    ]
    code = _execute(args, success_message="绕过候选扫描完成")
    _show_output(output)
    return code


def _run_compare(source: InputSource) -> int:
    param, location = _choose_parameter(source.request)
    mode = _ask_choice(
        "SQL 差分方式：1=自动语义矩阵，2=自定义 true/false",
        ["1", "2"],
        default="1",
    )
    waf = _choose_waf(source.suggested_waf)
    profile = _ask_choice("扫描深度 quick/balanced/deep", ["quick", "balanced", "deep"], default="balanced")
    output = _output_dir("compare")
    args = [
        "compare",
        *source.args,
        "--param",
        param,
        "--location",
        location,
        "--profile",
        profile,
        "--waf",
        waf,
        "--output",
        str(output),
        "--authorized",
        "--emit-raw-requests",
    ]
    if mode == "1":
        args.extend(["--pair-set", "semantic"])
    else:
        true_payload = _ask_text("输入 true payload", default="1 AND 1=1")
        false_payload = _ask_text("输入 false payload", default="1 AND 1=2")
        args.extend(
            [
                "--true-payload",
                true_payload,
                "--false-payload",
                false_payload,
            ]
        )
    code = _execute(args, success_message="SQL 差分完成")
    _show_output(output)
    return code


def _run_verify(source: InputSource) -> int:
    param, location = _choose_parameter(source.request)
    vuln = _ask_choice(
        "漏洞类型：1=xss 2=cmd 3=traversal 4=ssrf 5=ssti 6=xxe 7=graphql 8=upload",
        ["1", "2", "3", "4", "5", "6", "7", "8"],
        default="1",
    )
    vuln_name = {
        "1": "xss",
        "2": "cmd",
        "3": "traversal",
        "4": "ssrf",
        "5": "ssti",
        "6": "xxe",
        "7": "graphql",
        "8": "upload",
    }[vuln]
    marker = generate_marker()
    waf = _choose_waf(source.suggested_waf)
    output = _output_dir(f"verify-{vuln_name}")
    args = [
        "verify",
        *source.args,
        "--param",
        param,
        "--location",
        location,
        "--vuln",
        vuln_name,
        "--marker",
        marker,
        "--waf",
        waf,
        "--output",
        str(output),
        "--authorized",
        "--emit-raw-requests",
    ]
    code = _execute(args, success_message="漏洞验证完成")
    _show_output(output)
    return code


def _run_send(source: InputSource) -> int:
    param, location = _choose_parameter(source.request)
    payload, marker = _choose_payload("直接发送")
    if not marker:
        marker = _ask_text("可选：输入成功 marker，直接回车表示不设置", default="") or None
    waf = _choose_waf(source.suggested_waf)
    strategy = _ask_text(
        "绕过策略，直接回车使用 auto",
        default="auto",
    )
    output = _output_dir("send")
    args = [
        "send",
        *source.args,
        "--param",
        param,
        "--location",
        location,
        "--payload",
        payload,
        "--strategy",
        strategy,
        "--waf",
        waf,
        "--output",
        str(output),
        "--authorized",
    ]
    if marker:
        args.extend(["--expect-marker", marker])
    print("\n[步骤 4] 即将发送")
    print(f"目标：{source.request.url}")
    print(f"参数：{param} ({location})")
    print(f"Payload：{payload}")
    print(f"策略：{strategy}")
    print(f"Marker：{marker or '未设置，不会标记 VERIFIED'}")
    code = _execute(args, success_message="危险请求发送完成")
    _show_output(output)
    return code


def _run_campaign() -> int:
    plan = _ask_path("请输入 campaign JSON 计划路径", must_exist=True)
    output = _output_dir("campaign")
    preflight_output = output / "preflight"
    preflight_args = [
        "preflight",
        "--plan",
        str(plan),
        "--output",
        str(preflight_output),
    ]
    preflight_code = _execute(
        preflight_args,
        success_message="Campaign 本地预检完成",
    )
    if preflight_code != 0:
        print("预检未通过，停止执行 campaign。")
        _show_output(preflight_output)
        return preflight_code
    if not _ask_yes_no("预检通过，是否继续执行真实 campaign", default=False):
        print("已停止。预检报告可用。")
        _show_output(preflight_output)
        return 0
    args = [
        "campaign",
        "--plan",
        str(plan),
        "--output",
        str(output),
        "--authorized",
    ]
    code = _execute(args, success_message="Campaign 执行完成")
    _show_output(output)
    return code


def _choose_parameter(request: HttpRequest) -> tuple[str, str]:
    print("\n[步骤 3] 选择参数")
    found = discover_parameters(request)
    if found:
        print("检测到以下参数：")
        for index, (name, location) in enumerate(found, start=1):
            print(f"  {index}. {name} ({location})")
        print(f"  {len(found) + 1}. 手动输入")
        choices = [str(index) for index in range(1, len(found) + 2)]
        selected = _ask_choice("请选择参数编号", choices, default="1")
        if int(selected) <= len(found):
            return found[int(selected) - 1]
    print("没有自动检测到参数，或你选择了手动输入。")
    name = _ask_text("参数名；原始正文模式可填 PAYLOAD", default="PAYLOAD")
    location = _ask_choice(
        "参数位置：1=query 2=form 3=json 4=cookie 5=header 6=raw",
        ["1", "2", "3", "4", "5", "6"],
        default="6",
    )
    return name, {
        "1": "query",
        "2": "form",
        "3": "json",
        "4": "cookie",
        "5": "header",
        "6": "raw",
    }[location]


def _choose_payload(context: str) -> tuple[str, str | None]:
    print(f"\n[步骤 4] 选择 {context} payload")
    print("  1. SQL 布尔 true")
    print("  2. SQL UNION marker")
    print("  3. XSS marker")
    print("  4. 命令注入 marker")
    print("  5. 路径穿越")
    print("  6. SSRF")
    print("  7. SSTI")
    print("  8. 手动输入")
    choice = _ask_choice(
        "请输入编号",
        ["1", "2", "3", "4", "5", "6", "7", "8"],
        default="3",
    )
    kinds = {
        "1": "sqli-bool",
        "2": "sqli-union",
        "3": "xss",
        "4": "cmd",
        "5": "traversal",
        "6": "ssrf",
        "7": "ssti",
    }
    if choice == "8":
        payload = _ask_text("请输入 payload")
        markers = re.findall(r"WAFLAB_[A-Z0-9_]+", payload, flags=re.IGNORECASE)
        return payload, markers[0].upper() if markers else None
    return build_vuln_payload(kinds[choice])


def _choose_waf(default: str) -> str:
    print("\n[步骤 5] 选择 WAF 策略")
    print("  1. auto")
    print("  2. safeline")
    print("  3. ml")
    print("  4. ai")
    print("  5. 手动输入")
    default_index = {"auto": "1", "safeline": "2", "ml": "3", "ai": "4"}.get(default, "1")
    choice = _ask_choice("请输入编号", ["1", "2", "3", "4", "5"], default=default_index)
    if choice == "5":
        return _ask_text("请输入 WAF 策略名", default=default)
    return {
        "1": "auto",
        "2": "safeline",
        "3": "ml",
        "4": "ai",
    }[choice]


def _execute(args: list[str], *, success_message: str) -> int:
    command = [sys.executable, "-m", "fuckwaf", *args]
    print("\n将执行：")
    print("  " + shlex.join(command))
    print()
    if not _ask_yes_no("确认执行", default=True):
        print("已取消。")
        return 0
    completed = subprocess.run(command, cwd=ROOT, check=False)
    print()
    if completed.returncode == 10:
        print(f"{success_message}：发现候选或验证成功。")
        return 0
    elif completed.returncode == 0:
        print(f"{success_message}：执行完成，未确认成功。")
    else:
        print(f"{success_message}：执行失败，退出码 {completed.returncode}。")
    return completed.returncode


def _output_dir(action: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = RUNS / f"wizard-{action}-{stamp}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _show_output(path: Path) -> None:
    print("\n输出目录：")
    print(f"  {path}")
    reports = sorted(path.glob("*report*.md")) + sorted(path.glob("*report*.json"))
    if reports:
        print("主要报告：")
        for report in reports[:10]:
            print(f"  {report}")


def _ask_text(prompt: str, *, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        value = input(f"{prompt}{suffix}: ").strip()
        if value:
            return value
        if default is not None:
            return default
        print("输入不能为空。")


def _ask_choice(prompt: str, choices: list[str], *, default: str) -> str:
    while True:
        value = input(f"{prompt} [{default}]: ").strip() or default
        if value in choices:
            return value
        print(f"请输入有效编号：{', '.join(choices)}")


def _ask_yes_no(prompt: str, *, default: bool) -> bool:
    default_text = "Y/n" if default else "y/N"
    while True:
        value = input(f"{prompt} [{default_text}]: ").strip().lower()
        if not value:
            return default
        if value in {"y", "yes", "是"}:
            return True
        if value in {"n", "no", "否"}:
            return False
        print("请输入 y 或 n。")


def _ask_path(prompt: str, *, must_exist: bool) -> Path:
    while True:
        value = _ask_text(prompt)
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        if must_exist and not path.exists():
            print(f"文件不存在：{path}")
            continue
        return path
