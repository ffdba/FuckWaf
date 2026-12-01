from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .parameters import ParameterTarget, detect_parameter_location
from .requestio import load_request_file
from .send import SendResult, send_strategy


@dataclass
class CampaignJob:
    name: str
    request_path: Path
    scheme: str
    parameter: str
    location: str
    payload: str
    expect_marker: str
    waf: str
    strategy: str
    repeat: int
    required_successes: int
    timeout: float
    insecure: bool
    http_version: str


@dataclass
class CampaignJobResult:
    name: str
    status: str
    payload: str
    expect_marker: str
    selected_strategy: str | None
    successes: int
    runs: int
    required_successes: int
    job_dir: str
    report_file: str
    error: str | None = None


@dataclass
class CampaignResult:
    plan: str
    output_dir: str
    jobs: list[CampaignJobResult] = field(default_factory=list)
    input_files: dict[str, str] = field(default_factory=dict)
    report_paths: dict[str, Path] = field(default_factory=dict)

    @property
    def stable_count(self) -> int:
        return sum(1 for item in self.jobs if item.status == "VERIFIED_STABLE")


def run_campaign(
    *,
    plan_path: str | Path,
    output_dir: str | Path,
    authorized: bool,
    allow_hosts: set[str],
    resume: bool = False,
    max_jobs: int = 0,
    delay_seconds: float = 0.5,
    redact: bool = True,
) -> CampaignResult:
    if not authorized:
        raise PermissionError("campaign execution requires --authorized")

    plan_file = Path(plan_path).resolve()
    plan_bytes = plan_file.read_bytes()
    plan_hash = hashlib.sha256(plan_bytes).hexdigest()
    plan = json.loads(plan_bytes.decode("utf-8"))
    jobs = parse_campaign_jobs(plan_file, plan)
    campaign_hash = _campaign_fingerprint(plan_hash, jobs)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    input_files = _copy_inputs(output, plan_file, jobs)
    checkpoint_path = output / "checkpoint.json"
    checkpoint = _load_checkpoint(checkpoint_path, campaign_hash, resume)

    result = CampaignResult(
        plan=str(plan_file),
        output_dir=str(output),
        input_files=input_files,
    )
    processed = 0
    for index, job in enumerate(jobs, start=1):
        existing = checkpoint.get("jobs", {}).get(job.name)
        if resume and existing and existing.get("status") == "VERIFIED_STABLE":
            result.jobs.append(CampaignJobResult(**existing["result"]))
            continue
        if max_jobs > 0 and processed >= max_jobs:
            break

        processed += 1
        job_result = _run_job(
            job=job,
            index=index,
            output=output,
            allow_hosts=allow_hosts,
            redact=redact,
        )
        result.jobs.append(job_result)
        checkpoint.setdefault("jobs", {})[job.name] = {
            "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "status": job_result.status,
            "result": asdict(job_result),
        }
        checkpoint_path.write_text(
            json.dumps(checkpoint, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        if delay_seconds > 0:
            time.sleep(delay_seconds)

    json_path = output / "campaign-report.json"
    markdown_path = output / "campaign-report.md"
    json_path.write_text(
        json.dumps(
            {
                "plan": result.plan,
                "plan_sha256": plan_hash,
                "campaign_sha256": campaign_hash,
                "input_files": result.input_files,
                "jobs": [asdict(item) for item in result.jobs],
                "manifest": str(output / "evidence-manifest.json"),
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    markdown_path.write_text(_markdown(result, plan_hash), encoding="utf-8")
    manifest = _write_manifest(output)
    result.report_paths = {
        "json": json_path,
        "markdown": markdown_path,
        "manifest": manifest,
        "checkpoint": checkpoint_path,
    }
    return result


def parse_campaign_jobs(plan_file: Path, plan: dict[str, Any]) -> list[CampaignJob]:
    defaults = plan.get("defaults") or {}
    raw_jobs = plan.get("jobs")
    if not isinstance(raw_jobs, list) or not raw_jobs:
        raise ValueError("campaign plan must contain a non-empty jobs array")

    jobs: list[CampaignJob] = []
    names: set[str] = set()
    for index, raw in enumerate(raw_jobs, start=1):
        if not isinstance(raw, dict):
            raise ValueError(f"job {index} must be an object")
        name = str(raw.get("name") or f"job-{index:02d}").strip()
        if name in names:
            raise ValueError(f"duplicate campaign job name: {name}")
        names.add(name)

        request_value = raw.get("request") or defaults.get("request")
        if not request_value:
            raise ValueError(f"job {name} is missing request")
        request_path = Path(request_value)
        if not request_path.is_absolute():
            request_path = plan_file.parent / request_path
        request_path = request_path.resolve()
        if not request_path.exists():
            raise ValueError(f"job {name} request file does not exist: {request_path}")

        scheme = str(raw.get("scheme") or defaults.get("scheme") or "https")
        request = load_request_file(request_path, scheme=scheme)
        parameter = str(raw.get("param") or defaults.get("param") or "")
        if not parameter:
            raise ValueError(f"job {name} is missing param")
        location = str(
            raw.get("location")
            or defaults.get("location")
            or detect_parameter_location(request, parameter)
        )
        payload = str(raw.get("payload") or "")
        expect_marker = str(raw.get("expect_marker") or "")
        if not payload:
            raise ValueError(f"job {name} is missing payload")
        if not expect_marker:
            raise ValueError(
                f"job {name} is missing expect_marker; campaign requires backend proof"
            )

        repeat = max(1, int(raw.get("repeat") or defaults.get("repeat") or 3))
        required_default = min(2, repeat)
        required_successes = int(
            raw.get("required_successes")
            or defaults.get("required_successes")
            or required_default
        )
        required_successes = max(1, min(repeat, required_successes))
        jobs.append(
            CampaignJob(
                name=name,
                request_path=request_path,
                scheme=scheme,
                parameter=parameter,
                location=location,
                payload=payload,
                expect_marker=expect_marker,
                waf=str(raw.get("waf") or defaults.get("waf") or "auto"),
                strategy=str(raw.get("strategy") or defaults.get("strategy") or "auto"),
                repeat=repeat,
                required_successes=required_successes,
                timeout=max(1.0, float(raw.get("timeout") or defaults.get("timeout") or 12.0)),
                insecure=bool(raw.get("insecure", defaults.get("insecure", False))),
                http_version=str(
                    raw.get("http_version") or defaults.get("http_version") or "1.1"
                ),
            )
        )
    return jobs


def _run_job(
    *,
    job: CampaignJob,
    index: int,
    output: Path,
    allow_hosts: set[str],
    redact: bool,
) -> CampaignJobResult:
    request = load_request_file(job.request_path, scheme=job.scheme)
    target = ParameterTarget(job.parameter, job.location)
    job_dir = output / "jobs" / f"{index:02d}-{_safe_name(job.name)}"
    job_dir.mkdir(parents=True, exist_ok=True)
    runs: list[SendResult] = []
    error: str | None = None
    selected_strategy = job.strategy
    try:
        first = send_strategy(
            request=request,
            target=target,
            payload=job.payload,
            strategy=job.strategy,
            output_dir=job_dir / "run-01",
            authorized=True,
            allow_hosts={request.host, *allow_hosts},
            waf=job.waf,
            expect_marker=job.expect_marker,
            timeout=job.timeout,
            insecure=job.insecure,
            http_version=job.http_version,
            redact=redact,
        )
        runs.append(first)
        selected_strategy = first.strategy
        for repeat_index in range(2, job.repeat + 1):
            runs.append(
                send_strategy(
                    request=request,
                    target=target,
                    payload=job.payload,
                    strategy=selected_strategy,
                    output_dir=job_dir / f"run-{repeat_index:02d}",
                    authorized=True,
                    allow_hosts={request.host, *allow_hosts},
                    waf=job.waf,
                    expect_marker=job.expect_marker,
                    timeout=job.timeout,
                    insecure=job.insecure,
                    http_version=job.http_version,
                    redact=redact,
                )
            )
    except (ValueError, PermissionError, RuntimeError, OSError) as exc:
        error = f"{type(exc).__name__}: {exc}"

    successes = sum(1 for item in runs if item.verified)
    if error:
        status = "ERROR"
    elif successes >= job.required_successes:
        status = "VERIFIED_STABLE"
    elif successes > 0:
        status = "VERIFIED_UNSTABLE"
    else:
        status = "NOT_VERIFIED"

    report_file = job_dir / "job-report.json"
    payload = {
        "name": job.name,
        "status": status,
        "payload": job.payload,
        "expect_marker": job.expect_marker,
        "selected_strategy": selected_strategy if runs else None,
        "successes": successes,
        "runs": len(runs),
        "required_successes": job.required_successes,
        "job_dir": str(job_dir),
        "report_file": str(report_file),
        "error": error,
        "run_reports": [
            {
                "strategy": item.strategy,
                "verified": item.verified,
                "attack_status": item.attack_status,
                "attack_verdict": item.attack_verdict,
                "waf_bypassed": item.waf_bypassed,
                "marker_locations": item.marker_locations,
                "backend_observed": item.backend_observed,
                "report": str(item.report_paths["markdown"]),
                "request": str(item.request_file),
                "response": str(item.response_file),
            }
            for item in runs
        ],
    }
    report_file.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (job_dir / "job-report.md").write_text(
        _job_markdown(payload),
        encoding="utf-8",
    )
    return CampaignJobResult(
        name=job.name,
        status=status,
        payload=job.payload,
        expect_marker=job.expect_marker,
        selected_strategy=payload["selected_strategy"],
        successes=successes,
        runs=len(runs),
        required_successes=job.required_successes,
        job_dir=str(job_dir),
        report_file=str(report_file),
        error=error,
    )


def _load_checkpoint(
    path: Path,
    campaign_hash: str,
    resume: bool,
) -> dict[str, Any]:
    if not resume or not path.exists():
        return {"campaign_sha256": campaign_hash, "jobs": {}}
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("campaign_sha256") != campaign_hash:
        raise ValueError(
            "checkpoint input hash does not match the current plan or request files"
        )
    return data


def _campaign_fingerprint(plan_hash: str, jobs: list[CampaignJob]) -> str:
    digest = hashlib.sha256()
    digest.update(plan_hash.encode("ascii"))
    seen: set[Path] = set()
    for job in jobs:
        if job.request_path in seen:
            continue
        seen.add(job.request_path)
        digest.update(str(job.request_path).encode("utf-8", errors="replace"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(job.request_path.read_bytes()).digest())
    return digest.hexdigest()


def _copy_inputs(
    output: Path,
    plan_file: Path,
    jobs: list[CampaignJob],
) -> dict[str, str]:
    input_dir = output / "inputs"
    request_dir = input_dir / "requests"
    request_dir.mkdir(parents=True, exist_ok=True)
    plan_copy = input_dir / "plan.json"
    plan_copy.write_bytes(plan_file.read_bytes())
    copied: dict[str, str] = {"plan": str(plan_copy)}
    copied_by_path: dict[Path, str] = {}
    for index, job in enumerate(jobs, start=1):
        existing = copied_by_path.get(job.request_path)
        if existing:
            copied[f"request:{job.name}"] = existing
            continue
        target = request_dir / f"{index:02d}-{_safe_name(job.name)}.http"
        target.write_bytes(job.request_path.read_bytes())
        copied_by_path[job.request_path] = str(target)
        copied[f"request:{job.name}"] = str(target)
    return copied


def _write_manifest(output: Path) -> Path:
    files = []
    for path in sorted(output.rglob("*")):
        if not path.is_file() or path.name == "evidence-manifest.json":
            continue
        data = path.read_bytes()
        files.append(
            {
                "path": str(path.relative_to(output)),
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    manifest = output / "evidence-manifest.json"
    manifest.write_text(
        json.dumps({"files": files}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return manifest


def _markdown(result: CampaignResult, plan_hash: str) -> str:
    lines = [
        "# FuckWaf 批量测试报告",
        "",
        f"- 计划文件：`{result.plan}`",
        f"- 计划 SHA256：`{plan_hash}`",
        f"- 任务数量：{len(result.jobs)}",
        f"- 稳定验证：{sum(1 for item in result.jobs if item.status == 'VERIFIED_STABLE')}",
        f"- 不稳定验证：{sum(1 for item in result.jobs if item.status == 'VERIFIED_UNSTABLE')}",
        f"- 未验证：{sum(1 for item in result.jobs if item.status == 'NOT_VERIFIED')}",
        f"- 错误：{sum(1 for item in result.jobs if item.status == 'ERROR')}",
        "",
        "| # | 任务 | 状态 | 策略 | 成功轮次 | 证据 |",
        "|---:|---|---|---|---:|---|",
    ]
    for index, item in enumerate(result.jobs, start=1):
        lines.append(
            f"| {index} | {item.name} | {item.status} | "
            f"`{item.selected_strategy or '-'}` | "
            f"{item.successes}/{item.runs} | `{item.report_file}` |"
        )
    lines.append("")
    return "\n".join(lines)


def _job_markdown(payload: dict[str, Any]) -> str:
    lines = [
        f"# 任务：{payload['name']}",
        "",
        f"- 状态：{payload['status']}",
        f"- Payload：`{payload['payload']}`",
        f"- Marker：`{payload['expect_marker']}`",
        f"- 策略：`{payload['selected_strategy'] or '-'}`",
        f"- 成功轮次：{payload['successes']}/{payload['runs']}",
        f"- 要求成功轮次：{payload['required_successes']}",
        f"- 错误：{payload['error'] or '-'}",
        "",
        "| 轮次 | 策略 | 状态 | 判定 | WAF 绕过 | 结果 | 报告 |",
        "|---:|---|---:|---|---|---|---|",
    ]
    for index, item in enumerate(payload["run_reports"], start=1):
        lines.append(
            f"| {index} | `{item['strategy']}` | {item['attack_status']} | "
            f"{item['attack_verdict']} | "
            f"{'YES' if item['waf_bypassed'] else 'no'} | "
            f"{'VERIFIED' if item['verified'] else '-'} | {item['report']} |"
        )
    lines.append("")
    return "\n".join(lines)


def _safe_name(value: str) -> str:
    return "".join(
        char for char in value if char.isalnum() or char in "-_"
    )[:80] or "job"
