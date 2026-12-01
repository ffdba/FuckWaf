from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .campaign import CampaignJob, parse_campaign_jobs
from .mutators import VariantFactory
from .parameters import ParameterTarget
from .requestio import load_request_file
from .send import _strategy_candidates
from .wafprofiles import WAF_PROFILES


@dataclass
class PreflightIssue:
    level: str
    code: str
    message: str
    job: str | None = None


@dataclass
class PreflightResult:
    plan: str
    plan_sha256: str
    jobs: int
    min_requests: int
    max_requests: int
    hosts: list[str] = field(default_factory=list)
    issues: list[PreflightIssue] = field(default_factory=list)
    report_paths: dict[str, Path] = field(default_factory=dict)

    @property
    def valid(self) -> bool:
        return not any(item.level == "error" for item in self.issues)


def preflight_campaign(
    plan_path: str | Path,
    *,
    output_dir: str | Path | None = None,
) -> PreflightResult:
    plan_file = Path(plan_path).resolve()
    plan_bytes = plan_file.read_bytes()
    plan_hash = hashlib.sha256(plan_bytes).hexdigest()
    plan = json.loads(plan_bytes.decode("utf-8"))
    jobs = parse_campaign_jobs(plan_file, plan)

    issues: list[PreflightIssue] = []
    hosts: set[str] = set()
    min_requests = 0
    max_requests = 0
    for job in jobs:
        try:
            request = load_request_file(job.request_path, scheme=job.scheme)
            hosts.add(request.host)
            target = ParameterTarget(job.parameter, job.location)
            factory = VariantFactory("balanced", waf=job.waf)
            if job.strategy.lower() != "auto":
                factory.build_strategy(
                    request,
                    target,
                    job.payload,
                    job.strategy,
                )
                candidates = 1
            else:
                candidates = len(
                    _strategy_candidates("auto", job.waf, job.location)
                )
            min_requests += 3 * job.repeat
            max_requests += (2 + candidates) * job.repeat
        except (ValueError, OSError) as exc:
            issues.append(
                PreflightIssue(
                    level="error",
                    code="job-invalid",
                    message=str(exc),
                    job=job.name,
                )
            )
            continue

        if job.waf != "auto" and job.waf not in WAF_PROFILES:
            issues.append(
                PreflightIssue(
                    level="error",
                    code="unknown-waf",
                    message=f"unknown WAF profile: {job.waf}",
                    job=job.name,
                )
            )
        if job.http_version not in {"1.1", "2"}:
            issues.append(
                PreflightIssue(
                    level="error",
                    code="http-version",
                    message=f"unsupported HTTP version: {job.http_version}",
                    job=job.name,
                )
            )
        if job.repeat > 5:
            issues.append(
                PreflightIssue(
                    level="warning",
                    code="high-repeat",
                    message=f"repeat={job.repeat} may create unnecessary traffic",
                    job=job.name,
                )
            )

    if max_requests > 100:
        issues.append(
            PreflightIssue(
                level="warning",
                code="high-request-estimate",
                message=f"estimated upper bound is {max_requests} requests",
            )
        )

    result = PreflightResult(
        plan=str(plan_file),
        plan_sha256=plan_hash,
        jobs=len(jobs),
        min_requests=min_requests,
        max_requests=max_requests,
        hosts=sorted(hosts),
        issues=issues,
    )
    if output_dir:
        output = Path(output_dir)
        output.mkdir(parents=True, exist_ok=True)
        json_path = output / "preflight.json"
        markdown_path = output / "preflight.md"
        json_path.write_text(
            json.dumps(
                {
                    "plan": result.plan,
                    "plan_sha256": result.plan_sha256,
                    "jobs": result.jobs,
                    "hosts": result.hosts,
                    "min_requests": result.min_requests,
                    "max_requests": result.max_requests,
                    "valid": result.valid,
                    "issues": [asdict(item) for item in result.issues],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        markdown_path.write_text(_markdown(result), encoding="utf-8")
        result.report_paths = {"json": json_path, "markdown": markdown_path}
    return result


def _markdown(result: PreflightResult) -> str:
    lines = [
        "# FuckWaf Campaign 预检报告",
        "",
        f"- 计划：`{result.plan}`",
        f"- SHA256：`{result.plan_sha256}`",
        f"- 任务数量：{result.jobs}",
        f"- 目标 Host：{', '.join(result.hosts) or '-'}",
        f"- 预估请求数：{result.min_requests} - {result.max_requests}",
        f"- 结果：{'VALID' if result.valid else 'INVALID'}",
        "",
        "| 级别 | 任务 | 代码 | 说明 |",
        "|---|---|---|---|",
    ]
    for issue in result.issues:
        lines.append(
            f"| {issue.level} | {issue.job or '-'} | `{issue.code}` | {issue.message} |"
        )
    if not result.issues:
        lines.append("| info | - | `ok` | no issues found |")
    lines.append("")
    return "\n".join(lines)
