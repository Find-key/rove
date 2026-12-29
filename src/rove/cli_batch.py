"""Phase 5 批量告警研判 CLI 子命令：rove triage-batch。"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Callable
from pathlib import Path

from rove.agent.progress import make_stderr_progress_printer
from rove.cli_blueteam import LoopBuilder, resolve_db_path
from rove.config import ConfigError, RoveConfig, load_config
from rove.llm.base import LLMError
from rove.playbooks import PlaybookError, build_triage_prompt, get_playbook, resolve_playbook_for_alert
from rove.reports import (
    AlertCluster,
    BatchTriageItem,
    build_batch_soc_report,
    build_soc_report,
    dedupe_alerts,
    write_batch_soc_report,
    write_soc_report,
)
from rove.storage import (
    RoveDatabase,
    StorageError,
    TriageRunRecord,
    list_triaged_alert_ids,
    query_alerts,
    record_triage_run,
)
from rove.trace import load_trace_events

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_report_file(report_dir: Path, alert_id: str) -> Path:
    """将 alert_id 清洗为安全文件名并校验目录边界，防止报告路径穿越。"""
    base_dir = report_dir.expanduser().resolve()
    safe_name = _SAFE_FILENAME_RE.sub("_", alert_id.strip()).strip("._") or "alert"
    candidate = (base_dir / f"{safe_name}.md").resolve()
    if not candidate.is_relative_to(base_dir):
        raise ValueError(f"非法报告文件名：{alert_id!r}")
    return candidate


def _redact(text: str, secret: str) -> str:
    return text.replace(secret, "[REDACTED]") if secret else text


def register_batch_subparser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """向根解析器注册 Phase 5 的 triage-batch 子命令。"""
    p = subparsers.add_parser("triage-batch", help="批量只读研判离线告警并生成 SOC 班次汇总报告。")
    p.add_argument("--db", default=None, help="覆盖离线研判 SQLite 数据库路径。")
    p.add_argument("--severity", default=None, help="按严重级别过滤（critical/high/medium/low）。")
    p.add_argument("--host", default=None, help="按主机名过滤。")
    p.add_argument("--status", default="open", help="按告警状态过滤（默认 open）。")
    p.add_argument("--limit", type=int, default=20, help="最多拉取的告警数量（正整数，默认 20）。")
    p.add_argument("--playbook", default="auto", help="排查剧本名称或 auto 自动路由（默认 auto）。")
    p.add_argument("--max-steps", type=int, default=None, help="覆盖单条告警最大工具调用轮数（正整数）。")
    p.add_argument("--workspace", default=None, help="覆盖只读工作区根目录。")
    p.add_argument("--report-dir", default=None, help="按告警导出单条 Markdown SOC 报告的目录。")
    p.add_argument("--summary", default=None, help="导出班次汇总报告路径（.md 或 .json）。")
    p.add_argument("--dedupe", action="store_true", help="按主机与进程链/规则聚类去重后再研判。")
    p.add_argument("--skip-triaged", action="store_true", help="跳过本地 triage_runs 中已研判过的告警（断点续跑）。")
    p.add_argument("--playbooks-dir", default=None, help="覆盖外部自定义 JSON 剧本目录。")
    p.add_argument("--baseline", default=None, help="覆盖本地环境基线 baseline.json 路径。")


def _format_batch_table(items: list[BatchTriageItem]) -> str:
    header = (
        f"{'ALERT_ID':<22} | {'SEV':<8} | {'PLAYBOOK':<18} | {'STATUS':<6} | {'VERDICT':<14} | RUN_ID"
    )
    sep = "-" * 22 + "-+-" + "-" * 8 + "-+-" + "-" * 18 + "-+-" + "-" * 6 + "-+-" + "-" * 14 + "-+-" + "-" * 12
    lines = [header, sep]
    for it in items:
        verdict = it.verdict or ("error" if it.status == "error" else "-")
        lines.append(
            f"{it.alert_id[:22]:<22} | {it.severity[:8]:<8} | {it.playbook[:18]:<18} "
            f"| {it.status:<6} | {verdict:<14} | {it.run_id or '-'}"
        )
    return "\n".join(lines)


def cmd_triage_batch(
    *,
    db_arg: str | None,
    severity: str | None,
    host: str | None,
    status: str | None,
    limit: int,
    playbook_name: str,
    max_steps_arg: int | None,
    workspace_arg: str | None,
    report_dir_arg: str | None,
    summary_arg: str | None,
    dedupe: bool,
    skip_triaged: bool = False,
    playbooks_dir_arg: str | None = None,
    baseline_arg: str | None = None,
    loop_builder: LoopBuilder,
    workspace_resolver: Callable[[RoveConfig, str | None], Path],
) -> int:
    """执行批量只读告警研判，单条失败隔离捕获并支持汇总报告导出。"""
    if limit <= 0:
        print("参数错误：--limit 必须为正整数（>= 1）。", file=sys.stderr)
        return 1
    if max_steps_arg is not None and max_steps_arg <= 0:
        print("参数错误：--max-steps 必须为正整数（>= 1）。", file=sys.stderr)
        return 1

    try:
        config = load_config()
        workspace = workspace_resolver(config, workspace_arg)
        db_path = config.db_path if db_arg is None else resolve_db_path(db_arg)
        pb_dir = config.playbooks_dir if playbooks_dir_arg is None else Path(playbooks_dir_arg).expanduser().resolve()
        bl_path = config.baseline_path if baseline_arg is None else Path(baseline_arg).expanduser().resolve()
        if playbook_name.strip().lower() != "auto":
            get_playbook(playbook_name, playbooks_dir=pb_dir)
        db = RoveDatabase(db_path)
        query_res = query_alerts(db, severity=severity, host=host, status=status, limit=limit)
    except (ConfigError, PlaybookError, StorageError, ValueError) as exc:
        print(f"批量研判初始化失败：{exc}", file=sys.stderr)
        return 1

    filters = {"severity": severity, "host": host, "status": status, "limit": limit}
    matched_alerts = query_res["items"]
    step_limit = config.max_steps if max_steps_arg is None else max_steps_arg

    skipped_triaged = 0
    if skip_triaged and matched_alerts:
        try:
            already_triaged = list_triaged_alert_ids(db)
        except StorageError as exc:
            print(f"读取研判历史失败：{exc}", file=sys.stderr)
            return 1
        filtered = [a for a in matched_alerts if str(a.get("alert_id") or "") not in already_triaged]
        skipped_triaged = len(matched_alerts) - len(filtered)
        matched_alerts = filtered
        if skipped_triaged > 0:
            print(f"已跳过 {skipped_triaged} 条历史已研判告警（--skip-triaged）。", file=sys.stderr)

    if not matched_alerts:
        msg = (
            f"全部匹配告警均已在 triage_runs 中研判过（skipped={skipped_triaged}）。"
            if skipped_triaged > 0
            else f"未匹配到待研判告警（filters={filters}）；仅覆盖本地离线库，未命中不等同于无风险。"
        )
        print(msg)
        if summary_arg is not None:
            empty_report = build_batch_soc_report(
                filters=filters,
                dedupe_enabled=dedupe,
                total_alerts_matched=0,
                items=[],
                redact_secrets=[config.api_key],
            )
            summary_path = write_batch_soc_report(
                empty_report, Path(summary_arg), redact_secrets=[config.api_key]
            )
            print(f"summary_path: {summary_path}")
        return 0

    clusters: list[AlertCluster] = (
        dedupe_alerts(matched_alerts)
        if dedupe
        else [
            AlertCluster(cluster_key=f"alert:{a['alert_id']}", primary_alert=a, related_alert_ids=[])
            for a in matched_alerts
        ]
    )

    items: list[BatchTriageItem] = []
    total_tokens = 0
    total_duration_ms = 0
    for cluster in clusters:
        alert = cluster.primary_alert
        aid = str(alert.get("alert_id") or "")
        ahost = str(alert.get("host") or "-")
        asev = str(alert.get("severity") or "-")
        atitle = str(alert.get("rule_title") or "-")
        resolved_pb_name = playbook_name
        route_reason = ""
        try:
            playbook, route = resolve_playbook_for_alert(playbook_name, alert, playbooks_dir=pb_dir)
            resolved_pb_name = playbook.name
            route_reason = route.reason
            loop = loop_builder(
                config, workspace=workspace, max_steps=step_limit, db_path=db_path,
                force_blueteam=True, playbook_name=playbook.name,
                playbooks_dir=pb_dir, baseline_path=bl_path,
            )
            result = loop.run(
                build_triage_prompt(alert, playbook),
                on_event=make_stderr_progress_printer(prefix=f"{aid} "),
            )
            total_tokens += result.usage.total_tokens
            total_duration_ms += result.duration_ms
            events = load_trace_events(config.trace_dir, result.run_id)
            soc_report = build_soc_report(
                run_id=result.run_id,
                playbook=playbook.name,
                stopped_reason=result.stopped_reason,
                steps=result.steps,
                alert=alert,
                answer=result.answer,
                events=events,
                redact_secrets=[config.api_key],
            )
            for tracked_id in (aid, *cluster.related_alert_ids):
                if tracked_id:
                    record_triage_run(
                        db,
                        TriageRunRecord(
                            alert_id=tracked_id,
                            run_id=result.run_id,
                            playbook=playbook.name,
                            verdict=soc_report.verdict,
                            stopped_reason=result.stopped_reason,
                            steps=result.steps,
                            total_tokens=result.usage.total_tokens,
                            duration_ms=result.duration_ms,
                        ),
                    )
            single_report_path: str | None = None
            if report_dir_arg is not None:
                target = _safe_report_file(Path(report_dir_arg), aid)
                written = write_soc_report(soc_report, target, redact_secrets=[config.api_key])
                single_report_path = str(written)
            items.append(
                BatchTriageItem(
                    alert_id=aid,
                    host=ahost,
                    severity=asev,
                    rule_title=atitle,
                    playbook=playbook.name,
                    route_reason=route_reason,
                    related_alert_ids=cluster.related_alert_ids,
                    status="ok",
                    verdict=soc_report.verdict,
                    stopped_reason=result.stopped_reason,
                    steps=result.steps,
                    run_id=result.run_id,
                    report_path=single_report_path,
                    extracted_iocs=soc_report.extracted_iocs,
                )
            )
        except (PlaybookError, LLMError, StorageError, OSError, ValueError) as exc:
            items.append(
                BatchTriageItem(
                    alert_id=aid,
                    host=ahost,
                    severity=asev,
                    rule_title=atitle,
                    playbook=resolved_pb_name,
                    route_reason=route_reason,
                    related_alert_ids=cluster.related_alert_ids,
                    status="error",
                    error=_redact(str(exc), config.api_key),
                )
            )

    batch_report = build_batch_soc_report(
        filters=filters,
        dedupe_enabled=dedupe,
        total_alerts_matched=len(matched_alerts),
        items=items,
        redact_secrets=[config.api_key],
    )
    print(_format_batch_table(batch_report.items))
    print(
        f"\nsummary: matched={batch_report.total_alerts_matched} "
        f"clusters={batch_report.clusters_processed} "
        f"succeeded={batch_report.succeeded} failed={batch_report.failed}"
    )
    print(f"metrics: duration_ms={total_duration_ms} total_tokens={total_tokens}")
    if summary_arg is not None:
        summary_path = write_batch_soc_report(
            batch_report, Path(summary_arg), redact_secrets=[config.api_key]
        )
        print(f"summary_path: {summary_path}")
    return 0 if batch_report.failed == 0 else 1
