"""Phase 2 CLI 扩展命令：rove ingest 与 rove triage。"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable
from pathlib import Path

from rove.agent.loop import AgentLoop
from rove.agent.progress import format_run_metrics, make_stderr_progress_printer
from rove.config import DEFAULT_DB_PATH, ConfigError, RoveConfig, load_config, parse_env_file
from rove.llm.base import LLMError
from rove.playbooks import PlaybookError, build_triage_prompt, get_playbook, resolve_playbook_for_alert
from rove.reports import build_soc_report, write_soc_report
from rove.reports.soc_report import _infer_verdict
from rove.storage import (
    IngestStats,
    RoveDatabase,
    StorageError,
    TriageRunRecord,
    get_alert_by_id,
    ingest_alerts,
    ingest_events,
    ingest_evtx,
    ingest_evtx_dir,
    ingest_iocs,
    record_triage_run,
)
from rove.trace import load_trace_events

LoopBuilder = Callable[..., AgentLoop]


def resolve_db_path(raw_db: str | None) -> Path:
    """按 --db > 进程环境变量 > .env > 默认值解析 SQLite 路径（不要求必填 API Key）。"""
    base_dir = Path.cwd().resolve()
    if raw_db is not None:
        stripped = raw_db.strip()
        if not stripped:
            raise ConfigError("ROVE_DB_PATH 不能为空。")
        path = Path(stripped).expanduser()
        return (base_dir / path).resolve() if not path.is_absolute() else path.resolve()

    merged = parse_env_file(base_dir / ".env")
    merged.update(os.environ)
    raw = merged.get("ROVE_DB_PATH", DEFAULT_DB_PATH).strip()
    if not raw:
        raise ConfigError("ROVE_DB_PATH 不能为空。")
    path = Path(raw).expanduser()
    return (base_dir / path).resolve() if not path.is_absolute() else path.resolve()


def register_blueteam_subparsers(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """向根解析器注册 Phase 2 的 ingest 与 triage 子命令。"""
    ingest_parser = subparsers.add_parser("ingest", help="导入离线 Sysmon/Security/EVTX 事件、告警或 IOC。")
    ingest_parser.add_argument("--events", default=None, help="Sysmon 事件 JSON/JSONL 文件路径。")
    ingest_parser.add_argument("--evtx", default=None, help="原生 Windows .evtx 二进制日志文件路径。")
    ingest_parser.add_argument("--evtx-dir", default=None, help="递归导入包含原生 .evtx 文件的目录。")
    ingest_parser.add_argument("--alerts", default=None, help="Zircolite/Hayabusa/Chainsaw 告警文件路径。")
    ingest_parser.add_argument("--iocs", default=None, help="离线 IOC 文件路径（支持 JSON/JSONL、CSV、TXT）。")
    ingest_parser.add_argument("--db", default=None, help="覆盖目标 SQLite 数据库路径。")

    triage_parser = subparsers.add_parser("triage", help="针对指定 alert_id 执行一键只读研判。")
    triage_parser.add_argument("alert_id", help="要研判的告警 ID。")
    triage_parser.add_argument("--db", default=None, help="覆盖离线研判 SQLite 数据库路径。")
    triage_parser.add_argument("--playbook", default="alert_triage", help="排查剧本名称或 auto 自动路由（默认 alert_triage）。")
    triage_parser.add_argument("--max-steps", type=int, default=None, help="覆盖最大工具调用轮数（正整数）。")
    triage_parser.add_argument("--workspace", default=None, help="覆盖只读工作区根目录。")
    triage_parser.add_argument("--report", default=None, help="导出标准化 SOC 研判报告路径（.md 或 .json）。")
    triage_parser.add_argument("--playbooks-dir", default=None, help="覆盖外部自定义 JSON 剧本目录。")
    triage_parser.add_argument("--baseline", default=None, help="覆盖本地环境基线 baseline.json 路径。")


def _print_ingest_stats(label: str, stats: IngestStats) -> None:
    print(f"[{label}] imported={stats.imported} skipped={stats.skipped} failed={stats.failed}")
    for err in stats.errors[:5]:
        print(f"  - {err}", file=sys.stderr)
    if len(stats.errors) > 5:
        print(f"  - ... 其余 {len(stats.errors) - 5} 条错误已省略", file=sys.stderr)


def cmd_ingest(
    events_path: str | None,
    alerts_path: str | None,
    iocs_path: str | None,
    db_arg: str | None,
    evtx_path: str | None = None,
    evtx_dir_path: str | None = None,
) -> int:
    """执行离线 JSON/JSONL/CSV/TXT 或原生 .evtx 单文件/目录流式导入并输出统计结果。"""
    if not any((events_path, evtx_path, evtx_dir_path, alerts_path, iocs_path)):
        print("参数错误：至少需要指定 --events、--evtx、--evtx-dir、--alerts 或 --iocs 之一。", file=sys.stderr)
        return 1
    try:
        db = RoveDatabase(resolve_db_path(db_arg))
        print(f"db_path: {db.db_path}")
        if events_path:
            _print_ingest_stats("events", ingest_events(db, Path(events_path)))
        if evtx_path:
            _print_ingest_stats("evtx", ingest_evtx(db, Path(evtx_path)))
        if evtx_dir_path:
            _print_ingest_stats("evtx_dir", ingest_evtx_dir(db, Path(evtx_dir_path)))
        if alerts_path:
            _print_ingest_stats("alerts", ingest_alerts(db, Path(alerts_path)))
        if iocs_path:
            _print_ingest_stats("iocs", ingest_iocs(db, Path(iocs_path)))
    except (ConfigError, StorageError) as exc:
        print(f"导入失败：{exc}", file=sys.stderr)
        return 1
    return 0


def cmd_triage(
    alert_id: str,
    *,
    db_arg: str | None,
    playbook_name: str,
    max_steps_arg: int | None,
    workspace_arg: str | None,
    report_arg: str | None = None,
    playbooks_dir_arg: str | None = None,
    baseline_arg: str | None = None,
    loop_builder: LoopBuilder,
    workspace_resolver: Callable[[RoveConfig, str | None], Path],
) -> int:
    """读取指定告警并按排查剧本执行只读研判闭环，可选导出 SOC 报告。"""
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
        alert = get_alert_by_id(RoveDatabase(db_path), alert_id)
        if alert is None:
            print(f"未找到指定告警：{alert_id}", file=sys.stderr)
            return 1
        playbook, route = resolve_playbook_for_alert(playbook_name, alert, playbooks_dir=pb_dir)
        step_limit = config.max_steps if max_steps_arg is None else max_steps_arg
        loop = loop_builder(
            config,
            workspace=workspace,
            max_steps=step_limit,
            db_path=db_path,
            force_blueteam=True,
            playbook_name=playbook.name,
            playbooks_dir=pb_dir,
            baseline_path=bl_path,
        )
        result = loop.run(
            build_triage_prompt(alert, playbook),
            on_event=make_stderr_progress_printer(),
        )
        verdict = _infer_verdict(result.answer, result.stopped_reason)
        report_path: Path | None = None
        if report_arg is not None:
            events = load_trace_events(config.trace_dir, result.run_id)
            report = build_soc_report(
                run_id=result.run_id,
                playbook=playbook.name,
                stopped_reason=result.stopped_reason,
                steps=result.steps,
                alert=alert,
                answer=result.answer,
                events=events,
                redact_secrets=[config.api_key],
            )
            verdict = report.verdict
            report_path = write_soc_report(report, Path(report_arg), redact_secrets=[config.api_key])
        record_triage_run(
            RoveDatabase(db_path),
            TriageRunRecord(
                alert_id=alert_id,
                run_id=result.run_id,
                playbook=playbook.name,
                verdict=verdict,
                stopped_reason=result.stopped_reason,
                steps=result.steps,
                total_tokens=result.usage.total_tokens,
                duration_ms=result.duration_ms,
            ),
        )
    except (ConfigError, PlaybookError, StorageError, LLMError, OSError, ValueError) as exc:
        print(f"研判失败：{exc}", file=sys.stderr)
        return 1

    print(result.answer)
    if route.auto_selected:
        print(f"\nplaybook: {playbook.name} (auto: {route.reason})")
    print(f"\nstopped_reason: {result.stopped_reason}")
    print(format_run_metrics(result.usage, result.duration_ms))
    print(f"run_id: {result.run_id}")
    if report_path is not None:
        print(f"report_path: {report_path}")
    return 0
