"""Phase 6 增强交互式取证 REPL：支持 --db 挂载离线库、/stats 与 /alert 追问。"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

from rove.agent.progress import format_run_metrics, make_stderr_progress_printer
from rove.cli_blueteam import LoopBuilder, resolve_db_path
from rove.config import ConfigError, RoveConfig, load_config
from rove.llm.base import LLMError, Message
from rove.playbooks import PlaybookError, build_triage_prompt, get_playbook, resolve_playbook_for_alert
from rove.storage import RoveDatabase, StorageError, get_alert_by_id, query_db_stats
from rove.trace.recorder import TraceError, format_trace_replay, load_trace_events


def _resolve_opt_path(raw: str | None, fallback: Path | None) -> Path | None:
    return fallback if raw is None else Path(raw).expanduser().resolve()


def _print_stats(db_path: Path) -> None:
    try:
        stats = query_db_stats(RoveDatabase(db_path))
    except StorageError as exc:
        print(f"库概况读取失败：{exc}", file=sys.stderr)
        return
    counts = stats["counts"]
    tr = stats["time_range"]
    print(
        f"db={stats['db_path']}\n"
        f"events={counts['events']} alerts={counts['alerts']} iocs={counts['iocs']} hosts={stats['host_count']}\n"
        f"time_range={tr['min_ts'] or '-'} .. {tr['max_ts'] or '-'}"
    )


def cmd_repl(
    workspace_arg: str | None,
    *,
    db_arg: str | None = None,
    playbook_arg: str | None = None,
    playbooks_dir_arg: str | None = None,
    baseline_arg: str | None = None,
    loop_builder: LoopBuilder,
    workspace_resolver: Callable[[RoveConfig, str | None], Path],
) -> int:
    """启动多轮交互式排查/取证 REPL（支持 /exit、/reset、/trace、/stats、/alert）。"""
    try:
        config = load_config()
        workspace = workspace_resolver(config, workspace_arg)
        db_path = config.db_path if db_arg is None else resolve_db_path(db_arg)
        playbooks_dir = _resolve_opt_path(playbooks_dir_arg, config.playbooks_dir)
        baseline_path = _resolve_opt_path(baseline_arg, config.baseline_path)
        if playbook_arg and playbook_arg.strip().lower() != "auto":
            get_playbook(playbook_arg, playbooks_dir=playbooks_dir)
        effective_pb = None if (not playbook_arg or playbook_arg.strip().lower() == "auto") else playbook_arg
        loop = loop_builder(
            config,
            workspace=workspace,
            max_steps=config.max_steps,
            db_path=db_path if (db_arg is not None or db_path.is_file()) else None,
            force_blueteam=db_arg is not None,
            playbook_name=effective_pb,
            playbooks_dir=playbooks_dir,
            baseline_path=baseline_path,
        )
    except (ConfigError, PlaybookError, StorageError, ValueError) as exc:
        print(f"启动失败：{exc}", file=sys.stderr)
        return 1

    print("Rove REPL 已启动（命令：/exit 退出，/reset 重置，/trace [id]，/stats，/alert <id>）。")
    history: list[Message] = []
    last_run_id: str | None = None
    active_pb_choice = playbook_arg or "auto"

    while True:
        try:
            raw_line = input("rove> ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        line = raw_line.strip()
        if not line:
            continue
        if line == "/exit":
            return 0
        if line == "/reset":
            history = []
            print("会话上下文已重置。")
            continue
        if line == "/stats":
            _print_stats(db_path)
            continue
        if line == "/trace" or line.startswith("/trace "):
            target_id = line[6:].strip() or last_run_id
            if not target_id:
                print("当前会话尚无运行轨迹。")
                continue
            try:
                events = load_trace_events(config.trace_dir, target_id)
                print(format_trace_replay(events))
            except TraceError as exc:
                print(f"轨迹读取失败：{exc}", file=sys.stderr)
            continue

        prompt = line
        if line.startswith("/alert"):
            alert_id = line[6:].strip()
            if not alert_id:
                print("用法：/alert <alert_id>", file=sys.stderr)
                continue
            try:
                alert = get_alert_by_id(RoveDatabase(db_path), alert_id)
                if alert is None:
                    print(f"未找到指定告警：{alert_id}", file=sys.stderr)
                    continue
                playbook, route = resolve_playbook_for_alert(
                    active_pb_choice, alert, playbooks_dir=playbooks_dir
                )
                print(f"已加载告警 {alert_id}（剧本：{playbook.name}{' / auto' if route.auto_selected else ''}）。")
                prompt = build_triage_prompt(alert, playbook)
            except (PlaybookError, StorageError) as exc:
                print(f"告警加载失败：{exc}", file=sys.stderr)
                continue

        try:
            result = loop.run(prompt, history=history, on_event=make_stderr_progress_printer())
        except LLMError as exc:
            print(f"LLM 调用失败：{exc}", file=sys.stderr)
            continue

        history = result.messages
        last_run_id = result.run_id
        print(result.answer)
        print(f"\nstopped_reason: {result.stopped_reason}")
        print(format_run_metrics(result.usage, result.duration_ms))
        print(f"run_id: {result.run_id}")
