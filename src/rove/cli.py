"""Rove 命令行入口：支持 config check、ask、repl、trace list/show 与 clean。"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from rove.agent.loop import DEFAULT_SYSTEM_PROMPT, AgentLoop
from rove.agent.progress import format_run_metrics, make_stderr_progress_printer
from rove.cli_batch import cmd_triage_batch, register_batch_subparser
from rove.cli_blueteam import cmd_ingest, cmd_triage, register_blueteam_subparsers, resolve_db_path
from rove.cli_evals import cmd_eval_list, cmd_eval_run, register_eval_subparsers
from rove.cli_inspect import cmd_alerts_list, cmd_db_stats, register_inspect_subparsers
from rove.cli_ops import cmd_clean, cmd_trace_list, cmd_trace_show
from rove.cli_repl import cmd_repl
from rove.config import ConfigError, RoveConfig, load_config
from rove.llm.base import LLMClient, LLMError
from rove.playbooks import PlaybookError, build_playbook_system_prompt, get_playbook
from rove.policy.guard import PolicyGuard
from rove.storage import RoveDatabase
from rove.tools.blueteam import create_blueteam_registry
from rove.tools.builtins import create_default_registry


def _create_llm_client(config: RoveConfig) -> LLMClient:
    """按需延迟构造 OpenAI 兼容客户端，避免轻量命令触发外部 SDK 导入。"""
    from rove.llm.openai_compat import OpenAICompatClient

    return OpenAICompatClient.from_config(config)


def _resolve_workspace_override(config: RoveConfig, raw_workspace: str | None) -> Path:
    """解析并校验 CLI 传入的 --workspace 覆盖参数。"""
    target = config.workspace if raw_workspace is None else Path(raw_workspace).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        raise ConfigError(f"工作区目录不存在或不是目录：{target}")
    return target


def _build_agent_loop(
    config: RoveConfig,
    *,
    workspace: Path,
    max_steps: int,
    db_path: Path | None = None,
    force_blueteam: bool = False,
    playbook_name: str | None = None,
    playbooks_dir: Path | None = None,
    baseline_path: Path | None = None,
) -> AgentLoop:
    """按需挂载蓝队工具、环境基线与排查剧本（含外部目录），组装只读 AgentLoop。"""
    effective_db = config.db_path if db_path is None else db_path
    effective_pb_dir = config.playbooks_dir if playbooks_dir is None else playbooks_dir
    effective_baseline = config.baseline_path if baseline_path is None else baseline_path
    use_blueteam = force_blueteam or db_path is not None or effective_db.is_file()
    registry = (
        create_blueteam_registry(RoveDatabase(effective_db), baseline_path=effective_baseline)
        if use_blueteam
        else create_default_registry()
    )
    system_prompt = (
        build_playbook_system_prompt(
            DEFAULT_SYSTEM_PROMPT, get_playbook(playbook_name, playbooks_dir=effective_pb_dir)
        )
        if playbook_name
        else DEFAULT_SYSTEM_PROMPT
    )
    return AgentLoop(
        llm=_create_llm_client(config),
        registry=registry,
        guard=PolicyGuard(redact_secrets=[config.api_key]),
        trace_dir=config.trace_dir,
        workspace=workspace,
        max_steps=max_steps,
        system_prompt=system_prompt,
        redact_secrets=[config.api_key],
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rove",
        description="Rove: generic, read-only, auditable CLI agent.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # config 子命令
    config_parser = subparsers.add_parser("config", help="配置校验与展示命令。")
    config_sub = config_parser.add_subparsers(dest="config_command", required=True)
    config_sub.add_parser("check", help="校验配置完整性并输出脱敏配置。")

    # ask 子命令
    ask_parser = subparsers.add_parser("ask", help="执行单次排查任务。")
    ask_parser.add_argument("prompt", help="要交给 Agent 的自然语言问题。")
    ask_parser.add_argument("--max-steps", type=int, default=None, help="覆盖最大工具调用轮数（正整数）。")
    ask_parser.add_argument("--workspace", default=None, help="覆盖只读工作区根目录。")
    ask_parser.add_argument("--db", default=None, help="指定离线研判 SQLite 数据库并启用蓝队工具。")
    ask_parser.add_argument("--playbook", default=None, help="指定只读排查剧本名称。")
    ask_parser.add_argument("--playbooks-dir", default=None, help="覆盖外部自定义 JSON 剧本目录。")
    ask_parser.add_argument("--baseline", default=None, help="覆盖本地环境基线 baseline.json 路径。")

    # repl 子命令
    repl_parser = subparsers.add_parser("repl", help="进入多轮交互模式（支持 /exit、/reset、/trace、/stats、/alert）。")
    repl_parser.add_argument("--workspace", default=None, help="覆盖只读工作区根目录。")
    repl_parser.add_argument("--db", default=None, help="指定离线研判 SQLite 数据库并启用蓝队工具。")
    repl_parser.add_argument("--playbook", default=None, help="指定默认排查剧本名称或 auto。")
    repl_parser.add_argument("--playbooks-dir", default=None, help="覆盖外部自定义 JSON 剧本目录。")
    repl_parser.add_argument("--baseline", default=None, help="覆盖本地环境基线 baseline.json 路径。")

    # trace 子命令
    trace_parser = subparsers.add_parser("trace", help="查看与回放历史运行轨迹。")
    trace_sub = trace_parser.add_subparsers(dest="trace_command", required=True)
    trace_list = trace_sub.add_parser("list", help="列出最近的运行记录。")
    trace_list.add_argument("--limit", type=int, default=20, help="最多显示的记录条数。")
    trace_show = trace_sub.add_parser("show", help="按步骤回放指定 run_id 的轨迹。")
    trace_show.add_argument("run_id", help="要回放的运行标识。")

    # Phase 2/5 蓝队命令（ingest / triage / triage-batch）与 Phase 6 零 Token 快查（db / alerts）
    register_blueteam_subparsers(subparsers)
    register_batch_subparser(subparsers)
    register_inspect_subparsers(subparsers)

    # Phase 3 离线评测命令（eval list / eval run）
    register_eval_subparsers(subparsers)

    # clean 子命令（仅限人工交互确认清理本地 .rove 目录，不暴露给模型）
    subparsers.add_parser("clean", help="交互确认后清理当前目录下的 .rove 运行数据目录。")
    return parser


def _cmd_config_check() -> int:
    try:
        config = load_config()
    except ConfigError as exc:
        print(f"Configuration error:\n{exc}", file=sys.stderr)
        return 1
    print(config.format_masked())
    return 0


def _cmd_ask(
    prompt: str,
    max_steps_arg: int | None,
    workspace_arg: str | None,
    db_arg: str | None = None,
    playbook_arg: str | None = None,
    playbooks_dir_arg: str | None = None,
    baseline_arg: str | None = None,
) -> int:
    if max_steps_arg is not None and max_steps_arg <= 0:
        print("参数错误：--max-steps 必须为正整数（>= 1）。", file=sys.stderr)
        return 1
    try:
        config = load_config()
        workspace = _resolve_workspace_override(config, workspace_arg)
        db_path = None if db_arg is None else resolve_db_path(db_arg)
        pb_dir = None if playbooks_dir_arg is None else Path(playbooks_dir_arg).expanduser().resolve()
        bl_path = None if baseline_arg is None else Path(baseline_arg).expanduser().resolve()
        step_limit = config.max_steps if max_steps_arg is None else max_steps_arg
        loop = _build_agent_loop(
            config, workspace=workspace, max_steps=step_limit, db_path=db_path,
            playbook_name=playbook_arg, playbooks_dir=pb_dir, baseline_path=bl_path,
        )
        result = loop.run(prompt, on_event=make_stderr_progress_printer())
    except (ConfigError, PlaybookError, LLMError, ValueError) as exc:
        print(f"执行失败：{exc}", file=sys.stderr)
        return 1

    print(result.answer)
    print(f"\nstopped_reason: {result.stopped_reason}")
    print(format_run_metrics(result.usage, result.duration_ms))
    print(f"run_id: {result.run_id}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """运行 Rove CLI 并返回退出状态码。"""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "config" and args.config_command == "check":
        return _cmd_config_check()
    if args.command == "ask":
        return _cmd_ask(
            args.prompt, args.max_steps, args.workspace, args.db,
            args.playbook, args.playbooks_dir, args.baseline,
        )
    if args.command == "ingest":
        return cmd_ingest(args.events, args.alerts, args.iocs, args.db, args.evtx, args.evtx_dir)
    if args.command == "db" and args.db_command == "stats":
        return cmd_db_stats(args.db, top_n=args.top, as_json=args.as_json)
    if args.command == "alerts" and args.alerts_command == "list":
        return cmd_alerts_list(
            db_arg=args.db, severity=args.severity, host=args.host,
            status=args.status, keyword=args.keyword, limit=args.limit, as_json=args.as_json,
        )
    if args.command == "triage":
        return cmd_triage(
            args.alert_id,
            db_arg=args.db,
            playbook_name=args.playbook,
            max_steps_arg=args.max_steps,
            workspace_arg=args.workspace,
            report_arg=args.report,
            playbooks_dir_arg=args.playbooks_dir,
            baseline_arg=args.baseline,
            loop_builder=_build_agent_loop,
            workspace_resolver=_resolve_workspace_override,
        )
    if args.command == "triage-batch":
        return cmd_triage_batch(
            db_arg=args.db,
            severity=args.severity,
            host=args.host,
            status=args.status,
            limit=args.limit,
            playbook_name=args.playbook,
            max_steps_arg=args.max_steps,
            workspace_arg=args.workspace,
            report_dir_arg=args.report_dir,
            summary_arg=args.summary,
            dedupe=args.dedupe,
            skip_triaged=args.skip_triaged,
            playbooks_dir_arg=args.playbooks_dir,
            baseline_arg=args.baseline,
            loop_builder=_build_agent_loop,
            workspace_resolver=_resolve_workspace_override,
        )
    if args.command == "eval" and args.eval_command == "list":
        return cmd_eval_list(args.category)
    if args.command == "eval" and args.eval_command == "run":
        return cmd_eval_run(
            args.mode,
            args.case_id,
            args.category,
            args.output,
            llm_client_factory=_create_llm_client,
        )
    if args.command == "repl":
        return cmd_repl(
            args.workspace,
            db_arg=args.db,
            playbook_arg=args.playbook,
            playbooks_dir_arg=args.playbooks_dir,
            baseline_arg=args.baseline,
            loop_builder=_build_agent_loop,
            workspace_resolver=_resolve_workspace_override,
        )
    if args.command == "trace" and args.trace_command == "list":
        return cmd_trace_list(args.limit)
    if args.command == "trace" and args.trace_command == "show":
        return cmd_trace_show(args.run_id)
    if args.command == "clean":
        return cmd_clean()

    parser.error("Unsupported command.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
