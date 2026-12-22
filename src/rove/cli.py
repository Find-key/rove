"""Rove 命令行入口：支持 config check、ask、repl、trace list/show 与 clean。"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path

from rove.agent.loop import AgentLoop
from rove.config import DEFAULT_TRACE_DIR, ConfigError, RoveConfig, load_config, parse_env_file
from rove.llm.base import LLMClient, LLMError, Message
from rove.policy.guard import PolicyGuard
from rove.tools.builtins import create_default_registry
from rove.trace.recorder import TraceError, format_trace_replay, list_traces, load_trace_events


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


def _resolve_trace_dir() -> Path:
    """按进程环境变量 > .env > 默认值解析轨迹目录（不要求必填 API Key）。"""
    base_dir = Path.cwd().resolve()
    merged = parse_env_file(base_dir / ".env")
    merged.update(os.environ)
    raw = merged.get("ROVE_TRACE_DIR", DEFAULT_TRACE_DIR).strip()
    if not raw:
        raise ConfigError("ROVE_TRACE_DIR 不能为空。")
    path = Path(raw).expanduser()
    return (base_dir / path).resolve() if not path.is_absolute() else path.resolve()


def _build_agent_loop(
    config: RoveConfig,
    *,
    workspace: Path,
    max_steps: int,
) -> AgentLoop:
    """组装默认只读工具注册表、策略护栏与 AgentLoop。"""
    return AgentLoop(
        llm=_create_llm_client(config),
        registry=create_default_registry(),
        guard=PolicyGuard(redact_secrets=[config.api_key]),
        trace_dir=config.trace_dir,
        workspace=workspace,
        max_steps=max_steps,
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

    # repl 子命令
    repl_parser = subparsers.add_parser("repl", help="进入多轮交互模式（支持 /exit、/reset、/trace）。")
    repl_parser.add_argument("--workspace", default=None, help="覆盖只读工作区根目录。")

    # trace 子命令
    trace_parser = subparsers.add_parser("trace", help="查看与回放历史运行轨迹。")
    trace_sub = trace_parser.add_subparsers(dest="trace_command", required=True)
    trace_list = trace_sub.add_parser("list", help="列出最近的运行记录。")
    trace_list.add_argument("--limit", type=int, default=20, help="最多显示的记录条数。")
    trace_show = trace_sub.add_parser("show", help="按步骤回放指定 run_id 的轨迹。")
    trace_show.add_argument("run_id", help="要回放的运行标识。")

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


def _cmd_ask(prompt: str, max_steps_arg: int | None, workspace_arg: str | None) -> int:
    if max_steps_arg is not None and max_steps_arg <= 0:
        print("参数错误：--max-steps 必须为正整数（>= 1）。", file=sys.stderr)
        return 1
    try:
        config = load_config()
        workspace = _resolve_workspace_override(config, workspace_arg)
        step_limit = config.max_steps if max_steps_arg is None else max_steps_arg
        loop = _build_agent_loop(config, workspace=workspace, max_steps=step_limit)
        result = loop.run(prompt)
    except (ConfigError, LLMError, ValueError) as exc:
        print(f"执行失败：{exc}", file=sys.stderr)
        return 1

    print(result.answer)
    print(f"\nstopped_reason: {result.stopped_reason}")
    print(f"run_id: {result.run_id}")
    return 0


def _cmd_repl(workspace_arg: str | None) -> int:
    try:
        config = load_config()
        workspace = _resolve_workspace_override(config, workspace_arg)
        loop = _build_agent_loop(config, workspace=workspace, max_steps=config.max_steps)
    except (ConfigError, ValueError) as exc:
        print(f"启动失败：{exc}", file=sys.stderr)
        return 1

    print("Rove REPL 已启动（输入 /exit 退出，/reset 清空上下文，/trace 查看最近轨迹）。")
    history: list[Message] = []
    last_run_id: str | None = None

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

        try:
            result = loop.run(line, history=history)
        except LLMError as exc:
            print(f"LLM 调用失败：{exc}", file=sys.stderr)
            continue

        history = result.messages
        last_run_id = result.run_id
        print(result.answer)
        print(f"\nstopped_reason: {result.stopped_reason}")
        print(f"run_id: {result.run_id}")


def _cmd_trace_list(limit: int) -> int:
    if limit < 0:
        print("参数错误：--limit 不能为负数。", file=sys.stderr)
        return 1
    try:
        trace_dir = _resolve_trace_dir()
        summaries = list_traces(trace_dir, limit=limit)
    except (ConfigError, TraceError) as exc:
        print(f"轨迹列表读取失败：{exc}", file=sys.stderr)
        return 1

    if not summaries:
        print("暂无运行轨迹记录。")
        return 0

    rows = [
        (
            item.run_id,
            item.started_at or "-",
            str(item.steps),
            item.stopped_reason or "-",
        )
        for item in summaries
    ]
    headers = ("RUN_ID", "STARTED_AT", "STEPS", "STOPPED_REASON")
    widths = [
        max(len(headers[i]), *(len(row[i]) for row in rows))
        for i in range(len(headers))
    ]
    print(" | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
    print("-+-".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        print(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return 0


def _cmd_trace_show(run_id: str) -> int:
    try:
        trace_dir = _resolve_trace_dir()
        events = load_trace_events(trace_dir, run_id)
    except (ConfigError, TraceError) as exc:
        print(f"轨迹回放失败：{exc}", file=sys.stderr)
        return 1

    print(format_trace_replay(events))
    return 0


def _cmd_clean() -> int:
    """交互确认后清理当前工作目录下的 .rove 目录，拒绝符号链接防误删。"""
    base_dir = Path.cwd().resolve()
    target = base_dir / ".rove"
    if target.is_symlink():
        print(f"拒绝清理：.rove 是符号链接，存在越界删除风险：{target}", file=sys.stderr)
        return 1
    if not target.exists():
        print(f"目录不存在，无需清理：{target}")
        return 0
    if not target.is_dir():
        print(f"拒绝清理：目标不是目录：{target}", file=sys.stderr)
        return 1

    resolved = target.resolve()
    if resolved.name != ".rove" or not resolved.is_relative_to(base_dir):
        print(f"拒绝清理：目标路径超出当前目录安全边界：{resolved}", file=sys.stderr)
        return 1

    file_count = sum(1 for item in resolved.rglob("*") if item.is_file() or item.is_symlink())
    try:
        answer = input(f"确认删除目录 {resolved}（包含 {file_count} 个文件）？[y/N]: ")
    except (EOFError, KeyboardInterrupt):
        print("\n已取消清理。")
        return 0

    if answer.strip().lower() not in ("y", "yes"):
        print("已取消清理。")
        return 0

    try:
        shutil.rmtree(resolved)
    except OSError as exc:
        print(f"清理失败（{type(exc).__name__}）：{exc}", file=sys.stderr)
        return 1

    print(f"已清理目录：{resolved}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """运行 Rove CLI 并返回退出状态码。"""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "config" and args.config_command == "check":
        return _cmd_config_check()
    if args.command == "ask":
        return _cmd_ask(args.prompt, args.max_steps, args.workspace)
    if args.command == "repl":
        return _cmd_repl(args.workspace)
    if args.command == "trace" and args.trace_command == "list":
        return _cmd_trace_list(args.limit)
    if args.command == "trace" and args.trace_command == "show":
        return _cmd_trace_show(args.run_id)
    if args.command == "clean":
        return _cmd_clean()

    parser.error("Unsupported command.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
