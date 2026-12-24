"""CLI 运维子命令：trace list/show 与交互确认清理 .rove 目录。"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from rove.config import DEFAULT_TRACE_DIR, ConfigError, parse_env_file
from rove.trace.recorder import TraceError, format_trace_replay, list_traces, load_trace_events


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


def cmd_trace_list(limit: int) -> int:
    """以对齐表格列出最近的历史运行轨迹摘要。"""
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


def cmd_trace_show(run_id: str) -> int:
    """按步骤回放指定 run_id 的 JSONL 轨迹内容。"""
    try:
        trace_dir = _resolve_trace_dir()
        events = load_trace_events(trace_dir, run_id)
    except (ConfigError, TraceError) as exc:
        print(f"轨迹回放失败：{exc}", file=sys.stderr)
        return 1

    print(format_trace_replay(events))
    return 0


def cmd_clean() -> int:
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
