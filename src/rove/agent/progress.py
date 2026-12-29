"""Phase 6 Agent 步骤实时进度事件与 Token/耗时统计格式化工具。"""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Literal

from pydantic import BaseModel, ConfigDict

from rove.llm.base import TokenUsage


class StepEvent(BaseModel):
    """AgentLoop 运行过程中的轻量进度事件（仅含摘要，不含敏感凭据）。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["tool_done", "policy_block", "run_done"]
    step: int
    max_steps: int
    tool: str | None = None
    ok: bool | None = None
    duration_ms: int = 0
    detail: str = ""


StepCallback = Callable[[StepEvent], None]


def make_stderr_progress_printer(prefix: str = "") -> StepCallback:
    """构造向 stderr 输出单行实时进度的回调，避免污染 stdout 报告正文。"""

    def _printer(event: StepEvent) -> None:
        head = f"{prefix}" if prefix else ""
        if event.kind == "policy_block":
            print(
                f"{head}[step {event.step}/{event.max_steps}] BLOCKED {event.tool or '-'} "
                f"({event.detail or 'policy_block'})",
                file=sys.stderr,
                flush=True,
            )
            return
        if event.kind == "tool_done":
            status = "ok" if event.ok else f"err:{event.detail or 'failed'}"
            print(
                f"{head}[step {event.step}/{event.max_steps}] {event.tool or '-'} {status} ({event.duration_ms}ms)",
                file=sys.stderr,
                flush=True,
            )
            return
        print(
            f"{head}[done] {event.detail} in {event.step} step(s), {event.duration_ms}ms",
            file=sys.stderr,
            flush=True,
        )

    return _printer


def format_run_metrics(usage: TokenUsage, duration_ms: int) -> str:
    """格式化单次或批量运行的 Token 与耗时统计摘要。"""
    return (
        f"metrics: duration_ms={duration_ms} "
        f"prompt_tokens={usage.prompt_tokens} "
        f"completion_tokens={usage.completion_tokens} "
        f"total_tokens={usage.total_tokens}"
    )
