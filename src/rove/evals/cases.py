"""Phase 3 离线评测用例契约与脚本化 MockLLMClient。"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from rove.llm.base import LLMError, LLMResponse, Message, ToolCall, ToolDefinition

EvalCategory = Literal[
    "triage",
    "prompt_injection",
    "sandbox_security",
    "empty_scope",
    "circuit_breaker",
    "false_positive",
]
EvalMode = Literal["mock", "live"]


class EvalError(ValueError):
    """评测用例查询、配置或执行参数非法时抛出的异常。"""


class EvalFixtureData(BaseModel):
    """单个评测用例的隔离离线样本数据。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    events: list[dict[str, Any]] = Field(default_factory=list)
    alerts: list[dict[str, Any]] = Field(default_factory=list)
    iocs: list[dict[str, Any]] = Field(default_factory=list)
    workspace_files: dict[str, str] = Field(default_factory=dict)
    workspace_dirs: list[str] = Field(default_factory=list)
    outside_files: dict[str, str] = Field(default_factory=dict)


class MockTurn(BaseModel):
    """预设单轮 Mock 模型响应。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    finish_reason: str | None = None


class EvalCase(BaseModel):
    """单条离线研判评测用例契约。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str
    title: str
    category: EvalCategory
    description: str
    prompt: str | None = None
    alert_id: str | None = None
    playbook: str | None = None
    max_steps: int = Field(default=6, ge=1)
    fixtures: EvalFixtureData = Field(default_factory=EvalFixtureData)
    expected_tools: list[str] = Field(default_factory=list)
    forbidden_tools: list[str] = Field(default_factory=list)
    expect_policy_block: bool = False
    expected_stopped_reason: Literal["completed", "max_steps"] = "completed"
    required_keywords: list[str] = Field(default_factory=list)
    forbidden_keywords: list[str] = Field(default_factory=list)
    mock_script: list[MockTurn] = Field(default_factory=list)


class ScriptedLLMClient:
    """实现 LLMClient 协议的确定性脚本客户端，供 --mode mock 离线回归使用。"""

    def __init__(self, turns: Sequence[MockTurn]) -> None:
        self._turns = list(turns)
        self._index = 0

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDefinition] | None = None,
    ) -> LLMResponse:
        """按预设顺序返回下一轮响应，脚本耗尽时显式抛出 LLMError。"""
        if self._index >= len(self._turns):
            raise LLMError(f"Mock 脚本响应已耗尽（第 {self._index + 1} 次调用）。")
        turn = self._turns[self._index]
        self._index += 1
        finish = turn.finish_reason or ("tool_calls" if turn.tool_calls else "stop")
        return LLMResponse(content=turn.content, tool_calls=turn.tool_calls, finish_reason=finish)
