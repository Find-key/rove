"""与提供商无关的 LLM 协议与内部数据契约。"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator


class LLMError(RuntimeError):
    """LLM 请求失败或响应非法时抛出的异常。"""


class ToolCall(BaseModel):
    """模型发起的单次工具调用请求。

    原样保留 `raw_arguments` 字符串，便于 PolicyGuard / AgentLoop
    在参数 JSON 非法时将结构化错误回喂给模型而不崩溃。
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    name: str
    raw_arguments: str


class Message(BaseModel):
    """与 LLMClient 交互的统一对话消息模型。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None

    @model_validator(mode="after")
    def _validate_role_fields(self) -> Message:
        if self.role == "tool" and not self.tool_call_id:
            raise ValueError("tool message requires tool_call_id")
        if self.role != "assistant" and self.tool_calls:
            raise ValueError("only assistant messages may include tool_calls")
        return self


class TokenUsage(BaseModel):
    """单次 LLM 调用的 token 消耗统计。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


class LLMResponse(BaseModel):
    """LLMClient.chat() 返回的统一响应模型。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    finish_reason: str | None = None
    usage: TokenUsage | None = None
    model: str | None = None


class ToolDefinition(BaseModel):
    """发送给模型的提供商无关函数工具描述。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    description: str
    parameters: dict[str, Any]


@runtime_checkable
class LLMClient(Protocol):
    """OpenAI 兼容客户端与测试用 Mock 客户端共同实现的协议。"""

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDefinition] | None = None,
    ) -> LLMResponse:
        """向模型发送对话消息与可选工具 Schema。"""
        ...
