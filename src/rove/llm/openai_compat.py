"""OpenAI 兼容的 LLMClient 实现。

本模块是 Rove 仓库中唯一允许导入 `openai` SDK 的模块。
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from typing import Any, Self

import openai

from rove.config import RoveConfig
from rove.llm.base import (
    LLMError,
    LLMResponse,
    Message,
    TokenUsage,
    ToolCall,
    ToolDefinition,
)

DEFAULT_TIMEOUT_SEC = 60.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BASE_DELAY = 0.5


def _is_retryable_openai_error(exc: Exception) -> bool:
    """判定 OpenAI 兼容接口异常是否属于可重试的限流、超时或服务端临时故障。"""
    retryable_names = ("RateLimitError", "APITimeoutError", "APIConnectionError", "InternalServerError")
    if any(
        isinstance(exc, cls)
        for name in retryable_names
        if isinstance((cls := getattr(openai, name, None)), type)
    ):
        return True
    status_code = getattr(exc, "status_code", None)
    return isinstance(status_code, int) and (status_code == 429 or status_code >= 500)


def _redact_secret(text: str, secret: str) -> str:
    if secret:
        return text.replace(secret, "[REDACTED]")
    return text


def _serialize_message(msg: Message) -> dict[str, Any]:
    if msg.role == "tool":
        payload: dict[str, Any] = {
            "role": "tool",
            "tool_call_id": msg.tool_call_id,
            "content": msg.content,
        }
    elif msg.role == "assistant":
        payload = {
            "role": "assistant",
            "content": msg.content if (msg.content or not msg.tool_calls) else None,
        }
        if msg.tool_calls:
            payload["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.name,
                        "arguments": tc.raw_arguments,
                    },
                }
                for tc in msg.tool_calls
            ]
    else:
        payload = {"role": msg.role, "content": msg.content}

    if msg.name is not None:
        payload["name"] = msg.name
    return payload


def _serialize_tools(tools: Sequence[ToolDefinition]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.parameters,
            },
        }
        for tool in tools
    ]


def _parse_tool_calls(raw_tool_calls: Sequence[Any] | None) -> list[ToolCall]:
    if not raw_tool_calls:
        return []

    parsed: list[ToolCall] = []
    for tc in raw_tool_calls:
        tc_type = getattr(tc, "type", None)
        fn = getattr(tc, "function", None)
        if tc_type not in (None, "function") or fn is None:
            raise LLMError(f"不支持的 tool_call 类型：{tc_type!r}")
        raw_args = getattr(fn, "arguments", None)
        parsed.append(
            ToolCall(
                id=str(tc.id),
                name=str(fn.name),
                raw_arguments="" if raw_args is None else str(raw_args),
            )
        )
    return parsed


def _parse_usage(raw_usage: Any) -> TokenUsage | None:
    if raw_usage is None:
        return None
    return TokenUsage(
        prompt_tokens=getattr(raw_usage, "prompt_tokens", None) or 0,
        completion_tokens=getattr(raw_usage, "completion_tokens", None) or 0,
        total_tokens=getattr(raw_usage, "total_tokens", None) or 0,
    )


def _parse_response(completion: Any) -> LLMResponse:
    choices = getattr(completion, "choices", None)
    if not choices:
        raise LLMError("LLM 响应缺少 choices。")

    choice = choices[0]
    message = getattr(choice, "message", None)
    if message is None:
        raise LLMError("LLM 响应 choice 缺少 message。")

    raw_content = getattr(message, "content", None)
    content = raw_content if isinstance(raw_content, str) else ""
    tool_calls = _parse_tool_calls(getattr(message, "tool_calls", None))
    usage = _parse_usage(getattr(completion, "usage", None))
    finish_reason = getattr(choice, "finish_reason", None)
    model = getattr(completion, "model", None)

    return LLMResponse(
        content=content,
        tool_calls=tool_calls,
        finish_reason=finish_reason,
        usage=usage,
        model=model,
    )


class OpenAICompatClient:
    """封装 OpenAI 兼容 Chat Completions 接口的适配器。"""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = DEFAULT_TIMEOUT_SEC,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_base_delay: float = DEFAULT_RETRY_BASE_DELAY,
        sleep_fn: Callable[[float], None] = time.sleep,
        client: Any | None = None,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries 不能为负数。")
        if retry_base_delay < 0:
            raise ValueError("retry_base_delay 不能为负数。")
        self.base_url = base_url
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_base_delay = retry_base_delay
        self._sleep = sleep_fn
        self._api_key = api_key
        # 关闭 SDK 内置重试，统一由 Rove 按指数退避策略控制
        self._client = (
            client
            if client is not None
            else openai.OpenAI(base_url=base_url, api_key=api_key, timeout=timeout, max_retries=0)
        )

    @classmethod
    def from_config(cls, config: RoveConfig, timeout: float = DEFAULT_TIMEOUT_SEC) -> Self:
        """基于已校验的 RoveConfig 构建 OpenAICompatClient 实例。"""
        return cls(
            base_url=config.base_url,
            api_key=config.api_key,
            model=config.model,
            timeout=timeout,
        )

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(base_url={self.base_url!r}, "
            f"model={self.model!r}, timeout={self.timeout!r})"
        )

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDefinition] | None = None,
    ) -> LLMResponse:
        """通过 Chat Completions 发送消息并返回统一的 LLMResponse。"""
        request_kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": [_serialize_message(m) for m in messages],
        }
        if tools:
            request_kwargs["tools"] = _serialize_tools(tools)

        for attempt in range(self.max_retries + 1):
            try:
                completion = self._client.chat.completions.create(**request_kwargs)
                return _parse_response(completion)
            except openai.OpenAIError as exc:
                if _is_retryable_openai_error(exc) and attempt < self.max_retries:
                    self._sleep(self.retry_base_delay * (2**attempt))
                    continue
                safe_msg = _redact_secret(f"LLM 请求失败 ({type(exc).__name__}): {exc}", self._api_key)
                raise LLMError(safe_msg) from None

        raise LLMError("LLM 请求重试已耗尽。")
