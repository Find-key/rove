"""rove.llm 契约与 OpenAICompatClient 的离线单元测试。"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import openai
import pytest
from pydantic import ValidationError

from rove.config import load_config
from rove.llm import (
    LLMClient,
    LLMError,
    LLMResponse,
    Message,
    TokenUsage,
    ToolCall,
    ToolDefinition,
)
from rove.llm.openai_compat import OpenAICompatClient


class _FakeCompletions:
    def __init__(self, response: Any | Exception) -> None:
        self._response = response
        self.calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


class _FakeSDKClient:
    def __init__(self, response: Any | Exception) -> None:
        self.completions = _FakeCompletions(response)
        self.chat = SimpleNamespace(completions=self.completions)


def _make_completion(
    *,
    content: str | None = "ok",
    tool_calls: list[Any] | None = None,
    finish_reason: str | None = "stop",
    usage: Any = None,
    model: str | None = "demo-model",
) -> Any:
    message = SimpleNamespace(content=content, tool_calls=tool_calls)
    choice = SimpleNamespace(message=message, finish_reason=finish_reason)
    return SimpleNamespace(choices=[choice], usage=usage, model=model)


def _imports_openai(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name == "openai" or alias.name.startswith("openai.") for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == "openai" or node.module.startswith("openai."):
                return True
    return False


def test_only_openai_compat_imports_openai() -> None:
    src_root = Path(__file__).resolve().parent.parent / "src" / "rove"
    importers = [p.relative_to(src_root) for p in sorted(src_root.rglob("*.py")) if _imports_openai(p)]
    assert importers == [Path("llm/openai_compat.py")]


def test_mock_client_satisfies_llm_client_protocol() -> None:
    class MockLLMClient:
        def chat(self, messages, tools=None) -> LLMResponse:
            return LLMResponse(content=f"seen:{len(messages)}")

    client = MockLLMClient()
    assert isinstance(client, LLMClient)
    resp = client.chat([Message(role="user", content="hi")])
    assert resp.content == "seen:1"


def test_message_validation_rules() -> None:
    with pytest.raises(ValidationError):
        Message(role="tool", content="result")

    with pytest.raises(ValidationError):
        Message(
            role="user",
            content="hi",
            tool_calls=[ToolCall(id="1", name="list_dir", raw_arguments="{}")],
        )

    msg = Message(role="tool", tool_call_id="call_1", name="list_dir", content="entries")
    with pytest.raises(ValidationError):
        msg.content = "mutated"  # type: ignore[misc]

    with pytest.raises(ValidationError):
        ToolCall(id="1", name="x", raw_arguments="{}", extra_field="bad")  # type: ignore[call-arg]


def test_openai_compat_serializes_messages_and_tools() -> None:
    fake = _FakeSDKClient(
        _make_completion(
            content="done",
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        )
    )
    client = OpenAICompatClient(
        base_url="https://example.invalid/v1",
        api_key="sk-test-secret-1234",
        model="demo-model",
        client=fake,
    )
    assert isinstance(client, LLMClient)

    messages = [
        Message(role="system", content="Be read-only."),
        Message(role="user", content="List files."),
        Message(
            role="assistant",
            tool_calls=[ToolCall(id="call_1", name="list_dir", raw_arguments='{"path":"."}')],
        ),
        Message(role="tool", tool_call_id="call_1", name="list_dir", content="SPEC.md"),
    ]
    tools = [
        ToolDefinition(
            name="list_dir",
            description="List directory entries.",
            parameters={"type": "object", "properties": {"path": {"type": "string"}}},
        )
    ]

    resp = client.chat(messages, tools=tools)

    assert len(fake.completions.calls) == 1
    sent = fake.completions.calls[0]
    assert sent["model"] == "demo-model"
    assert sent["messages"] == [
        {"role": "system", "content": "Be read-only."},
        {"role": "user", "content": "List files."},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "list_dir", "arguments": '{"path":"."}'},
                }
            ],
        },
        {"role": "tool", "tool_call_id": "call_1", "name": "list_dir", "content": "SPEC.md"},
    ]
    assert sent["tools"] == [
        {
            "type": "function",
            "function": {
                "name": "list_dir",
                "description": "List directory entries.",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
            },
        }
    ]
    assert resp == LLMResponse(
        content="done",
        tool_calls=[],
        finish_reason="stop",
        usage=TokenUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        model="demo-model",
    )


def test_openai_compat_omits_tools_when_none_or_empty() -> None:
    fake = _FakeSDKClient(_make_completion(content="summary"))
    client = OpenAICompatClient(
        base_url="https://example.invalid/v1",
        api_key="sk-test-secret-1234",
        model="demo-model",
        client=fake,
    )

    client.chat([Message(role="user", content="summarize")])
    client.chat([Message(role="user", content="summarize")], tools=[])

    assert "tools" not in fake.completions.calls[0]
    assert "tools" not in fake.completions.calls[1]


def test_openai_compat_preserves_malformed_tool_arguments() -> None:
    raw_bad_json = '{"path": "SPEC.md"'
    tc = SimpleNamespace(
        id="call_bad",
        type="function",
        function=SimpleNamespace(name="read_file", arguments=raw_bad_json),
    )
    fake = _FakeSDKClient(
        _make_completion(content=None, tool_calls=[tc], finish_reason="tool_calls", usage=None)
    )
    client = OpenAICompatClient(
        base_url="https://example.invalid/v1",
        api_key="sk-test-secret-1234",
        model="demo-model",
        client=fake,
    )

    resp = client.chat([Message(role="user", content="read spec")])

    assert resp.content == ""
    assert resp.finish_reason == "tool_calls"
    assert resp.usage is None
    assert resp.tool_calls == [
        ToolCall(id="call_bad", name="read_file", raw_arguments=raw_bad_json)
    ]


def test_openai_compat_rejects_empty_choices_and_unknown_tool_call() -> None:
    empty_client = OpenAICompatClient(
        base_url="https://example.invalid/v1",
        api_key="sk-test",
        model="m",
        client=_FakeSDKClient(SimpleNamespace(choices=[], usage=None, model="m")),
    )
    with pytest.raises(LLMError, match="choices"):
        empty_client.chat([Message(role="user", content="hi")])

    bad_tc = SimpleNamespace(id="call_1", type="custom", function=None)
    unknown_tc_client = OpenAICompatClient(
        base_url="https://example.invalid/v1",
        api_key="sk-test",
        model="m",
        client=_FakeSDKClient(_make_completion(content=None, tool_calls=[bad_tc])),
    )
    with pytest.raises(LLMError, match="tool_call"):
        unknown_tc_client.chat([Message(role="user", content="hi")])


def test_openai_compat_redacts_api_key_in_errors_and_repr() -> None:
    secret = "sk-very-secret-openai-key-9999"
    sdk_error = openai.OpenAIError(f"Incorrect key: {secret}")
    client = OpenAICompatClient(
        base_url="https://example.invalid/v1",
        api_key=secret,
        model="demo-model",
        client=_FakeSDKClient(sdk_error),
    )

    assert secret not in repr(client)
    with pytest.raises(LLMError) as exc_info:
        client.chat([Message(role="user", content="hi")])

    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
    assert exc_info.value.__cause__ is None


def test_openai_compat_from_config_does_not_leak_secret(tmp_path: Path) -> None:
    secret = "sk-config-secret-abcdef1234"
    config = load_config(
        env={
            "ROVE_BASE_URL": "https://example.invalid/v1",
            "ROVE_MODEL": "demo-model",
            "ROVE_API_KEY": secret,
        },
        cwd=tmp_path,
    )
    client = OpenAICompatClient.from_config(config, timeout=15.0)
    assert client.base_url == "https://example.invalid/v1"
    assert client.model == "demo-model"
    assert client.timeout == 15.0
    assert secret not in repr(client)
