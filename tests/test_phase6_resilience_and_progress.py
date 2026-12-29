"""Phase 6 Task 6.3 退避重试、实时进度/Token 统计与 triage_runs 断点跳过单测。"""

from __future__ import annotations

import ast
import json
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import openai
import pytest

from rove import cli
from rove.agent import AgentLoop, StepEvent
from rove.llm.base import LLMError, LLMResponse, Message, TokenUsage, ToolCall, ToolDefinition
from rove.llm.openai_compat import OpenAICompatClient
from rove.policy.guard import PolicyGuard
from rove.storage import (
    RoveDatabase,
    TriageRunRecord,
    list_triage_runs,
    list_triaged_alert_ids,
    record_triage_run,
)
from rove.tools.builtins import create_default_registry
from rove.trace import load_trace_events

_FORBIDDEN_NET_MODULES = frozenset({"socket", "urllib", "http", "httpx", "requests", "openai", "evtx"})


def test_task63_ast_guards() -> None:
    src_root = Path(__file__).resolve().parent.parent / "src" / "rove"
    for rel in (Path("storage/triage_history.py"), Path("agent/progress.py")):
        tree = ast.parse((src_root / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in _FORBIDDEN_NET_MODULES
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in _FORBIDDEN_NET_MODULES


class _FakeStatusError(openai.APIError):
    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message, request=SimpleNamespace(method="POST", url="https://api.example.invalid", headers={}), body=None)  # type: ignore[arg-type]
        self.status_code = status_code


def _make_fake_completion(text: str = "ok") -> Any:
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text, tool_calls=None), finish_reason="stop")],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        model="mock-model",
    )


def test_openai_compat_exponential_backoff_and_no_retry_on_401() -> None:
    secret = "sk-retry-secret-999999"
    delays: list[float] = []
    calls = 0

    def _flaky_create(**_kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise _FakeStatusError("rate limited 429", 429)
        if calls == 2:
            raise _FakeStatusError("server error 502", 502)
        return _make_fake_completion("recovered")

    fake_sdk = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_flaky_create)))
    client = OpenAICompatClient(
        base_url="https://api.example.invalid/v1",
        api_key=secret,
        model="mock-model",
        max_retries=3,
        retry_base_delay=0.5,
        sleep_fn=delays.append,
        client=fake_sdk,
    )
    resp = client.chat([Message(role="user", content="ping")])
    assert resp.content == "recovered"
    assert calls == 3
    assert delays == [0.5, 1.0]

    # 401 鉴权错误不得重试，且必须脱敏明文 API Key
    auth_calls = 0
    auth_delays: list[float] = []

    def _auth_fail(**_kwargs: Any) -> Any:
        nonlocal auth_calls
        auth_calls += 1
        raise _FakeStatusError(f"bad key {secret}", 401)

    auth_sdk = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_auth_fail)))
    auth_client = OpenAICompatClient(
        base_url="https://api.example.invalid/v1",
        api_key=secret,
        model="mock-model",
        max_retries=3,
        retry_base_delay=0.5,
        sleep_fn=auth_delays.append,
        client=auth_sdk,
    )
    with pytest.raises(LLMError) as exc_info:
        auth_client.chat([Message(role="user", content="ping")])
    assert auth_calls == 1
    assert auth_delays == []
    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)

    # 重试耗尽后抛出脱敏 LLMError
    exhaust_delays: list[float] = []

    def _always_503(**_kwargs: Any) -> Any:
        raise _FakeStatusError(f"overloaded {secret}", 503)

    exhaust_sdk = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_always_503)))
    exhaust_client = OpenAICompatClient(
        base_url="https://api.example.invalid/v1",
        api_key=secret,
        model="mock-model",
        max_retries=2,
        retry_base_delay=0.25,
        sleep_fn=exhaust_delays.append,
        client=exhaust_sdk,
    )
    with pytest.raises(LLMError) as exc_info2:
        exhaust_client.chat([Message(role="user", content="ping")])
    assert exhaust_delays == [0.25, 0.5]
    assert secret not in str(exc_info2.value)


def test_agent_loop_accumulates_usage_and_emits_progress_events(tmp_path: Path) -> None:
    class _UsageLLM:
        def __init__(self) -> None:
            self._items = [
                LLMResponse(
                    tool_calls=[ToolCall(id="t1", name="system_info", raw_arguments="{}")],
                    usage=TokenUsage(prompt_tokens=100, completion_tokens=20, total_tokens=120),
                ),
                LLMResponse(
                    tool_calls=[ToolCall(id="t2", name="read_file", raw_arguments='{"path":"../escape.txt"}')],
                    usage=TokenUsage(prompt_tokens=150, completion_tokens=25, total_tokens=175),
                ),
                LLMResponse(
                    content="阶段性总结完毕。",
                    usage=TokenUsage(prompt_tokens=200, completion_tokens=30, total_tokens=230),
                ),
            ]

        def chat(self, messages: Sequence[Message], tools: Sequence[ToolDefinition] | None = None) -> LLMResponse:
            return self._items.pop(0)

    events: list[StepEvent] = []
    loop = AgentLoop(
        llm=_UsageLLM(),
        registry=create_default_registry(),
        guard=PolicyGuard(),
        trace_dir=tmp_path / "traces",
        workspace=tmp_path,
        max_steps=2,
    )
    res = loop.run("检查系统并测试越界", on_event=events.append)
    assert res.stopped_reason == "max_steps"
    assert res.usage.prompt_tokens == 450
    assert res.usage.completion_tokens == 75
    assert res.usage.total_tokens == 525
    assert res.duration_ms >= 0

    kinds = [e.kind for e in events]
    assert kinds == ["tool_done", "policy_block", "run_done"]
    assert events[0].tool == "system_info" and events[0].ok is True
    assert events[1].tool == "read_file" and events[1].detail == "policy_block_path_escape"

    trace_events = load_trace_events(tmp_path / "traces", res.run_id)
    run_end = [ev for ev in trace_events if ev.event == "run_end"][-1]
    assert run_end.payload["usage"]["total_tokens"] == 525
    assert run_end.duration_ms is not None and run_end.duration_ms >= 0


def test_triage_runs_history_and_batch_skip_triaged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "skip.db"
    traces = tmp_path / "traces"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ROVE_MODEL", "mock-model")
    monkeypatch.setenv("ROVE_API_KEY", "sk-skip-secret-123456")
    monkeypatch.setenv("ROVE_DB_PATH", str(db_path))
    monkeypatch.setenv("ROVE_TRACE_DIR", str(traces))

    alerts_file = tmp_path / "alerts.jsonl"
    alerts = [
        {"alert_id": "sk_1", "ts": "2026-12-29T05:00:00Z", "host": "H1", "rule_title": "Alert 1", "severity": "high", "process_guid": "{g1}"},
        {"alert_id": "sk_2", "ts": "2026-12-29T05:00:05Z", "host": "H1", "rule_title": "Alert 2", "severity": "medium", "process_guid": "{g1}"},
        {"alert_id": "sk_3", "ts": "2026-12-29T05:01:00Z", "host": "H2", "rule_title": "Alert 3", "severity": "low", "process_guid": "{g2}"},
    ]
    alerts_file.write_text("\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8")
    assert cli.main(["ingest", "--alerts", str(alerts_file)]) == 0
    capsys.readouterr()

    # 旧库无 triage_runs 表时平滑返回空集合
    db = RoveDatabase(db_path)
    assert list_triaged_alert_ids(db) == set()
    assert list_triage_runs(db) == []

    llm_calls = 0

    class _CountingLLM:
        def chat(self, messages: Sequence[Message], tools: Sequence[ToolDefinition] | None = None) -> LLMResponse:
            nonlocal llm_calls
            llm_calls += 1
            return LLMResponse(
                content="高危可疑：需要人工复核。",
                usage=TokenUsage(prompt_tokens=50, completion_tokens=10, total_tokens=60),
            )

    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: _CountingLLM())

    # 首次批量研判（去重为 2 簇），应写入 sk_1/sk_2/sk_3 三条历史记录
    assert cli.main(["triage-batch", "--dedupe"]) == 0
    first_io = capsys.readouterr()
    assert llm_calls == 2
    assert "metrics: duration_ms=" in first_io.out and "total_tokens=120" in first_io.out
    assert "[done] completed" in first_io.err
    assert list_triaged_alert_ids(db) == {"sk_1", "sk_2", "sk_3"}
    assert db.table_counts()["alerts"] == 3

    # 第二次带 --skip-triaged 应全部跳过且不调用 LLM
    assert cli.main(["triage-batch", "--dedupe", "--skip-triaged"]) == 0
    second_io = capsys.readouterr()
    assert llm_calls == 2
    assert "已跳过 3 条历史已研判告警" in second_io.err
    assert "全部匹配告警均已在 triage_runs 中研判过" in second_io.out

    # 幂等追加校验
    record_triage_run(db, TriageRunRecord(alert_id="sk_1", run_id="manual_r1", playbook="alert_triage"))
    assert len(list_triage_runs(db, alert_id="sk_1")) >= 2
