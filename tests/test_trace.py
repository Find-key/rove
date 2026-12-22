"""rove.trace.recorder 审计轨迹记录与回放的离线单元测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from rove.trace import (
    TRACE_EVENT_TYPES,
    TraceError,
    TraceRecorder,
    format_trace_replay,
    list_traces,
    load_trace_events,
    summarize_trace,
)


def test_recorder_writes_all_seven_event_types_and_loads_back(tmp_path: Path) -> None:
    recorder = TraceRecorder(tmp_path, run_id="run_20261222_001")

    recorder.record("run_start", step=0, payload={"prompt": "检查 SPEC.md"})
    recorder.record("llm_request", step=1, payload={"message_count": 2, "tool_count": 3})
    recorder.record(
        "llm_response",
        step=1,
        duration_ms=120,
        payload={"content": "", "tool_calls": ["list_dir", "dangerous_write"]},
    )
    recorder.record(
        "policy_block",
        step=1,
        duration_ms=1,
        payload={"tool": "dangerous_write", "reason": "默认只读拦截"},
    )
    recorder.record(
        "tool_call",
        step=1,
        payload={"tool": "list_dir", "args": {"path": "."}},
    )
    recorder.record(
        "tool_result",
        step=1,
        duration_ms=14,
        payload={"tool": "list_dir", "ok": True, "summary": "directory: . (total=3)"},
    )
    recorder.record(
        "run_end",
        step=1,
        payload={"stopped_reason": "completed", "steps": 1},
    )

    assert recorder.file_path == (tmp_path / "run_20261222_001.jsonl").resolve()
    raw_lines = recorder.file_path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) == 7

    # 验证每行均为合法 UTF-8 JSON 且包含 SPEC 规定的全部顶层字段
    parsed_dicts = [json.loads(line) for line in raw_lines]
    for item in parsed_dicts:
        assert set(item.keys()) == {"ts", "run_id", "step", "event", "duration_ms", "payload"}
        assert item["ts"].endswith("Z")

    events = load_trace_events(tmp_path, "run_20261222_001")
    assert tuple(e.event for e in events) == TRACE_EVENT_TYPES
    assert events[5].duration_ms == 14

    summary = summarize_trace(tmp_path, "run_20261222_001")
    assert summary.run_id == "run_20261222_001"
    assert summary.steps == 1
    assert summary.stopped_reason == "completed"
    assert summary.event_count == 7

    replay = format_trace_replay(events)
    assert "run_id: run_20261222_001" in replay
    assert "policy_block" in replay
    assert "tool_call" in replay
    assert "stopped_reason=completed" in replay


def test_recorder_redacts_secrets_in_nested_payloads(tmp_path: Path) -> None:
    secret = "sk-trace-super-secret-987654"
    recorder = TraceRecorder(tmp_path, run_id="run_secret_check", redact_secrets=[secret])

    recorder.record(
        "run_start",
        step=0,
        payload={
            "prompt": f"error with {secret}",
            "nested": {"list": [f"key={secret}"], "path": Path(f"/tmp/{secret}/log")},
        },
    )

    raw_text = recorder.file_path.read_text(encoding="utf-8")
    assert secret not in raw_text
    assert raw_text.count("[REDACTED]") == 3


def test_recorder_rejects_unknown_event_type_and_bad_run_id(tmp_path: Path) -> None:
    with pytest.raises(TraceError):
        TraceRecorder(tmp_path, run_id="../escape")
    with pytest.raises(TraceError):
        TraceRecorder(tmp_path, run_id="bad:colon")
    with pytest.raises(TraceError):
        load_trace_events(tmp_path, "../../etc/passwd")
    with pytest.raises(TraceError, match="未找到"):
        load_trace_events(tmp_path, "missing_run")

    recorder = TraceRecorder(tmp_path, run_id="valid_run")
    with pytest.raises(ValidationError):
        recorder.record("invalid_event", step=0)  # type: ignore[arg-type]


def test_list_traces_orders_newest_first_and_handles_corrupted_file(tmp_path: Path) -> None:
    assert list_traces(tmp_path / "not_created_yet") == []

    r1 = TraceRecorder(tmp_path, run_id="run_old")
    r1.record("run_start", step=0, ts="2026-12-22T08:00:00Z", payload={"prompt": "old"})
    r1.record("run_end", step=1, ts="2026-12-22T08:00:05Z", payload={"stopped_reason": "completed"})

    r2 = TraceRecorder(tmp_path, run_id="run_new")
    r2.record("run_start", step=0, ts="2026-12-22T09:00:00Z", payload={"prompt": "new"})
    r2.record("run_end", step=3, ts="2026-12-22T09:00:10Z", payload={"stopped_reason": "max_steps"})

    (tmp_path / "run_broken.jsonl").write_text("{not valid json}\n", encoding="utf-8")

    items = list_traces(tmp_path)
    assert [item.run_id for item in items] == ["run_new", "run_old", "run_broken"]
    assert items[0].stopped_reason == "max_steps"
    assert items[0].steps == 3
    assert items[1].stopped_reason == "completed"
    assert items[2].stopped_reason is not None and items[2].stopped_reason.startswith("corrupted")

    limited = list_traces(tmp_path, limit=1)
    assert [item.run_id for item in limited] == ["run_new"]

    with pytest.raises(TraceError, match="第 1 行"):
        load_trace_events(tmp_path, "run_broken")
