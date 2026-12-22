"""JSONL 轨迹落盘、密钥脱敏兜底、摘要列表与步骤回放。"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

TraceEventType = Literal[
    "run_start",
    "llm_request",
    "llm_response",
    "policy_block",
    "tool_call",
    "tool_result",
    "run_end",
]

TRACE_EVENT_TYPES: tuple[TraceEventType, ...] = (
    "run_start",
    "llm_request",
    "llm_response",
    "policy_block",
    "tool_call",
    "tool_result",
    "run_end",
)

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


class TraceError(ValueError):
    """轨迹标识非法、轨迹不存在或 JSONL 内容损坏时抛出的异常。"""


class TraceEvent(BaseModel):
    """单条 JSONL 审计轨迹事件。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: str
    run_id: str
    step: int = Field(ge=0)
    event: TraceEventType
    duration_ms: int = Field(default=0, ge=0)
    payload: dict[str, Any] = Field(default_factory=dict)


class TraceRunSummary(BaseModel):
    """单次运行的轨迹摘要，用于 `rove trace list` 展示。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    started_at: str | None = None
    steps: int = 0
    stopped_reason: str | None = None
    event_count: int = 0
    file_path: Path


def _utc_now_iso() -> str:
    """生成无毫秒偏移的 UTC ISO 8601 时间戳（如 2026-12-22T08:00:00Z）。"""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def generate_run_id() -> str:
    """生成跨平台文件名安全且按时间有序的 run_id。"""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}_{uuid.uuid4().hex[:8]}"


def _validate_run_id(run_id: str) -> str:
    """校验 run_id 格式，阻断路径穿越字符。"""
    if not _RUN_ID_RE.fullmatch(run_id):
        raise TraceError(f"非法的 run_id：{run_id!r}")
    return run_id


def _resolve_trace_file(trace_dir: Path, run_id: str) -> Path:
    """解析轨迹文件路径并强制校验其位于 trace_dir 目录内。"""
    safe_id = _validate_run_id(run_id)
    root = trace_dir.expanduser().resolve()
    target = (root / f"{safe_id}.jsonl").resolve()
    if not target.is_relative_to(root):
        raise TraceError(f"轨迹路径越界：{run_id!r}")
    return target


def _redact_str(text: str, secrets: Sequence[str]) -> str:
    """将文本中的明文密钥全部替换为 [REDACTED]。"""
    result = text
    for secret in secrets:
        if secret:
            result = result.replace(secret, "[REDACTED]")
    return result


def _redact_obj(obj: Any, secrets: Sequence[str]) -> Any:
    """递归对 payload 中的字符串、列表与字典执行明文密钥脱敏。"""
    if isinstance(obj, str):
        return _redact_str(obj, secrets)
    if isinstance(obj, Mapping):
        return {
            _redact_str(str(k), secrets): _redact_obj(v, secrets)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [_redact_obj(item, secrets) for item in obj]
    if isinstance(obj, Path):
        return _redact_str(str(obj), secrets)
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    return _redact_str(str(obj), secrets)


class TraceRecorder:
    """将单次 Agent 运行事件以 UTF-8 JSONL 形式逐行追加落盘。"""

    def __init__(
        self,
        trace_dir: Path,
        *,
        run_id: str | None = None,
        redact_secrets: Sequence[str] = (),
    ) -> None:
        self.trace_dir = trace_dir.expanduser().resolve()
        self.run_id = generate_run_id() if run_id is None else _validate_run_id(run_id)
        self.file_path = _resolve_trace_file(self.trace_dir, self.run_id)
        self._secrets = tuple(s for s in redact_secrets if s)

    def record(
        self,
        event: TraceEventType,
        *,
        step: int,
        payload: Mapping[str, Any] | None = None,
        duration_ms: int = 0,
        ts: str | None = None,
    ) -> TraceEvent:
        """校验、脱敏并追加写入一条轨迹事件。"""
        clean_payload = _redact_obj(dict(payload) if payload else {}, self._secrets)
        record = TraceEvent(
            ts=_utc_now_iso() if ts is None else ts,
            run_id=self.run_id,
            step=step,
            event=event,
            duration_ms=max(0, int(duration_ms)),
            payload=clean_payload,
        )
        # 序列化后再做一次整行字符串明文兜底替换，防止任何意外凭据落盘
        line = _redact_str(
            json.dumps(record.model_dump(), ensure_ascii=False),
            self._secrets,
        )
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        with self.file_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return record


def load_trace_events(trace_dir: Path, run_id: str) -> list[TraceEvent]:
    """按 run_id 加载并校验全部 JSONL 事件。"""
    file_path = _resolve_trace_file(trace_dir, run_id)
    if not file_path.is_file():
        raise TraceError(f"未找到指定运行的轨迹文件：{run_id}")

    try:
        content = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise TraceError(f"读取轨迹文件失败（{type(exc).__name__}）：{run_id}") from exc

    events: list[TraceEvent] = []
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            events.append(TraceEvent.model_validate_json(stripped))
        except ValidationError as exc:
            raise TraceError(f"轨迹文件 {run_id} 第 {lineno} 行格式无效。") from exc
    return events


def summarize_trace(trace_dir: Path, run_id: str) -> TraceRunSummary:
    """从指定 run_id 的事件流提取运行摘要。"""
    file_path = _resolve_trace_file(trace_dir, run_id)
    events = load_trace_events(trace_dir, run_id)
    started_at: str | None = None
    stopped_reason: str | None = None
    max_step = 0

    for ev in events:
        if ev.step > max_step:
            max_step = ev.step
        if ev.event == "run_start" and started_at is None:
            started_at = ev.ts
        if ev.event == "run_end":
            reason = ev.payload.get("stopped_reason")
            if isinstance(reason, str):
                stopped_reason = reason

    if started_at is None and events:
        started_at = events[0].ts

    return TraceRunSummary(
        run_id=run_id,
        started_at=started_at,
        steps=max_step,
        stopped_reason=stopped_reason,
        event_count=len(events),
        file_path=file_path,
    )


def list_traces(trace_dir: Path, *, limit: int | None = 20) -> list[TraceRunSummary]:
    """列出轨迹目录中最近的运行摘要（按开始时间与 run_id 倒序）。"""
    root = trace_dir.expanduser().resolve()
    if not root.exists():
        return []
    if not root.is_dir():
        raise TraceError(f"轨迹目录路径不是目录：{root}")

    summaries: list[TraceRunSummary] = []
    for path in root.glob("*.jsonl"):
        run_id = path.stem
        if not _RUN_ID_RE.fullmatch(run_id):
            continue
        try:
            summaries.append(summarize_trace(root, run_id))
        except TraceError as exc:
            # 单个损坏文件不阻塞其余轨迹列出，显式标注损坏原因而非静默忽略
            summaries.append(
                TraceRunSummary(
                    run_id=run_id,
                    stopped_reason=f"corrupted ({exc})",
                    file_path=path.resolve(),
                )
            )

    summaries.sort(key=lambda item: (item.started_at or "", item.run_id), reverse=True)
    if limit is not None and limit >= 0:
        return summaries[:limit]
    return summaries


def format_trace_replay(events: Sequence[TraceEvent]) -> str:
    """将事件流格式化为可读的步骤回放文本，供 `rove trace show` 使用。"""
    if not events:
        return "轨迹为空，无事件可回放。"

    lines = [f"run_id: {events[0].run_id} (events={len(events)})"]
    for ev in events:
        detail = _summarize_payload(ev.event, ev.payload)
        lines.append(
            f"[{ev.ts}] step={ev.step} {ev.event} ({ev.duration_ms}ms) {detail}".rstrip()
        )
    return "\n".join(lines)


def _summarize_payload(event: TraceEventType, payload: Mapping[str, Any]) -> str:
    """按事件类型生成简洁的一行回放摘要。"""
    if event == "run_start":
        return f"prompt={_clip(str(payload.get('prompt', '')), 120)}"
    if event == "llm_request":
        return f"messages={payload.get('message_count', '?')} tools={payload.get('tool_count', 0)}"
    if event == "llm_response":
        tc_names = payload.get("tool_calls", [])
        text = _clip(str(payload.get("content", "")), 120)
        return f"tool_calls={tc_names} content={text!r}"
    if event == "policy_block":
        return f"tool={payload.get('tool')} reason={_clip(str(payload.get('reason', '')), 160)}"
    if event == "tool_call":
        args_str = json.dumps(payload.get("args"), ensure_ascii=False)
        return f"tool={payload.get('tool')} args={_clip(args_str, 160)}"
    if event == "tool_result":
        summary = _clip(str(payload.get("summary", "")), 160)
        return f"tool={payload.get('tool')} ok={payload.get('ok')} summary={summary!r}"
    if event == "run_end":
        return f"stopped_reason={payload.get('stopped_reason')} steps={payload.get('steps', '?')}"
    return json.dumps(dict(payload), ensure_ascii=False)


def _clip(text: str, max_len: int) -> str:
    """截断过长回放片段并替换换行，保持单行可读。"""
    compact = text.replace("\r", " ").replace("\n", " ").strip()
    if len(compact) <= max_len:
        return compact
    return compact[:max_len] + "..."
