"""Phase 6 本地只增 triage_runs 研判历史表（用于 --skip-triaged 断点跳过）。"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict

from rove.storage.db import RoveDatabase, StorageError
from rove.storage.queries import _open_readonly
from rove.storage.schema import INSERT_TRIAGE_RUN_SQL


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class TriageRunRecord(BaseModel):
    """单条告警研判完成后的本地审计索引记录（绝不修改原始 events/alerts）。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    run_id: str
    playbook: str
    verdict: str = "inconclusive"
    stopped_reason: str = "completed"
    steps: int = 0
    total_tokens: int = 0
    duration_ms: int = 0
    finished_at: str = ""


def _has_triage_runs_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='triage_runs' LIMIT 1"
    ).fetchone()
    return row is not None


def record_triage_run(db: RoveDatabase, record: TriageRunRecord) -> None:
    """以只增幂等方式向本地 triage_runs 表追加一条研判历史记录。"""
    db.init_schema()
    finished = record.finished_at or _utc_now_iso()
    try:
        with closing(db.connect()) as conn:
            with conn:
                conn.execute(
                    INSERT_TRIAGE_RUN_SQL,
                    (
                        record.alert_id.strip(),
                        record.run_id.strip(),
                        record.playbook,
                        record.verdict,
                        record.stopped_reason,
                        record.steps,
                        record.total_tokens,
                        record.duration_ms,
                        finished,
                    ),
                )
    except sqlite3.Error as exc:
        raise StorageError(f"写入 triage_runs 记录失败：{exc}") from exc


def list_triaged_alert_ids(db: RoveDatabase) -> set[str]:
    """以只读 URI 模式返回已完成研判的 alert_id 集合（旧库无该表时平滑返回空集合）。"""
    try:
        with closing(_open_readonly(db)) as conn:
            if not _has_triage_runs_table(conn):
                return set()
            rows = conn.execute("SELECT DISTINCT alert_id FROM triage_runs WHERE alert_id != ''").fetchall()
    except sqlite3.Error as exc:
        raise StorageError(f"读取已研判告警集合失败：{exc}") from exc
    return {str(r[0]) for r in rows}


def list_triage_runs(
    db: RoveDatabase,
    *,
    alert_id: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """按参数化条件只读查询 triage_runs 历史记录（倒序）。"""
    if limit <= 0:
        raise ValueError("limit 必须为正整数（>= 1）。")
    try:
        with closing(_open_readonly(db)) as conn:
            if not _has_triage_runs_table(conn):
                return []
            if alert_id and alert_id.strip():
                rows = conn.execute(
                    "SELECT alert_id, run_id, playbook, verdict, stopped_reason, "
                    "steps, total_tokens, duration_ms, finished_at "
                    "FROM triage_runs WHERE alert_id = ? ORDER BY id DESC LIMIT ?",
                    (alert_id.strip(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT alert_id, run_id, playbook, verdict, stopped_reason, "
                    "steps, total_tokens, duration_ms, finished_at "
                    "FROM triage_runs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
    except sqlite3.Error as exc:
        raise StorageError(f"查询 triage_runs 历史失败：{exc}") from exc
    return [dict(r) for r in rows]
