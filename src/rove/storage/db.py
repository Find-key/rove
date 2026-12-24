"""基于标准库 sqlite3 的归一化事件、告警与离线 IOC 存储。"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

IOCType = Literal["sha256", "md5", "sha1", "ip", "domain", "url"]
_ALLOWED_TABLES: tuple[str, ...] = ("events", "alerts", "iocs")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    os TEXT NOT NULL DEFAULT 'windows',
    host TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'sysmon',
    event_id INTEGER,
    user_name TEXT NOT NULL DEFAULT '',
    image TEXT NOT NULL DEFAULT '',
    command_line TEXT NOT NULL DEFAULT '',
    process_id INTEGER,
    process_guid TEXT NOT NULL DEFAULT '',
    parent_image TEXT NOT NULL DEFAULT '',
    parent_command_line TEXT NOT NULL DEFAULT '',
    parent_guid TEXT NOT NULL DEFAULT '',
    target_filename TEXT NOT NULL DEFAULT '',
    dest_ip TEXT NOT NULL DEFAULT '',
    dest_port INTEGER,
    dns_query TEXT NOT NULL DEFAULT '',
    hashes TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    os TEXT NOT NULL DEFAULT 'windows',
    host TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL DEFAULT '',
    rule_title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    tags_json TEXT NOT NULL DEFAULT '[]',
    process_guid TEXT NOT NULL DEFAULT '',
    image TEXT NOT NULL DEFAULT '',
    command_line TEXT NOT NULL DEFAULT '',
    dest_ip TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL UNIQUE,
    ioc_type TEXT NOT NULL,
    threat_label TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT 'medium',
    source TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
CREATE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id);
CREATE INDEX IF NOT EXISTS idx_events_process_guid ON events(process_guid);
CREATE INDEX IF NOT EXISTS idx_events_parent_guid ON events(parent_guid);
CREATE INDEX IF NOT EXISTS idx_events_dest_ip ON events(dest_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_host ON alerts(host);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_process_guid ON alerts(process_guid);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(ioc_type);
"""

_INSERT_EVENT_SQL = """
INSERT OR IGNORE INTO events (
    event_uid, ts, os, host, source, event_id, user_name,
    image, command_line, process_id, process_guid,
    parent_image, parent_command_line, parent_guid,
    target_filename, dest_ip, dest_port, dns_query, hashes, raw_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_ALERT_SQL = """
INSERT OR IGNORE INTO alerts (
    alert_id, ts, os, host, rule_id, rule_title, severity, status,
    tags_json, process_guid, image, command_line, dest_ip, raw_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_IOC_SQL = """
INSERT OR IGNORE INTO iocs (
    indicator, ioc_type, threat_label, confidence, source, raw_json
) VALUES (?, ?, ?, ?, ?, ?)
"""


class StorageError(ValueError):
    """数据库操作或离线导入文件读取失败时抛出的异常。"""


class EventRecord(BaseModel):
    """平台无关的归一化终端事件记录。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_uid: str
    ts: str
    os: str = "windows"
    host: str = ""
    source: str = "sysmon"
    event_id: int | None = None
    user_name: str = ""
    image: str = ""
    command_line: str = ""
    process_id: int | None = None
    process_guid: str = ""
    parent_image: str = ""
    parent_command_line: str = ""
    parent_guid: str = ""
    target_filename: str = ""
    dest_ip: str = ""
    dest_port: int | None = None
    dns_query: str = ""
    hashes: str = ""
    raw_json: str


class AlertRecord(BaseModel):
    """归一化检测告警记录。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    ts: str
    os: str = "windows"
    host: str = ""
    rule_id: str = ""
    rule_title: str
    severity: str = "medium"
    status: str = "open"
    tags: list[str] = Field(default_factory=list)
    process_guid: str = ""
    image: str = ""
    command_line: str = ""
    dest_ip: str = ""
    raw_json: str


class IOCRecord(BaseModel):
    """离线威胁情报指标记录。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    indicator: str
    ioc_type: IOCType
    threat_label: str = ""
    confidence: str = "medium"
    source: str = ""
    raw_json: str


class IngestStats(BaseModel):
    """离线文件导入统计结果。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    imported: int = 0
    skipped: int = 0
    failed: int = 0
    errors: list[str] = Field(default_factory=list)


class RoveDatabase:
    """封装单文件 SQLite 连接、表结构初始化与参数化批量写入。"""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.expanduser().resolve()

    def connect(self) -> sqlite3.Connection:
        """创建父目录并打开配置了 Row 工厂的 SQLite 连接。"""
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            return conn
        except (OSError, sqlite3.Error) as exc:
            raise StorageError(f"无法打开 SQLite 数据库 ({self.db_path}): {exc}") from exc

    def init_schema(self) -> None:
        """幂等初始化 events、alerts、iocs 表结构与查询索引。"""
        try:
            with closing(self.connect()) as conn:
                conn.executescript(_SCHEMA_SQL)
                conn.commit()
        except sqlite3.Error as exc:
            raise StorageError(f"初始化数据库表结构失败：{exc}") from exc

    def _insert_rows(self, sql: str, rows: Sequence[tuple[object, ...]]) -> tuple[int, int]:
        """在单个事务中执行参数化 INSERT OR IGNORE，返回 (新增数, 跳过数)。"""
        if not rows:
            return 0, 0
        imported = 0
        skipped = 0
        try:
            with closing(self.connect()) as conn:
                with conn:
                    for params in rows:
                        cursor = conn.execute(sql, params)
                        if cursor.rowcount == 1:
                            imported += 1
                        else:
                            skipped += 1
        except sqlite3.Error as exc:
            raise StorageError(f"批量写入数据库失败：{exc}") from exc
        return imported, skipped

    def insert_events(self, records: Sequence[EventRecord]) -> tuple[int, int]:
        """幂等批量写入归一化事件记录。"""
        rows = [
            (
                r.event_uid,
                r.ts,
                r.os,
                r.host,
                r.source,
                r.event_id,
                r.user_name,
                r.image,
                r.command_line,
                r.process_id,
                r.process_guid,
                r.parent_image,
                r.parent_command_line,
                r.parent_guid,
                r.target_filename,
                r.dest_ip,
                r.dest_port,
                r.dns_query,
                r.hashes,
                r.raw_json,
            )
            for r in records
        ]
        return self._insert_rows(_INSERT_EVENT_SQL, rows)

    def insert_alerts(self, records: Sequence[AlertRecord]) -> tuple[int, int]:
        """幂等批量写入归一化告警记录。"""
        rows = [
            (
                r.alert_id,
                r.ts,
                r.os,
                r.host,
                r.rule_id,
                r.rule_title,
                r.severity,
                r.status,
                json.dumps(r.tags, ensure_ascii=False),
                r.process_guid,
                r.image,
                r.command_line,
                r.dest_ip,
                r.raw_json,
            )
            for r in records
        ]
        return self._insert_rows(_INSERT_ALERT_SQL, rows)

    def insert_iocs(self, records: Sequence[IOCRecord]) -> tuple[int, int]:
        """幂等批量写入离线 IOC 记录。"""
        rows = [
            (r.indicator, r.ioc_type, r.threat_label, r.confidence, r.source, r.raw_json)
            for r in records
        ]
        return self._insert_rows(_INSERT_IOC_SQL, rows)

    def table_counts(self) -> dict[str, int]:
        """仅统计固定白名单表（events、alerts、iocs）的记录总数。"""
        counts: dict[str, int] = {}
        try:
            with closing(self.connect()) as conn:
                for table in _ALLOWED_TABLES:
                    row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
                    counts[table] = int(row[0]) if row is not None else 0
        except sqlite3.Error as exc:
            raise StorageError(f"统计数据库记录数失败：{exc}") from exc
        return counts
