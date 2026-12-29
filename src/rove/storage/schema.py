"""SQLite 表结构定义、参数化写入 SQL 与旧库平滑迁移逻辑。"""

from __future__ import annotations

import sqlite3

# 向后兼容新增的 Windows EDR 高频取证列（固定白名单，杜绝外部拼接）
EVENT_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("target_object", "TEXT NOT NULL DEFAULT ''"),
    ("details", "TEXT NOT NULL DEFAULT ''"),
    ("target_image", "TEXT NOT NULL DEFAULT ''"),
    ("granted_access", "TEXT NOT NULL DEFAULT ''"),
    ("signed", "TEXT NOT NULL DEFAULT ''"),
    ("signature", "TEXT NOT NULL DEFAULT ''"),
    ("source_ip", "TEXT NOT NULL DEFAULT ''"),
    ("logon_type", "TEXT NOT NULL DEFAULT ''"),
    ("service_name", "TEXT NOT NULL DEFAULT ''"),
    ("task_name", "TEXT NOT NULL DEFAULT ''"),
)

_MIGRATION_INDEX_SQL: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_events_target_object ON events(target_object)",
    "CREATE INDEX IF NOT EXISTS idx_events_target_image ON events(target_image)",
    "CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip)",
)

SCHEMA_SQL = """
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
    target_object TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    target_image TEXT NOT NULL DEFAULT '',
    granted_access TEXT NOT NULL DEFAULT '',
    signed TEXT NOT NULL DEFAULT '',
    signature TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    logon_type TEXT NOT NULL DEFAULT '',
    service_name TEXT NOT NULL DEFAULT '',
    task_name TEXT NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS triage_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    playbook TEXT NOT NULL,
    verdict TEXT NOT NULL DEFAULT 'inconclusive',
    stopped_reason TEXT NOT NULL DEFAULT 'completed',
    steps INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    finished_at TEXT NOT NULL,
    UNIQUE(alert_id, run_id)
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
CREATE INDEX IF NOT EXISTS idx_triage_runs_alert_id ON triage_runs(alert_id);
"""

INSERT_EVENT_SQL = """
INSERT OR IGNORE INTO events (
    event_uid, ts, os, host, source, event_id, user_name,
    image, command_line, process_id, process_guid,
    parent_image, parent_command_line, parent_guid,
    target_filename, dest_ip, dest_port, dns_query, hashes,
    target_object, details, target_image, granted_access,
    signed, signature, source_ip, logon_type, service_name, task_name, raw_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

INSERT_ALERT_SQL = """
INSERT OR IGNORE INTO alerts (
    alert_id, ts, os, host, rule_id, rule_title, severity, status,
    tags_json, process_guid, image, command_line, dest_ip, raw_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

INSERT_IOC_SQL = """
INSERT OR IGNORE INTO iocs (
    indicator, ioc_type, threat_label, confidence, source, raw_json
) VALUES (?, ?, ?, ?, ?, ?)
"""

INSERT_TRIAGE_RUN_SQL = """
INSERT OR IGNORE INTO triage_runs (
    alert_id, run_id, playbook, verdict, stopped_reason,
    steps, total_tokens, duration_ms, finished_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def apply_event_migrations(conn: sqlite3.Connection) -> None:
    """检查 events 表缺失的取证列并按固定白名单平滑补列与建索引。"""
    existing = {str(row[1]) for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    for col_name, col_def in EVENT_MIGRATION_COLUMNS:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE events ADD COLUMN {col_name} {col_def}")
    for idx_sql in _MIGRATION_INDEX_SQL:
        conn.execute(idx_sql)
