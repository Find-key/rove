"""基于标准库 sqlite3 的只读参数化蓝队查询与进程树还原。"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from typing import Any

from rove.storage.db import RoveDatabase, StorageError
from rove.storage.process_tree import build_process_tree

__all__ = [
    "build_process_tree",
    "get_alert_by_id",
    "lookup_ioc_offline",
    "query_alerts",
    "query_events",
]

_SEVERITY_ORDER_SQL = (
    "CASE LOWER(severity) "
    "WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
    "WHEN 'low' THEN 3 WHEN 'informational' THEN 4 ELSE 5 END"
)


def _open_readonly(db: RoveDatabase) -> sqlite3.Connection:
    """以 SQLite 引擎级只读 URI 模式打开离线研判库。"""
    if not db.db_path.is_file():
        raise StorageError(f"离线研判数据库不存在：{db.db_path}")
    uri = f"{db.db_path.as_uri()}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error as exc:
        raise StorageError(f"无法以只读模式打开数据库 ({db.db_path}): {exc}") from exc


def _like_pattern(value: str) -> str:
    """转义 LIKE 通配符并构造包含匹配参数。"""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    raw_tags = item.pop("tags_json", "[]")
    try:
        parsed_tags = json.loads(raw_tags)
        item["tags"] = parsed_tags if isinstance(parsed_tags, list) else []
    except json.JSONDecodeError:
        item["tags"] = []
    return item


def get_alert_by_id(db: RoveDatabase, alert_id: str) -> dict[str, Any] | None:
    """按 alert_id 参数化精确查询单条告警，未命中返回 None。"""
    cleaned = alert_id.strip()
    if not cleaned:
        return None
    try:
        with closing(_open_readonly(db)) as conn:
            row = conn.execute(
                "SELECT alert_id, ts, os, host, rule_id, rule_title, severity, status, "
                "tags_json, process_guid, image, command_line, dest_ip, raw_json "
                "FROM alerts WHERE alert_id = ? LIMIT 1",
                (cleaned,),
            ).fetchone()
    except sqlite3.Error as exc:
        raise StorageError(f"查询单条告警失败：{exc}") from exc
    return None if row is None else _row_to_alert(row)


def query_alerts(
    db: RoveDatabase,
    *,
    severity: str | None = None,
    host: str | None = None,
    status: str | None = None,
    keyword: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """按参数化条件只读查询 alerts 表并按严重级别与时间排序。"""
    clauses: list[str] = []
    params: list[Any] = []

    if severity and severity.strip():
        clauses.append("LOWER(severity) = LOWER(?)")
        params.append(severity.strip())
    if host and host.strip():
        clauses.append("LOWER(host) = LOWER(?)")
        params.append(host.strip())
    if status and status.strip():
        clauses.append("LOWER(status) = LOWER(?)")
        params.append(status.strip())
    if keyword and keyword.strip():
        kw = _like_pattern(keyword.strip())
        clauses.append(
            "(rule_title LIKE ? ESCAPE '\\' OR rule_id LIKE ? ESCAPE '\\' "
            "OR image LIKE ? ESCAPE '\\' OR command_line LIKE ? ESCAPE '\\' "
            "OR tags_json LIKE ? ESCAPE '\\' OR dest_ip LIKE ? ESCAPE '\\')"
        )
        params.extend([kw] * 6)

    where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    try:
        with closing(_open_readonly(db)) as conn:
            total = int(conn.execute(f"SELECT COUNT(*) FROM alerts{where_sql}", params).fetchone()[0])
            rows = conn.execute(
                f"SELECT alert_id, ts, os, host, rule_id, rule_title, severity, status, "
                f"tags_json, process_guid, image, command_line, dest_ip "
                f"FROM alerts{where_sql} ORDER BY {_SEVERITY_ORDER_SQL}, ts DESC, id DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
    except sqlite3.Error as exc:
        raise StorageError(f"查询 alerts 表失败：{exc}") from exc

    items = [_row_to_alert(row) for row in rows]
    return {"total": total, "returned": len(items), "truncated": total > len(items), "items": items}


def query_events(
    db: RoveDatabase,
    *,
    host: str | None = None,
    event_id: int | None = None,
    process_guid: str | None = None,
    image_contains: str | None = None,
    cmdline_contains: str | None = None,
    dest_ip: str | None = None,
    source_ip: str | None = None,
    target_object_contains: str | None = None,
    target_image_contains: str | None = None,
    service_name_contains: str | None = None,
    task_name_contains: str | None = None,
    start_ts: str | None = None,
    end_ts: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """按参数化条件只读查询 events 表并按时间正序返回。"""
    clauses: list[str] = []
    params: list[Any] = []

    exact_filters = (
        ("LOWER(host) = LOWER(?)", host),
        ("LOWER(process_guid) = LOWER(?)", process_guid),
        ("LOWER(dest_ip) = LOWER(?)", dest_ip),
        ("LOWER(source_ip) = LOWER(?)", source_ip),
    )
    for sql_clause, val in exact_filters:
        if val and val.strip():
            clauses.append(sql_clause)
            params.append(val.strip())

    if event_id is not None:
        clauses.append("event_id = ?")
        params.append(event_id)

    like_filters = (
        ("image LIKE ? ESCAPE '\\'", image_contains),
        ("command_line LIKE ? ESCAPE '\\'", cmdline_contains),
        ("target_object LIKE ? ESCAPE '\\'", target_object_contains),
        ("target_image LIKE ? ESCAPE '\\'", target_image_contains),
        ("service_name LIKE ? ESCAPE '\\'", service_name_contains),
        ("task_name LIKE ? ESCAPE '\\'", task_name_contains),
    )
    for sql_clause, val in like_filters:
        if val and val.strip():
            clauses.append(sql_clause)
            params.append(_like_pattern(val.strip()))

    if start_ts and start_ts.strip():
        clauses.append("ts >= ?")
        params.append(start_ts.strip())
    if end_ts and end_ts.strip():
        clauses.append("ts <= ?")
        params.append(end_ts.strip())

    where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    try:
        with closing(_open_readonly(db)) as conn:
            total = int(conn.execute(f"SELECT COUNT(*) FROM events{where_sql}", params).fetchone()[0])
            rows = conn.execute(
                f"SELECT event_uid, ts, os, host, source, event_id, user_name, image, "
                f"command_line, process_id, process_guid, parent_image, parent_guid, "
                f"target_filename, dest_ip, dest_port, dns_query, hashes, "
                f"target_object, details, target_image, granted_access, signed, signature, "
                f"source_ip, logon_type, service_name, task_name "
                f"FROM events{where_sql} ORDER BY ts ASC, id ASC LIMIT ?",
                [*params, limit],
            ).fetchall()
    except sqlite3.Error as exc:
        raise StorageError(f"查询 events 表失败：{exc}") from exc

    items = [dict(row) for row in rows]
    return {"total": total, "returned": len(items), "truncated": total > len(items), "items": items}


def lookup_ioc_offline(
    db: RoveDatabase,
    *,
    indicator: str,
    ioc_type: str | None = None,
) -> dict[str, Any]:
    """纯本地离线查询 iocs 表并统计 events/alerts 中的关联命中数。"""
    cleaned = indicator.strip()
    if not cleaned:
        raise ValueError("indicator 不能为空。")

    norm_type = ioc_type.strip().lower() if ioc_type and ioc_type.strip() else None
    if norm_type == "url":
        clauses = ["indicator = ?"]
        params: list[Any] = [cleaned]
    else:
        clauses = ["LOWER(indicator) = LOWER(?)"]
        params = [cleaned]
    if norm_type is not None:
        clauses.append("ioc_type = ?")
        params.append(norm_type)

    pattern = _like_pattern(cleaned)
    try:
        with closing(_open_readonly(db)) as conn:
            matches = [
                dict(row)
                for row in conn.execute(
                    f"SELECT indicator, ioc_type, threat_label, confidence, source "
                    f"FROM iocs WHERE {' AND '.join(clauses)}",
                    params,
                ).fetchall()
            ]
            event_hits = int(
                conn.execute(
                    "SELECT COUNT(*) FROM events WHERE LOWER(dest_ip) = LOWER(?) "
                    "OR LOWER(source_ip) = LOWER(?) "
                    "OR LOWER(dns_query) = LOWER(?) "
                    "OR LOWER(hashes) LIKE LOWER(?) ESCAPE '\\' "
                    "OR LOWER(command_line) LIKE LOWER(?) ESCAPE '\\'",
                    (cleaned, cleaned, cleaned, pattern, pattern),
                ).fetchone()[0]
            )
            alert_hits = int(
                conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE LOWER(dest_ip) = LOWER(?) "
                    "OR LOWER(command_line) LIKE LOWER(?) ESCAPE '\\' "
                    "OR LOWER(raw_json) LIKE LOWER(?) ESCAPE '\\'",
                    (cleaned, pattern, pattern),
                ).fetchone()[0]
            )
    except sqlite3.Error as exc:
        raise StorageError(f"离线 IOC 查询失败：{exc}") from exc

    return {
        "indicator": cleaned,
        "ioc_type": norm_type,
        "matched": len(matches) > 0,
        "matches": matches,
        "event_hits": event_hits,
        "alert_hits": alert_hits,
    }
