"""Phase 5 主机统一时间线与横向移动关联只读查询模块。"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any

from rove.storage.db import RoveDatabase, StorageError
from rove.storage.queries import _like_pattern, _open_readonly, _row_to_alert

_LOOPBACK_IPS = frozenset({"", "-", "127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"})
_LATERAL_PORTS = frozenset({135, 445, 3389, 5985, 5986})
_LATERAL_CMD_TERMS = (
    "psexec", "psexesvc", "wmic", "winrm", "winrs", "mstsc",
    "net use", "sc.exe", "schtasks", "enter-pssession", "invoke-command",
)
_LATERAL_EIDS = (4624, 4625, 4648, 7045, 4698, 3, 1)


def _parse_utc_iso(raw_ts: str) -> datetime:
    """解析 ISO-8601 时间戳并归一化为 UTC datetime，非法格式抛出 ValueError。"""
    cleaned = raw_ts.strip()
    if not cleaned:
        raise ValueError("anchor_ts 不能为空。")
    normalized = f"{cleaned[:-1]}+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _fmt_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _summarize_event_row(row: sqlite3.Row) -> dict[str, Any]:
    ev = dict(row)
    parts: list[str] = []
    for label, key in (
        ("user", "user_name"), ("img", "image"), ("cmd", "command_line"),
        ("file", "target_filename"), ("dns", "dns_query"), ("reg", "target_object"),
        ("target_img", "target_image"), ("access", "granted_access"),
        ("src_ip", "source_ip"), ("logon", "logon_type"),
        ("svc", "service_name"), ("task", "task_name"),
    ):
        val = ev.get(key)
        if val is not None and str(val).strip():
            parts.append(f"{label}={val}")
    if ev.get("dest_ip"):
        port = ev.get("dest_port") or "-"
        parts.append(f"dest={ev['dest_ip']}:{port}")
    return {
        "kind": "event",
        "ts": ev["ts"],
        "host": ev["host"],
        "event_id": ev["event_id"],
        "source": ev["source"],
        "process_guid": ev["process_guid"],
        "summary": " ".join(parts) if parts else "-",
    }


def query_host_timeline(
    db: RoveDatabase,
    *,
    host: str,
    anchor_ts: str | None = None,
    window_minutes: int = 15,
    event_ids: Sequence[int] | None = None,
    limit: int = 80,
) -> dict[str, Any]:
    """按主机与可选锚点时间窗合并 events 与 alerts，生成统一只读时间线。"""
    cleaned_host = host.strip()
    if not cleaned_host:
        raise ValueError("host 不能为空。")
    if not (1 <= window_minutes <= 1440):
        raise ValueError("window_minutes 必须在 1..1440 之间。")
    if not (1 <= limit <= 200):
        raise ValueError("limit 必须在 1..200 之间。")

    start_ts: str | None = None
    end_ts: str | None = None
    if anchor_ts is not None and anchor_ts.strip():
        anchor_dt = _parse_utc_iso(anchor_ts)
        delta = timedelta(minutes=window_minutes)
        start_ts = _fmt_utc_iso(anchor_dt - delta)
        end_ts = _fmt_utc_iso(anchor_dt + delta)

    ev_clauses = ["LOWER(host) = LOWER(?)"]
    ev_params: list[Any] = [cleaned_host]
    al_clauses = ["LOWER(host) = LOWER(?)"]
    al_params: list[Any] = [cleaned_host]

    if start_ts is not None and end_ts is not None:
        ev_clauses.extend(("ts >= ?", "ts <= ?"))
        ev_params.extend((start_ts, end_ts))
        al_clauses.extend(("ts >= ?", "ts <= ?"))
        al_params.extend((start_ts, end_ts))

    clean_eids = [int(e) for e in event_ids] if event_ids else []
    if clean_eids:
        placeholders = ", ".join("?" for _ in clean_eids)
        ev_clauses.append(f"event_id IN ({placeholders})")
        ev_params.extend(clean_eids)

    try:
        with closing(_open_readonly(db)) as conn:
            ev_rows = conn.execute(
                f"SELECT ts, host, source, event_id, user_name, image, command_line, "
                f"process_guid, target_filename, dest_ip, dest_port, dns_query, "
                f"target_object, target_image, granted_access, source_ip, logon_type, "
                f"service_name, task_name "
                f"FROM events WHERE {' AND '.join(ev_clauses)} ORDER BY ts ASC, id ASC",
                ev_params,
            ).fetchall()
            al_rows = conn.execute(
                f"SELECT alert_id, ts, os, host, rule_id, rule_title, severity, status, "
                f"tags_json, process_guid, image, command_line, dest_ip "
                f"FROM alerts WHERE {' AND '.join(al_clauses)} ORDER BY ts ASC, id ASC",
                al_params,
            ).fetchall()
    except sqlite3.Error as exc:
        raise StorageError(f"查询主机时间线失败：{exc}") from exc

    timeline: list[dict[str, Any]] = [_summarize_event_row(r) for r in ev_rows]
    for row in al_rows:
        al = _row_to_alert(row)
        timeline.append({
            "kind": "alert", "ts": al["ts"], "host": al["host"],
            "alert_id": al["alert_id"], "severity": al["severity"], "process_guid": al["process_guid"],
            "summary": f"[{al['severity']}] {al['alert_id']} {al['rule_title']}",
        })

    # 先按时间戳排序，同时刻事件优先于告警，便于还原因果顺序
    timeline.sort(key=lambda item: (str(item.get("ts") or ""), 0 if item["kind"] == "event" else 1))
    total = len(timeline)
    returned_items = timeline[:limit]
    return {
        "host": cleaned_host,
        "start_ts": start_ts,
        "end_ts": end_ts,
        "window_minutes": window_minutes if start_ts is not None else None,
        "event_ids": clean_eids,
        "total": total,
        "event_count": len(ev_rows),
        "alert_count": len(al_rows),
        "returned": len(returned_items),
        "truncated": total > len(returned_items),
        "items": returned_items,
    }


def _classify_lateral_event(ev: dict[str, Any]) -> tuple[str, str, str] | None:
    """识别高信号横向移动事件，返回 (method, src_node, dst_node)。"""
    eid = ev.get("event_id")
    host = str(ev.get("host") or "-")
    src_ip = str(ev.get("source_ip") or "").strip()
    dest_ip = str(ev.get("dest_ip") or "").strip()
    dest_port = ev.get("dest_port")
    logon_type = str(ev.get("logon_type") or "").strip()
    cmd_blob = f"{ev.get('image') or ''} {ev.get('command_line') or ''}".lower()

    if eid in (4624, 4625):
        if logon_type in {"3", "10"} or src_ip.lower() not in _LOOPBACK_IPS:
            tag = "network_logon" if logon_type == "3" else ("rdp_logon" if logon_type == "10" else "remote_logon")
            return (f"{eid}:{tag}", src_ip or "unknown_src", host)
        return None
    if eid == 4648:
        return ("4648:explicit_creds", src_ip or host, dest_ip or host)
    if eid == 7045:
        return ("7045:service_install", src_ip or host, host)
    if eid == 4698:
        return ("4698:scheduled_task", src_ip or host, host)
    if eid == 3:
        if dest_ip.lower() not in _LOOPBACK_IPS and isinstance(dest_port, int) and dest_port in _LATERAL_PORTS:
            return (f"3:port_{dest_port}", host, dest_ip)
        return None
    if eid == 1:
        matched = next((t for t in _LATERAL_CMD_TERMS if t in cmd_blob), None)
        if matched is not None:
            return (f"1:{matched}", host, dest_ip or host)
    return None


def correlate_lateral_movement(
    db: RoveDatabase,
    *,
    host: str | None = None,
    source_ip: str | None = None,
    user_name: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """关联远程登录、显式凭据、远程服务/任务与横向工具，提取跳板关系摘要。"""
    if not (1 <= limit <= 200):
        raise ValueError("limit 必须在 1..200 之间。")

    eid_ph = ", ".join("?" for _ in _LATERAL_EIDS)
    clauses = [f"event_id IN ({eid_ph})"]
    params: list[Any] = list(_LATERAL_EIDS)

    if host and host.strip():
        clauses.append("LOWER(host) = LOWER(?)")
        params.append(host.strip())
    if source_ip and source_ip.strip():
        clauses.append("LOWER(source_ip) = LOWER(?)")
        params.append(source_ip.strip())
    if user_name and user_name.strip():
        clauses.append("LOWER(user_name) LIKE LOWER(?) ESCAPE '\\'")
        params.append(_like_pattern(user_name.strip()))

    try:
        with closing(_open_readonly(db)) as conn:
            rows = conn.execute(
                f"SELECT ts, host, event_id, user_name, image, command_line, process_guid, "
                f"dest_ip, dest_port, source_ip, logon_type, service_name, task_name "
                f"FROM events WHERE {' AND '.join(clauses)} ORDER BY ts ASC, id ASC",
                params,
            ).fetchall()
    except sqlite3.Error as exc:
        raise StorageError(f"横向移动关联查询失败：{exc}") from exc

    signals: list[dict[str, Any]] = []
    hops_map: dict[tuple[str, str], dict[str, Any]] = {}
    affected_hosts: set[str] = set()
    users: set[str] = set()
    source_ips: set[str] = set()

    for row in rows:
        ev = dict(row)
        classified = _classify_lateral_event(ev)
        if classified is None:
            continue
        method, src_node, dst_node = classified
        ts = str(ev.get("ts") or "")
        user = str(ev.get("user_name") or "").strip()
        ev_host = str(ev.get("host") or "").strip()
        ev_src_ip = str(ev.get("source_ip") or "").strip()

        if ev_host:
            affected_hosts.add(ev_host)
        if user:
            users.add(user)
        if ev_src_ip and ev_src_ip.lower() not in _LOOPBACK_IPS:
            source_ips.add(ev_src_ip)

        edge = hops_map.setdefault(
            (src_node, dst_node),
            {"source": src_node, "target": dst_node, "methods": set(), "users": set(), "count": 0, "first_ts": ts, "last_ts": ts},
        )
        edge["methods"].add(method)
        if user:
            edge["users"].add(user)
        edge["count"] += 1
        edge["last_ts"] = ts

        signals.append({
            "ts": ts, "method": method, "source": src_node, "target": dst_node,
            "host": ev_host, "event_id": ev["event_id"], "user_name": user or None,
            "service_name": ev.get("service_name"), "task_name": ev.get("task_name"),
            "command_line": ev.get("command_line"),
        })

    hops = [
        {
            "source": e["source"], "target": e["target"],
            "methods": sorted(e["methods"]), "users": sorted(e["users"]),
            "count": e["count"], "first_ts": e["first_ts"], "last_ts": e["last_ts"],
        }
        for e in hops_map.values()
    ]
    total = len(signals)
    returned_signals = signals[:limit]
    return {
        "total": total,
        "returned": len(returned_signals),
        "truncated": total > len(returned_signals),
        "affected_hosts": sorted(affected_hosts),
        "users": sorted(users),
        "source_ips": sorted(source_ips),
        "hops": hops,
        "signals": returned_signals,
    }
