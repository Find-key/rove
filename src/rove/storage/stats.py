"""Phase 6 离线研判库只读统计概览查询模块（零 Token 本地快查）。"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from typing import Any

from rove.storage.db import RoveDatabase, StorageError
from rove.storage.queries import _open_readonly

_MAX_HOSTS = 50


def query_db_stats(db: RoveDatabase, *, top_n: int = 10) -> dict[str, Any]:
    """以只读 URI 模式聚合离线 SQLite 研判库的数据规模、主机与事件分布。"""
    if top_n <= 0:
        raise ValueError("top_n 必须为正整数（>= 1）。")

    try:
        with closing(_open_readonly(db)) as conn:
            event_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            alert_count = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            ioc_count = int(conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0])

            host_count = int(
                conn.execute(
                    "SELECT COUNT(DISTINCT LOWER(host)) FROM ("
                    "SELECT host FROM events WHERE host != '' "
                    "UNION SELECT host FROM alerts WHERE host != '')"
                ).fetchone()[0]
            )
            host_rows = conn.execute(
                "SELECT DISTINCT host FROM ("
                "SELECT host FROM events WHERE host != '' "
                "UNION SELECT host FROM alerts WHERE host != '') "
                "ORDER BY LOWER(host) ASC LIMIT ?",
                (_MAX_HOSTS,),
            ).fetchall()

            ts_row = conn.execute("SELECT MIN(ts), MAX(ts) FROM events WHERE ts != ''").fetchone()
            alert_ts_row = conn.execute("SELECT MIN(ts), MAX(ts) FROM alerts WHERE ts != ''").fetchone()
            min_candidates = [v for v in (ts_row[0], alert_ts_row[0]) if v]
            max_candidates = [v for v in (ts_row[1], alert_ts_row[1]) if v]

            eid_rows = conn.execute(
                "SELECT event_id, COUNT(*) AS cnt FROM events "
                "WHERE event_id IS NOT NULL GROUP BY event_id ORDER BY cnt DESC, event_id ASC LIMIT ?",
                (top_n,),
            ).fetchall()
            sev_rows = conn.execute(
                "SELECT LOWER(severity) AS sev, COUNT(*) AS cnt FROM alerts "
                "GROUP BY LOWER(severity) ORDER BY cnt DESC, sev ASC"
            ).fetchall()
            status_rows = conn.execute(
                "SELECT LOWER(status) AS st, COUNT(*) AS cnt FROM alerts "
                "GROUP BY LOWER(status) ORDER BY cnt DESC, st ASC"
            ).fetchall()
            ioc_rows = conn.execute(
                "SELECT LOWER(ioc_type) AS tp, COUNT(*) AS cnt FROM iocs "
                "GROUP BY LOWER(ioc_type) ORDER BY cnt DESC, tp ASC"
            ).fetchall()
    except sqlite3.Error as exc:
        raise StorageError(f"统计离线数据库概览失败：{exc}") from exc

    return {
        "db_path": str(db.db_path),
        "counts": {"events": event_count, "alerts": alert_count, "iocs": ioc_count},
        "host_count": host_count,
        "hosts": [str(r[0]) for r in host_rows],
        "hosts_truncated": host_count > len(host_rows),
        "time_range": {
            "min_ts": min(min_candidates) if min_candidates else None,
            "max_ts": max(max_candidates) if max_candidates else None,
        },
        "top_event_ids": [{"event_id": int(r[0]), "count": int(r[1])} for r in eid_rows],
        "alert_severities": {str(r[0]): int(r[1]) for r in sev_rows},
        "alert_statuses": {str(r[0]): int(r[1]) for r in status_rows},
        "ioc_types": {str(r[0]): int(r[1]) for r in ioc_rows},
    }
