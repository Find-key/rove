"""基于标准库 sqlite3 的只读进程树还原（含成环检测与节点上限）。"""

from __future__ import annotations

import sqlite3
from collections import deque
from contextlib import closing
from typing import Any

from rove.storage.db import RoveDatabase, StorageError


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


def _row_to_proc_node(row: sqlite3.Row, *, depth: int, placeholder: bool = False) -> dict[str, Any]:
    return {
        "process_guid": row["process_guid"],
        "parent_guid": row["parent_guid"],
        "process_id": row["process_id"],
        "host": row["host"],
        "ts": row["ts"],
        "user_name": row["user_name"],
        "image": row["image"],
        "command_line": row["command_line"],
        "hashes": row["hashes"],
        "depth": depth,
        "placeholder": placeholder,
    }


def _find_anchor(
    conn: sqlite3.Connection,
    *,
    process_guid: str | None,
    host: str | None,
    process_id: int | None,
) -> sqlite3.Row | None:
    clauses: list[str] = []
    params: list[Any] = []
    if process_guid and process_guid.strip():
        clauses.append("LOWER(process_guid) = LOWER(?)")
        params.append(process_guid.strip())
    elif process_id is not None:
        clauses.append("process_id = ?")
        params.append(process_id)
    if host and host.strip():
        clauses.append("LOWER(host) = LOWER(?)")
        params.append(host.strip())

    where_sql = " AND ".join(clauses)
    return conn.execute(
        f"SELECT * FROM events WHERE {where_sql} "
        "ORDER BY CASE WHEN event_id = 1 THEN 0 ELSE 1 END, ts ASC, id ASC LIMIT 1",
        params,
    ).fetchone()


def _find_by_guid(conn: sqlite3.Connection, guid: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM events WHERE LOWER(process_guid) = LOWER(?) "
        "ORDER BY CASE WHEN event_id = 1 THEN 0 ELSE 1 END, ts ASC, id ASC LIMIT 1",
        (guid,),
    ).fetchone()


def _trace_ancestors(
    conn: sqlite3.Connection,
    anchor: sqlite3.Row,
    visited: set[str],
    *,
    max_depth: int,
    max_nodes: int,
) -> tuple[list[dict[str, Any]], bool, bool]:
    """沿 parent_guid 向上追溯父进程链，返回 (父链, 是否成环, 是否截断)。"""
    ancestors_rev: list[dict[str, Any]] = []
    cycle_detected = False
    truncated = False
    current = anchor

    for _ in range(max_depth):
        parent_guid = str(current["parent_guid"] or "").lower()
        if not parent_guid:
            break
        if parent_guid in visited:
            cycle_detected = True
            break
        parent_row = _find_by_guid(conn, parent_guid)
        if parent_row is None:
            if current["parent_image"]:
                ancestors_rev.append(
                    {
                        "process_guid": parent_guid,
                        "parent_guid": "",
                        "process_id": None,
                        "host": current["host"],
                        "ts": "",
                        "user_name": "",
                        "image": current["parent_image"],
                        "command_line": current["parent_command_line"],
                        "hashes": "",
                        "depth": -(len(ancestors_rev) + 1),
                        "placeholder": True,
                    }
                )
            break
        if len(ancestors_rev) + 1 >= max_nodes:
            truncated = True
            break
        visited.add(parent_guid)
        ancestors_rev.append(_row_to_proc_node(parent_row, depth=-(len(ancestors_rev) + 1)))
        current = parent_row

    return list(reversed(ancestors_rev)), cycle_detected, truncated


def build_process_tree(
    db: RoveDatabase,
    *,
    process_guid: str | None = None,
    host: str | None = None,
    process_id: int | None = None,
    max_depth: int = 6,
    max_nodes: int = 100,
) -> dict[str, Any]:
    """向上追溯父链并向下 BFS 展开子进程树（带成环检测、节点上限与关联行为摘要）。"""
    if not (process_guid and process_guid.strip()) and process_id is None:
        raise ValueError("必须提供 process_guid 或 process_id。")

    try:
        with closing(_open_readonly(db)) as conn:
            anchor = _find_anchor(conn, process_guid=process_guid, host=host, process_id=process_id)
            if anchor is None:
                return {"found": False, "ancestors": [], "target": None, "descendants": [], "related_activity": []}

            anchor_guid = str(anchor["process_guid"] or "").lower()
            visited: set[str] = {anchor_guid} if anchor_guid else set()
            ancestors, cycle_detected, truncated = _trace_ancestors(
                conn, anchor, visited, max_depth=max_depth, max_nodes=max_nodes
            )
            target_node = _row_to_proc_node(anchor, depth=0)
            node_count = len(ancestors) + 1

            descendants: list[dict[str, Any]] = []
            tree_guids: list[str] = [anchor_guid] if anchor_guid else []
            queue: deque[tuple[str, int]] = deque([(anchor_guid, 0)] if anchor_guid else [])
            while queue:
                cur_guid, cur_depth = queue.popleft()
                if cur_depth >= max_depth:
                    continue
                child_rows = conn.execute(
                    "SELECT * FROM events WHERE LOWER(parent_guid) = LOWER(?) "
                    "ORDER BY CASE WHEN event_id = 1 THEN 0 ELSE 1 END, ts ASC, id ASC",
                    (cur_guid,),
                ).fetchall()
                seen_in_batch: set[str] = set()
                for child in child_rows:
                    cguid = str(child["process_guid"] or "").lower()
                    if not cguid or cguid in seen_in_batch:
                        continue
                    seen_in_batch.add(cguid)
                    if cguid in visited:
                        cycle_detected = True
                        continue
                    if node_count >= max_nodes:
                        truncated = True
                        queue.clear()
                        break
                    visited.add(cguid)
                    node_count += 1
                    tree_guids.append(cguid)
                    descendants.append(_row_to_proc_node(child, depth=cur_depth + 1))
                    queue.append((cguid, cur_depth + 1))

            related_activity: list[dict[str, Any]] = []
            if tree_guids:
                placeholders = ", ".join("?" for _ in tree_guids)
                act_rows = conn.execute(
                    f"SELECT ts, event_id, process_guid, image, target_filename, dest_ip, dest_port, dns_query, hashes "
                    f"FROM events WHERE LOWER(process_guid) IN ({placeholders}) "
                    "AND (event_id != 1 OR dest_ip != '' OR target_filename != '' OR dns_query != '') "
                    "ORDER BY ts ASC, id ASC LIMIT 50",
                    tree_guids,
                ).fetchall()
                related_activity = [dict(r) for r in act_rows]
    except sqlite3.Error as exc:
        raise StorageError(f"构建进程树失败：{exc}") from exc

    return {
        "found": True,
        "ancestors": ancestors,
        "target": target_node,
        "descendants": descendants,
        "related_activity": related_activity,
        "cycle_detected": cycle_detected,
        "truncated": truncated,
        "node_count": node_count,
    }
