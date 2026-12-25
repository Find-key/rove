"""离线 JSON/JSONL 文件读取与归一化入库入口。"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

from rove.storage.db import IngestStats, RoveDatabase, StorageError
from rove.storage.normalizers import (
    extract_alert_records,
    normalize_ioc_record,
    normalize_sysmon_event,
)

__all__ = [
    "extract_alert_records",
    "ingest_alerts",
    "ingest_events",
    "ingest_iocs",
    "normalize_ioc_record",
    "normalize_sysmon_event",
]

_T = TypeVar("_T")


def _iter_json_items(path: Path) -> list[tuple[int, dict[str, Any] | None, str | None]]:
    """读取 UTF-8 JSON 数组、单对象或 JSONL，返回 (行号/序号, 对象, 错误文本)。"""
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise StorageError(f"导入文件不存在：{resolved}")
    if not resolved.is_file():
        raise StorageError(f"导入路径不是普通文件：{resolved}")

    try:
        content = resolved.read_text(encoding="utf-8").removeprefix("\ufeff")
    except (OSError, UnicodeDecodeError) as exc:
        raise StorageError(f"无法以 UTF-8 读取导入文件 ({resolved}): {type(exc).__name__}") from exc

    stripped = content.strip()
    if not stripped:
        return []

    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return [(exc.lineno, None, f"JSON 数组解析失败：{exc.msg}")]
        if not isinstance(loaded, list):
            return [(1, None, "JSON 顶层不是数组")]
        return [
            (idx, item, None) if isinstance(item, dict) else (idx, None, f"第 {idx} 项不是 JSON 对象")
            for idx, item in enumerate(loaded, start=1)
        ]

    try:
        whole = json.loads(stripped)
    except json.JSONDecodeError:
        whole = None
    if isinstance(whole, dict):
        return [(1, whole, None)]

    results: list[tuple[int, dict[str, Any] | None, str | None]] = []
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            results.append((lineno, None, f"JSONL 解析失败：{exc.msg}"))
            continue
        if not isinstance(parsed, dict):
            results.append((lineno, None, "JSONL 行不是 JSON 对象"))
            continue
        results.append((lineno, parsed, None))
    return results


def _ingest_file(
    db: RoveDatabase,
    path: Path,
    parse_item: Callable[[Mapping[str, Any]], Sequence[_T]],
    writer: Callable[[Sequence[_T]], tuple[int, int]],
) -> IngestStats:
    """通用离线 JSON/JSONL 导入流程：初始化/迁移表结构、归一化、统计成功/跳过/失败。"""
    db.init_schema()
    records: list[_T] = []
    errors: list[str] = []
    for lineno, item, parse_err in _iter_json_items(path):
        if parse_err is not None or item is None:
            errors.append(f"第 {lineno} 项：{parse_err}")
            continue
        try:
            records.extend(parse_item(item))
        except ValueError as exc:
            errors.append(f"第 {lineno} 项：{exc}")
    imported, skipped = writer(records)
    return IngestStats(imported=imported, skipped=skipped, failed=len(errors), errors=errors)


def ingest_events(db: RoveDatabase, path: Path) -> IngestStats:
    """导入离线 Sysmon / Windows Security JSON/JSONL 文件到 events 表。"""
    return _ingest_file(db, path, lambda item: (normalize_sysmon_event(item),), db.insert_events)


def ingest_alerts(db: RoveDatabase, path: Path) -> IngestStats:
    """导入离线 Zircolite / Hayabusa / Chainsaw / Sigma 告警文件到 alerts 表。"""
    return _ingest_file(db, path, extract_alert_records, db.insert_alerts)


def ingest_iocs(db: RoveDatabase, path: Path) -> IngestStats:
    """导入离线 IOC JSON/JSONL 文件到 iocs 表。"""
    return _ingest_file(db, path, lambda item: (normalize_ioc_record(item),), db.insert_iocs)
