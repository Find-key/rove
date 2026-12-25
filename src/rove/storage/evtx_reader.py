"""原生 Windows .evtx 二进制日志读取器。

本模块是 Rove 仓库中唯一允许导入外部 `evtx` 解析包的模块。
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import evtx

from rove.storage.db import EventRecord, IngestStats, RoveDatabase, StorageError
from rove.storage.normalizers import normalize_sysmon_event


def _iter_evtx_json_records(path: Path) -> Iterator[tuple[int, dict[str, Any] | None, str | None]]:
    """逐条流式读取 .evtx 并解析为 JSON 对象；单条解析失败时返回错误文本不吞错。"""
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise StorageError(f"EVTX 文件不存在：{resolved}")
    if not resolved.is_file():
        raise StorageError(f"EVTX 路径不是普通文件：{resolved}")

    try:
        parser = evtx.PyEvtxParser(str(resolved))
        iterator = parser.records_json()
    except Exception as exc:  # noqa: BLE001
        raise StorageError(f"无法解析 EVTX 文件 ({resolved}): {type(exc).__name__}: {exc}") from exc

    idx = 0
    while True:
        try:
            entry = next(iterator)
        except StopIteration:
            break
        except Exception as exc:  # noqa: BLE001
            idx += 1
            yield idx, None, f"EVTX 记录读取失败（{type(exc).__name__}）：{exc}"
            continue

        idx += 1
        raw_data = entry.get("data") if isinstance(entry, dict) else entry
        if isinstance(raw_data, dict):
            yield idx, raw_data, None
            continue
        if isinstance(raw_data, str):
            try:
                parsed = json.loads(raw_data)
            except json.JSONDecodeError as exc:
                yield idx, None, f"EVTX JSON 解码失败：{exc.msg}"
                continue
            if isinstance(parsed, dict):
                yield idx, parsed, None
            else:
                yield idx, None, "EVTX 记录 JSON 顶层不是对象"
            continue
        yield idx, None, f"不支持的 EVTX 记录类型：{type(raw_data).__name__}"


def ingest_evtx(db: RoveDatabase, path: Path) -> IngestStats:
    """将原生 Windows .evtx 二进制日志归一化并幂等写入 events 表。"""
    db.init_schema()
    records: list[EventRecord] = []
    errors: list[str] = []

    for idx, item, parse_err in _iter_evtx_json_records(path):
        if parse_err is not None or item is None:
            errors.append(f"第 {idx} 条：{parse_err}")
            continue
        try:
            records.append(normalize_sysmon_event(item))
        except ValueError as exc:
            errors.append(f"第 {idx} 条：{exc}")

    imported, skipped = db.insert_events(records)
    return IngestStats(imported=imported, skipped=skipped, failed=len(errors), errors=errors)
