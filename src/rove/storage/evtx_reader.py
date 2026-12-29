"""原生 Windows .evtx 二进制日志流式读取器与目录批量导入器。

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

DEFAULT_EVTX_BATCH_SIZE = 2000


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


def ingest_evtx(
    db: RoveDatabase,
    path: Path,
    *,
    batch_size: int = DEFAULT_EVTX_BATCH_SIZE,
) -> IngestStats:
    """将原生 Windows .evtx 二进制日志流式分批归一化并幂等写入 events 表。"""
    if batch_size <= 0:
        raise ValueError("batch_size 必须为正整数（>= 1）。")
    db.init_schema()
    batch: list[EventRecord] = []
    errors: list[str] = []
    imported = 0
    skipped = 0

    for idx, item, parse_err in _iter_evtx_json_records(path):
        if parse_err is not None or item is None:
            errors.append(f"第 {idx} 条：{parse_err}")
            continue
        try:
            batch.append(normalize_sysmon_event(item))
        except ValueError as exc:
            errors.append(f"第 {idx} 条：{exc}")
            continue
        if len(batch) >= batch_size:
            imp, skp = db.insert_events(batch)
            imported += imp
            skipped += skp
            batch.clear()

    if batch:
        imp, skp = db.insert_events(batch)
        imported += imp
        skipped += skp
    return IngestStats(imported=imported, skipped=skipped, failed=len(errors), errors=errors)


def ingest_evtx_dir(
    db: RoveDatabase,
    dir_path: Path,
    *,
    batch_size: int = DEFAULT_EVTX_BATCH_SIZE,
) -> IngestStats:
    """递归导入目录下的全部 .evtx 文件，拦截目录外符号链接并隔离单文件损坏。"""
    if batch_size <= 0:
        raise ValueError("batch_size 必须为正整数（>= 1）。")
    resolved_dir = dir_path.expanduser().resolve()
    if not resolved_dir.exists():
        raise StorageError(f"EVTX 目录不存在：{resolved_dir}")
    if not resolved_dir.is_dir():
        raise StorageError(f"EVTX 路径不是目录：{resolved_dir}")

    candidates = sorted(
        (p for p in resolved_dir.rglob("*") if p.suffix.lower() == ".evtx"),
        key=lambda p: str(p).lower(),
    )
    if not candidates:
        raise StorageError(f"目录下未找到任何 .evtx 文件：{resolved_dir}")

    imported = 0
    skipped = 0
    failed = 0
    errors: list[str] = []

    for candidate in candidates:
        resolved_file = candidate.resolve()
        # 目录边界防御：拒绝通过符号链接逃逸到目标目录之外的 .evtx
        if not resolved_file.is_relative_to(resolved_dir):
            failed += 1
            errors.append(f"{candidate.name}：拒绝目录外符号链接逃逸 ({resolved_file})")
            continue
        if not resolved_file.is_file():
            failed += 1
            errors.append(f"{candidate.name}：目标不是普通文件")
            continue
        try:
            stats = ingest_evtx(db, resolved_file, batch_size=batch_size)
        except StorageError as exc:
            failed += 1
            errors.append(f"{candidate.name}：{exc}")
            continue
        imported += stats.imported
        skipped += stats.skipped
        failed += stats.failed
        errors.extend(f"{candidate.name}: {err}" for err in stats.errors)

    return IngestStats(imported=imported, skipped=skipped, failed=failed, errors=errors)
