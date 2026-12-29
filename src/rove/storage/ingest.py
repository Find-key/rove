"""离线 JSON/JSONL/CSV/TXT 流式读取与分批归一化入库入口。"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

from rove.storage.db import IngestStats, IOCRecord, IOCType, RoveDatabase, StorageError
from rove.storage.normalizers import (
    extract_alert_records,
    normalize_ioc_record,
    normalize_sysmon_event,
)

__all__ = [
    "DEFAULT_INGEST_BATCH_SIZE", "extract_alert_records", "infer_ioc_type",
    "ingest_alerts", "ingest_events", "ingest_iocs",
    "normalize_ioc_record", "normalize_sysmon_event",
]

DEFAULT_INGEST_BATCH_SIZE = 2000
_T = TypeVar("_T")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$")


def _validate_file(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise StorageError(f"导入文件不存在：{resolved}")
    if not resolved.is_file():
        raise StorageError(f"导入路径不是普通文件：{resolved}")
    return resolved


def _validate_batch_size(batch_size: int) -> None:
    if batch_size <= 0:
        raise ValueError("batch_size 必须为正整数（>= 1）。")


def _iter_jsonl_lines(
    lines: Iterator[str], start_lineno: int
) -> Iterator[tuple[int, dict[str, Any] | None, str | None]]:
    for lineno, raw_line in enumerate(lines, start=start_lineno):
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            yield lineno, None, f"JSONL 解析失败：{exc.msg}"
            continue
        if isinstance(parsed, dict):
            yield lineno, parsed, None
        else:
            yield lineno, None, "JSONL 行不是 JSON 对象"


def _stream_json_items(path: Path) -> Iterator[tuple[int, dict[str, Any] | None, str | None]]:
    """流式读取 UTF-8 JSONL、JSON 数组或多行单对象，避免大文件一次性载入内存。"""
    resolved = _validate_file(path)
    try:
        with resolved.open("r", encoding="utf-8") as fh:
            first_lineno = 0
            first_line = ""
            for lineno, raw_line in enumerate(fh, start=1):
                cleaned = raw_line.removeprefix("\ufeff") if lineno == 1 else raw_line
                if cleaned.strip():
                    first_lineno, first_line = lineno, cleaned
                    break
            if not first_line:
                return

            stripped_first = first_line.strip()
            if stripped_first.startswith("["):
                try:
                    loaded = json.loads(first_line + fh.read())
                except json.JSONDecodeError as exc:
                    yield exc.lineno, None, f"JSON 数组解析失败：{exc.msg}"
                    return
                if not isinstance(loaded, list):
                    yield 1, None, "JSON 顶层不是数组"
                    return
                for idx, item in enumerate(loaded, start=1):
                    yield (idx, item, None) if isinstance(item, dict) else (idx, None, f"第 {idx} 项不是 JSON 对象")
                return

            # 优先按 JSONL 逐行解析；首行以 { 开头且解析失败时回退兼容多行单 JSON 对象
            try:
                first_parsed = json.loads(stripped_first)
            except json.JSONDecodeError as first_exc:
                if stripped_first.startswith("{"):
                    rest = fh.read()
                    try:
                        whole = json.loads(first_line + rest)
                    except json.JSONDecodeError:
                        yield first_lineno, None, f"JSONL 解析失败：{first_exc.msg}"
                        yield from _iter_jsonl_lines(iter(rest.splitlines()), first_lineno + 1)
                        return
                    yield (first_lineno, whole, None) if isinstance(whole, dict) else (first_lineno, None, "JSON 顶层不是对象")
                    return
                yield first_lineno, None, f"JSONL 解析失败：{first_exc.msg}"
            else:
                yield (first_lineno, first_parsed, None) if isinstance(first_parsed, dict) else (first_lineno, None, "JSONL 行不是 JSON 对象")

            yield from _iter_jsonl_lines(fh, first_lineno + 1)
    except (OSError, UnicodeDecodeError) as exc:
        raise StorageError(f"无法以 UTF-8 读取导入文件 ({resolved}): {type(exc).__name__}") from exc


def _flush_batch(
    batch: list[_T],
    writer: Callable[[Sequence[_T]], tuple[int, int]],
) -> tuple[int, int]:
    if not batch:
        return 0, 0
    imp, skp = writer(batch)
    batch.clear()
    return imp, skp


def _ingest_file(
    db: RoveDatabase,
    path: Path,
    parse_item: Callable[[Mapping[str, Any]], Sequence[_T]],
    writer: Callable[[Sequence[_T]], tuple[int, int]],
    *,
    batch_size: int = DEFAULT_INGEST_BATCH_SIZE,
) -> IngestStats:
    """通用流式分批导入流程：按 batch_size 提交事务并汇总成功/跳过/失败。"""
    _validate_batch_size(batch_size)
    db.init_schema()
    batch: list[_T] = []
    errors: list[str] = []
    imported = 0
    skipped = 0

    for lineno, item, parse_err in _stream_json_items(path):
        if parse_err is not None or item is None:
            errors.append(f"第 {lineno} 项：{parse_err}")
            continue
        try:
            batch.extend(parse_item(item))
        except ValueError as exc:
            errors.append(f"第 {lineno} 项：{exc}")
            continue
        if len(batch) >= batch_size:
            imp, skp = _flush_batch(batch, writer)
            imported += imp
            skipped += skp

    imp, skp = _flush_batch(batch, writer)
    imported += imp
    skipped += skp
    return IngestStats(imported=imported, skipped=skipped, failed=len(errors), errors=errors)


def infer_ioc_type(indicator: str) -> IOCType:
    """基于纯标准库规则推断 IOC 类型，无法识别时抛出明确 ValueError。"""
    cleaned = indicator.strip()
    if not cleaned:
        raise ValueError("IOC 指标不能为空。")
    lower = cleaned.lower()
    if lower.startswith(("http://", "https://")):
        return "url"
    try:
        ipaddress.ip_address(cleaned)
        return "ip"
    except ValueError:
        pass
    if _HEX_RE.match(cleaned):
        if len(cleaned) == 64:
            return "sha256"
        if len(cleaned) == 40:
            return "sha1"
        if len(cleaned) == 32:
            return "md5"
    if _DOMAIN_RE.match(cleaned):
        return "domain"
    raise ValueError(f"无法推断 IOC 类型：{indicator!r}")


def _ingest_iocs_csv(db: RoveDatabase, resolved: Path, batch_size: int) -> IngestStats:
    db.init_schema()
    batch: list[IOCRecord] = []
    errors: list[str] = []
    imported = 0
    skipped = 0
    try:
        with resolved.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames:
                return IngestStats()
            for lineno, raw_row in enumerate(reader, start=2):
                norm_row = {str(k).strip().lower(): (v or "").strip() for k, v in raw_row.items() if k is not None}
                indicator = norm_row.get("indicator") or norm_row.get("value") or norm_row.get("ioc") or ""
                if not indicator:
                    errors.append(f"第 {lineno} 行：缺少 indicator/value/ioc 列值")
                    continue
                raw_type = norm_row.get("ioc_type") or norm_row.get("type") or ""
                try:
                    ioc_type = raw_type.lower() if raw_type else infer_ioc_type(indicator)
                    rec = normalize_ioc_record(
                        {
                            "indicator": indicator,
                            "ioc_type": ioc_type,
                            "threat_label": norm_row.get("threat_label") or norm_row.get("label") or norm_row.get("malware") or "",
                            "confidence": norm_row.get("confidence") or "medium",
                            "source": norm_row.get("source") or resolved.name,
                        }
                    )
                except ValueError as exc:
                    errors.append(f"第 {lineno} 行：{exc}")
                    continue
                batch.append(rec)
                if len(batch) >= batch_size:
                    imp, skp = _flush_batch(batch, db.insert_iocs)
                    imported += imp
                    skipped += skp
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise StorageError(f"无法读取 IOC CSV 文件 ({resolved}): {exc}") from exc

    imp, skp = _flush_batch(batch, db.insert_iocs)
    return IngestStats(imported=imported + imp, skipped=skipped + skp, failed=len(errors), errors=errors)


def _ingest_iocs_txt(db: RoveDatabase, resolved: Path, batch_size: int) -> IngestStats:
    db.init_schema()
    batch: list[IOCRecord] = []
    errors: list[str] = []
    imported = 0
    skipped = 0
    try:
        with resolved.open("r", encoding="utf-8-sig") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    ioc_type = infer_ioc_type(line)
                    rec = normalize_ioc_record(
                        {"indicator": line, "ioc_type": ioc_type, "source": resolved.name}
                    )
                except ValueError as exc:
                    errors.append(f"第 {lineno} 行：{exc}")
                    continue
                batch.append(rec)
                if len(batch) >= batch_size:
                    imp, skp = _flush_batch(batch, db.insert_iocs)
                    imported += imp
                    skipped += skp
    except (OSError, UnicodeDecodeError) as exc:
        raise StorageError(f"无法读取 IOC TXT 文件 ({resolved}): {exc}") from exc

    imp, skp = _flush_batch(batch, db.insert_iocs)
    return IngestStats(imported=imported + imp, skipped=skipped + skp, failed=len(errors), errors=errors)


def ingest_events(db: RoveDatabase, path: Path, *, batch_size: int = DEFAULT_INGEST_BATCH_SIZE) -> IngestStats:
    """流式分批导入离线 Sysmon / Windows Security JSON/JSONL 文件到 events 表。"""
    return _ingest_file(
        db, path, lambda item: (normalize_sysmon_event(item),), db.insert_events, batch_size=batch_size
    )


def ingest_alerts(db: RoveDatabase, path: Path, *, batch_size: int = DEFAULT_INGEST_BATCH_SIZE) -> IngestStats:
    """流式分批导入离线 Zircolite / Hayabusa / Chainsaw / Sigma 告警文件到 alerts 表。"""
    return _ingest_file(db, path, extract_alert_records, db.insert_alerts, batch_size=batch_size)


def ingest_iocs(db: RoveDatabase, path: Path, *, batch_size: int = DEFAULT_INGEST_BATCH_SIZE) -> IngestStats:
    """流式分批导入离线 IOC 文件（支持 JSON/JSONL、CSV 与纯文本 TXT）。"""
    _validate_batch_size(batch_size)
    resolved = _validate_file(path)
    suffix = resolved.suffix.lower()
    if suffix == ".csv":
        return _ingest_iocs_csv(db, resolved, batch_size)
    if suffix == ".txt":
        return _ingest_iocs_txt(db, resolved, batch_size)
    return _ingest_file(
        db, resolved, lambda item: (normalize_ioc_record(item),), db.insert_iocs, batch_size=batch_size
    )
