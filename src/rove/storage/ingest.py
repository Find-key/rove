"""离线 Sysmon、Zircolite/Sigma 告警与 IOC 的 JSON/JSONL 归一化导入器。"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

from rove.storage.db import (
    AlertRecord,
    EventRecord,
    IngestStats,
    IOCRecord,
    IOCType,
    RoveDatabase,
    StorageError,
)

_VALID_IOC_TYPES: frozenset[str] = frozenset({"sha256", "md5", "sha1", "ip", "domain", "url"})
_SEVERITY_MAP: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "med": "medium",
    "low": "low",
    "informational": "informational",
    "info": "informational",
}


def _to_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def _sha256_short(text: str, length: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:length]


def _pick(mapping: Mapping[str, Any], *keys: str) -> Any:
    """按候选键名顺序读取首个非空值（不区分大小写）。"""
    lower_map = {str(k).lower(): v for k, v in mapping.items()}
    for key in keys:
        val = lower_map.get(key.lower())
        if val is not None and val != "":
            return val
    return None


def _to_str(val: Any) -> str:
    if val is None:
        return ""
    return str(val).strip()


def _to_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    if isinstance(val, int):
        return val
    text = str(val).strip()
    if text.isdigit():
        return int(text)
    raise ValueError(f"无法解析整数值：{val!r}")


def _norm_guid(val: Any) -> str:
    return _to_str(val).lower()


def _flatten_event(raw: Mapping[str, Any]) -> dict[str, Any]:
    """展平 EventData、System 及 winlog.event_data 等常见嵌套结构。"""
    merged: dict[str, Any] = dict(raw)
    system = raw.get("System")
    if isinstance(system, Mapping):
        for k, v in system.items():
            merged.setdefault(k, v)
        if isinstance(system.get("TimeCreated"), Mapping):
            merged.setdefault("SystemTime", system["TimeCreated"].get("SystemTime"))

    event_data = raw.get("EventData")
    if isinstance(event_data, Mapping):
        for k, v in event_data.items():
            merged.setdefault(k, v)

    winlog = raw.get("winlog")
    if isinstance(winlog, Mapping):
        if winlog.get("computer_name") is not None:
            merged.setdefault("Computer", winlog["computer_name"])
        if winlog.get("event_id") is not None:
            merged.setdefault("EventID", winlog["event_id"])
        if winlog.get("record_id") is not None:
            merged.setdefault("EventRecordID", winlog["record_id"])
        wl_data = winlog.get("event_data")
        if isinstance(wl_data, Mapping):
            for k, v in wl_data.items():
                merged.setdefault(k, v)
    return merged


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
        results: list[tuple[int, dict[str, Any] | None, str | None]] = []
        for idx, item in enumerate(loaded, start=1):
            if isinstance(item, dict):
                results.append((idx, item, None))
            else:
                results.append((idx, None, f"第 {idx} 项不是 JSON 对象"))
        return results

    try:
        whole = json.loads(stripped)
    except json.JSONDecodeError:
        whole = None
    if isinstance(whole, dict):
        return [(1, whole, None)]

    results = []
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


def normalize_sysmon_event(raw: Mapping[str, Any]) -> EventRecord:
    """将单条 Sysmon 事件归一化为平台无关的 EventRecord。"""
    flat = _flatten_event(raw)
    raw_json = _to_json(dict(raw))
    ts = _to_str(_pick(flat, "UtcTime", "SystemTime", "ts", "@timestamp", "timestamp"))
    if not ts:
        raise ValueError("缺少时间戳字段（UtcTime / SystemTime / ts）。")

    source = _to_str(_pick(flat, "source", "Channel")) or "sysmon"
    host = _to_str(_pick(flat, "Computer", "Hostname", "host"))
    record_id = _to_str(_pick(flat, "EventRecordID", "record_id"))
    explicit_uid = _to_str(_pick(flat, "event_uid"))
    if explicit_uid:
        event_uid = explicit_uid
    elif record_id:
        event_uid = f"{source}:{host}:{record_id}"
    else:
        event_uid = f"evt_{_sha256_short(raw_json, 24)}"

    return EventRecord(
        event_uid=event_uid,
        ts=ts,
        os=_to_str(_pick(flat, "os")) or "windows",
        host=host,
        source=source,
        event_id=_to_int(_pick(flat, "EventID", "event_id")),
        user_name=_to_str(_pick(flat, "User", "user_name")),
        image=_to_str(_pick(flat, "Image", "image")),
        command_line=_to_str(_pick(flat, "CommandLine", "command_line")),
        process_id=_to_int(_pick(flat, "ProcessId", "process_id")),
        process_guid=_norm_guid(_pick(flat, "ProcessGuid", "process_guid")),
        parent_image=_to_str(_pick(flat, "ParentImage", "parent_image")),
        parent_command_line=_to_str(_pick(flat, "ParentCommandLine", "parent_command_line")),
        parent_guid=_norm_guid(_pick(flat, "ParentProcessGuid", "parent_guid")),
        target_filename=_to_str(_pick(flat, "TargetFilename", "target_filename")),
        dest_ip=_to_str(_pick(flat, "DestinationIp", "dest_ip")),
        dest_port=_to_int(_pick(flat, "DestinationPort", "dest_port")),
        dns_query=_to_str(_pick(flat, "QueryName", "dns_query")),
        hashes=_to_str(_pick(flat, "Hashes", "hashes")),
        raw_json=raw_json,
    )


def _build_alert(base: Mapping[str, Any], match: Mapping[str, Any] | None) -> AlertRecord:
    source = dict(base)
    if match is not None:
        source.update(_flatten_event(match))
        raw_json = _to_json({"rule": {k: v for k, v in base.items() if k != "matches"}, "match": dict(match)})
    else:
        source = _flatten_event(base)
        raw_json = _to_json(dict(base))

    rule_title = _to_str(_pick(source, "rule_title", "title"))
    if not rule_title:
        raise ValueError("缺少告警标题字段（rule_title / title）。")

    ts = _to_str(_pick(source, "ts", "UtcTime", "SystemTime", "@timestamp", "timestamp"))
    if not ts:
        raise ValueError(f"告警 {rule_title!r} 缺少时间戳字段。")

    raw_sev = (_to_str(_pick(source, "severity", "rule_level", "level")) or "medium").lower()
    severity = _SEVERITY_MAP.get(raw_sev, "medium")
    rule_id = _to_str(_pick(base, "rule_id", "id"))
    explicit_id = _to_str(_pick(match or {}, "alert_id")) or (
        _to_str(_pick(base, "alert_id")) if match is None else ""
    )
    alert_id = explicit_id or f"alert_{_sha256_short(raw_json, 16)}"

    raw_tags = _pick(source, "tags")
    if isinstance(raw_tags, list):
        tags = [str(t).strip() for t in raw_tags if str(t).strip()]
    elif isinstance(raw_tags, str) and raw_tags.strip():
        tags = [raw_tags.strip()]
    else:
        tags = []

    return AlertRecord(
        alert_id=alert_id,
        ts=ts,
        os=_to_str(_pick(source, "os")) or "windows",
        host=_to_str(_pick(source, "host", "Computer", "Hostname")),
        rule_id=rule_id,
        rule_title=rule_title,
        severity=severity,
        status=(_to_str(_pick(source, "status")) or "open").lower(),
        tags=tags,
        process_guid=_norm_guid(_pick(source, "process_guid", "ProcessGuid")),
        image=_to_str(_pick(source, "image", "Image")),
        command_line=_to_str(_pick(source, "command_line", "CommandLine")),
        dest_ip=_to_str(_pick(source, "dest_ip", "DestinationIp")),
        raw_json=raw_json,
    )


def extract_alert_records(raw: Mapping[str, Any]) -> list[AlertRecord]:
    """解析 Zircolite 分组告警（含 matches）或平铺 Sigma 告警对象。"""
    matches = raw.get("matches")
    if isinstance(matches, list):
        records: list[AlertRecord] = []
        for match in matches:
            if not isinstance(match, Mapping):
                raise ValueError("Zircolite matches 列表项必须是 JSON 对象。")
            records.append(_build_alert(raw, match))
        return records
    return [_build_alert(raw, None)]


def normalize_ioc_record(raw: Mapping[str, Any]) -> IOCRecord:
    """将单条离线威胁情报记录归一化并校验 ioc_type。"""
    indicator = _to_str(_pick(raw, "indicator", "value", "ioc"))
    if not indicator:
        raise ValueError("缺少 indicator 字段。")

    raw_type = _to_str(_pick(raw, "ioc_type", "type")).lower()
    if raw_type not in _VALID_IOC_TYPES:
        raise ValueError(f"不支持的 ioc_type：{raw_type!r}")

    ioc_type: IOCType = raw_type  # type: ignore[assignment]
    normalized_indicator = indicator if ioc_type == "url" else indicator.lower()
    return IOCRecord(
        indicator=normalized_indicator,
        ioc_type=ioc_type,
        threat_label=_to_str(_pick(raw, "threat_label", "label", "malware")),
        confidence=(_to_str(_pick(raw, "confidence")) or "medium").lower(),
        source=_to_str(_pick(raw, "source")),
        raw_json=_to_json(dict(raw)),
    )


_T = TypeVar("_T")


def _ingest_file(
    db: RoveDatabase,
    path: Path,
    parse_item: Callable[[Mapping[str, Any]], Sequence[_T]],
    writer: Callable[[Sequence[_T]], tuple[int, int]],
) -> IngestStats:
    """通用离线 JSON/JSONL 导入流程：初始化表、逐项归一化、统计成功/跳过/失败。"""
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
    """导入离线 Sysmon JSON/JSONL 文件到 events 表。"""
    return _ingest_file(db, path, lambda item: (normalize_sysmon_event(item),), db.insert_events)


def ingest_alerts(db: RoveDatabase, path: Path) -> IngestStats:
    """导入离线 Zircolite/Sigma JSON/JSONL 文件到 alerts 表。"""
    return _ingest_file(db, path, extract_alert_records, db.insert_alerts)


def ingest_iocs(db: RoveDatabase, path: Path) -> IngestStats:
    """导入离线 IOC JSON/JSONL 文件到 iocs 表。"""
    return _ingest_file(db, path, lambda item: (normalize_ioc_record(item),), db.insert_iocs)
