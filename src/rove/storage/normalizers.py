"""Windows Sysmon、Security/System、Zircolite/Hayabusa/Chainsaw 告警与 IOC 归一化逻辑。"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from rove.storage.db import AlertRecord, EventRecord, IOCRecord, IOCType

_VALID_IOC_TYPES: frozenset[str] = frozenset({"sha256", "md5", "sha1", "ip", "domain", "url"})
_SEVERITY_MAP: dict[str, str] = {
    "critical": "critical",
    "crit": "critical",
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


def _unwrap_scalar(val: Any) -> Any:
    """兼容 XML-to-JSON 产出的 {'#text': ..., '@attributes': ...} 字典节点。"""
    if isinstance(val, Mapping):
        if "#text" in val:
            return val["#text"]
        if "SystemTime" in val:
            return val["SystemTime"]
    return val


def _pick(mapping: Mapping[str, Any], *keys: str) -> Any:
    """按候选键名顺序读取首个非空标量值（不区分大小写）。"""
    lower_map = {str(k).lower(): v for k, v in mapping.items()}
    for key in keys:
        val = _unwrap_scalar(lower_map.get(key.lower()))
        if val is not None and val != "":
            return val
    return None


def _to_str(val: Any) -> str:
    raw = _unwrap_scalar(val)
    if raw is None or isinstance(raw, (dict, list)):
        return ""
    return str(raw).strip()


def _to_int(val: Any) -> int | None:
    raw = _unwrap_scalar(val)
    if raw is None or isinstance(raw, bool) or raw == "":
        return None
    if isinstance(raw, int):
        return raw
    text = str(raw).strip()
    if text.startswith("0x") or text.startswith("0X"):
        return int(text, 16)
    if text.isdigit():
        return int(text)
    raise ValueError(f"无法解析整数值：{val!r}")


def _norm_guid(val: Any) -> str:
    return _to_str(val).lower()


def _merge_mapping(target: dict[str, Any], source: Any) -> None:
    if isinstance(source, Mapping):
        for k, v in source.items():
            target.setdefault(k, v)


def flatten_windows_event(raw: Mapping[str, Any]) -> dict[str, Any]:
    """展平 Event/System/EventData、winlog.event_data 及 Chainsaw document.data.Event 结构。"""
    merged: dict[str, Any] = dict(raw)

    # 兼容 EVTX/Chainsaw 外层 Event 包裹
    event_wrap = raw.get("Event")
    if isinstance(event_wrap, Mapping):
        _merge_mapping(merged, event_wrap.get("System"))
        _merge_mapping(merged, event_wrap.get("EventData"))
        if isinstance(event_wrap.get("System"), Mapping):
            tc = event_wrap["System"].get("TimeCreated")
            if isinstance(tc, Mapping):
                ts = tc.get("SystemTime") or (tc.get("#attributes") or {}).get("SystemTime")
                if ts is not None:
                    merged.setdefault("SystemTime", ts)

    system = raw.get("System")
    if isinstance(system, Mapping):
        _merge_mapping(merged, system)
        tc = system.get("TimeCreated")
        if isinstance(tc, Mapping):
            ts = tc.get("SystemTime") or (tc.get("#attributes") or {}).get("SystemTime")
            if ts is not None:
                merged.setdefault("SystemTime", ts)

    _merge_mapping(merged, raw.get("EventData"))
    _merge_mapping(merged, raw.get("Details"))

    winlog = raw.get("winlog")
    if isinstance(winlog, Mapping):
        if winlog.get("computer_name") is not None:
            merged.setdefault("Computer", winlog["computer_name"])
        if winlog.get("event_id") is not None:
            merged.setdefault("EventID", winlog["event_id"])
        if winlog.get("record_id") is not None:
            merged.setdefault("EventRecordID", winlog["record_id"])
        _merge_mapping(merged, winlog.get("event_data"))
    return merged


def normalize_sysmon_event(raw: Mapping[str, Any]) -> EventRecord:
    """将单条 Sysmon 或 Windows Security/System 事件归一化为 EventRecord。"""
    flat = flatten_windows_event(raw)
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

    raw_details = _pick(flat, "Details", "details", "TaskContent")
    details = _to_json(raw_details) if isinstance(raw_details, (dict, list)) else _to_str(raw_details)

    return EventRecord(
        event_uid=event_uid,
        ts=ts,
        os=_to_str(_pick(flat, "os")) or "windows",
        host=host,
        source=source,
        event_id=_to_int(_pick(flat, "EventID", "event_id")),
        user_name=_to_str(_pick(flat, "User", "TargetUserName", "SubjectUserName", "user_name")),
        image=_to_str(_pick(flat, "Image", "SourceImage", "NewProcessName", "ImageLoaded", "image")),
        command_line=_to_str(_pick(flat, "CommandLine", "command_line")),
        process_id=_to_int(_pick(flat, "ProcessId", "SourceProcessId", "NewProcessId", "process_id")),
        process_guid=_norm_guid(_pick(flat, "ProcessGuid", "SourceProcessGuid", "process_guid")),
        parent_image=_to_str(_pick(flat, "ParentImage", "ParentProcessName", "parent_image")),
        parent_command_line=_to_str(_pick(flat, "ParentCommandLine", "parent_command_line")),
        parent_guid=_norm_guid(_pick(flat, "ParentProcessGuid", "parent_guid")),
        target_filename=_to_str(_pick(flat, "TargetFilename", "target_filename")),
        dest_ip=_to_str(_pick(flat, "DestinationIp", "dest_ip")),
        dest_port=_to_int(_pick(flat, "DestinationPort", "dest_port")),
        dns_query=_to_str(_pick(flat, "QueryName", "dns_query")),
        hashes=_to_str(_pick(flat, "Hashes", "hashes")),
        target_object=_to_str(_pick(flat, "TargetObject", "target_object")),
        details=details,
        target_image=_to_str(_pick(flat, "TargetImage", "target_image")),
        granted_access=_to_str(_pick(flat, "GrantedAccess", "granted_access")),
        signed=_to_str(_pick(flat, "Signed", "signed")),
        signature=_to_str(_pick(flat, "Signature", "signature")),
        source_ip=_to_str(_pick(flat, "SourceIp", "IpAddress", "source_ip")),
        logon_type=_to_str(_pick(flat, "LogonType", "logon_type")),
        service_name=_to_str(_pick(flat, "ServiceName", "service_name")),
        task_name=_to_str(_pick(flat, "TaskName", "task_name")),
        raw_json=raw_json,
    )


def _normalize_tags(raw_tags: Any) -> list[str]:
    if isinstance(raw_tags, list):
        return [str(t).strip() for t in raw_tags if str(t).strip()]
    if isinstance(raw_tags, str) and raw_tags.strip():
        return [part.strip() for part in raw_tags.split(",") if part.strip()]
    return []


def _build_alert(base: Mapping[str, Any], match: Mapping[str, Any] | None) -> AlertRecord:
    source = dict(base)
    if match is not None:
        source.update(flatten_windows_event(match))
        raw_json = _to_json({"rule": {k: v for k, v in base.items() if k != "matches"}, "match": dict(match)})
    else:
        # 兼容 Chainsaw 的 document.data.Event 嵌套告警体
        doc_data = ((base.get("document") or {}).get("data")) if isinstance(base.get("document"), Mapping) else None
        if isinstance(doc_data, Mapping):
            source.update(flatten_windows_event(doc_data))
        else:
            source = flatten_windows_event(base)
        raw_json = _to_json(dict(base))

    rule_title = _to_str(_pick(source, "rule_title", "RuleTitle", "title", "name"))
    if not rule_title:
        raise ValueError("缺少告警标题字段（rule_title / RuleTitle / title / name）。")

    ts = _to_str(_pick(source, "ts", "Timestamp", "UtcTime", "SystemTime", "@timestamp", "timestamp"))
    if not ts:
        raise ValueError(f"告警 {rule_title!r} 缺少时间戳字段。")

    raw_sev = (_to_str(_pick(source, "severity", "rule_level", "Level", "level")) or "medium").lower()
    severity = _SEVERITY_MAP.get(raw_sev, "medium")
    rule_id = _to_str(_pick(base, "rule_id", "RuleID", "id"))
    explicit_id = _to_str(_pick(match or {}, "alert_id")) or (
        _to_str(_pick(base, "alert_id")) if match is None else ""
    )
    alert_id = explicit_id or f"alert_{_sha256_short(raw_json, 16)}"

    return AlertRecord(
        alert_id=alert_id,
        ts=ts,
        os=_to_str(_pick(source, "os")) or "windows",
        host=_to_str(_pick(source, "host", "Computer", "Hostname")),
        rule_id=rule_id,
        rule_title=rule_title,
        severity=severity,
        status=(_to_str(_pick(source, "status")) or "open").lower(),
        tags=_normalize_tags(_pick(source, "tags", "MitreTags")),
        process_guid=_norm_guid(_pick(source, "process_guid", "ProcessGuid")),
        image=_to_str(_pick(source, "image", "Image", "TargetImage", "NewProcessName")),
        command_line=_to_str(_pick(source, "command_line", "CommandLine")),
        dest_ip=_to_str(_pick(source, "dest_ip", "DestinationIp")),
        raw_json=raw_json,
    )


def extract_alert_records(raw: Mapping[str, Any]) -> list[AlertRecord]:
    """解析 Zircolite 分组 matches、Hayabusa、Chainsaw 或平铺 Sigma 告警对象。"""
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
