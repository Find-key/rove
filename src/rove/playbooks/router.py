"""基于告警特征的确定性只读排查剧本路由器。"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from rove.playbooks.loader import Playbook, get_playbook

_ENC_PS_FLAG_RE = re.compile(r"(?:^|[\s\"'])-enc(?:odedcommand)?(?:\s|$)", re.IGNORECASE)


class PlaybookRouteResult(BaseModel):
    """剧本路由判定结果。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    playbook_name: str
    reason: str
    matched_signals: list[str] = Field(default_factory=list)
    auto_selected: bool = True


def _safe_parse_raw_json(raw_value: Any) -> dict[str, Any]:
    if isinstance(raw_value, Mapping):
        return dict(raw_value)
    if not isinstance(raw_value, str) or not raw_value.strip():
        return {}
    try:
        parsed = json.loads(raw_value)
    except json.JSONDecodeError:
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


def _build_alert_corpus(alert: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """提取告警主要字段及 raw_json 中的关键结构化取证字段并构造小写语料。"""
    raw = _safe_parse_raw_json(alert.get("raw_json"))
    event_data = raw.get("EventData") if isinstance(raw.get("EventData"), Mapping) else {}
    tags_raw = alert.get("tags", [])
    tags_text = " ".join(str(t) for t in tags_raw) if isinstance(tags_raw, (list, tuple)) else str(tags_raw)

    parts = [
        str(alert.get("rule_title") or ""),
        str(alert.get("rule_id") or ""),
        str(alert.get("command_line") or ""),
        str(alert.get("image") or ""),
        tags_text,
    ]
    for source in (raw, event_data):
        for key in (
            "EventID",
            "event_id",
            "TargetImage",
            "target_image",
            "TargetObject",
            "target_object",
            "GrantedAccess",
            "granted_access",
            "LogonType",
            "logon_type",
            "ServiceName",
            "service_name",
            "TaskName",
            "task_name",
            "SourceIp",
            "IpAddress",
            "source_ip",
            "CommandLine",
            "command_line",
            "Image",
            "image",
        ):
            val = source.get(key)
            if val is not None and str(val).strip():
                parts.append(str(val))

    event_id_raw = raw.get("EventID", raw.get("event_id", event_data.get("EventID")))
    logon_type_raw = raw.get("LogonType", raw.get("logon_type", event_data.get("LogonType")))
    meta = {
        "event_id": str(event_id_raw).strip() if event_id_raw is not None else "",
        "logon_type": str(logon_type_raw).strip() if logon_type_raw is not None else "",
    }
    return " ".join(parts).lower(), meta


def _find_signals(corpus: str, terms: tuple[str, ...]) -> list[str]:
    return [term for term in terms if term in corpus]


def select_playbook(alert: Mapping[str, Any]) -> PlaybookRouteResult:
    """按固定优先级确定性匹配最适合的只读排查剧本。"""
    corpus, meta = _build_alert_corpus(alert)

    # 1. 混淆 PowerShell（最高优先级，优先走静态解码流程）
    enc_signals = _find_signals(
        corpus,
        (
            "-encodedcommand",
            "frombase64string",
            "encoded_powershell",
            "encoded powershell",
            "obfuscated powershell",
            "encoded command",
        ),
    )
    if _ENC_PS_FLAG_RE.search(corpus):
        enc_signals.insert(0, "-enc")
    if "base64" in corpus and ("powershell" in corpus or "pwsh" in corpus):
        enc_signals.append("base64+powershell")
    if enc_signals:
        return PlaybookRouteResult(
            playbook_name="encoded_powershell",
            reason=f"命中混淆 PowerShell 特征：{', '.join(enc_signals[:4])}",
            matched_signals=enc_signals,
        )

    # 2. 凭据窃取
    cred_signals = _find_signals(
        corpus,
        (
            "lsass",
            "mimikatz",
            "procdump",
            "sekurlsa",
            "comsvcs",
            "credential_access",
            "credential dump",
            "t1003",
            "0x1010",
            "0x1410",
            "0x1fffff",
        ),
    )
    if cred_signals:
        return PlaybookRouteResult(
            playbook_name="credential_access",
            reason=f"命中凭据窃取特征：{', '.join(cred_signals[:4])}",
            matched_signals=cred_signals,
        )

    # 3. 横向移动
    lm_signals = _find_signals(
        corpus,
        (
            "lateral_movement",
            "lateral movement",
            "psexec",
            "psexesvc",
            "wmic",
            "winrm",
            "winrs",
            "rdp",
            "smb",
            "4648",
            "t1021",
            "pass the hash",
            "explicit credentials",
            "remote service",
            "remote desktop",
        ),
    )
    if meta["event_id"] == "4624" and meta["logon_type"] in {"3", "10"}:
        lm_signals.append(f"4624:logon_type={meta['logon_type']}")
    if lm_signals:
        return PlaybookRouteResult(
            playbook_name="lateral_movement",
            reason=f"命中横向移动特征：{', '.join(lm_signals[:4])}",
            matched_signals=lm_signals,
        )

    # 4. 持久化
    persist_signals = _find_signals(
        corpus,
        (
            "persistence",
            r"currentversion\run",
            "run key",
            "schtasks",
            "scheduled task",
            "7045",
            "4698",
            "t1547",
            "t1053",
            "service install",
            "new service",
            "registry run",
        ),
    )
    if persist_signals:
        return PlaybookRouteResult(
            playbook_name="persistence",
            reason=f"命中持久化特征：{', '.join(persist_signals[:4])}",
            matched_signals=persist_signals,
        )

    # 5. 默认兜底
    return PlaybookRouteResult(
        playbook_name="alert_triage",
        reason="未命中专项高优先级特征，回退至通用告警研判剧本",
        matched_signals=[],
    )


def resolve_playbook_for_alert(
    playbook_name: str,
    alert: Mapping[str, Any],
    *,
    playbooks_dir: Path | None = None,
) -> tuple[Playbook, PlaybookRouteResult]:
    """解析显式剧本名称或 auto 自动路由结果（支持合并外部剧本目录）。"""
    key = playbook_name.strip().lower()
    if key == "auto":
        route = select_playbook(alert)
        return get_playbook(route.playbook_name, playbooks_dir=playbooks_dir), route

    playbook = get_playbook(playbook_name, playbooks_dir=playbooks_dir)
    route = PlaybookRouteResult(
        playbook_name=playbook.name,
        reason="显式指定排查剧本",
        matched_signals=[],
        auto_selected=False,
    )
    return playbook, route
