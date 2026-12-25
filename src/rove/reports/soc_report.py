"""SOC 标准化研判工单报告模型、Markdown/JSON 渲染与脱敏落盘。"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from rove.trace.recorder import TraceEvent

Verdict = Literal["true_positive", "false_positive", "suspicious", "inconclusive"]

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|info|biz|ru|cn|xyz|top|cc|invalid)\b",
    re.IGNORECASE,
)


class SOCReport(BaseModel):
    """可供 SOC 归档与交接的结构化研判工单报告。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    generated_at: str
    run_id: str
    playbook: str
    stopped_reason: str
    steps: int
    verdict: Verdict
    alert: dict[str, Any]
    summary: str
    tools_called: list[str] = Field(default_factory=list)
    policy_blocks: int = 0
    extracted_iocs: dict[str, list[str]] = Field(default_factory=dict)
    blind_spots: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)


def _redact_text(text: str, secrets: Sequence[str]) -> str:
    result = text
    for secret in secrets:
        if secret:
            result = result.replace(secret, "[REDACTED]")
    return result


def _infer_verdict(answer: str, stopped_reason: str) -> Verdict:
    """根据研判结论文本与停止状态推断工单初步定性。"""
    if stopped_reason != "completed":
        return "inconclusive"
    lower = answer.lower()
    if any(k in lower for k in ("误报", "false positive", "良性", "正常运维")):
        return "false_positive"
    if any(k in lower for k in ("确认恶意", "true positive", "确凿恶意", "高危入侵")):
        return "true_positive"
    if any(k in lower for k in ("可疑", "高危", "suspicious", "风险", "注入")):
        return "suspicious"
    return "inconclusive"


def _extract_iocs(alert: Mapping[str, Any], answer: str, events: Sequence[TraceEvent]) -> dict[str, list[str]]:
    chunks = [answer, json.dumps(dict(alert), ensure_ascii=False)]
    for ev in events:
        if ev.event == "tool_result":
            chunks.append(str(ev.payload.get("summary", "")))
    corpus = "\n".join(chunks)

    ips: list[str] = []
    for cand in sorted(set(_IPV4_RE.findall(corpus))):
        try:
            ipaddress.IPv4Address(cand)
            ips.append(cand)
        except ValueError:
            continue

    return {
        "ips": ips,
        "urls": sorted(set(_URL_RE.findall(corpus))),
        "domains": sorted({d.lower() for d in _DOMAIN_RE.findall(corpus)}),
        "sha256": sorted({h.lower() for h in _SHA256_RE.findall(corpus)}),
    }


def _default_actions(verdict: Verdict) -> list[str]:
    """仅输出人工复核与只读核查建议，绝不自动执行主机处置操作。"""
    if verdict == "false_positive":
        return [
            "由值班分析师核对变更单与运维计划，确认脚本签名与执行账户无异常。",
            "若持续产生误报，可在 Sigma / EDR 规则侧评估细化白名单条件。",
        ]
    if verdict in ("true_positive", "suspicious"):
        return [
            "人工核验目标主机的进程树、落地文件与外连目标，确认影响范围。",
            "在防火墙/DNS/EDR 控制台检索本文提取的 IOC 是否存在其他受影响主机。",
            "如需隔离主机、终止进程或轮换凭据，请经 SOC 审批后由人工或响应平台执行。",
        ]
    return [
        "补充缺失的终端日志（如完整 Sysmon 事件、脚本块日志或网络代理日志）后重新研判。",
        "由分析师人工复核原始告警与上下文证据。",
    ]


def build_soc_report(
    *,
    run_id: str,
    playbook: str,
    stopped_reason: str,
    steps: int,
    alert: Mapping[str, Any],
    answer: str,
    events: Sequence[TraceEvent],
    redact_secrets: Sequence[str] = (),
) -> SOCReport:
    """基于告警、回答与 Trace 事件流构建脱敏后的 SOCReport。"""
    tools_called: list[str] = []
    for ev in events:
        if ev.event in ("tool_call", "policy_block"):
            name = ev.payload.get("tool")
            if isinstance(name, str) and name not in tools_called:
                tools_called.append(name)

    policy_blocks = sum(1 for ev in events if ev.event == "policy_block")
    safe_answer = _redact_text(answer, redact_secrets)
    safe_alert = json.loads(_redact_text(json.dumps(dict(alert), ensure_ascii=False), redact_secrets))
    safe_alert.pop("raw_json", None)
    verdict = _infer_verdict(safe_answer, stopped_reason)

    blind_spots: list[str] = ["IOC 核查仅覆盖本地离线库，未发起任何外网威胁情报查询。"]
    if stopped_reason == "max_steps":
        blind_spots.append("本次研判达到 max_steps 熔断上限，可能存在未检查的关联事件。")
    if policy_blocks > 0:
        blind_spots.append(f"执行期间触发 {policy_blocks} 次策略护栏拦截，请核查轨迹确认原因。")

    return SOCReport(
        generated_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        run_id=run_id,
        playbook=playbook,
        stopped_reason=stopped_reason,
        steps=steps,
        verdict=verdict,
        alert=safe_alert,
        summary=safe_answer,
        tools_called=tools_called,
        policy_blocks=policy_blocks,
        extracted_iocs=_extract_iocs(safe_alert, safe_answer, events),
        blind_spots=blind_spots,
        recommended_actions=_default_actions(verdict),
    )


def render_markdown_report(report: SOCReport) -> str:
    """将 SOCReport 渲染为适合归档与交接的 Markdown 工单报告。"""
    lines = [
        f"# SOC 告警研判报告：{report.alert.get('alert_id', '-')}",
        "",
        f"- **生成时间**：`{report.generated_at}`",
        f"- **运行轨迹 ID**：`{report.run_id}`",
        f"- **排查剧本**：`{report.playbook}`",
        f"- **初步定性**：`{report.verdict}`",
        f"- **停止原因 / 步数**：`{report.stopped_reason}` / `{report.steps}`",
        f"- **策略拦截次数**：`{report.policy_blocks}`",
        "",
        "## 1. 告警元数据",
        f"- 规则：{report.alert.get('rule_title', '-')} (`{report.alert.get('rule_id', '-')}`)",
        f"- 级别：`{report.alert.get('severity', '-')}` | 主机：`{report.alert.get('host', '-')}` | 时间：`{report.alert.get('ts', '-')}`",
        f"- 进程 GUID：`{report.alert.get('process_guid', '-')}` | 目标 IP：`{report.alert.get('dest_ip', '-')}`",
        "",
        "## 2. 研判摘要与证据链",
        report.summary,
        "",
        "## 3. 工具调用摘要",
        "- " + ("、".join(f"`{t}`" for t in report.tools_called) if report.tools_called else "无"),
        "",
        "## 4. 提取的 IOC 指标",
    ]
    has_ioc = False
    for key in ("ips", "domains", "urls", "sha256"):
        vals = report.extracted_iocs.get(key) or []
        if vals:
            has_ioc = True
            lines.append(f"- **{key}**：" + ", ".join(f"`{v}`" for v in vals))
    if not has_ioc:
        lines.append("- 未提取到明确 IOC 指标。")

    lines.extend(["", "## 5. 排查盲区与限制"])
    for item in report.blind_spots:
        lines.append(f"- {item}")

    lines.extend(["", "## 6. 人工复核与处置建议（Rove 仅提供只读分析）"])
    for item in report.recommended_actions:
        lines.append(f"- {item}")
    return "\n".join(lines) + "\n"


def write_soc_report(
    report: SOCReport,
    output_path: Path,
    *,
    redact_secrets: Sequence[str] = (),
) -> Path:
    """按扩展名导出 UTF-8 JSON（.json）或 Markdown（其他）报告，并执行明文密钥脱敏兜底。"""
    resolved = output_path.expanduser().resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    raw_text = (
        json.dumps(report.model_dump(), ensure_ascii=False, indent=2) + "\n"
        if resolved.suffix.lower() == ".json"
        else render_markdown_report(report)
    )
    resolved.write_text(_redact_text(raw_text, redact_secrets), encoding="utf-8")
    return resolved
