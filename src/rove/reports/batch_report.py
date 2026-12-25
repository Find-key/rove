"""Phase 5 批量告警聚类去重与 SOC 班次汇总报告模块。"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from rove.reports.soc_report import Verdict, _redact_text

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


class AlertCluster(BaseModel):
    """按主机与进程链/规则聚合去重后的告警簇。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    cluster_key: str
    primary_alert: dict[str, Any]
    related_alert_ids: list[str] = Field(default_factory=list)


class BatchTriageItem(BaseModel):
    """批量研判中的单条主告警执行结果。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str
    host: str
    severity: str
    rule_title: str
    playbook: str
    route_reason: str = ""
    related_alert_ids: list[str] = Field(default_factory=list)
    status: Literal["ok", "error"]
    verdict: Verdict | None = None
    stopped_reason: str | None = None
    steps: int = 0
    run_id: str | None = None
    report_path: str | None = None
    error: str | None = None
    extracted_iocs: dict[str, list[str]] = Field(default_factory=dict)


class BatchSOCReport(BaseModel):
    """可供 SOC 交接班使用的汇总研判报告。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    generated_at: str
    filters: dict[str, Any]
    dedupe_enabled: bool
    total_alerts_matched: int
    clusters_processed: int
    succeeded: int
    failed: int
    verdict_counts: dict[str, int] = Field(default_factory=dict)
    top_iocs: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    items: list[BatchTriageItem] = Field(default_factory=list)
    blind_spots: list[str] = Field(default_factory=list)


def _cluster_key(alert: Mapping[str, Any]) -> str:
    host = str(alert.get("host") or "").strip().lower()
    pguid = str(alert.get("process_guid") or "").strip().lower()
    rule_id = str(alert.get("rule_id") or "").strip().lower()
    image = str(alert.get("image") or "").strip().lower()
    alert_id = str(alert.get("alert_id") or "").strip()

    if host and pguid:
        return f"proc:{host}:{pguid}"
    if host and rule_id and image:
        return f"rule:{host}:{rule_id}:{image}"
    return f"alert:{alert_id}"


def dedupe_alerts(alerts: Sequence[Mapping[str, Any]]) -> list[AlertCluster]:
    """保持输入顺序对告警执行聚类去重，首条作为主告警，其余记入 related_alert_ids。"""
    clusters: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for raw_alert in alerts:
        alert = dict(raw_alert)
        key = _cluster_key(alert)
        alert_id = str(alert.get("alert_id") or "")
        if key not in clusters:
            clusters[key] = {"primary": alert, "related": []}
            order.append(key)
        elif alert_id:
            clusters[key]["related"].append(alert_id)
    return [
        AlertCluster(
            cluster_key=key,
            primary_alert=clusters[key]["primary"],
            related_alert_ids=clusters[key]["related"],
        )
        for key in order
    ]


def build_batch_soc_report(
    *,
    filters: Mapping[str, Any],
    dedupe_enabled: bool,
    total_alerts_matched: int,
    items: Sequence[BatchTriageItem],
    redact_secrets: Sequence[str] = (),
) -> BatchSOCReport:
    """汇总批量研判结果、verdict 分布与跨告警高频 IOC。"""
    verdict_counter: Counter[str] = Counter()
    ioc_counters: dict[str, Counter[str]] = {
        "ips": Counter(),
        "domains": Counter(),
        "urls": Counter(),
        "sha256": Counter(),
    }
    succeeded = 0
    failed = 0
    safe_items: list[BatchTriageItem] = []

    for item in items:
        safe_error = _redact_text(item.error, redact_secrets) if item.error else None
        safe_reason = _redact_text(item.route_reason, redact_secrets)
        safe_item = item.model_copy(update={"error": safe_error, "route_reason": safe_reason})
        safe_items.append(safe_item)
        if safe_item.status == "ok":
            succeeded += 1
            if safe_item.verdict:
                verdict_counter[safe_item.verdict] += 1
        else:
            failed += 1
        for kind in ioc_counters:
            for val in safe_item.extracted_iocs.get(kind, ()):
                if val:
                    ioc_counters[kind][val] += 1

    top_iocs: dict[str, list[dict[str, Any]]] = {}
    for kind, counter in ioc_counters.items():
        if counter:
            ranked = sorted(counter.items(), key=lambda pair: (-pair[1], pair[0]))[:10]
            top_iocs[kind] = [{"value": val, "count": cnt} for val, cnt in ranked]

    blind_spots = ["IOC 核查仅覆盖本地离线库，未发起任何外网威胁情报查询。"]
    if total_alerts_matched == 0:
        blind_spots.append("当前筛选条件下未匹配到任何告警，不等同于环境无风险。")
    if failed > 0:
        blind_spots.append(f"本次批次存在 {failed} 条告警研判失败，请核查错误明细并人工复核。")

    return BatchSOCReport(
        generated_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        filters=dict(filters),
        dedupe_enabled=dedupe_enabled,
        total_alerts_matched=total_alerts_matched,
        clusters_processed=len(safe_items),
        succeeded=succeeded,
        failed=failed,
        verdict_counts=dict(sorted(verdict_counter.items())),
        top_iocs=top_iocs,
        items=safe_items,
        blind_spots=blind_spots,
    )


def render_batch_markdown_report(report: BatchSOCReport) -> str:
    """将班次汇总报告渲染为适合交接归档的 Markdown 文档。"""
    lines = [
        "# SOC 批量告警研判汇总报告",
        "",
        f"- **生成时间**：`{report.generated_at}`",
        f"- **筛选条件**：`{json.dumps(report.filters, ensure_ascii=False)}`",
        f"- **去重聚合**：`{'开启' if report.dedupe_enabled else '关闭'}`",
        f"- **匹配告警总数 / 处理簇数**：`{report.total_alerts_matched}` / `{report.clusters_processed}`",
        f"- **成功 / 失败**：`{report.succeeded}` / `{report.failed}`",
        "",
        "## 1. 定性分布（Verdict）",
    ]
    if report.verdict_counts:
        for verdict, cnt in report.verdict_counts.items():
            lines.append(f"- `{verdict}`：{cnt}")
    else:
        lines.append("- 无已完成定性的告警。")

    lines.extend(["", "## 2. 告警优先级明细清单"])
    if not report.items:
        lines.append("- 当前筛选条件下无待研判告警。")
    else:
        ordered = sorted(
            report.items,
            key=lambda it: (
                0 if it.status == "error" else 1,
                _SEVERITY_RANK.get(it.severity.lower(), 5),
                it.alert_id,
            ),
        )
        lines.append("| ALERT_ID | SEV | HOST | PLAYBOOK | STATUS | VERDICT | RUN_ID | 关联去重 |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for it in ordered:
            related = ",".join(it.related_alert_ids) if it.related_alert_ids else "-"
            verdict_val = it.verdict or (f"error" if it.status == "error" else "-")
            lines.append(
                f"| `{it.alert_id}` | `{it.severity}` | `{it.host}` | `{it.playbook}` "
                f"| `{it.status}` | `{verdict_val}` | `{it.run_id or '-'}` | `{related}` |"
            )

    lines.extend(["", "## 3. 跨告警高频 IOC 聚合"])
    if not report.top_iocs:
        lines.append("- 未提取到明确 IOC 指标。")
    else:
        for kind, entries in report.top_iocs.items():
            rendered = ", ".join(f"`{e['value']}`({e['count']})" for e in entries)
            lines.append(f"- **{kind}**：{rendered}")

    failed_items = [it for it in report.items if it.status == "error"]
    if failed_items:
        lines.extend(["", "## 4. 失败条目错误明细"])
        for it in failed_items:
            lines.append(f"- `{it.alert_id}`：{it.error or '未知错误'}")

    lines.extend(["", "## 5. 排查盲区与限制（Rove 仅提供只读分析）"])
    for item in report.blind_spots:
        lines.append(f"- {item}")
    return "\n".join(lines) + "\n"


def write_batch_soc_report(
    report: BatchSOCReport,
    output_path: Path,
    *,
    redact_secrets: Sequence[str] = (),
) -> Path:
    """按扩展名写出 UTF-8 JSON 或 Markdown 班次汇总报告，并执行明文密钥脱敏兜底。"""
    resolved = output_path.expanduser().resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    raw_text = (
        json.dumps(report.model_dump(), ensure_ascii=False, indent=2) + "\n"
        if resolved.suffix.lower() == ".json"
        else render_batch_markdown_report(report)
    )
    resolved.write_text(_redact_text(raw_text, redact_secrets), encoding="utf-8")
    return resolved
