"""Phase 2 蓝队只读研判工具（全部参数化查询、纯离线、path_fields=()）。"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from rove.storage.db import RoveDatabase, StorageError
from rove.storage.queries import build_process_tree, lookup_ioc_offline, query_alerts, query_events
from rove.tools.base import Tool, ToolContext, ToolOutput
from rove.tools.blueteam_advanced import register_advanced_blueteam_tools
from rove.tools.builtins import create_default_registry
from rove.tools.decode import DecodeCommandTool
from rove.tools.registry import ToolRegistry


def _format_filters(**kwargs: Any) -> str:
    pairs = [f"{k}={v}" for k, v in kwargs.items() if v is not None and str(v).strip() != ""]
    return ", ".join(pairs) if pairs else "all"


def _db_error_output(exc: StorageError) -> ToolOutput:
    code = "db_not_found" if "不存在" in str(exc) else "storage_error"
    return ToolOutput.failure(code, str(exc))


class ListAlertsInput(BaseModel):
    """list_alerts 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    severity: str | None = Field(default=None, description="按级别过滤：critical/high/medium/low/informational")
    host: str | None = Field(default=None, description="按主机名过滤")
    status: str | None = Field(default=None, description="按状态过滤，如 open")
    keyword: str | None = Field(default=None, description="匹配标题、规则ID、路径、命令行、标签或IP")
    limit: int = Field(default=50, ge=1, le=200, description="最多返回的告警条数")


class ListAlertsTool(Tool):
    """按参数化过滤条件列出本地离线告警库中的告警摘要。"""

    name = "list_alerts"
    description = "列出本地离线库中的检测告警（支持级别、主机、状态、关键词过滤），空结果显式标注范围。"
    input_model = ListAlertsInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ()

    def __init__(self, db: RoveDatabase) -> None:
        self._db = db

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """执行只读告警列表查询。"""
        assert isinstance(args, ListAlertsInput)
        filters = _format_filters(severity=args.severity, host=args.host, status=args.status, keyword=args.keyword)
        try:
            res = query_alerts(self._db, **args.model_dump())
        except StorageError as exc:
            return _db_error_output(exc)

        if res["total"] == 0:
            scope = f"no alerts matched ({filters})"
            return ToolOutput.success(scope, data=res, is_empty=True, scope=scope)

        lines = [f"alerts ({filters}): total={res['total']}, returned={res['returned']}"]
        for item in res["items"]:
            tags = ",".join(item["tags"]) if item["tags"] else "-"
            lines.append(
                f"- [{item['severity']}] {item['alert_id']} | {item['ts']} | host={item['host']} "
                f"| rule={item['rule_title']} | guid={item['process_guid'] or '-'} "
                f"| tags={tags} | cmd={item['command_line'] or '-'}"
            )
        if res["truncated"]:
            omitted = res["total"] - res["returned"]
            lines.append(f"[TRUNCATED: omitted {omitted} of {res['total']} alerts (limit={args.limit})]")
        return ToolOutput.success("\n".join(lines), data=res, truncated=res["truncated"])


class GetProcessTreeInput(BaseModel):
    """get_process_tree 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    process_guid: str | None = Field(default=None, description="目标进程 GUID（推荐，避免 PID 复用混淆）")
    host: str | None = Field(default=None, description="可选主机名限定")
    process_id: int | None = Field(default=None, ge=0, description="目标进程 PID（无 GUID 时使用）")
    max_depth: int = Field(default=6, ge=1, le=20, description="父链与子树各自最大展开深度")
    max_nodes: int = Field(default=100, ge=1, le=500, description="进程树返回的最大节点总数")


class GetProcessTreeTool(Tool):
    """还原指定进程的父链、子进程树及关联网络/文件/DNS 行为摘要。"""

    name = "get_process_tree"
    description = "根据 process_guid 或 process_id 还原父子进程树（带成环检测与节点上限）及关联行为摘要。"
    input_model = GetProcessTreeInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ()

    def __init__(self, db: RoveDatabase) -> None:
        self._db = db

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """执行进程树还原并格式化输出。"""
        assert isinstance(args, GetProcessTreeInput)
        if not (args.process_guid and args.process_guid.strip()) and args.process_id is None:
            return ToolOutput.failure("invalid_query", "必须至少提供 process_guid 或 process_id。")

        scope_desc = _format_filters(process_guid=args.process_guid, host=args.host, process_id=args.process_id)
        try:
            tree = build_process_tree(self._db, **args.model_dump())
        except StorageError as exc:
            return _db_error_output(exc)

        if not tree["found"]:
            scope = f"no process matched ({scope_desc})"
            return ToolOutput.success(scope, data=tree, is_empty=True, scope=scope)

        lines = [f"process_tree ({scope_desc}): nodes={tree['node_count']}"]
        for node in tree["ancestors"]:
            tag = "[PARENT/PLACEHOLDER]" if node["placeholder"] else "[PARENT]"
            lines.append(_fmt_proc_line(node, tag, indent=0))
        lines.append(_fmt_proc_line(tree["target"], "[TARGET]", indent=1))
        for node in tree["descendants"]:
            lines.append(_fmt_proc_line(node, "[CHILD]", indent=node["depth"] + 1))

        if tree["cycle_detected"]:
            lines.append("[WARNING: cycle detected in parent_guid links; traversal stopped safely]")
        if tree["truncated"]:
            lines.append(f"[TRUNCATED: reached max_nodes={args.max_nodes}]")

        if tree["related_activity"]:
            lines.append(f"related_activity (count={len(tree['related_activity'])}):")
            for act in tree["related_activity"]:
                details = " ".join(
                    part
                    for part in (
                        f"file={act['target_filename']}" if act["target_filename"] else "",
                        f"dest={act['dest_ip']}:{act['dest_port'] or '-'}" if act["dest_ip"] else "",
                        f"dns={act['dns_query']}" if act["dns_query"] else "",
                        f"hashes={act['hashes']}" if act["hashes"] else "",
                    )
                    if part
                )
                lines.append(f"- {act['ts']} | eid={act['event_id']} | guid={act['process_guid']} | {details}")
        else:
            lines.append("related_activity: none in local events table for returned tree nodes")

        return ToolOutput.success("\n".join(lines), data=tree, truncated=tree["truncated"])


def _fmt_proc_line(node: dict[str, Any], label: str, *, indent: int) -> str:
    prefix = "  " * max(0, indent)
    pid = node["process_id"] if node["process_id"] is not None else "-"
    return (
        f"{prefix}- {label} guid={node['process_guid'] or '-'} pid={pid} "
        f"ts={node['ts'] or '-'} image={node['image'] or '-'} cmd={node['command_line'] or '-'}"
    )


class QueryEventsInput(BaseModel):
    """query_events 工具入参模型（严格参数化，不开放自由 SQL）。"""

    model_config = ConfigDict(extra="forbid")

    host: str | None = Field(default=None, description="按主机名过滤")
    event_id: int | None = Field(default=None, ge=0, description="按 Sysmon EventID 过滤")
    process_guid: str | None = Field(default=None, description="按 process_guid 精确过滤")
    image_contains: str | None = Field(default=None, description="按进程映像路径子串过滤（仅作数据）")
    cmdline_contains: str | None = Field(default=None, description="按命令行子串过滤")
    dest_ip: str | None = Field(default=None, description="按目标 IP 过滤")
    source_ip: str | None = Field(default=None, description="按源 IP 过滤（如登录事件 4624/4625）")
    target_object_contains: str | None = Field(default=None, description="按注册表 TargetObject 子串过滤")
    target_image_contains: str | None = Field(default=None, description="按目标进程路径 TargetImage 子串过滤")
    service_name_contains: str | None = Field(default=None, description="按服务名 ServiceName 子串过滤")
    task_name_contains: str | None = Field(default=None, description="按计划任务名 TaskName 子串过滤")
    start_ts: str | None = Field(default=None, description="起始时间戳（含）")
    end_ts: str | None = Field(default=None, description="结束时间戳（含）")
    limit: int = Field(default=50, ge=1, le=200, description="最多返回的事件条数")


class QueryEventsTool(Tool):
    """按结构化参数查询本地离线 events 表，禁止自由 SQL。"""

    name = "query_events"
    description = "按主机、EventID、GUID、进程路径/命令行子串、目标IP与时间范围参数化查询本地事件。"
    input_model = QueryEventsInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ()

    def __init__(self, db: RoveDatabase) -> None:
        self._db = db

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """执行参数化事件时间线查询。"""
        assert isinstance(args, QueryEventsInput)
        filters = _format_filters(**args.model_dump(exclude={"limit"}))
        try:
            res = query_events(self._db, **args.model_dump())
        except StorageError as exc:
            return _db_error_output(exc)

        if res["total"] == 0:
            scope = f"no events matched ({filters})"
            return ToolOutput.success(scope, data=res, is_empty=True, scope=scope)

        lines = [f"events ({filters}): total={res['total']}, returned={res['returned']}"]
        for ev in res["items"]:
            kv = (
                ("cmd", ev["command_line"]), ("file", ev["target_filename"]),
                ("dest", f"{ev['dest_ip']}:{ev['dest_port'] or '-'}" if ev["dest_ip"] else ""),
                ("dns", ev["dns_query"]), ("reg", ev.get("target_object")),
                ("details", ev.get("details")), ("target_img", ev.get("target_image")),
                ("access", ev.get("granted_access")), ("src_ip", ev.get("source_ip")),
                ("logon", ev.get("logon_type")), ("svc", ev.get("service_name")),
                ("task", ev.get("task_name")),
            )
            extra = " ".join(f"{k}={v}" for k, v in kv if v)
            lines.append(
                f"- {ev['ts']} | host={ev['host']} | eid={ev['event_id']} "
                f"| guid={ev['process_guid'] or '-'} | image={ev['image'] or '-'} | {extra}"
            )
        if res["truncated"]:
            omitted = res["total"] - res["returned"]
            lines.append(f"[TRUNCATED: omitted {omitted} of {res['total']} events (limit={args.limit})]")
        return ToolOutput.success("\n".join(lines), data=res, truncated=res["truncated"])


class LookupIOCInput(BaseModel):
    """lookup_ioc 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(..., min_length=1, description="要离线查询的指标值（哈希、IP、域名或URL）")
    ioc_type: Literal["sha256", "md5", "sha1", "ip", "domain", "url"] | None = Field(
        default=None, description="可选指标类型过滤"
    )


class LookupIOCTool(Tool):
    """纯本地离线查询 IOC 情报库并统计本地事件与告警关联命中数。"""

    name = "lookup_ioc"
    description = "仅在本地离线 IOC 库中查询指标并统计事件/告警命中数，绝不发起外网请求。"
    input_model = LookupIOCInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ()

    def __init__(self, db: RoveDatabase) -> None:
        self._db = db

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """执行纯离线 IOC 匹配与本地关联统计。"""
        assert isinstance(args, LookupIOCInput)
        try:
            res = lookup_ioc_offline(self._db, indicator=args.indicator, ioc_type=args.ioc_type)
        except StorageError as exc:
            return _db_error_output(exc)
        except ValueError as exc:
            return ToolOutput.failure("invalid_query", str(exc))

        if not res["matched"]:
            scope = f"本地离线 IOC 库未命中（仅限本地离线库范围，不等同于确认安全）：indicator={res['indicator']}"
            content = f"{scope}\nevent_hits={res['event_hits']}, alert_hits={res['alert_hits']}"
            return ToolOutput.success(content, data=res, is_empty=True, scope=scope)

        lines = [
            f"offline_ioc HIT: indicator={res['indicator']} "
            f"(matches={len(res['matches'])}, event_hits={res['event_hits']}, alert_hits={res['alert_hits']})"
        ]
        for m in res["matches"]:
            lines.append(
                f"- type={m['ioc_type']} | label={m['threat_label'] or '-'} "
                f"| confidence={m['confidence']} | source={m['source'] or '-'}"
            )
        return ToolOutput.success("\n".join(lines), data=res)


def register_blueteam_tools(registry: ToolRegistry, db: RoveDatabase, *, baseline_path: Path | None = None) -> ToolRegistry:
    """向已有 ToolRegistry 注册蓝队只读工具（含静态解码、横向关联与可选环境基线）。"""
    registry.register(ListAlertsTool(db))
    registry.register(GetProcessTreeTool(db))
    registry.register(QueryEventsTool(db))
    registry.register(LookupIOCTool(db))
    registry.register(DecodeCommandTool())
    return register_advanced_blueteam_tools(registry, db, baseline_path=baseline_path)


def create_blueteam_registry(db: RoveDatabase, *, baseline_path: Path | None = None) -> ToolRegistry:
    """创建包含 Phase 1 默认工具与蓝队工具的完整只读注册表。"""
    return register_blueteam_tools(create_default_registry(), db, baseline_path=baseline_path)
