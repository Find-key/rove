"""Phase 5 进阶蓝队只读工具：主机统一时间线与横向移动跳板关联。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from rove.storage.db import RoveDatabase, StorageError
from rove.storage.timeline import correlate_lateral_movement, query_host_timeline
from rove.tools.base import Tool, ToolContext, ToolOutput
from rove.tools.baseline import CheckBaselineTool
from rove.tools.registry import ToolRegistry


def _format_scope(**kwargs: Any) -> str:
    pairs = [f"{k}={v}" for k, v in kwargs.items() if v is not None and str(v).strip() != ""]
    return ", ".join(pairs) if pairs else "all"


def _db_error_output(exc: StorageError) -> ToolOutput:
    code = "db_not_found" if "不存在" in str(exc) else "storage_error"
    return ToolOutput.failure(code, str(exc))


class GetHostTimelineInput(BaseModel):
    """get_host_timeline 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    host: str = Field(..., min_length=1, description="目标主机名")
    anchor_ts: str | None = Field(default=None, description="可选 ISO-8601 锚点时间戳，配合 window_minutes 限定窗口")
    window_minutes: int = Field(default=15, ge=1, le=1440, description="锚点前后时间窗分钟数")
    event_ids: list[int] | None = Field(default=None, description="可选 EventID 白名单过滤")
    limit: int = Field(default=80, ge=1, le=200, description="最多返回的时间线条目数")


class GetHostTimelineTool(Tool):
    """合并指定主机的离线事件与告警，按时间正序输出统一排查时间线。"""

    name = "get_host_timeline"
    description = "按主机名与可选时间窗合并离线 events 与 alerts，输出统一时间线视图（空结果显式标注范围与盲区）。"
    input_model = GetHostTimelineInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ()

    def __init__(self, db: RoveDatabase) -> None:
        self._db = db

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """执行主机时间线只读查询。"""
        assert isinstance(args, GetHostTimelineInput)
        scope_desc = _format_scope(
            host=args.host,
            anchor_ts=args.anchor_ts,
            window_minutes=args.window_minutes if args.anchor_ts else None,
            event_ids=args.event_ids if args.event_ids else None,
        )
        try:
            res = query_host_timeline(self._db, **args.model_dump())
        except StorageError as exc:
            return _db_error_output(exc)
        except ValueError as exc:
            return ToolOutput.failure("invalid_query", str(exc))

        if res["total"] == 0:
            scope = f"no timeline items matched ({scope_desc})；仅覆盖本地离线库已导入日志，未命中不等同于无异常"
            return ToolOutput.success(scope, data=res, is_empty=True, scope=scope)

        window_info = f"window=[{res['start_ts']}..{res['end_ts']}]" if res["start_ts"] else "window=all"
        lines = [
            f"host_timeline ({scope_desc}, {window_info}): "
            f"total={res['total']} (events={res['event_count']}, alerts={res['alert_count']}), returned={res['returned']}"
        ]
        for item in res["items"]:
            if item["kind"] == "alert":
                lines.append(f"- {item['ts']} | [ALERT] {item['summary']} | guid={item['process_guid'] or '-'}")
            else:
                lines.append(
                    f"- {item['ts']} | [EVENT] eid={item['event_id']} | guid={item['process_guid'] or '-'} "
                    f"| {item['summary']}"
                )
        if res["truncated"]:
            omitted = res["total"] - res["returned"]
            lines.append(f"[TRUNCATED: omitted {omitted} of {res['total']} timeline items (limit={args.limit})]")
        return ToolOutput.success("\n".join(lines), data=res, truncated=res["truncated"])


class CorrelateLateralMovementInput(BaseModel):
    """correlate_lateral_movement 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    host: str | None = Field(default=None, description="可选目标主机名过滤")
    source_ip: str | None = Field(default=None, description="可选源 IP 过滤")
    user_name: str | None = Field(default=None, description="可选用户名子串过滤")
    limit: int = Field(default=50, ge=1, le=200, description="最多返回的横向移动明细信号数")


class CorrelateLateralMovementTool(Tool):
    """关联远程登录、显式凭据、服务/任务创建与横向工具，提取跳板关系。"""

    name = "correlate_lateral_movement"
    description = (
        "关联离线库中的 4624/4625/4648/7045/4698 与 SMB/RDP/WinRM/PsExec 线索，输出跳板关系与受影响主机；"
        "仅在存在远程登录、跨主机或横向移动线索时调用，常规单主机研判无需调用。"
    )
    input_model = CorrelateLateralMovementInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ()

    def __init__(self, db: RoveDatabase) -> None:
        self._db = db

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """执行横向移动线索只读关联。"""
        assert isinstance(args, CorrelateLateralMovementInput)
        scope_desc = _format_scope(host=args.host, source_ip=args.source_ip, user_name=args.user_name)
        try:
            res = correlate_lateral_movement(self._db, **args.model_dump())
        except StorageError as exc:
            return _db_error_output(exc)
        except ValueError as exc:
            return ToolOutput.failure("invalid_query", str(exc))

        if res["total"] == 0:
            scope = f"no lateral movement signals matched ({scope_desc})；仅覆盖本地离线库已导入主机日志，未命中不等同于不存在横向移动"
            return ToolOutput.success(scope, data=res, is_empty=True, scope=scope)

        lines = [
            f"lateral_movement ({scope_desc}): total={res['total']}, returned={res['returned']}, "
            f"affected_hosts={','.join(res['affected_hosts']) or '-'}, "
            f"source_ips={','.join(res['source_ips']) or '-'}, "
            f"users={','.join(res['users']) or '-'}"
        ]
        lines.append("hops:")
        for hop in res["hops"]:
            lines.append(
                f"  - {hop['source']} -> {hop['target']} | count={hop['count']} "
                f"| methods={','.join(hop['methods'])} | users={','.join(hop['users']) or '-'} "
                f"| range={hop['first_ts']}..{hop['last_ts']}"
            )
        lines.append("signals:")
        for sig in res["signals"]:
            extra = " ".join(
                part
                for part in (
                    f"user={sig['user_name']}" if sig["user_name"] else "",
                    f"svc={sig['service_name']}" if sig["service_name"] else "",
                    f"task={sig['task_name']}" if sig["task_name"] else "",
                    f"cmd={sig['command_line']}" if sig["command_line"] else "",
                )
                if part
            )
            lines.append(f"  - {sig['ts']} | {sig['method']} | {sig['source']} -> {sig['target']} | {extra}")
        if res["truncated"]:
            omitted = res["total"] - res["returned"]
            lines.append(f"[TRUNCATED: omitted {omitted} of {res['total']} signals (limit={args.limit})]")
        return ToolOutput.success("\n".join(lines), data=res, truncated=res["truncated"])


def register_advanced_blueteam_tools(
    registry: ToolRegistry,
    db: RoveDatabase,
    *,
    baseline_path: Path | None = None,
) -> ToolRegistry:
    """向 ToolRegistry 注册 Phase 5/6 进阶只读蓝队工具（按需挂载 check_baseline）。"""
    registry.register(GetHostTimelineTool(db))
    registry.register(CorrelateLateralMovementTool(db))
    if baseline_path is not None:
        registry.register(CheckBaselineTool(baseline_path))
    return registry
