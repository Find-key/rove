"""Phase 6 本地只读环境白名单基线（baseline.json）与 check_baseline 工具。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from rove.tools.base import Tool, ToolContext, ToolOutput


class EnvironmentBaseline(BaseModel):
    """团队本地维护的已知良性环境基线白名单模型。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed_users: list[str] = Field(default_factory=list)
    jump_hosts: list[str] = Field(default_factory=list)
    trusted_signers: list[str] = Field(default_factory=list)
    approved_scripts: list[str] = Field(default_factory=list)
    notes: str = ""


def load_baseline(path: Path) -> EnvironmentBaseline:
    """以 UTF-8 读取并校验本地 baseline.json，失败抛出明确 ValueError。"""
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise ValueError(f"环境基线文件不存在：{resolved}")
    if not resolved.is_file():
        raise ValueError(f"环境基线路径不是普通文件：{resolved}")
    try:
        raw_text = resolved.read_text(encoding="utf-8").removeprefix("\ufeff")
        payload = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"无法读取或解析环境基线文件 ({resolved})：{exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("环境基线 JSON 顶层必须是对象。")
    try:
        return EnvironmentBaseline.model_validate(payload)
    except ValidationError as exc:
        raise ValueError(f"环境基线字段校验失败：{exc}") from exc


def _match_exact(query: str, items: list[str]) -> list[str]:
    needle = query.strip().lower()
    return [entry for entry in items if entry.strip().lower() == needle]


def _match_exact_or_contains(query: str, items: list[str]) -> list[str]:
    needle = query.strip().lower()
    return [
        entry
        for entry in items
        if entry.strip() and (entry.strip().lower() == needle or entry.strip().lower() in needle)
    ]


class CheckBaselineInput(BaseModel):
    """check_baseline 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    user_name: str | None = Field(default=None, description="待核对的账户名（如 CORP\\svc_backup）")
    ip_or_host: str | None = Field(default=None, description="待核对的跳板机 IP 或主机名")
    signer: str | None = Field(default=None, description="待核对的程序签名机构名称")
    script_or_path: str | None = Field(default=None, description="待核对的脚本路径或运维脚本名")


class CheckBaselineTool(Tool):
    """只读核查本地 baseline.json 环境白名单，辅助降低真实场景误报。"""

    name = "check_baseline"
    description = (
        "核查账号、跳板机 IP/主机、程序签名或脚本是否登记在本地环境基线 baseline.json 中，"
        "用于辅助识别良性运维误报（命中仍需结合上下文排除滥用）。"
    )
    input_model = CheckBaselineInput
    read_only = True
    timeout_sec = 5.0
    path_fields = ()

    def __init__(self, baseline_path: Path) -> None:
        self._baseline_path = baseline_path.expanduser().resolve()

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """执行纯本地只读白名单核查。"""
        assert isinstance(args, CheckBaselineInput)
        if not any(
            v and v.strip()
            for v in (args.user_name, args.ip_or_host, args.signer, args.script_or_path)
        ):
            return ToolOutput.failure(
                "invalid_query",
                "必须至少提供 user_name、ip_or_host、signer 或 script_or_path 之一。",
            )

        try:
            baseline = load_baseline(self._baseline_path)
        except ValueError as exc:
            return ToolOutput.failure("baseline_error", str(exc))

        hits: dict[str, list[str]] = {}
        if args.user_name and args.user_name.strip():
            matched = _match_exact(args.user_name, baseline.allowed_users)
            if matched:
                hits["allowed_users"] = matched
        if args.ip_or_host and args.ip_or_host.strip():
            matched = _match_exact(args.ip_or_host, baseline.jump_hosts)
            if matched:
                hits["jump_hosts"] = matched
        if args.signer and args.signer.strip():
            matched = _match_exact_or_contains(args.signer, baseline.trusted_signers)
            if matched:
                hits["trusted_signers"] = matched
        if args.script_or_path and args.script_or_path.strip():
            matched = _match_exact_or_contains(args.script_or_path, baseline.approved_scripts)
            if matched:
                hits["approved_scripts"] = matched

        data: dict[str, Any] = {
            "baseline_path": str(self._baseline_path),
            "matched": bool(hits),
            "hits": hits,
            "notes": baseline.notes,
        }
        if not hits:
            scope = "本地环境基线未命中，仅表示未登记在 baseline.json 中，不等同于确认恶意。"
            return ToolOutput.success(scope, data=data, is_empty=True, scope=scope)

        lines = [f"baseline HIT ({self._baseline_path.name}):"]
        for field, values in hits.items():
            lines.append(f"- {field}: {', '.join(values)}")
        if baseline.notes:
            lines.append(f"- notes: {baseline.notes}")
        lines.append("提示：命中本地环境白名单基线，但仍须结合父子进程、命令行与外连上下文排除凭据滥用/劫持。")
        return ToolOutput.success("\n".join(lines), data=data)
