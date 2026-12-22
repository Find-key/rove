"""Phase 1 内置的 3 个只读工具：list_dir、read_file、system_info。"""

from __future__ import annotations

import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from rove.tools.base import Tool, ToolContext, ToolOutput
from rove.tools.registry import ToolRegistry

# 单次读取文件的最大字节上限（10 MiB），防止读取超大文件导致内存异常
MAX_READ_FILE_BYTES = 10 * 1024 * 1024
_BINARY_PROBE_BYTES = 8192


class _PathValidationError(Exception):
    """工作区路径解析或越界校验失败。"""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def _resolve_workspace_path(raw_path: str, workspace: Path) -> tuple[Path, Path]:
    """将输入路径解析并限制在 workspace 根目录内。"""
    if "\x00" in raw_path:
        raise _PathValidationError("invalid_path", "路径包含非法空字节。")
    stripped = raw_path.strip()
    if not stripped:
        raise _PathValidationError("invalid_path", "路径不能为空。")

    workspace_root = workspace.resolve()
    candidate = Path(stripped)
    if not candidate.is_absolute():
        candidate = workspace_root / candidate

    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise _PathValidationError(
            "invalid_path",
            f"路径解析失败（{type(exc).__name__}）：{raw_path}",
        ) from exc

    if not resolved.is_relative_to(workspace_root):
        raise _PathValidationError(
            "path_outside_workspace",
            f"路径越界，禁止访问 workspace 之外的目标：{raw_path}",
        )
    return workspace_root, resolved


def _to_rel_posix(path: Path, workspace_root: Path) -> str:
    """将 workspace 内的路径格式化为统一的 POSIX 相对路径。"""
    rel = path.relative_to(workspace_root)
    return "." if rel == Path(".") else rel.as_posix()


class ListDirInput(BaseModel):
    """list_dir 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(default=".", description="workspace 内的目标目录路径")
    limit: int = Field(default=100, ge=1, le=1000, description="最多返回的直接子项数量")


class ListDirTool(Tool):
    """列出 workspace 内指定目录的直接子项（名称、类型、大小、相对路径）。"""

    name = "list_dir"
    description = "列出 workspace 内指定目录的直接子项（名称、类型、大小、相对路径），超出 limit 时提示截断数量。"
    input_model = ListDirInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ("path",)

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """读取目录直接子项并返回结构化摘要。"""
        assert isinstance(args, ListDirInput)
        try:
            workspace_root, target = _resolve_workspace_path(args.path, ctx.workspace)
        except _PathValidationError as exc:
            return ToolOutput.failure(exc.error_code, exc.message)

        if not target.exists():
            return ToolOutput.failure("not_found", f"目录不存在：{args.path}")
        if not target.is_dir():
            return ToolOutput.failure("not_a_directory", f"目标不是目录：{args.path}")

        rel_dir = _to_rel_posix(target, workspace_root)
        try:
            children = sorted(target.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            return ToolOutput.failure("io_error", f"读取目录失败（{type(exc).__name__}）：{rel_dir}")

        total = len(children)
        if total == 0:
            scope = f"empty directory: {rel_dir}"
            return ToolOutput.success(
                scope,
                data={
                    "path": rel_dir,
                    "total": 0,
                    "returned": 0,
                    "truncated_count": 0,
                    "entries": [],
                },
                is_empty=True,
                scope=scope,
            )

        shown = children[: args.limit]
        truncated_count = total - len(shown)
        entries: list[dict[str, Any]] = []
        lines: list[str] = [f"directory: {rel_dir} (total={total}, returned={len(shown)})"]

        for child in shown:
            entry_info = _inspect_dir_entry(child, workspace_root)
            entries.append(entry_info)
            size_text = "-" if entry_info["size"] is None else f"{entry_info['size']} B"
            lines.append(
                f"- [{entry_info['type']}] {entry_info['name']} "
                f"(size={size_text}, rel={entry_info['relative_path']})"
            )

        if truncated_count > 0:
            lines.append(
                f"[TRUNCATED: omitted {truncated_count} of {total} entries (limit={args.limit})]"
            )

        return ToolOutput.success(
            "\n".join(lines),
            data={
                "path": rel_dir,
                "total": total,
                "returned": len(shown),
                "truncated_count": truncated_count,
                "entries": entries,
            },
            truncated=truncated_count > 0,
        )


def _inspect_dir_entry(entry: Path, workspace_root: Path) -> dict[str, Any]:
    """在不跟随外部符号链接的前提下提取单个目录项元数据。"""
    rel_path = _to_rel_posix(entry, workspace_root)
    if entry.is_symlink():
        return {"name": entry.name, "type": "symlink", "size": None, "relative_path": rel_path}
    if entry.is_dir():
        return {"name": entry.name, "type": "dir", "size": None, "relative_path": rel_path}
    if entry.is_file():
        try:
            size: int | None = entry.stat().st_size
        except OSError:
            size = None
        return {"name": entry.name, "type": "file", "size": size, "relative_path": rel_path}
    return {"name": entry.name, "type": "other", "size": None, "relative_path": rel_path}


class ReadFileInput(BaseModel):
    """read_file 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, description="workspace 内的 UTF-8 文本文件路径")
    offset_chars: int = Field(default=0, ge=0, description="起始字符偏移量（从 0 开始）")
    max_chars: int = Field(default=8000, ge=1, le=50000, description="最多读取的字符数")


class ReadFileTool(Tool):
    """按字符安全切片读取 workspace 内的 UTF-8 文本文件。"""

    name = "read_file"
    description = "按字符安全切片读取 workspace 内的 UTF-8 文本文件，拒绝二进制文件与非 UTF-8 文件。"
    input_model = ReadFileInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ("path",)

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """校验路径、检测空字节与 UTF-8 编码并按字符切片返回。"""
        assert isinstance(args, ReadFileInput)
        try:
            workspace_root, target = _resolve_workspace_path(args.path, ctx.workspace)
        except _PathValidationError as exc:
            return ToolOutput.failure(exc.error_code, exc.message)

        if not target.exists():
            return ToolOutput.failure("not_found", f"文件不存在：{args.path}")
        if not target.is_file():
            return ToolOutput.failure("not_a_file", f"目标不是普通文件：{args.path}")

        rel_path = _to_rel_posix(target, workspace_root)
        try:
            file_size = target.stat().st_size
            if file_size > MAX_READ_FILE_BYTES:
                with target.open("rb") as fh:
                    probe = fh.read(_BINARY_PROBE_BYTES)
                if b"\x00" in probe:
                    return ToolOutput.failure("binary_file", f"检测到二进制文件（包含空字节 \\x00）：{rel_path}")
                return ToolOutput.failure(
                    "file_too_large",
                    f"文件超过单次读取上限（{file_size} > {MAX_READ_FILE_BYTES} 字节）：{rel_path}",
                )
            raw_bytes = target.read_bytes()
        except OSError as exc:
            return ToolOutput.failure("io_error", f"读取文件失败（{type(exc).__name__}）：{rel_path}")

        if b"\x00" in raw_bytes:
            return ToolOutput.failure("binary_file", f"检测到二进制文件（包含空字节 \\x00）：{rel_path}")

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return ToolOutput.failure("decode_error", f"文件 UTF-8 解码失败：{rel_path}")

        total_chars = len(text)
        chunk = text[args.offset_chars : args.offset_chars + args.max_chars]
        returned_chars = len(chunk)
        end_offset = min(args.offset_chars + returned_chars, total_chars)
        has_more = end_offset < total_chars
        meta = {
            "path": rel_path,
            "offset_chars": args.offset_chars,
            "max_chars": args.max_chars,
            "returned_chars": returned_chars,
            "total_chars": total_chars,
            "has_more": has_more,
        }

        if returned_chars == 0:
            scope = (
                f"empty file: {rel_path}"
                if total_chars == 0
                else f"no content at offset_chars={args.offset_chars} (total_chars={total_chars}): {rel_path}"
            )
            return ToolOutput.success(scope, data=meta, is_empty=True, scope=scope)

        return ToolOutput.success(chunk, data=meta, truncated=has_more)


class SystemInfoInput(BaseModel):
    """system_info 工具入参模型（无参数）。"""

    model_config = ConfigDict(extra="forbid")


class SystemInfoTool(Tool):
    """返回当前 UTC 时间、操作系统类型、Python 版本与规范化 workspace 路径。"""

    name = "system_info"
    description = "返回当前 UTC 时间（ISO 8601）、OS 类型、Python 版本与规范化后的 workspace 路径。"
    input_model = SystemInfoInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ()

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """采集基础只读运行环境信息。"""
        assert isinstance(args, SystemInfoInput)
        utc_time = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        os_type = platform.system()
        python_version = platform.python_version()
        workspace_str = str(ctx.workspace.resolve())

        data = {
            "utc_time": utc_time,
            "os": os_type,
            "platform": sys.platform,
            "python_version": python_version,
            "workspace": workspace_str,
        }
        content = "\n".join(
            [
                f"utc_time: {utc_time}",
                f"os: {os_type}",
                f"python_version: {python_version}",
                f"workspace: {workspace_str}",
            ]
        )
        return ToolOutput.success(content, data=data)


def create_default_registry() -> ToolRegistry:
    """构建并注册 Phase 1 的 3 个内置只读工具。"""
    registry = ToolRegistry(require_read_only=True)
    registry.register(ListDirTool())
    registry.register(ReadFileTool())
    registry.register(SystemInfoTool())
    return registry
