"""rove.tools 契约、注册表与 3 个内置只读工具的离线单元测试。"""

from __future__ import annotations

import platform
from datetime import datetime
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError

from rove.tools import (
    ListDirInput,
    ListDirTool,
    ReadFileInput,
    ReadFileTool,
    SystemInfoInput,
    SystemInfoTool,
    Tool,
    ToolContext,
    ToolOutput,
    ToolRegistrationError,
    ToolRegistry,
    create_default_registry,
)


def _create_symlink_or_skip(link_path: Path, target_path: Path) -> None:
    """在支持符号链接的环境中创建软链，否则显式跳过测试。"""
    try:
        link_path.symlink_to(target_path)
    except OSError as exc:
        pytest.skip(f"当前操作系统无创建符号链接权限：{exc}")


def test_default_registry_contains_only_phase1_readonly_tools() -> None:
    registry = create_default_registry()
    assert registry.list_names() == ["list_dir", "read_file", "system_info"]
    assert all(tool.read_only for tool in registry.list_tools())

    definitions = registry.to_definitions()
    assert [d.name for d in definitions] == ["list_dir", "read_file", "system_info"]
    assert all(d.parameters.get("type") == "object" for d in definitions)
    assert registry.get("nonexistent") is None


def test_registry_enforces_contract_and_readonly_rules() -> None:
    class EmptyInput(BaseModel):
        pass

    class BadNameTool(Tool):
        name = "Bad-Name"
        description = "非法名称"
        input_model = EmptyInput
        read_only = True

        def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
            return ToolOutput.success("ok")

    class WriteTool(Tool):
        name = "write_something"
        description = "非只读工具"
        input_model = EmptyInput
        read_only = False

        def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
            return ToolOutput.success("ok")

    class BadTimeoutTool(Tool):
        name = "bad_timeout"
        description = "非法超时"
        input_model = EmptyInput
        read_only = True
        timeout_sec = 0.0

        def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
            return ToolOutput.success("ok")

    class BadPathFieldTool(Tool):
        name = "bad_path_field"
        description = "声明不存在的路径字段"
        input_model = EmptyInput
        read_only = True
        path_fields = ("missing_field",)

        def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
            return ToolOutput.success("ok")

    registry = ToolRegistry()
    with pytest.raises(ToolRegistrationError, match="工具名非法"):
        registry.register(BadNameTool())
    with pytest.raises(ToolRegistrationError, match="read_only=False"):
        registry.register(WriteTool())
    with pytest.raises(ToolRegistrationError, match="timeout_sec"):
        registry.register(BadTimeoutTool())
    with pytest.raises(ToolRegistrationError, match="path_fields"):
        registry.register(BadPathFieldTool())

    registry.register(SystemInfoTool())
    with pytest.raises(ToolRegistrationError, match="重复注册"):
        registry.register(SystemInfoTool())

    # 允许测试场景显式关闭注册期只读门禁，以便后续验证 PolicyGuard 拦截
    permissive = ToolRegistry(require_read_only=False)
    permissive.register(WriteTool())
    assert permissive.get("write_something") is not None


def test_list_dir_lists_direct_children_and_truncates(tmp_path: Path) -> None:
    (tmp_path / "b.txt").write_text("hello", encoding="utf-8")
    (tmp_path / "a.txt").write_text("12345678", encoding="utf-8")
    sub = tmp_path / "subdir"
    sub.mkdir()
    (sub / "nested.txt").write_text("should not appear", encoding="utf-8")

    ctx = ToolContext(workspace=tmp_path)
    tool = ListDirTool()

    full = tool.execute(ListDirInput(path=".", limit=10), ctx)
    assert full.ok is True
    assert full.truncated is False
    assert full.data["total"] == 3
    assert [e["name"] for e in full.data["entries"]] == ["a.txt", "b.txt", "subdir"]
    assert full.data["entries"][0] == {
        "name": "a.txt",
        "type": "file",
        "size": 8,
        "relative_path": "a.txt",
    }
    assert full.data["entries"][2] == {
        "name": "subdir",
        "type": "dir",
        "size": None,
        "relative_path": "subdir",
    }
    assert "nested.txt" not in full.content

    limited = tool.execute(ListDirInput(path=".", limit=2), ctx)
    assert limited.ok is True
    assert limited.truncated is True
    assert limited.data["returned"] == 2
    assert limited.data["truncated_count"] == 1
    assert "omitted 1 of 3" in limited.content


def test_list_dir_empty_directory_has_explicit_scope(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty_sub"
    empty_dir.mkdir()
    ctx = ToolContext(workspace=tmp_path)

    out = ListDirTool().execute(ListDirInput(path="empty_sub"), ctx)
    assert out.ok is True
    assert out.is_empty is True
    assert out.scope == "empty directory: empty_sub"
    assert "empty directory: empty_sub" in out.content


def test_list_dir_errors_and_sandbox_escape(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (ws / "file.txt").write_text("x", encoding="utf-8")
    ctx = ToolContext(workspace=ws)
    tool = ListDirTool()

    assert tool.execute(ListDirInput(path="missing"), ctx).error_code == "not_found"
    assert tool.execute(ListDirInput(path="file.txt"), ctx).error_code == "not_a_directory"
    assert tool.execute(ListDirInput(path="../outside"), ctx).error_code == "path_outside_workspace"
    assert tool.execute(ListDirInput(path=str(outside)), ctx).error_code == "path_outside_workspace"

    escape_link = ws / "link_out"
    _create_symlink_or_skip(escape_link, outside)
    assert tool.execute(ListDirInput(path="link_out"), ctx).error_code == "path_outside_workspace"


def test_read_file_utf8_chinese_character_slicing(tmp_path: Path) -> None:
    sample = "你好世界！安全排查日志A1B2"
    target = tmp_path / "cn.txt"
    target.write_text(sample, encoding="utf-8")

    ctx = ToolContext(workspace=tmp_path)
    tool = ReadFileTool()

    part1 = tool.execute(ReadFileInput(path="cn.txt", offset_chars=0, max_chars=5), ctx)
    assert part1.ok is True
    assert part1.content == "你好世界！"
    assert part1.truncated is True
    assert part1.data["returned_chars"] == 5
    assert part1.data["total_chars"] == len(sample)
    assert part1.data["has_more"] is True

    part2 = tool.execute(ReadFileInput(path="cn.txt", offset_chars=5, max_chars=20), ctx)
    assert part2.ok is True
    assert part2.content == "安全排查日志A1B2"
    assert part2.truncated is False
    assert part2.data["has_more"] is False
    assert part1.content + part2.content == sample


def test_read_file_rejects_binary_and_invalid_utf8(tmp_path: Path) -> None:
    bin_file = tmp_path / "data.bin"
    bin_file.write_bytes(b"ELF\x00\x01\x02")
    bad_utf8 = tmp_path / "bad.txt"
    bad_utf8.write_bytes(b"\xff\xfe\x80\x81")
    empty_file = tmp_path / "empty.txt"
    empty_file.write_text("", encoding="utf-8")

    ctx = ToolContext(workspace=tmp_path)
    tool = ReadFileTool()

    bin_out = tool.execute(ReadFileInput(path="data.bin"), ctx)
    assert bin_out.ok is False
    assert bin_out.error_code == "binary_file"

    utf8_out = tool.execute(ReadFileInput(path="bad.txt"), ctx)
    assert utf8_out.ok is False
    assert utf8_out.error_code == "decode_error"

    empty_out = tool.execute(ReadFileInput(path="empty.txt"), ctx)
    assert empty_out.ok is True
    assert empty_out.is_empty is True
    assert empty_out.scope == "empty file: empty.txt"


def test_read_file_sandbox_and_internal_symlink(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside_file = tmp_path / "secret.txt"
    outside_file.write_text("top-secret", encoding="utf-8")
    inside_file = ws / "notes.txt"
    inside_file.write_text("inside-ok", encoding="utf-8")

    ctx = ToolContext(workspace=ws)
    tool = ReadFileTool()

    assert tool.execute(ReadFileInput(path="../secret.txt"), ctx).error_code == "path_outside_workspace"
    assert tool.execute(ReadFileInput(path=str(outside_file)), ctx).error_code == "path_outside_workspace"
    assert tool.execute(ReadFileInput(path="missing.txt"), ctx).error_code == "not_found"
    assert tool.execute(ReadFileInput(path="."), ctx).error_code == "not_a_file"

    escape_link = ws / "escape.txt"
    _create_symlink_or_skip(escape_link, outside_file)
    assert tool.execute(ReadFileInput(path="escape.txt"), ctx).error_code == "path_outside_workspace"

    internal_link = ws / "alias.txt"
    _create_symlink_or_skip(internal_link, inside_file)
    ok_out = tool.execute(ReadFileInput(path="alias.txt"), ctx)
    assert ok_out.ok is True
    assert ok_out.content == "inside-ok"


def test_system_info_returns_utc_os_python_and_workspace(tmp_path: Path) -> None:
    ctx = ToolContext(workspace=tmp_path)
    out = SystemInfoTool().execute(SystemInfoInput(), ctx)

    assert out.ok is True
    assert out.data["os"] == platform.system()
    assert out.data["python_version"] == platform.python_version()
    assert out.data["workspace"] == str(tmp_path.resolve())
    assert out.data["utc_time"].endswith("Z")
    parsed_dt = datetime.fromisoformat(out.data["utc_time"].replace("Z", "+00:00"))
    assert parsed_dt.tzinfo is not None

    with pytest.raises(ValidationError):
        SystemInfoInput(unexpected="x")  # type: ignore[call-arg]
