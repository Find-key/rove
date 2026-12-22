"""工具注册表实现，负责契约校验、只读门禁与 Schema 导出。"""

from __future__ import annotations

from rove.llm.base import ToolDefinition
from rove.tools.base import Tool, validate_tool_contract


class ToolRegistrationError(ValueError):
    """工具注册校验失败时抛出的异常。"""


class ToolRegistry:
    """集中管理工具实例与定义导出。"""

    def __init__(self, *, require_read_only: bool = True) -> None:
        self._require_read_only = require_read_only
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        """校验并注册工具；名称重复或违反只读约束时抛出异常。"""
        try:
            validate_tool_contract(tool)
        except ValueError as exc:
            raise ToolRegistrationError(str(exc)) from exc

        if self._require_read_only and not tool.read_only:
            raise ToolRegistrationError(
                f"Phase 1 仅允许注册只读工具，已拒绝 read_only=False 的工具：{tool.name}"
            )

        if tool.name in self._tools:
            raise ToolRegistrationError(f"工具名称重复注册：{tool.name}")

        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        """按名称获取已注册工具，不存在时返回 None。"""
        return self._tools.get(name)

    def list_tools(self) -> list[Tool]:
        """按注册顺序返回全部工具实例。"""
        return list(self._tools.values())

    def list_names(self) -> list[str]:
        """按注册顺序返回全部工具名称。"""
        return list(self._tools.keys())

    def to_definitions(self) -> list[ToolDefinition]:
        """导出全部已注册工具的 LLM 工具定义列表。"""
        return [tool.to_definition() for tool in self._tools.values()]
