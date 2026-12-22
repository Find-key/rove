"""工具抽象契约、执行上下文与统一返回结构。"""

from __future__ import annotations

import math
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from rove.llm.base import ToolDefinition

TOOL_NAME_PATTERN = re.compile(r"^[a-z0-9_]+$")


class ToolContext(BaseModel):
    """工具执行上下文，封装规范化后的工作区根目录与运行标识。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    workspace: Path
    run_id: str | None = None

    @field_validator("workspace", mode="after")
    @classmethod
    def _resolve_workspace(cls, value: Path) -> Path:
        return value.expanduser().resolve()


class ToolOutput(BaseModel):
    """工具执行的统一结构化返回结果。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: bool = True
    content: str
    data: dict[str, Any] = Field(default_factory=dict)
    error_code: str | None = None
    truncated: bool = False
    is_empty: bool = False
    scope: str | None = None

    @classmethod
    def success(
        cls,
        content: str,
        *,
        data: dict[str, Any] | None = None,
        truncated: bool = False,
        is_empty: bool = False,
        scope: str | None = None,
    ) -> ToolOutput:
        """构造成功的工具输出。"""
        return cls(
            ok=True,
            content=content,
            data={} if data is None else data,
            truncated=truncated,
            is_empty=is_empty,
            scope=scope,
        )

    @classmethod
    def failure(
        cls,
        error_code: str,
        message: str,
        *,
        data: dict[str, Any] | None = None,
    ) -> ToolOutput:
        """构造结构化的工具错误输出。"""
        return cls(
            ok=False,
            content=message,
            error_code=error_code,
            data={} if data is None else data,
        )


class Tool(ABC):
    """所有 Rove 工具必须实现的基类契约。"""

    name: ClassVar[str]
    description: ClassVar[str]
    input_model: ClassVar[type[BaseModel]]
    read_only: ClassVar[bool]
    timeout_sec: ClassVar[float] = 10.0
    # 声明属于本地文件系统路径的入参字段名，供 PolicyGuard 执行沙箱校验
    path_fields: ClassVar[tuple[str, ...]] = ()

    def to_definition(self) -> ToolDefinition:
        """导出可供 LLMClient 使用的 JSON Schema 工具定义。"""
        return ToolDefinition(
            name=self.name,
            description=self.description,
            parameters=self.input_model.model_json_schema(),
        )

    @abstractmethod
    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """使用已校验的入参模型执行工具逻辑。"""


def validate_tool_contract(tool: Tool) -> None:
    """校验工具是否满足 Phase 1 契约规范。"""
    name = getattr(tool, "name", None)
    if not isinstance(name, str) or not TOOL_NAME_PATTERN.fullmatch(name):
        raise ValueError(f"工具名非法（仅允许小写字母、数字与下划线）：{name!r}")

    description = getattr(tool, "description", None)
    if not isinstance(description, str) or not description.strip():
        raise ValueError(f"工具 {name} 缺少有效的 description。")

    input_model = getattr(tool, "input_model", None)
    if not isinstance(input_model, type) or not issubclass(input_model, BaseModel):
        raise ValueError(f"工具 {name} 的 input_model 必须是 pydantic.BaseModel 子类。")

    read_only = getattr(tool, "read_only", None)
    if not isinstance(read_only, bool):
        raise ValueError(f"工具 {name} 必须显式声明布尔类型 read_only。")

    timeout_sec = getattr(tool, "timeout_sec", None)
    if (
        isinstance(timeout_sec, bool)
        or not isinstance(timeout_sec, (int, float))
        or not math.isfinite(timeout_sec)
        or timeout_sec <= 0
    ):
        raise ValueError(f"工具 {name} 的 timeout_sec 必须为正有限数：{timeout_sec!r}")

    path_fields = getattr(tool, "path_fields", ())
    if not isinstance(path_fields, tuple) or not all(isinstance(f, str) for f in path_fields):
        raise ValueError(f"工具 {name} 的 path_fields 必须是字符串元组。")

    model_fields = set(input_model.model_fields.keys())
    unknown_fields = [f for f in path_fields if f not in model_fields]
    if unknown_fields:
        raise ValueError(f"工具 {name} 的 path_fields 包含未定义字段：{unknown_fields}")
