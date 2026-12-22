"""策略护栏核心实现，作为所有工具调用的唯一收口。"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from rove.tools.base import Tool, ToolContext, ToolOutput

DEFAULT_MAX_OUTPUT_CHARS = 12000
_CLOSING_TAG_RE = re.compile(r"</(\s*tool_output\b)", re.IGNORECASE)


class GuardExecutionResult(BaseModel):
    """PolicyGuard 单次执行的结构化结果。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str
    ok: bool
    blocked: bool = False
    block_reason: str | None = None
    error_code: str | None = None
    parsed_args: dict[str, Any] | None = None
    raw_content: str
    llm_content: str
    truncated: bool = False
    original_chars: int = 0
    duration_ms: int = 0
    output: ToolOutput | None = None


def neutralize_closing_tag(text: str) -> str:
    """中和正文中可能伪造的 `</tool_output>` 闭合标签（忽略大小写与空白）。"""
    return _CLOSING_TAG_RE.sub(r"<\/\1", text)


def truncate_output(text: str, max_output_chars: int) -> tuple[str, bool, int]:
    """超过字符上限时截断正文，并在尾部附加原始长度标记。"""
    original_chars = len(text)
    if original_chars <= max_output_chars:
        return text, False, original_chars
    truncated_text = f"{text[:max_output_chars]}\n[TRUNCATED: original={original_chars} chars]"
    return truncated_text, True, original_chars


def wrap_untrusted_output(tool_name: str, body: str) -> str:
    """用不可信内容隔离标签包裹工具输出，并先中和伪造闭合标签。"""
    safe_body = neutralize_closing_tag(body)
    return f'<tool_output name="{tool_name}" trust="untrusted">\n{safe_body}\n</tool_output>'


def _redact_secrets(text: str, secrets: Sequence[str]) -> str:
    """对输出或错误文本执行明文密钥替换兜底。"""
    result = text
    for secret in secrets:
        if secret:
            result = result.replace(secret, "[REDACTED]")
    return result


def _validate_sandbox_path(raw_path: str, workspace: Path) -> str | None:
    """校验路径是否严格位于 workspace 内；合法返回 None，非法返回拦截原因。"""
    if "\x00" in raw_path:
        return "策略拦截：路径包含非法空字节。"
    stripped = raw_path.strip()
    if not stripped:
        return "策略拦截：路径不能为空。"

    workspace_root = workspace.resolve()
    candidate = Path(stripped)
    if not candidate.is_absolute():
        candidate = workspace_root / candidate

    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        return f"策略拦截：路径解析失败（{type(exc).__name__}）：{raw_path}"

    if not resolved.is_relative_to(workspace_root):
        return f"策略拦截：路径越界，禁止访问 workspace 之外的目标：{raw_path}"
    return None


def _ensure_empty_scope(
    tool_name: str,
    output: ToolOutput,
    parsed_args: dict[str, Any] | None,
) -> str:
    """确保空结果输出包含显式查询范围说明，避免模型误判。"""
    body = output.content
    if not output.is_empty and body.strip():
        return body

    if output.scope:
        if not body.strip():
            return output.scope
        if output.scope in body:
            return body
        return f"{body}\n[EMPTY_RESULT: {output.scope}]"

    args_text = json.dumps(parsed_args or {}, ensure_ascii=False, sort_keys=True)
    fallback_scope = f"empty result: {tool_name}({args_text})"
    if not body.strip():
        return fallback_scope
    return f"{body}\n[EMPTY_RESULT: {fallback_scope}]"


def _build_validation_message(exc: ValidationError) -> str:
    """格式化 Pydantic 入参校验失败摘要。"""
    details = "; ".join(
        f"{'.'.join(str(loc) for loc in err['loc']) or 'input'}: {err['msg']}"
        for err in exc.errors()
    )
    return f"参数校验失败：{details}"


def _run_with_timeout(tool: Tool, args: BaseModel, ctx: ToolContext) -> ToolOutput:
    """使用线程池执行工具并按 timeout_sec 强制超时脱钩。"""
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(tool.execute, args, ctx)
    try:
        output = future.result(timeout=tool.timeout_sec)
    except FuturesTimeoutError:
        future.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    except Exception:
        executor.shutdown(wait=True)
        raise
    executor.shutdown(wait=True)
    return output


class PolicyGuard:
    """统一收口工具调用的策略护栏。"""

    def __init__(
        self,
        *,
        allow_write: bool = False,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        redact_secrets: Sequence[str] = (),
    ) -> None:
        if max_output_chars <= 0:
            raise ValueError("max_output_chars 必须为正整数。")
        self.allow_write = allow_write
        self.max_output_chars = max_output_chars
        self._secrets = tuple(s for s in redact_secrets if s)

    def _err(
        self,
        tool_name: str,
        error_code: str,
        message: str,
        start_time: float,
        *,
        blocked: bool = False,
        block_reason: str | None = None,
        parsed_args: dict[str, Any] | None = None,
        output: ToolOutput | None = None,
    ) -> GuardExecutionResult:
        safe_msg = _redact_secrets(message, self._secrets)
        body = f"[ERROR:{error_code}] {safe_msg}"
        truncated_body, was_truncated, original_chars = truncate_output(body, self.max_output_chars)
        return GuardExecutionResult(
            tool_name=tool_name,
            ok=False,
            blocked=blocked,
            block_reason=_redact_secrets(block_reason, self._secrets) if block_reason else None,
            error_code=error_code,
            parsed_args=parsed_args,
            raw_content=truncated_body,
            llm_content=wrap_untrusted_output(tool_name, truncated_body),
            truncated=was_truncated,
            original_chars=original_chars,
            duration_ms=int((time.perf_counter() - start_time) * 1000),
            output=output,
        )

    def format_missing_tool(self, tool_name: str) -> GuardExecutionResult:
        """为未注册工具构造统一的结构化错误结果。"""
        return self._err(tool_name, "unknown_tool", f"未注册的工具：{tool_name}", time.perf_counter())

    def execute(
        self,
        tool: Tool,
        raw_args: str | Mapping[str, Any] | None,
        ctx: ToolContext,
    ) -> GuardExecutionResult:
        """执行策略校验并受控运行工具，永不因常规工具或入参异常崩溃。"""
        start = time.perf_counter()

        # 1. 只读拦截（默认拒绝 read_only=False 的工具）
        if not self.allow_write and not tool.read_only:
            reason = f"策略拦截：默认只读模式拒绝执行非只读工具 {tool.name}。"
            return self._err(tool.name, "policy_block_read_only", reason, start, blocked=True, block_reason=reason)

        # 2. 解析原始入参（支持 JSON 字符串或映射字典）
        args_dict, json_err = _parse_raw_args(raw_args)
        if json_err is not None or args_dict is None:
            return self._err(tool.name, "invalid_json", json_err or "工具参数必须是合法 JSON 对象。", start)

        # 3. Pydantic 入参强校验
        try:
            validated_args = tool.input_model.model_validate(args_dict)
        except ValidationError as exc:
            return self._err(tool.name, "validation_error", _build_validation_message(exc), start)

        parsed_dict = validated_args.model_dump()

        # 4. 对声明为本地文件路径的参数执行统一路径沙箱校验
        for field_name in tool.path_fields:
            field_val = parsed_dict.get(field_name)
            if isinstance(field_val, str):
                violation = _validate_sandbox_path(field_val, ctx.workspace)
                if violation is not None:
                    return self._err(
                        tool.name,
                        "policy_block_path_escape",
                        violation,
                        start,
                        blocked=True,
                        block_reason=violation,
                        parsed_args=parsed_dict,
                    )

        # 5. 按 tool.timeout_sec 执行轻量超时包装
        try:
            output = _run_with_timeout(tool, validated_args, ctx)
        except FuturesTimeoutError:
            msg = f"工具 {tool.name} 执行超时（>{tool.timeout_sec}s）。"
            return self._err(tool.name, "timeout", msg, start, parsed_args=parsed_dict)
        except Exception as exc:  # noqa: BLE001
            msg = f"工具 {tool.name} 执行异常（{type(exc).__name__}）：{exc}"
            return self._err(tool.name, "tool_execution_error", msg, start, parsed_args=parsed_dict)

        if not output.ok:
            return self._err(
                tool.name,
                output.error_code or "tool_error",
                output.content,
                start,
                parsed_args=parsed_dict,
                output=output,
            )

        # 6. 密钥脱敏兜底 + 空结果范围标注 + 超长截断 + 不可信标签隔离与闭合标签中和
        body = _redact_secrets(_ensure_empty_scope(tool.name, output, parsed_dict), self._secrets)
        truncated_body, was_truncated, original_chars = truncate_output(body, self.max_output_chars)
        return GuardExecutionResult(
            tool_name=tool.name,
            ok=True,
            parsed_args=parsed_dict,
            raw_content=truncated_body,
            llm_content=wrap_untrusted_output(tool.name, truncated_body),
            truncated=was_truncated,
            original_chars=original_chars,
            duration_ms=int((time.perf_counter() - start) * 1000),
            output=output,
        )


def _parse_raw_args(
    raw_args: str | Mapping[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """将原始入参解析为字典；失败时返回明确错误信息。"""
    if raw_args is None:
        return {}, None
    if isinstance(raw_args, Mapping):
        return dict(raw_args), None
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return {}, None
        try:
            decoded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return None, f"参数 JSON 解析失败（第 {exc.lineno} 行第 {exc.colno} 列）：{exc.msg}"
        if not isinstance(decoded, dict):
            return None, f"参数 JSON 顶层必须是对象，实际为：{type(decoded).__name__}"
        return decoded, None
    return None, f"不支持的原始参数类型：{type(raw_args).__name__}"
