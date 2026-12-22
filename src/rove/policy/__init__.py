"""Rove 策略护栏模块：统一收口工具权限、沙箱、超时、截断与注入隔离。"""

from rove.policy.guard import (
    DEFAULT_MAX_OUTPUT_CHARS,
    GuardExecutionResult,
    PolicyGuard,
    neutralize_closing_tag,
    truncate_output,
    wrap_untrusted_output,
)

__all__ = [
    "DEFAULT_MAX_OUTPUT_CHARS",
    "GuardExecutionResult",
    "PolicyGuard",
    "neutralize_closing_tag",
    "truncate_output",
    "wrap_untrusted_output",
]
