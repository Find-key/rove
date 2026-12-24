"""Phase 3 CLI 扩展命令：rove eval list 与 rove eval run。"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from pathlib import Path

from rove.config import ConfigError, RoveConfig, load_config
from rove.evals import (
    EvalError,
    EvalMode,
    format_eval_report,
    list_eval_cases,
    run_eval_suite,
    write_eval_report,
)
from rove.llm.base import LLMClient

LLMClientFactory = Callable[[RoveConfig], LLMClient]


def register_eval_subparsers(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """向根解析器注册 Phase 3 的 eval 子命令。"""
    eval_parser = subparsers.add_parser("eval", help="运行或查看离线研判评测集。")
    eval_sub = eval_parser.add_subparsers(dest="eval_command", required=True)

    eval_list = eval_sub.add_parser("list", help="列出内置评测用例。")
    eval_list.add_argument("--category", default=None, help="按用例类别筛选。")

    eval_run = eval_sub.add_parser("run", help="执行评测并输出确定性评分结果。")
    eval_run.add_argument(
        "--mode",
        choices=("mock", "live"),
        default="mock",
        help="评测模式：mock（默认，离线确定性回归）或 live（使用配置的真实模型）。",
    )
    eval_run.add_argument("--case", dest="case_id", default=None, help="仅执行指定 case_id 的用例。")
    eval_run.add_argument("--category", default=None, help="仅执行指定类别的用例。")
    eval_run.add_argument("--output", default=None, help="将脱敏后的 UTF-8 JSON 报告写入指定路径。")


def cmd_eval_list(category_arg: str | None) -> int:
    """以对齐表格列出全部或筛选后的内置评测用例。"""
    try:
        cases = list_eval_cases(category=category_arg)
    except EvalError as exc:
        print(f"评测列表读取失败：{exc}", file=sys.stderr)
        return 1

    if not cases:
        print("无匹配评测用例。")
        return 0

    headers = ("CASE_ID", "CATEGORY", "TITLE")
    rows = [(c.case_id, c.category, c.title) for c in cases]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    print(" | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
    print("-+-".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        print(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return 0


def cmd_eval_run(
    mode: EvalMode,
    case_id: str | None,
    category: str | None,
    output_arg: str | None,
    *,
    llm_client_factory: LLMClientFactory,
) -> int:
    """执行评测套件，输出汇总表格及可选脱敏 JSON 报告；存在失败用例时返回 1。"""
    redact_secrets: list[str] = []
    llm_factory: Callable[[], LLMClient] | None = None
    try:
        if mode == "live":
            config = load_config()
            redact_secrets.append(config.api_key)
            llm_factory = lambda: llm_client_factory(config)

        report = run_eval_suite(
            mode=mode,
            case_id=case_id,
            category=category,
            llm_factory=llm_factory,
            redact_secrets=redact_secrets,
        )
        print(format_eval_report(report))
        if output_arg is not None:
            out_path = write_eval_report(report, Path(output_arg), redact_secrets=redact_secrets)
            print(f"report_path: {out_path}")
    except (ConfigError, EvalError, OSError, ValueError) as exc:
        print(f"评测执行失败：{exc}", file=sys.stderr)
        return 1

    if report.total == 0:
        print("未匹配到任何评测用例。", file=sys.stderr)
        return 1
    return 0 if report.failed == 0 else 1
