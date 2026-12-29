"""Phase 6 零 Token 本地快查 CLI 子命令：rove db stats 与 rove alerts list。"""

from __future__ import annotations

import argparse
import json
import sys

from rove.cli_blueteam import resolve_db_path
from rove.config import ConfigError
from rove.storage import RoveDatabase, StorageError, query_alerts, query_db_stats


def register_inspect_subparsers(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """向根解析器注册不消耗 Token、无需 API Key 的本地快查命令。"""
    db_parser = subparsers.add_parser("db", help="本地离线研判库概览与统计命令（无需 API Key）。")
    db_sub = db_parser.add_subparsers(dest="db_command", required=True)
    db_stats = db_sub.add_parser("stats", help="查看主机数、事件/告警/IOC 规模与分布。")
    db_stats.add_argument("--db", default=None, help="覆盖离线研判 SQLite 数据库路径。")
    db_stats.add_argument("--top", type=int, default=10, help="展示前 N 个高频 EventID（默认 10）。")
    db_stats.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 格式输出。")

    alerts_parser = subparsers.add_parser("alerts", help="本地离线告警快查命令（无需 API Key）。")
    alerts_sub = alerts_parser.add_subparsers(dest="alerts_command", required=True)
    al_list = alerts_sub.add_parser("list", help="按条件筛选预览离线库告警清单。")
    al_list.add_argument("--db", default=None, help="覆盖离线研判 SQLite 数据库路径。")
    al_list.add_argument("--severity", default=None, help="按严重级别过滤（critical/high/medium/low）。")
    al_list.add_argument("--host", default=None, help="按主机名过滤。")
    al_list.add_argument("--status", default=None, help="按状态过滤（如 open）。")
    al_list.add_argument("--keyword", default=None, help="按关键词过滤规则、路径、命令行或 IP。")
    al_list.add_argument("--limit", type=int, default=30, help="最多显示的告警条数（正整数，默认 30）。")
    al_list.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 格式输出。")


def _format_kv_counts(mapping: dict[str, int]) -> str:
    if not mapping:
        return "无"
    return ", ".join(f"{k}={v}" for k, v in mapping.items())


def cmd_db_stats(db_arg: str | None, *, top_n: int = 10, as_json: bool = False) -> int:
    """以只读模式打印离线 SQLite 研判库概览统计。"""
    if top_n <= 0:
        print("参数错误：--top 必须为正整数（>= 1）。", file=sys.stderr)
        return 1
    try:
        stats = query_db_stats(RoveDatabase(resolve_db_path(db_arg)), top_n=top_n)
    except (ConfigError, StorageError, ValueError) as exc:
        print(f"统计失败：{exc}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(stats, ensure_ascii=False, indent=2))
        return 0

    counts = stats["counts"]
    tr = stats["time_range"]
    host_preview = ", ".join(stats["hosts"][:10]) if stats["hosts"] else "无"
    if len(stats["hosts"]) > 10 or stats["hosts_truncated"]:
        host_preview += f" ...（共 {stats['host_count']} 台）"
    top_eids = (
        ", ".join(f"{e['event_id']}({e['count']})" for e in stats["top_event_ids"])
        if stats["top_event_ids"]
        else "无"
    )
    print(f"db_path: {stats['db_path']}")
    print(f"counts: events={counts['events']}, alerts={counts['alerts']}, iocs={counts['iocs']}")
    print(f"hosts ({stats['host_count']}): {host_preview}")
    print(f"time_range: {tr['min_ts'] or '-'} .. {tr['max_ts'] or '-'}")
    print(f"top_event_ids: {top_eids}")
    print(f"alert_severities: {_format_kv_counts(stats['alert_severities'])}")
    print(f"alert_statuses: {_format_kv_counts(stats['alert_statuses'])}")
    print(f"ioc_types: {_format_kv_counts(stats['ioc_types'])}")
    return 0


def cmd_alerts_list(
    *,
    db_arg: str | None,
    severity: str | None,
    host: str | None,
    status: str | None,
    keyword: str | None,
    limit: int,
    as_json: bool = False,
) -> int:
    """以只读参数化方式本地预览告警清单（不调用 LLM）。"""
    if limit <= 0:
        print("参数错误：--limit 必须为正整数（>= 1）。", file=sys.stderr)
        return 1
    try:
        res = query_alerts(
            RoveDatabase(resolve_db_path(db_arg)),
            severity=severity,
            host=host,
            status=status,
            keyword=keyword,
            limit=limit,
        )
    except (ConfigError, StorageError, ValueError) as exc:
        print(f"查询失败：{exc}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if res["total"] == 0:
        filters = {"severity": severity, "host": host, "status": status, "keyword": keyword}
        print(f"未匹配到告警（filters={filters}）；仅覆盖本地离线库，未命中不等同于无风险。")
        return 0

    print(f"{'ALERT_ID':<20} | {'SEV':<9} | {'STATUS':<7} | {'HOST':<14} | {'TIME':<20} | RULE_TITLE")
    print("-" * 20 + "-+-" + "-" * 9 + "-+-" + "-" * 7 + "-+-" + "-" * 14 + "-+-" + "-" * 20 + "-+-" + "-" * 24)
    for item in res["items"]:
        print(
            f"{str(item['alert_id'])[:20]:<20} | {str(item['severity'])[:9]:<9} | "
            f"{str(item['status'])[:7]:<7} | {str(item['host'] or '-')[:14]:<14} | "
            f"{str(item['ts'])[:20]:<20} | {item['rule_title']}"
        )
    summary = f"\nsummary: total={res['total']} returned={res['returned']}"
    if res["truncated"]:
        summary += f" (truncated, limit={limit})"
    print(summary)
    return 0
