"""Phase 2 蓝队只读工具与参数化查询层的离线单元测试。"""

from __future__ import annotations

import ast
import json
from pathlib import Path

from rove.policy import PolicyGuard
from rove.storage import RoveDatabase, ingest_alerts, ingest_events, ingest_iocs
from rove.tools import ToolContext, create_blueteam_registry

FIXTURES = Path(__file__).resolve().parent / "fixtures"
_FORBIDDEN_NET_MODULES = frozenset({"socket", "urllib", "http", "httpx", "requests", "openai"})


def _seed_db(tmp_path: Path) -> RoveDatabase:
    db = RoveDatabase(tmp_path / "rove.db")
    ingest_events(db, FIXTURES / "sysmon_events.jsonl")
    ingest_alerts(db, FIXTURES / "zircolite_alerts.json")
    ingest_iocs(db, FIXTURES / "offline_iocs.jsonl")
    return db


def test_blueteam_registry_contracts_and_no_network_imports(tmp_path: Path) -> None:
    db = _seed_db(tmp_path)
    registry = create_blueteam_registry(db)
    assert registry.list_names() == [
        "list_dir",
        "read_file",
        "system_info",
        "list_alerts",
        "get_process_tree",
        "query_events",
        "lookup_ioc",
        "decode_command",
        "get_host_timeline",
        "correlate_lateral_movement",
    ]
    for name in (
        "list_alerts",
        "get_process_tree",
        "query_events",
        "lookup_ioc",
        "decode_command",
        "get_host_timeline",
        "correlate_lateral_movement",
    ):
        tool = registry.get(name)
        assert tool is not None
        assert tool.read_only is True
        assert tool.path_fields == ()

    # AST 守卫：蓝队工具与查询层不得导入任何网络模块或 openai SDK
    src_root = Path(__file__).resolve().parent.parent / "src" / "rove"
    for rel in (
        Path("tools/blueteam.py"),
        Path("tools/blueteam_advanced.py"),
        Path("storage/queries.py"),
        Path("storage/process_tree.py"),
        Path("storage/timeline.py"),
    ):
        tree = ast.parse((src_root / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in _FORBIDDEN_NET_MODULES
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in _FORBIDDEN_NET_MODULES


def test_list_alerts_filters_empty_scope_and_tag_neutralization(tmp_path: Path) -> None:
    db = _seed_db(tmp_path)
    tool = create_blueteam_registry(db).get("list_alerts")
    assert tool is not None
    guard = PolicyGuard()
    ctx = ToolContext(workspace=tmp_path)

    res = guard.execute(tool, {"severity": "high", "host": "WIN-LAB-01"}, ctx)
    assert res.ok is True
    assert "Suspicious Hidden PowerShell" in res.raw_content
    # 日志命令行中伪造的 </tool_output> 必须被 PolicyGuard 中和
    assert r"<\/tool_output>" in res.llm_content
    assert res.llm_content.lower().count("</tool_output>") == 1

    sqli = guard.execute(tool, {"keyword": "' OR 1=1 --"}, ctx)
    assert sqli.ok is True
    assert sqli.output is not None and sqli.output.is_empty is True
    assert "no alerts matched" in sqli.raw_content


def test_get_process_tree_full_chain_and_activity_summary(tmp_path: Path) -> None:
    db = _seed_db(tmp_path)
    tool = create_blueteam_registry(db).get("get_process_tree")
    assert tool is not None
    guard = PolicyGuard()
    ctx = ToolContext(workspace=tmp_path)

    res = guard.execute(
        tool,
        {"process_guid": "{11111111-1111-1111-1111-111111111103}"},
        ctx,
    )
    assert res.ok is True
    assert r"explorer.exe" in res.raw_content
    assert r"WINWORD.EXE" in res.raw_content
    assert r"[TARGET]" in res.raw_content and "cmd.exe" in res.raw_content
    assert r"[CHILD]" in res.raw_content and "powershell.exe" in res.raw_content
    assert "198.51.100.23:443" in res.raw_content
    assert r"C:\Users\Public\update.ps1" in res.raw_content
    assert "c2.example.invalid" in res.raw_content
    assert res.llm_content.lower().count("</tool_output>") == 1

    # 缺参返回结构化错误，未命中返回空范围说明
    missing_args = guard.execute(tool, {}, ctx)
    assert missing_args.ok is False
    assert missing_args.error_code == "invalid_query"

    not_found = guard.execute(tool, {"process_guid": "{99999999-0000-0000-0000-000000000000}"}, ctx)
    assert not_found.ok is True
    assert not_found.output is not None and not_found.output.is_empty is True
    assert "no process matched" in not_found.raw_content


def test_get_process_tree_cycle_detection_and_max_nodes(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "cycle.db")
    events_file = tmp_path / "cycle.jsonl"
    rows = [
        {
            "EventID": 1,
            "EventRecordID": 1,
            "UtcTime": "2026-12-20T10:00:00Z",
            "Computer": "H1",
            "Image": "a.exe",
            "ProcessGuid": "{aaaa-0001}",
            "ParentProcessGuid": "{bbbb-0002}",
        },
        {
            "EventID": 1,
            "EventRecordID": 2,
            "UtcTime": "2026-12-20T10:00:01Z",
            "Computer": "H1",
            "Image": "b.exe",
            "ProcessGuid": "{bbbb-0002}",
            "ParentProcessGuid": "{aaaa-0001}",
        },
    ]
    for idx in range(1, 6):
        rows.append(
            {
                "EventID": 1,
                "EventRecordID": 10 + idx,
                "UtcTime": f"2026-12-20T10:00:0{idx}Z",
                "Computer": "H1",
                "Image": f"child{idx}.exe",
                "ProcessGuid": f"{{cccc-000{idx}}}",
                "ParentProcessGuid": "{aaaa-0001}",
            }
        )
    events_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    ingest_events(db, events_file)

    tool = create_blueteam_registry(db).get("get_process_tree")
    assert tool is not None
    guard = PolicyGuard()
    ctx = ToolContext(workspace=tmp_path)

    cycle_res = guard.execute(tool, {"process_guid": "{aaaa-0001}", "max_depth": 10}, ctx)
    assert cycle_res.ok is True
    assert cycle_res.output is not None
    assert cycle_res.output.data["cycle_detected"] is True
    assert "cycle detected" in cycle_res.raw_content

    capped_res = guard.execute(tool, {"process_guid": "{aaaa-0001}", "max_nodes": 3}, ctx)
    assert capped_res.ok is True
    assert capped_res.output is not None
    assert capped_res.output.truncated is True
    assert capped_res.output.data["node_count"] == 3


def test_query_events_windows_path_and_sql_wildcard_safety(tmp_path: Path) -> None:
    db = _seed_db(tmp_path)
    tool = create_blueteam_registry(db).get("query_events")
    assert tool is not None
    guard = PolicyGuard()
    ctx = ToolContext(workspace=tmp_path)

    # Windows 路径仅作查询数据字段，不触发 PolicyGuard 本地工作区沙箱拦截
    win_res = guard.execute(
        tool,
        {"image_contains": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "event_id": 3},
        ctx,
    )
    assert win_res.ok is True
    assert win_res.blocked is False
    assert "198.51.100.23:443" in win_res.raw_content

    # % 与 _ 应被正确转义为字面量，而不是通配全部事件
    wildcard_res = guard.execute(tool, {"cmdline_contains": "%_"}, ctx)
    assert wildcard_res.ok is True
    assert wildcard_res.output is not None and wildcard_res.output.is_empty is True

    limited = guard.execute(tool, {"host": "WIN-LAB-01", "limit": 2}, ctx)
    assert limited.ok is True
    assert limited.output is not None and limited.output.truncated is True
    assert "omitted 5 of 7 events" in limited.raw_content


def test_lookup_ioc_offline_hit_miss_and_missing_db(tmp_path: Path) -> None:
    db = _seed_db(tmp_path)
    tool = create_blueteam_registry(db).get("lookup_ioc")
    assert tool is not None
    guard = PolicyGuard()
    ctx = ToolContext(workspace=tmp_path)

    hit = guard.execute(tool, {"indicator": "198.51.100.23", "ioc_type": "ip"}, ctx)
    assert hit.ok is True
    assert hit.output is not None
    assert hit.output.data["matched"] is True
    assert hit.output.data["event_hits"] == 1
    assert hit.output.data["alert_hits"] == 1
    assert "synthetic-c2" in hit.raw_content

    miss = guard.execute(tool, {"indicator": "203.0.113.99", "ioc_type": "ip"}, ctx)
    assert miss.ok is True
    assert miss.output is not None
    assert miss.output.is_empty is True
    assert "仅限本地离线库范围，不等同于确认安全" in miss.raw_content

    missing_db_tool = create_blueteam_registry(RoveDatabase(tmp_path / "nope.db")).get("lookup_ioc")
    assert missing_db_tool is not None
    missing = guard.execute(missing_db_tool, {"indicator": "198.51.100.23"}, ctx)
    assert missing.ok is False
    assert missing.error_code == "db_not_found"
