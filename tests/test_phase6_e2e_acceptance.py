"""Phase 6 Task 6.5 全链路端到端离线验收与全仓库架构红线守卫。"""

from __future__ import annotations

import ast
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from rove import cli
from rove.llm.base import LLMResponse, Message, TokenUsage, ToolCall, ToolDefinition
from rove.storage import RoveDatabase, list_triaged_alert_ids


def test_global_architecture_invariants() -> None:
    """永久固化全仓库架构红线与 300 行约束（随 CI 自动执行）。"""
    src_root = Path(__file__).resolve().parent.parent / "src" / "rove"
    py_files = sorted(src_root.rglob("*.py"))
    assert len(py_files) >= 35

    for path in py_files:
        rel = path.relative_to(src_root).as_posix()
        source = path.read_text(encoding="utf-8")
        line_count = len(source.splitlines())
        assert line_count <= 300, f"{rel} 行数超限：{line_count} > 300"

        tree = ast.parse(source, filename=str(path))
        check_direct_execute = (
            rel.startswith("agent/")
            or rel.startswith("evals/")
            or Path(rel).name.startswith("cli")
        )
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top != "subprocess", f"{rel} 禁止导入 subprocess"
                    if top == "openai":
                        assert rel == "llm/openai_compat.py", f"{rel} 禁止导入 openai"
                    if top == "evtx":
                        assert rel == "storage/evtx_reader.py", f"{rel} 禁止导入 evtx"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top != "subprocess", f"{rel} 禁止导入 subprocess"
                if top == "openai":
                    assert rel == "llm/openai_compat.py", f"{rel} 禁止导入 openai"
                if top == "evtx":
                    assert rel == "storage/evtx_reader.py", f"{rel} 禁止导入 evtx"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in {"eval", "exec", "compile"}, f"{rel} 禁止调用 {node.func.id}"
                elif check_direct_execute and isinstance(node.func, ast.Attribute) and node.func.attr == "execute":
                    owner = node.func.value
                    is_policy_guard = (
                        rel == "agent/loop.py"
                        and isinstance(owner, ast.Attribute)
                        and owner.attr == "guard"
                        and isinstance(owner.value, ast.Name)
                        and owner.value.id == "self"
                    )
                    assert is_policy_guard, f"{rel} 禁止绕过 PolicyGuard 直接调用 .execute()"


def test_phase6_full_soc_workflow_e2e_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """离线贯通 Phase 6 完整一线流程：导入 -> 快查 -> 批量去重/基线/报告 -> 断点跳过 -> REPL 追问。"""
    db_path = tmp_path / "soc_e2e.db"
    traces_dir = tmp_path / "traces"
    secret = "sk-phase6-e2e-secret-998877"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ROVE_DB_PATH", str(db_path))
    monkeypatch.setenv("ROVE_TRACE_DIR", str(traces_dir))
    monkeypatch.delenv("ROVE_API_KEY", raising=False)
    monkeypatch.delenv("ROVE_MODEL", raising=False)

    # 准备脱敏样本（事件、重复簇告警、CSV+TXT IOC、baseline.json、自定义剧本）
    events_file = tmp_path / "events.jsonl"
    events_file.write_text(
        json.dumps(
            {
                "EventID": 1,
                "EventRecordID": 1,
                "Computer": "WIN-E2E-01",
                "UtcTime": "2026-12-29T08:00:00Z",
                "User": r"CORP\svc_backup",
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": r"powershell.exe -File C:\Scripts\nightly_backup.ps1",
                "ProcessGuid": "{e2e00001-0000-0000-0000-000000000001}",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    alerts_file = tmp_path / "alerts.jsonl"
    alerts = [
        {
            "alert_id": "e2e_al_1",
            "ts": "2026-12-29T08:00:02Z",
            "host": "WIN-E2E-01",
            "rule_id": "r-ps-backup-1",
            "rule_title": "PowerShell Script Execution",
            "severity": "medium",
            "process_guid": "{e2e00001-0000-0000-0000-000000000001}",
        },
        {
            "alert_id": "e2e_al_2",
            "ts": "2026-12-29T08:00:05Z",
            "host": "WIN-E2E-01",
            "rule_id": "r-ps-backup-2",
            "rule_title": "Duplicate Backup Alert",
            "severity": "low",
            "process_guid": "{e2e00001-0000-0000-0000-000000000001}",
        },
    ]
    alerts_file.write_text("\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8")
    ioc_csv = tmp_path / "iocs.csv"
    ioc_csv.write_text("indicator,ioc_type,source\n198.51.100.77,,feed-csv\n", encoding="utf-8")
    ioc_txt = tmp_path / "iocs.txt"
    ioc_txt.write_text("# comment\nevil.e2e.invalid\n", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(
        json.dumps({"allowed_users": [r"CORP\svc_backup"], "approved_scripts": ["nightly_backup.ps1"]}),
        encoding="utf-8",
    )
    pb_dir = tmp_path / "custom_pb"
    pb_dir.mkdir()
    (pb_dir / "ops_check.json").write_text(
        json.dumps(
            {
                "name": "ops_check",
                "title": "运维脚本核验",
                "description": "核验环境基线",
                "steps": ["调用 check_baseline"],
                "output_sections": ["结论"],
                "guidance": "仅只读分析。",
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    # 1 & 2. 无需 API Key 完成导入与零 Token 本地快查
    assert (
        cli.main(["ingest", "--events", str(events_file), "--alerts", str(alerts_file), "--iocs", str(ioc_csv)]) == 0
    )
    assert cli.main(["ingest", "--iocs", str(ioc_txt)]) == 0
    assert cli.main(["db", "stats"]) == 0
    stats_out = capsys.readouterr().out
    assert "events=1, alerts=2, iocs=2" in stats_out

    assert cli.main(["alerts", "list", "--host", "WIN-E2E-01"]) == 0
    list_out = capsys.readouterr().out
    assert "e2e_al_1" in list_out and "e2e_al_2" in list_out

    # 3. 批量去重研判 + 基线工具 + 单条/汇总报告 + 密钥脱敏
    monkeypatch.setenv("ROVE_MODEL", "mock-e2e")
    monkeypatch.setenv("ROVE_API_KEY", secret)
    llm_calls = 0

    class _E2ELLM:
        def __init__(self, responses: Sequence[LLMResponse]) -> None:
            self._responses = list(responses)

        def chat(self, messages: Sequence[Message], tools: Sequence[ToolDefinition] | None = None) -> LLMResponse:
            nonlocal llm_calls
            llm_calls += 1
            return self._responses.pop(0)

    batch_llm = _E2ELLM(
        [
            LLMResponse(
                tool_calls=[
                    ToolCall(
                        id="bl1",
                        name="check_baseline",
                        raw_arguments=json.dumps({"user_name": r"CORP\svc_backup", "script_or_path": "nightly_backup.ps1"}),
                    )
                ],
                usage=TokenUsage(prompt_tokens=40, completion_tokens=10, total_tokens=50),
            ),
            LLMResponse(
                content=f"倾向误报（良性运维）：命中基线白名单，调试标记 {secret}。",
                usage=TokenUsage(prompt_tokens=60, completion_tokens=15, total_tokens=75),
            ),
        ]
    )
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: batch_llm)

    report_dir = tmp_path / "reports"
    summary_md = tmp_path / "shift_summary.md"
    code = cli.main(
        [
            "triage-batch",
            "--dedupe",
            "--playbook",
            "auto",
            "--baseline",
            str(baseline_file),
            "--playbooks-dir",
            str(pb_dir),
            "--report-dir",
            str(report_dir),
            "--summary",
            str(summary_md),
        ]
    )
    batch_io = capsys.readouterr()
    assert code == 0
    assert llm_calls == 2
    assert "[step 1/" in batch_io.err and "check_baseline ok" in batch_io.err
    assert "metrics: duration_ms=" in batch_io.out and "total_tokens=125" in batch_io.out
    assert secret not in batch_io.out and secret not in batch_io.err
    assert secret not in (report_dir / "e2e_al_1.md").read_text(encoding="utf-8")
    assert secret not in summary_md.read_text(encoding="utf-8")
    assert list_triaged_alert_ids(RoveDatabase(db_path)) == {"e2e_al_1", "e2e_al_2"}

    # 4. 断点续跑跳过全部已研判告警（零新增 LLM 调用）
    assert cli.main(["triage-batch", "--dedupe", "--skip-triaged"]) == 0
    skip_io = capsys.readouterr()
    assert llm_calls == 2
    assert "已跳过 2 条历史已研判告警" in skip_io.err

    # 5. REPL 交互式追问（/stats -> /alert -> /exit）
    repl_llm = _E2ELLM([LLMResponse(content="交互复核：已确认良性运维。") ])
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: repl_llm)
    inputs = iter(["/stats", "/alert e2e_al_1", "/exit"])
    monkeypatch.setattr("builtins.input", lambda _p="": next(inputs))
    assert (
        cli.main(["repl", "--db", str(db_path), "--baseline", str(baseline_file), "--playbook", "ops_check", "--playbooks-dir", str(pb_dir)])
        == 0
    )
    repl_out = capsys.readouterr().out
    assert "events=1 alerts=2 iocs=2" in repl_out
    assert "已加载告警 e2e_al_1" in repl_out
    assert "交互复核：已确认良性运维" in repl_out
