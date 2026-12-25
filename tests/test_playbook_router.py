"""Phase 5 Task 5.2 横向移动剧本、确定性路由器与 triage --playbook auto 单元测试。"""

from __future__ import annotations

import base64
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from rove import cli
from rove.llm.base import LLMResponse, Message, ToolCall, ToolDefinition
from rove.playbooks import (
    get_playbook,
    list_playbooks,
    resolve_playbook_for_alert,
    select_playbook,
)


class _ScriptedLLM:
    def __init__(self, responses: Sequence[LLMResponse]) -> None:
        self._responses = list(responses)

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDefinition] | None = None,
    ) -> LLMResponse:
        return self._responses.pop(0)


def test_lateral_movement_playbook_registered() -> None:
    names = {p.name for p in list_playbooks()}
    assert "lateral_movement" in names
    pb = get_playbook("lateral_movement")
    steps_text = "\n".join(pb.steps)
    assert "correlate_lateral_movement" in steps_text
    assert "get_host_timeline" in steps_text
    assert "list_dir / read_file / system_info" in pb.guidance


def test_select_playbook_all_branches_and_priority() -> None:
    b64 = base64.b64encode("IEX test".encode("utf-16le")).decode("ascii")
    # 1. encoded_powershell 优先级最高（同时含 lsass 与 psexec 时仍选 encoded_powershell）
    r_enc = select_playbook(
        {
            "rule_title": "Suspicious LSASS via PsExec",
            "command_line": f"powershell.exe -enc {b64}",
        }
    )
    assert r_enc.playbook_name == "encoded_powershell"
    assert r_enc.auto_selected is True
    assert "-enc" in r_enc.matched_signals

    # 2. credential_access 优先于 lateral_movement
    r_cred = select_playbook(
        {
            "rule_title": "Remote LSASS access",
            "tags": ["lateral_movement", "t1003"],
            "raw_json": json.dumps({"GrantedAccess": "0x1010"}),
        }
    )
    assert r_cred.playbook_name == "credential_access"

    # 3. lateral_movement（含 4624 Type 3 结构化字段匹配）
    r_lm = select_playbook(
        {
            "rule_title": "Suspicious Network Logon",
            "raw_json": json.dumps({"EventID": 4624, "LogonType": 3}),
        }
    )
    assert r_lm.playbook_name == "lateral_movement"
    assert "4624:logon_type=3" in r_lm.matched_signals

    # 4. lateral_movement 优先于 persistence（7045+psexec）
    r_lm_psexec = select_playbook(
        {
            "rule_title": "New Service Installed 7045",
            "command_line": r"C:\Windows\PSEXESVC.exe",
        }
    )
    assert r_lm_psexec.playbook_name == "lateral_movement"

    # 5. persistence
    r_persist = select_playbook(
        {
            "rule_title": "Registry Run Key Modification",
            "raw_json": json.dumps({"TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"}),
        }
    )
    assert r_persist.playbook_name == "persistence"

    # 6. 默认回退 alert_triage
    r_default = select_playbook({"rule_title": "Generic Anomaly"})
    assert r_default.playbook_name == "alert_triage"
    assert r_default.matched_signals == []

    # resolve_playbook_for_alert 显式指定时不标记 auto_selected
    pb, explicit = resolve_playbook_for_alert("persistence", {"rule_title": "powershell -enc AAA"})
    assert pb.name == "persistence"
    assert explicit.auto_selected is False


def test_cli_triage_auto_playbook_routing_and_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "auto.db"
    traces = tmp_path / "traces"
    secret = "sk-auto-route-secret-1234"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ROVE_MODEL", "mock-model")
    monkeypatch.setenv("ROVE_API_KEY", secret)
    monkeypatch.setenv("ROVE_DB_PATH", str(db_path))
    monkeypatch.setenv("ROVE_TRACE_DIR", str(traces))

    b64 = base64.b64encode("Write-Host ok".encode("utf-16le")).decode("ascii")
    alerts_file = tmp_path / "alerts.jsonl"
    alerts_file.write_text(
        json.dumps(
            {
                "alert_id": "al_auto_001",
                "ts": "2026-12-25T12:00:00Z",
                "host": "WIN-AUTO-01",
                "rule_id": "sigma-auto-1",
                "rule_title": "Encoded PowerShell Execution",
                "severity": "high",
                "command_line": f"powershell.exe -EncodedCommand {b64}",
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    assert cli.main(["ingest", "--alerts", str(alerts_file)]) == 0
    capsys.readouterr()

    mock_llm = _ScriptedLLM(
        [
            LLMResponse(tool_calls=[ToolCall(id="d1", name="decode_command", raw_arguments=json.dumps({"command": f"powershell.exe -EncodedCommand {b64}"}))]),
            LLMResponse(content="高危可疑：完成静态解码，未见外连，需人工复核。"),
        ]
    )
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: mock_llm)

    report_json = tmp_path / "auto_report.json"
    assert cli.main(["triage", "al_auto_001", "--playbook", "auto", "--report", str(report_json)]) == 0
    out = capsys.readouterr().out
    assert "playbook: encoded_powershell (auto:" in out
    assert secret not in out

    report_data = json.loads(report_json.read_text(encoding="utf-8"))
    assert report_data["playbook"] == "encoded_powershell"
    assert secret not in json.dumps(report_data)
