"""Phase 4 Task 4.4 细分 Windows 剧本与 SOC 工单报告导出的离线单元测试。"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from rove import cli
from rove.llm.base import LLMResponse, Message, ToolCall, ToolDefinition
from rove.playbooks import get_playbook, list_playbooks
from rove.reports import build_soc_report, render_markdown_report, write_soc_report
from rove.trace import TraceEvent

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class _ScriptedLLM:
    def __init__(self, responses: Sequence[LLMResponse]) -> None:
        self._responses = list(responses)

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDefinition] | None = None,
    ) -> LLMResponse:
        return self._responses.pop(0)


def test_windows_edr_playbooks_registered() -> None:
    names = {p.name for p in list_playbooks()}
    assert {
        "alert_triage",
        "suspicious_process",
        "credential_access",
        "persistence",
        "encoded_powershell",
    }.issubset(names)
    assert "decode_command" in "\n".join(get_playbook("encoded_powershell").steps)


def test_soc_report_formats_and_secret_redaction(tmp_path: Path) -> None:
    secret = "sk-soc-report-secret-9999"
    events = [
        TraceEvent(
            ts="2026-12-25T10:00:00Z",
            run_id="run_soc_1",
            step=1,
            event="tool_call",
            payload={"tool": "decode_command"},
        ),
        TraceEvent(
            ts="2026-12-25T10:00:01Z",
            run_id="run_soc_1",
            step=1,
            event="tool_result",
            payload={"tool": "decode_command", "summary": "http://c2.eval.invalid 198.51.100.88"},
        ),
    ]
    report = build_soc_report(
        run_id="run_soc_1",
        playbook="encoded_powershell",
        stopped_reason="completed",
        steps=2,
        alert={"alert_id": "al_1", "rule_title": "Test", "severity": "high", "host": "WIN-1", "raw_json": "{}"},
        answer=f"高危可疑：发现外连 198.51.100.88，附调试文本 {secret}",
        events=events,
        redact_secrets=[secret],
    )
    assert report.verdict == "suspicious"
    assert "198.51.100.88" in report.extracted_iocs["ips"]
    assert "http://c2.eval.invalid" in report.extracted_iocs["urls"]
    assert "c2.eval.invalid" in report.extracted_iocs["domains"]
    assert secret not in report.summary
    assert "raw_json" not in report.alert

    md_path = write_soc_report(report, tmp_path / "out.md", redact_secrets=[secret])
    js_path = write_soc_report(report, tmp_path / "out.json", redact_secrets=[secret])
    assert "# SOC 告警研判报告：al_1" in md_path.read_text(encoding="utf-8")
    assert secret not in md_path.read_text(encoding="utf-8")
    parsed = json.loads(js_path.read_text(encoding="utf-8"))
    assert parsed["verdict"] == "suspicious"
    assert secret not in js_path.read_text(encoding="utf-8")
    assert "人工复核" in render_markdown_report(report)


def test_cli_triage_exports_markdown_and_json_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "triage.db"
    traces = tmp_path / "traces"
    secret = "sk-cli-report-secret-1234"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ROVE_MODEL", "mock-model")
    monkeypatch.setenv("ROVE_API_KEY", secret)
    monkeypatch.setenv("ROVE_DB_PATH", str(db_path))
    monkeypatch.setenv("ROVE_TRACE_DIR", str(traces))

    assert (
        cli.main(
            [
                "ingest",
                "--events",
                str(FIXTURES / "sysmon_events.jsonl"),
                "--alerts",
                str(FIXTURES / "zircolite_alerts.json"),
                "--iocs",
                str(FIXTURES / "offline_iocs.jsonl"),
            ]
        )
        == 0
    )
    capsys.readouterr()

    mock_llm = _ScriptedLLM(
        [
            LLMResponse(tool_calls=[ToolCall(id="c1", name="lookup_ioc", raw_arguments='{"indicator":"198.51.100.23","ioc_type":"ip"}')]),
            LLMResponse(content=f"高危可疑：确认外连 198.51.100.23。{secret}"),
        ]
    )
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: mock_llm)

    report_md = tmp_path / "reports" / "alert_win_001.md"
    assert cli.main(["triage", "alert_win_001", "--report", str(report_md)]) == 0
    out = capsys.readouterr().out
    assert "report_path:" in out
    assert report_md.is_file()
    md_text = report_md.read_text(encoding="utf-8")
    assert "alert_win_001" in md_text
    assert "198.51.100.23" in md_text
    assert secret not in md_text
