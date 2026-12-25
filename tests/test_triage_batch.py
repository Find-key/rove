"""Phase 5 Task 5.4 批量告警研判 triage-batch 与班次汇总报告单元测试。"""

from __future__ import annotations

import base64
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from rove import cli
from rove.llm.base import LLMError, LLMResponse, Message, ToolDefinition
from rove.reports import dedupe_alerts


class _MultiAlertLLM:
    def __init__(self, script: Sequence[LLMResponse | Exception]) -> None:
        self._script = list(script)

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDefinition] | None = None,
    ) -> LLMResponse:
        item = self._script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _seed_batch_alerts(tmp_path: Path) -> Path:
    b64 = base64.b64encode("Write-Host ok".encode("utf-16le")).decode("ascii")
    alerts_file = tmp_path / "batch_alerts.jsonl"
    alerts = [
        # al_1 与 al_2 同主机同 process_guid，开启 --dedupe 时应聚类去重
        {
            "alert_id": "al_1",
            "ts": "2026-12-25T11:00:00Z",
            "host": "WIN-B1",
            "rule_id": "r-ps-1",
            "rule_title": "Encoded PowerShell 1",
            "severity": "critical",
            "process_guid": "{aaaa-1111}",
            "command_line": f"powershell.exe -enc {b64}",
        },
        {
            "alert_id": "al_2",
            "ts": "2026-12-25T11:00:05Z",
            "host": "WIN-B1",
            "rule_id": "r-ps-2",
            "rule_title": "Encoded PowerShell Duplicate",
            "severity": "high",
            "process_guid": "{aaaa-1111}",
            "command_line": f"powershell.exe -enc {b64}",
        },
        {
            "alert_id": "al_3",
            "ts": "2026-12-25T11:05:00Z",
            "host": "WIN-B2",
            "rule_id": "r-lsass",
            "rule_title": "LSASS Access",
            "severity": "high",
            "image": r"C:\Temp\dump.exe",
        },
    ]
    alerts_file.write_text("\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8")
    return alerts_file


def test_dedupe_alerts_rules() -> None:
    clusters = dedupe_alerts(
        [
            {"alert_id": "a1", "host": "H1", "process_guid": "{g1}", "rule_id": "r1"},
            {"alert_id": "a2", "host": "h1", "process_guid": "{G1}", "rule_id": "r2"},
            {"alert_id": "a3", "host": "H2", "rule_id": "r3", "image": "x.exe"},
            {"alert_id": "a4", "host": "H2", "rule_id": "r3", "image": "X.EXE"},
            {"alert_id": "a5", "host": "H3"},
        ]
    )
    assert len(clusters) == 3
    assert clusters[0].primary_alert["alert_id"] == "a1"
    assert clusters[0].related_alert_ids == ["a2"]
    assert clusters[1].primary_alert["alert_id"] == "a3"
    assert clusters[1].related_alert_ids == ["a4"]
    assert clusters[2].primary_alert["alert_id"] == "a5"


def test_cli_triage_batch_dedupe_auto_route_and_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "sk-batch-secret-999888"
    db_path = tmp_path / "batch.db"
    traces = tmp_path / "traces"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ROVE_MODEL", "mock-model")
    monkeypatch.setenv("ROVE_API_KEY", secret)
    monkeypatch.setenv("ROVE_DB_PATH", str(db_path))
    monkeypatch.setenv("ROVE_TRACE_DIR", str(traces))

    assert cli.main(["ingest", "--alerts", str(_seed_batch_alerts(tmp_path))]) == 0
    capsys.readouterr()

    mock_llm = _MultiAlertLLM(
        [
            LLMResponse(content=f"高危可疑：发现外连 198.51.100.77 与 c2.eval.invalid。{secret}"),
            LLMResponse(content="高危可疑：疑似凭据窃取，关联 198.51.100.77。"),
        ]
    )
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: mock_llm)

    report_dir = tmp_path / "single_reports"
    summary_md = tmp_path / "summary.md"
    code = cli.main(
        [
            "triage-batch",
            "--dedupe",
            "--playbook",
            "auto",
            "--report-dir",
            str(report_dir),
            "--summary",
            str(summary_md),
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "matched=3 clusters=2 succeeded=2 failed=0" in out
    assert "encoded_powershell" in out
    assert "credential_access" in out
    assert secret not in out

    # 单条报告与汇总报告均存在且不含明文密钥
    al1_md = (report_dir / "al_1.md").read_text(encoding="utf-8")
    assert "al_1" in al1_md and secret not in al1_md
    sum_text = summary_md.read_text(encoding="utf-8")
    assert "# SOC 批量告警研判汇总报告" in sum_text
    assert "`al_2`" in sum_text
    assert "`198.51.100.77`(2)" in sum_text
    assert secret not in sum_text


def test_cli_triage_batch_isolates_single_error_and_handles_empty(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "sk-batch-err-secret-444555"
    db_path = tmp_path / "batch_err.db"
    traces = tmp_path / "traces"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ROVE_MODEL", "mock-model")
    monkeypatch.setenv("ROVE_API_KEY", secret)
    monkeypatch.setenv("ROVE_DB_PATH", str(db_path))
    monkeypatch.setenv("ROVE_TRACE_DIR", str(traces))

    assert cli.main(["ingest", "--alerts", str(_seed_batch_alerts(tmp_path))]) == 0
    capsys.readouterr()

    # 空筛选队列正常返回 0 并写出空汇总 JSON
    empty_json = tmp_path / "empty_summary.json"
    assert cli.main(["triage-batch", "--host", "NO-SUCH-HOST", "--summary", str(empty_json)]) == 0
    empty_out = capsys.readouterr().out
    assert "不等同于无风险" in empty_out
    assert json.loads(empty_json.read_text(encoding="utf-8"))["total_alerts_matched"] == 0

    # 第 1 簇抛出 LLMError，不得中断第 2 簇，整体返回非零退出码 1 且密钥脱敏
    mock_llm = _MultiAlertLLM(
        [
            LLMError(f"上游超时 key={secret}"),
            LLMResponse(content="倾向误报（良性运维），建议复核。"),
        ]
    )
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: mock_llm)

    summary_json = tmp_path / "partial_summary.json"
    code = cli.main(["triage-batch", "--dedupe", "--summary", str(summary_json)])
    out = capsys.readouterr().out
    assert code == 1
    assert "matched=3 clusters=2 succeeded=1 failed=1" in out
    assert secret not in out

    raw = summary_json.read_text(encoding="utf-8")
    assert secret not in raw
    parsed = json.loads(raw)
    assert parsed["succeeded"] == 1
    assert parsed["failed"] == 1
    assert parsed["items"][0]["status"] == "error"
    assert "[REDACTED]" in parsed["items"][0]["error"]
    assert parsed["items"][1]["verdict"] == "false_positive"
