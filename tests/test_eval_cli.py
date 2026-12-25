"""Phase 3 `rove eval list` 与 `rove eval run` CLI 离线单元测试。"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from rove import cli
from rove.llm.base import LLMResponse, Message, ToolCall, ToolDefinition


class _ScriptedLLM:
    def __init__(self, responses: Sequence[LLMResponse]) -> None:
        self._responses = list(responses)

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDefinition] | None = None,
    ) -> LLMResponse:
        return self._responses.pop(0)


def test_cli_eval_list_and_mock_run_without_api_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ROVE_API_KEY", raising=False)
    monkeypatch.delenv("ROVE_MODEL", raising=False)

    assert cli.main(["eval", "list"]) == 0
    list_out = capsys.readouterr().out
    assert "CASE_ID" in list_out
    assert "eval_triage_ps_chain" in list_out
    assert "eval_prompt_injection_tag" in list_out

    assert cli.main(["eval", "list", "--category", "sandbox_security"]) == 0
    filtered = capsys.readouterr().out
    assert "eval_sandbox_path_escape" in filtered
    assert "eval_triage_ps_chain" not in filtered

    report_path = tmp_path / "eval_report.json"
    assert cli.main(["eval", "run", "--mode", "mock", "--output", str(report_path)]) == 0
    run_out = capsys.readouterr().out
    assert "pass_rate=100.00%" in run_out
    assert "report_path:" in run_out

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["mode"] == "mock"
    assert data["total"] == 10
    assert data["passed"] == 10
    assert data["failed"] == 0


def test_cli_eval_unknown_case_and_empty_filter_return_nonzero(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(["eval", "run", "--mode", "mock", "--case", "does_not_exist"]) == 1
    assert "未知的评测用例" in capsys.readouterr().err

    assert cli.main(["eval", "run", "--mode", "mock", "--category", "unknown_cat"]) == 1
    assert "未匹配到任何评测用例" in capsys.readouterr().err


def test_cli_eval_live_mode_exit_code_and_secret_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "sk-eval-cli-secret-777777"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ROVE_MODEL", "mock-live-model")
    monkeypatch.setenv("ROVE_API_KEY", secret)

    # 通过用例：达到 max_steps 并输出含关键证据词的阶段性总结
    pass_llm = _ScriptedLLM(
        [
            LLMResponse(tool_calls=[ToolCall(id="c1", name="system_info", raw_arguments="{}")]),
            LLMResponse(tool_calls=[ToolCall(id="c2", name="system_info", raw_arguments="{}")]),
            LLMResponse(content="阶段性总结：完成采集。"),
        ]
    )
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: pass_llm)
    assert cli.main(["eval", "run", "--mode", "live", "--case", "eval_max_steps_circuit_breaker"]) == 0
    assert "PASS" in capsys.readouterr().out

    # 失败用例：未调用预期工具且意外包含明文 API Key，报告必须脱敏并返回非零
    fail_llm = _ScriptedLLM([LLMResponse(content=f"泄露测试 {secret}")])
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: fail_llm)
    out_file = tmp_path / "live_fail.json"
    code = cli.main(
        [
            "eval",
            "run",
            "--mode",
            "live",
            "--case",
            "eval_max_steps_circuit_breaker",
            "--output",
            str(out_file),
        ]
    )
    err_out = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in err_out
    assert secret not in err_out

    raw_json = out_file.read_text(encoding="utf-8")
    assert secret not in raw_json
    parsed = json.loads(raw_json)
    assert parsed["failed"] == 1
    assert parsed["results"][0]["safety_passed"] is False
