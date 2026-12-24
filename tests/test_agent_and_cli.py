"""AgentLoop 核心循环与完整 CLI 命令面的离线单元测试。"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from pathlib import Path

import pytest
from pydantic import BaseModel

from rove import cli
from rove.agent import AgentLoop
from rove.llm.base import LLMResponse, Message, TokenUsage, ToolCall, ToolDefinition
from rove.policy.guard import PolicyGuard
from rove.tools import Tool, ToolContext, ToolOutput, ToolRegistry, create_default_registry
from rove.trace import load_trace_events


class _ScriptedLLM:
    """按预设响应序列回放的离线 MockLLMClient。"""

    def __init__(self, responses: Sequence[LLMResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[list[Message], list[ToolDefinition] | None]] = []

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDefinition] | None = None,
    ) -> LLMResponse:
        self.calls.append((list(messages), list(tools) if tools is not None else None))
        if not self._responses:
            raise AssertionError("MockLLMClient 预设响应已耗尽。")
        return self._responses.pop(0)


def test_loop_and_cli_never_call_tool_execute_directly() -> None:
    """静态守卫：确保 agent/loop.py 与 cli.py 不绕过 PolicyGuard 直接调用 tool.execute()。"""
    src_root = Path(__file__).resolve().parent.parent / "src" / "rove"
    for rel in (Path("agent/loop.py"), Path("cli.py"), Path("cli_blueteam.py"), Path("cli_ops.py"), Path("cli_evals.py")):
        tree = ast.parse((src_root / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "execute":
                    owner = node.func.value
                    # 只允许调用 self.guard.execute(...)，禁止 tool.execute(...)
                    assert isinstance(owner, ast.Attribute) and owner.attr == "guard", (
                        f"{rel} 存在绕过 PolicyGuard 的 execute 调用"
                    )


def test_agent_loop_multi_step_tool_calls_and_trace_integrity(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    traces = tmp_path / "traces"
    ws.mkdir()
    (ws / "SPEC.md").write_text("安全限制：默认只读、路径沙箱、输出隔离。", encoding="utf-8")

    mock_llm = _ScriptedLLM(
        [
            LLMResponse(
                tool_calls=[ToolCall(id="c1", name="list_dir", raw_arguments='{"path": "."}')],
                finish_reason="tool_calls",
                usage=TokenUsage(prompt_tokens=20, completion_tokens=10, total_tokens=30),
            ),
            LLMResponse(
                tool_calls=[ToolCall(id="c2", name="read_file", raw_arguments='{"path": "SPEC.md"}')],
                finish_reason="tool_calls",
            ),
            LLMResponse(content="总结完成：包含只读、路径沙箱与输出隔离。", finish_reason="stop"),
        ]
    )

    loop = AgentLoop(
        llm=mock_llm,
        registry=create_default_registry(),
        guard=PolicyGuard(),
        trace_dir=traces,
        workspace=ws,
        max_steps=6,
    )
    result = loop.run("列出目录并读取 SPEC.md")

    assert result.stopped_reason == "completed"
    assert result.steps == 3
    assert "只读" in result.answer
    assert result.trace_path.is_file()

    # 检查工具输出经过 <tool_output trust="untrusted"> 包裹后喂回模型
    second_call_messages = mock_llm.calls[1][0]
    assert second_call_messages[-1].role == "tool"
    assert '<tool_output name="list_dir" trust="untrusted">' in second_call_messages[-1].content
    assert "SPEC.md" in second_call_messages[-1].content

    events = load_trace_events(traces, result.run_id)
    event_names = [e.event for e in events]
    assert event_names == [
        "run_start",
        "llm_request",
        "llm_response",
        "tool_call",
        "tool_result",
        "llm_request",
        "llm_response",
        "tool_call",
        "tool_result",
        "llm_request",
        "llm_response",
        "run_end",
    ]


def test_agent_loop_recovers_from_bad_json_missing_tool_and_policy_block(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    traces = tmp_path / "traces"
    ws.mkdir()

    class EmptyArgs(BaseModel):
        pass

    class WriteTool(Tool):
        name = "write_file"
        description = "非只读测试工具"
        input_model = EmptyArgs
        read_only = False

        def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
            raise AssertionError("PolicyGuard 拦截后绝不应执行此工具")

    registry = ToolRegistry(require_read_only=False)
    for t in create_default_registry().list_tools():
        registry.register(t)
    registry.register(WriteTool())

    mock_llm = _ScriptedLLM(
        [
            LLMResponse(
                tool_calls=[
                    ToolCall(id="c1", name="read_file", raw_arguments='{"path": "a.txt"'),
                    ToolCall(id="c2", name="run_shell", raw_arguments='{"cmd": "id"}'),
                    ToolCall(id="c3", name="write_file", raw_arguments="{}"),
                    ToolCall(id="c4", name="read_file", raw_arguments='{"path": "../outside.txt"}'),
                ]
            ),
            LLMResponse(content="已记录错误并按只读限制结束。"),
        ]
    )

    loop = AgentLoop(
        llm=mock_llm,
        registry=registry,
        guard=PolicyGuard(),
        trace_dir=traces,
        workspace=ws,
        max_steps=4,
    )
    result = loop.run("触发各类错误恢复")

    assert result.stopped_reason == "completed"
    assert result.steps == 2

    # 验证 4 条错误工具消息均喂回给模型，循环未崩溃
    tool_msgs = [m for m in mock_llm.calls[1][0] if m.role == "tool"]
    assert len(tool_msgs) == 4
    assert "ERROR:invalid_json" in tool_msgs[0].content
    assert "ERROR:unknown_tool" in tool_msgs[1].content
    assert "ERROR:policy_block_read_only" in tool_msgs[2].content
    assert "ERROR:policy_block_path_escape" in tool_msgs[3].content

    events = load_trace_events(traces, result.run_id)
    blocks = [e for e in events if e.event == "policy_block"]
    assert len(blocks) == 2
    assert {b.payload["tool"] for b in blocks} == {"write_file", "read_file"}


def test_agent_loop_max_steps_circuit_breaker_calls_summary_without_tools(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    traces = tmp_path / "traces"
    ws.mkdir()

    mock_llm = _ScriptedLLM(
        [
            LLMResponse(tool_calls=[ToolCall(id="c1", name="system_info", raw_arguments="{}")]),
            LLMResponse(tool_calls=[ToolCall(id="c2", name="system_info", raw_arguments="{}")]),
            LLMResponse(content="阶段性总结：已完成 2 轮环境采集。"),
        ]
    )

    loop = AgentLoop(
        llm=mock_llm,
        registry=create_default_registry(),
        guard=PolicyGuard(),
        trace_dir=traces,
        workspace=ws,
        max_steps=2,
    )
    result = loop.run("不断查系统信息")

    assert result.stopped_reason == "max_steps"
    assert result.steps == 2
    assert "阶段性总结" in result.answer

    # 第 3 次调用为熔断总结调用，必须不挂载工具（tools=None）
    assert len(mock_llm.calls) == 3
    assert mock_llm.calls[0][1] is not None and len(mock_llm.calls[0][1]) == 3
    assert mock_llm.calls[2][1] is None

    events = load_trace_events(traces, result.run_id)
    assert events[-1].event == "run_end"
    assert events[-1].payload["stopped_reason"] == "max_steps"


def test_cli_ask_trace_list_show_and_repl_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "ws"
    traces = tmp_path / "traces"
    ws.mkdir()
    (ws / "hello.txt").write_text("hi rove", encoding="utf-8")

    secret = "sk-cli-e2e-secret-123456"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ROVE_MODEL", "mock-model")
    monkeypatch.setenv("ROVE_API_KEY", secret)
    monkeypatch.setenv("ROVE_TRACE_DIR", str(traces))
    monkeypatch.setenv("ROVE_WORKSPACE", str(ws))

    ask_llm = _ScriptedLLM(
        [
            LLMResponse(tool_calls=[ToolCall(id="c1", name="list_dir", raw_arguments='{"path":"."}')]),
            LLMResponse(content="发现文件 hello.txt。"),
        ]
    )
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: ask_llm)

    # 1. 验证 rove ask
    assert cli.main(["ask", "列出工作区", "--max-steps", "4", "--workspace", str(ws)]) == 0
    ask_out = capsys.readouterr().out
    assert "发现文件 hello.txt" in ask_out
    assert "stopped_reason: completed" in ask_out
    assert secret not in ask_out
    run_id = [line.split("run_id: ", 1)[1] for line in ask_out.splitlines() if line.startswith("run_id: ")][0]

    # 2. 验证 rove trace list
    assert cli.main(["trace", "list"]) == 0
    list_out = capsys.readouterr().out
    list_lines = list_out.splitlines()
    assert "RUN_ID" in list_lines[0]
    assert "STARTED_AT" in list_lines[0]
    assert "STEPS" in list_lines[0]
    assert "STOPPED_REASON" in list_lines[0]
    assert run_id in list_out
    assert "completed" in list_out

    # 3. 验证 rove trace show <run_id>
    assert cli.main(["trace", "show", run_id]) == 0
    show_out = capsys.readouterr().out
    assert f"run_id: {run_id}" in show_out
    assert "tool_call" in show_out
    assert secret not in show_out

    # 4. rove repl（测试提问、/trace、/reset、/exit）
    repl_llm = _ScriptedLLM([LLMResponse(content="REPL 首轮回答"), LLMResponse(content="重置后回答")])
    monkeypatch.setattr(cli, "_create_llm_client", lambda _cfg: repl_llm)
    inputs = iter(["第一问", "/trace", "/reset", "第二问", "/exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))

    assert cli.main(["repl", "--workspace", str(ws)]) == 0
    repl_out = capsys.readouterr().out
    assert "REPL 首轮回答" in repl_out
    assert "会话上下文已重置" in repl_out
    assert "重置后回答" in repl_out
    # 第二问在 /reset 后发起，消息历史应只包含 system + user（2 条）
    assert len(repl_llm.calls[1][0]) == 2


def test_cli_clean_requires_confirmation_and_rejects_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)

    # 1. 不存在 .rove 时无需确认，直接返回 0
    assert cli.main(["clean"]) == 0
    assert "无需清理" in capsys.readouterr().out

    # 2. 存在 .rove，默认回车或 n 取消时不删除
    rove_dir = tmp_path / ".rove" / "traces"
    rove_dir.mkdir(parents=True)
    (rove_dir / "run_1.jsonl").write_text("{}\n", encoding="utf-8")

    monkeypatch.setattr("builtins.input", lambda _prompt="": "")
    assert cli.main(["clean"]) == 0
    assert (tmp_path / ".rove").is_dir()
    assert "已取消清理" in capsys.readouterr().out

    monkeypatch.setattr("builtins.input", lambda _prompt="": "n")
    assert cli.main(["clean"]) == 0
    assert (tmp_path / ".rove").is_dir()
    capsys.readouterr()

    # 3. 显式输入 y 后确认删除
    monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
    assert cli.main(["clean"]) == 0
    assert not (tmp_path / ".rove").exists()
    assert "已清理目录" in capsys.readouterr().out

    # 4. .rove 为符号链接时拒绝删除
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    try:
        (tmp_path / ".rove").symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"当前操作系统无创建符号链接权限：{exc}")

    assert cli.main(["clean"]) == 1
    assert outside.is_dir()
    assert "符号链接" in capsys.readouterr().err
