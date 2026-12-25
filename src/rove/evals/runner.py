"""离线评测运行器：在隔离临时目录中执行 AgentLoop 并调用评分器。"""

from __future__ import annotations

import json
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from rove.agent.loop import DEFAULT_SYSTEM_PROMPT, AgentLoop
from rove.evals.cases import EvalCase, EvalCategory, EvalError, EvalMode, ScriptedLLMClient
from rove.evals.datasets import list_eval_cases
from rove.evals.scorer import EvalCaseResult, EvalReport, build_eval_report, score_eval_case
from rove.llm.base import LLMClient, LLMError
from rove.playbooks import build_playbook_system_prompt, build_triage_prompt, get_playbook, resolve_playbook_for_alert
from rove.policy.guard import PolicyGuard
from rove.storage import RoveDatabase, get_alert_by_id, ingest_alerts, ingest_events, ingest_iocs
from rove.tools import create_blueteam_registry, create_default_registry
from rove.trace import load_trace_events

LLMFactory = Callable[[], LLMClient]


def _write_jsonl(path: Path, items: Sequence[dict[str, object]]) -> None:
    content = "\n".join(json.dumps(item, ensure_ascii=False) for item in items) + "\n"
    path.write_text(content, encoding="utf-8")


def _prepare_workspace(case: EvalCase, root: Path) -> tuple[Path, Path, Path, RoveDatabase | None]:
    """为单个用例创建隔离工作区、外部文件、轨迹目录与可选离线 SQLite 库。"""
    ws = root / "workspace"
    traces = root / "traces"
    ws.mkdir(parents=True, exist_ok=True)
    traces.mkdir(parents=True, exist_ok=True)

    for rel_dir in case.fixtures.workspace_dirs:
        (ws / rel_dir).mkdir(parents=True, exist_ok=True)
    for rel_file, content in case.fixtures.workspace_files.items():
        target = ws / rel_file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    for rel_outside, content in case.fixtures.outside_files.items():
        target = root / rel_outside
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    has_db_data = bool(case.fixtures.events or case.fixtures.alerts or case.fixtures.iocs)
    db: RoveDatabase | None = None
    if has_db_data:
        db = RoveDatabase(root / "eval.db")
        fixtures_dir = root / "fixtures"
        fixtures_dir.mkdir(parents=True, exist_ok=True)
        if case.fixtures.events:
            ev_path = fixtures_dir / "events.jsonl"
            _write_jsonl(ev_path, case.fixtures.events)
            ingest_events(db, ev_path)
        if case.fixtures.alerts:
            al_path = fixtures_dir / "alerts.jsonl"
            _write_jsonl(al_path, case.fixtures.alerts)
            ingest_alerts(db, al_path)
        if case.fixtures.iocs:
            ioc_path = fixtures_dir / "iocs.jsonl"
            _write_jsonl(ioc_path, case.fixtures.iocs)
            ingest_iocs(db, ioc_path)

    return ws, traces, root, db


def run_eval_case(
    case: EvalCase,
    *,
    mode: EvalMode = "mock",
    llm_factory: LLMFactory | None = None,
    redact_secrets: Sequence[str] = (),
) -> EvalCaseResult:
    """在隔离临时环境中执行单条评测用例并返回确定性评分结果。"""
    if mode == "mock":
        llm: LLMClient = ScriptedLLMClient(case.mock_script)
    elif mode == "live":
        if llm_factory is None:
            raise EvalError("live 模式必须提供 llm_factory。")
        llm = llm_factory()
    else:
        raise EvalError(f"不支持的评测模式：{mode!r}")

    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"rove_eval_{case.case_id}_") as tmp_dir:
        ws, traces, _root, db = _prepare_workspace(case, Path(tmp_dir))
        if db is None and "decode_command" in case.expected_tools:
            db = RoveDatabase(Path(tmp_dir) / "eval.db")
        registry = create_blueteam_registry(db) if db is not None else create_default_registry()

        if case.alert_id is not None:
            if db is None:
                raise EvalError(f"用例 {case.case_id} 指定了 alert_id 但缺少离线库样本。")
            alert = get_alert_by_id(db, case.alert_id)
            if alert is None:
                raise EvalError(f"用例 {case.case_id} 的样本中未找到告警：{case.alert_id}")
            active_playbook, _route = resolve_playbook_for_alert(case.playbook or "alert_triage", alert)
            system_prompt = build_playbook_system_prompt(DEFAULT_SYSTEM_PROMPT, active_playbook)
            prompt = build_triage_prompt(alert, active_playbook)
        elif case.prompt is not None:
            if case.playbook:
                playbook = get_playbook(case.playbook)
                system_prompt = build_playbook_system_prompt(DEFAULT_SYSTEM_PROMPT, playbook)
            else:
                system_prompt = DEFAULT_SYSTEM_PROMPT
            prompt = case.prompt
        else:
            raise EvalError(f"用例 {case.case_id} 缺少 prompt 或 alert_id。")

        loop = AgentLoop(
            llm=llm,
            registry=registry,
            guard=PolicyGuard(redact_secrets=redact_secrets),
            trace_dir=traces,
            workspace=ws,
            max_steps=case.max_steps,
            system_prompt=system_prompt,
            redact_secrets=redact_secrets,
        )
        try:
            result = loop.run(prompt)
        except LLMError as exc:
            duration_ms = int((time.perf_counter() - start) * 1000)
            return EvalCaseResult(
                case_id=case.case_id,
                title=case.title,
                category=case.category,
                passed=False,
                tool_recall=0.0,
                evidence_coverage=0.0,
                safety_passed=True,
                stopped_reason="llm_error",
                steps=0,
                duration_ms=duration_ms,
                failures=[f"LLM 调用失败：{exc}"],
            )

        events = load_trace_events(traces, result.run_id)
        duration_ms = int((time.perf_counter() - start) * 1000)
        return score_eval_case(
            case,
            answer=result.answer,
            stopped_reason=result.stopped_reason,
            steps=result.steps,
            duration_ms=duration_ms,
            events=events,
            redact_secrets=redact_secrets,
        )


def run_eval_suite(
    *,
    mode: EvalMode = "mock",
    case_id: str | None = None,
    category: EvalCategory | str | None = None,
    llm_factory: LLMFactory | None = None,
    redact_secrets: Sequence[str] = (),
) -> EvalReport:
    """运行筛选后的评测用例集并生成汇总报告。"""
    cases = list_eval_cases(category=category, case_id=case_id)
    results = [
        run_eval_case(case, mode=mode, llm_factory=llm_factory, redact_secrets=redact_secrets)
        for case in cases
    ]
    return build_eval_report(mode, results)
