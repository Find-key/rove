# AGENTS.md — Rove Development Guidelines

在编写或修改本仓库任何代码前，先阅读 `SPEC.md`，并严格遵守以下约束。

## 1. 架构红线

- **禁止引入重型 Agent 框架**：不得引入 LangChain、LangGraph、LlamaIndex、CrewAI、AutoGen 等；核心循环必须在 `agent/loop.py` 中手写。
- **禁止任意命令执行能力**：严禁添加 `run_shell`、`exec`、`eval` 或 `subprocess` 透传类工具。
- **禁止绕过策略护栏**：所有工具调用必须经过 `policy/guard.py`，不得在循环或 CLI 中直接调用 `tool.execute()`。
- **禁止泄露凭据**：任何日志、终端输出、报错消息或 trace JSONL 中不得出现明文 `ROVE_API_KEY`。
- **严格隔离外部 SDK**：除 `llm/openai_compat.py` 外，禁止其他模块 import `openai`。
- **禁止自由 SQL 与 SQL 拼接**：数据库查询必须严格使用参数化占位符（`?`），严禁暴露执行任意 SQL 的工具。
- **禁止离线研判发起外网 IOC 请求**：`lookup_ioc` 仅查询本地离线库，不得在工具中发起外网请求。
- **阶段范围边界**：当前已进入 Phase 5（Windows SOC 实战进阶），允许按原子任务扩展 `playbooks/`、`storage/`（含单文件隔离的 `storage/evtx_reader.py` 与 `storage/timeline.py`）、`tools/`（含纯静态只读 `decode_command` 与 `tools/blueteam_advanced.py`）、`reports/`、`evals/` 及批量研判 CLI；仍禁止提前创建 `mcp/`、Linux 日志适配或任何主机写操作/处置动作。

## 2. 编码与跨平台规范

- Python `>= 3.12`，所有公共函数与数据模型使用现代类型注解（`list[str]`、`str | None`），数据契约使用 `pydantic` v2。
- 最小依赖原则：现有依赖为 `openai`、`pydantic`、`evtx`（严格隔离在 `storage/evtx_reader.py` 单模块）与开发依赖 `pytest`；Phase 5 保持零新增第三方依赖，引入新包前必须先说明理由并征得确认。
- 本地路径一律使用 `pathlib.Path`，目录边界判定一律使用 `resolve()` + `is_relative_to()`。
- 所有文本文件与 JSONL 读写一律显式指定 `encoding="utf-8"`。
- 全局代码注释与文档字符串（docstring）统一使用中文（保留标识符、类型注解、参数名及 `# type: ignore` 等工具指令的英文语法）。
- 禁止空 `except: pass` 静默吞错；异常须转化为明确报错或结构化工具错误。
- 单文件尽量控制在 300 行以内，避免把 CLI、编排逻辑与工具实现堆进同一文件。

## 3. 测试与交付流程

- **离线可测**：所有单元测试不得依赖真实网络或真实 API Key，LLM 交互统一通过实现 `LLMClient` Protocol 的 Mock 类完成。
- **跨平台单测兼容**：若某测试涉及创建符号链接，在当前 OS 无权限时使用 `pytest.skip(...)` 明确说明原因（WSL 下应正常执行并通过）。
- **原子任务推进**：每次只完成用户指定的单个任务；改动 `config.py`、`storage/`、`tools/`、`policy/`、`agent/`、`trace/`、`playbooks/`、`reports/` 或 `evals/` 时同步补充/更新对应测试。
- **文档同步更新**：新增功能、调整 CLI 命令/参数、增减配置项或变更安全/阶段边界时，必须同步更新 `README.md`（必要时同步更新 `SPEC.md`），保持文档与实际实现一致。
- **交付自检**：结束前运行 `uv run pytest`，汇报修改文件清单、运行命令与通过结果。