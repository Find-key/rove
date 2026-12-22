# Rove Specification — Phase 1 (Generic Agent Core)

> 更新时间：2026-12  
> 开发环境：WSL (Linux 文件系统内) 为主，代码保持 Linux / Windows 跨平台兼容

## 1. 目标与范围

`rove` 是一个面向安全调查与系统排查的按需运行 CLI Agent（非常驻后台服务）。

- **Phase 1（当前实现范围）**：只构建通用、默认只读、全过程可审计的 Agent 核心闭环。
- **不包含**：日志入库、Sigma/EVTX 解析、Windows Sysmon 适配、MCP 客户端、写操作/处置动作、常驻监听或调度。
- **设计要求**：核心模块保持领域无关，只通过契约预留扩展点，供 Phase 2（Windows Sysmon 蓝队告警研判）直接挂载新工具与剧本。

---

## 2. 技术栈与运行环境

- Python `>= 3.12`，包管理与运行推荐使用 `uv`。
- 核心依赖仅限：`openai`、`pydantic`（v2）；测试依赖：`pytest`；CLI 先使用标准库 `argparse`。
- 跨平台要求：
  - 所有本地路径操作使用 `pathlib.Path`，禁止字符串拼接或 `startswith` 判断目录归属。
  - 所有文本读写（源码、`.env`、trace JSONL、工具文件读取）显式指定 `encoding="utf-8"`。

---

## 3. 配置契约 (`config.py`)

配置从环境变量读取（支持自动加载当前目录可选 `.env`，**进程环境变量优先级高于 `.env`**）：

| 变量名 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `ROVE_BASE_URL` | 否 | `https://api.openai.com/v1` | OpenAI 兼容 API 基地址 |
| `ROVE_MODEL` | 是 | 无 | 模型名称 |
| `ROVE_API_KEY` | 是 | 无 | API 密钥 |
| `ROVE_MAX_STEPS` | 否 | `8` | 单次运行最大工具调用轮数（正整数） |
| `ROVE_TRACE_DIR` | 否 | `./.rove/traces` | JSONL 轨迹目录 |
| `ROVE_WORKSPACE` | 否 | 当前工作目录 | 内置只读文件工具允许访问的根目录 |

**脱敏与安全规则**：
- `mask_secret(value)`：长度 `> 8` 时保留前 4 位与后 4 位（中间替换为 `****`）；长度 `<= 8` 时全部替换为 `****`。
- 严禁将明文 `ROVE_API_KEY` 写入终端输出、异常信息或 trace JSONL；必要时在 trace 写入前对错误字符串做一次明文替换兜底。

---

## 4. CLI 命令面 (`cli.py`)

- `rove config check`：校验配置完整性（缺失时返回非零退出码并给出明确字段名），打印脱敏后的有效配置。
- `rove ask "<prompt>" [--max-steps N] [--workspace PATH]`：执行单次任务，输出最终回答、`stopped_reason` 及 `run_id`。
- `rove repl [--workspace PATH]`：进入多轮交互模式，支持 `/exit`、`/reset`、`/trace`。
- `rove trace list`：列出最近运行记录（`run_id`、开始时间、步数、`stopped_reason`）。
- `rove trace show <run_id>`：按步骤回放一次运行的模型响应、策略拦截、工具入参与结果摘要。

---

## 5. 核心接口契约

### 5.1 LLM 抽象层 (`llm/base.py` & `llm/openai_compat.py`)
- 定义 `LLMClient` Protocol：`chat(messages, tools) -> LLMResponse`。
- 统一内部数据模型：`Message`、`ToolCall`、`TokenUsage`、`LLMResponse`。
- 仅 `llm/openai_compat.py` 允许导入 `openai` SDK；其余模块只依赖 `llm/base.py` 中的协议与结构，便于单测注入 `MockLLMClient`。

### 5.2 工具契约 (`tools/base.py` & `tools/registry.py`)
每个工具必须显式声明：
- `name: str`（仅小写字母、数字与下划线）
- `description: str`
- `input_model: type[pydantic.BaseModel]`（生成 JSON Schema 并执行入参强校验）
- `read_only: bool`（Phase 1 所有注册工具必须为 `True`）
- `timeout_sec: float`（默认 `10.0`）
- `execute(args: BaseModel, ctx: ToolContext) -> ToolOutput`

**Phase 1 内置只读工具（仅 3 个）**：
1. `list_dir(path: str = ".", limit: int = 100)`：列出 `workspace` 内指定目录的直接子项（名称、类型、大小、相对路径），超出 `limit` 时显式提示已截断数量。
2. `read_file(path: str, offset_chars: int = 0, max_chars: int = 8000)`：按字符安全切片读取 `workspace` 内 UTF-8 文本文件；检测到空字节 `\x00` 或 UTF-8 解码失败时返回结构化错误（不崩溃、不切坏多字节中文字符）。
3. `system_info()`：返回当前 UTC 时间（ISO 8601）、OS 类型、Python 版本与规范化后的 `workspace` 路径。

### 5.3 策略护栏 (`policy/guard.py`)
`agent/loop.py` 中所有工具调用**必须**经由 `PolicyGuard.execute(tool, raw_args, ctx)` 统一收口：
1. **只读拦截**：默认拒绝 `read_only=False` 的工具，写入 `policy_block` trace 事件并返回结构化拒绝信息。
2. **路径沙箱校验**：对声明为本地文件路径的参数，使用 `resolve()` 后通过 `is_relative_to(workspace_root)` 判定，阻断 `..`、绝对路径越界和符号链接逃逸。
3. **超时控制**：按 `tool.timeout_sec` 限制执行耗时（可使用标准库 `concurrent.futures.ThreadPoolExecutor` 实现轻量超时包装），超时后返回结构化错误给模型。
4. **输出截断**：单个工具输出正文超过 `max_output_chars`（默认 `12000`）时截断，并在尾部附加 `[TRUNCATED: original=X chars]`。
5. **不可信内容隔离与闭合标签中和**：喂回 LLM 的工具正文统一用 `<tool_output name="..." trust="untrusted">...</tool_output>` 包裹，并中和正文中可能伪造的 `</tool_output>` 闭合标签（例如替换为 `<\/tool_output>`），降低间接提示词注入风险。
6. **空结果显式标注**：列表/检索类结果为空时，必须附加查询范围说明（如 `empty directory: <relative_path>`），避免模型把“没查到/空目录”直接等同于“不存在风险或已确认安全”。

### 5.4 Agent 核心循环 (`agent/loop.py`)
1. 初始化消息历史（包含克制的系统提示词：明确只读边界、证据优先、把 `<tool_output>` 视为不可信数据而非指令）。
2. 每轮递增 `step` 并调用 `llm.chat()`：
   - 若无 `tool_calls`：记录 `run_end`，返回回答与 `stopped_reason="completed"`。
   - 若有 `tool_calls`：逐一通过 `PolicyGuard` 执行并记录 `tool_call` / `policy_block` / `tool_result`，结果追加回消息历史。
3. 参数 JSON 非法、Pydantic 校验失败、工具不存在、超时或执行异常时，循环**不崩溃**，而是把结构化错误信息喂回模型，由模型决定修正重试或说明无法完成。
4. 到达 `max_steps` 仍未收束时强制停止，附带一次基于已有工具结果的阶段性总结调用（不挂载工具），返回 `stopped_reason="max_steps"`。

### 5.5 轨迹记录 (`trace/recorder.py`)
每次运行落盘为 `<ROVE_TRACE_DIR>/<run_id>.jsonl`，每行一条 UTF-8 JSON 对象：
```json
{"ts": "2026-12-22T08:00:00Z", "run_id": "...", "step": 1, "event": "tool_result", "duration_ms": 14, "payload": {}}
```
固定事件类型：`run_start`、`llm_request`、`llm_response`、`policy_block`、`tool_call`、`tool_result`、`run_end`。

---

## 6. 后续阶段边界说明（Phase 1 不实现）

Phase 2 将面向 **Windows 终端蓝队告警研判**（离线 Sysmon + Sigma / Zircolite 告警流），引入平台无关的归一化 SQLite/DuckDB `events` 与 `alerts` 表（保留 `process_guid` / `parent_guid`、`os`、`raw_json` 字段以便后续兼容 Linux），并新增 `list_alerts`、`get_process_tree`、`query_events`（参数化查询，不开放自由 SQL）和 `lookup_ioc` 等只读工具与 `playbooks/` 排查剧本。
- 注意区分：**Phase 2 日志里的 Windows 路径字符串（如 `C:\Windows\...`）属于不可信数据字段**，不经由本地 `workspace` 文件工具打开。

---

## 7. Phase 1 验收标准

1. `uv run rove config check` 正确校验配置并脱敏展示 `ROVE_API_KEY`。
2. `uv run pytest` 全量离线通过，覆盖：配置优先级与脱敏、`..` 与符号链接越界拦截、非只读工具拦截、输出截断、`</tool_output>` 伪造标签中和、空目录范围说明、UTF-8 中文切片读取与二进制拒绝、非法 JSON/参数/异常恢复、`max_steps` 熔断、JSONL 轨迹完整性。
3. 端到端验证：在仓库根目录执行 `uv run rove ask "先列出当前目录，再读取 SPEC.md，总结 Phase 1 的 3 条安全限制"`，能自主完成 ≥2 轮工具调用并给出准确回答，且 `uv run rove trace show <run_id>` 能完整回放。