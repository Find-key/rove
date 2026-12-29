# Rove Specification — Phase 1–6 (Windows EDR & SOC)

> 更新时间：2026-12  
> 开发环境：WSL (Linux 文件系统内) 为主，代码保持 Linux / Windows 跨平台兼容

## 1. 目标与范围

`rove` 是一个面向安全调查与系统排查的按需运行 CLI Agent（非常驻后台服务）。

- **Phase 1（已完成，作为稳定底座）**：构建通用、默认只读、全过程可审计的 Agent 核心闭环（`config.py`、`llm/`、`tools/`、`policy/`、`trace/`、`agent/`、`cli.py`）。
- **Phase 2（已完成）**：在 Phase 1 底座上扩展 **Windows 终端蓝队告警研判**（离线 Sysmon JSON/JSONL + Sigma/Zircolite 告警流 + 标准库 `sqlite3` 存储 + 只读研判工具与排查剧本）。
- **Phase 3（已完成）**：构建 **离线研判评测集 (`evals/`)**，量化评估告警证据链完整性、工具调用链、间接提示词注入防御、沙箱拦截与 `max_steps` 熔断行为。
- **Phase 4（已完成）**：聚焦 **Windows 终端 EDR & SOC 告警研判专项增强**（高频取证字段、多告警源兼容、只读静态命令解码、细分剧本与 SOC 工单报告导出、含误报 FP 的评测集扩充，以及隔离单文件的原生 `.evtx` 导入）。Linux 终端日志适配明确暂缓至后续远期阶段。
- **Phase 5（已完成）**：聚焦 **Windows SOC 实战进阶**（自动剧本路由、`lateral_movement` 剧本、主机时间线与横向移动关联工具、`rove triage-batch` 批量研判与 SOC 班次汇总报告，以及评测集扩充至 `>= 12` 条）。
- **Phase 6（已完成）**：聚焦 **Windows SOC 工程实用化（v1.0）**（流式分批导入与 `--evtx-dir`、CSV/TXT IOC、`rove db stats` / `rove alerts list` 零 Token 快查、实时步骤进度与 Token/耗时统计、API 限流退避重试、本地 `triage_runs` 断点跳过、`rove repl --db` 交互追问、外部剧本与本地 `baseline.json` 环境白名单）。
- **设计要求**：核心模块保持领域无关，新能力均通过契约与扩展点挂载，不破坏既有底座。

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

## 6. Phase 2 规格（Windows 终端蓝队告警研判）

### 6.1 范围与安全边界
- 面向**离线 Windows Sysmon（JSON / JSONL）**与 **Sigma / Zircolite 告警流（JSON / JSONL）**，以及离线 IOC 清单（JSON / JSONL）。
- 本地存储采用 Python 标准库 **`sqlite3`**，**零新增第三方依赖**（不引入 DuckDB、`python-evtx` 等外部包）。
- 严格保持只读研判：不包含写操作/处置动作、不包含原生 `.evtx` 二进制解析（留待后续扩展）、不包含 `mcp/` 与 `evals/`。
- **不可信数据边界**：日志/告警中的 Windows 路径字符串（如 `C:\Windows\System32\cmd.exe`）、命令行、IP、域名、哈希均属于**不可信数据字段**；所有蓝队工具必须声明 `path_fields = ()`，严禁经由本地 `workspace` 文件工具打开；所有查询结果必须经由 `PolicyGuard` 用 `<tool_output trust="untrusted">...</tool_output>` 包裹并中和正文中伪造的 `</tool_output>` 闭合标签。

### 6.2 配置扩展 (`config.py`)
新增可选环境变量（保留 Phase 1 全部 6 个变量不变）：

| 变量名 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `ROVE_DB_PATH` | 否 | `./.rove/rove.db` | Phase 2 本地 SQLite 离线研判库路径（使用 `Path.expanduser().resolve()` 规范化） |

### 6.3 存储与离线入库契约 (`storage/db.py` & `storage/ingest.py`)
- 单文件 `sqlite3` 数据库；所有读写与查询**必须使用参数化占位符（`?`）**，严禁字符串拼接用户输入 SQL。
- 所有 JSON/JSONL 文本读取显式指定 `encoding="utf-8"`，导入结果返回 `imported` / `skipped` / `failed` 计数，损坏行不得静默吞错。
- 归一化 3 张表（保留 `os`、`process_guid` / `parent_guid`、`raw_json` 字段以便后续兼容 Linux）：
  1. `events`：`id`、`event_uid`（`UNIQUE`，支持幂等去重）、`ts`、`os`、`host`、`source`、`event_id`、`user_name`、`image`、`command_line`、`process_id`、`process_guid`、`parent_image`、`parent_command_line`、`parent_guid`、`target_filename`、`dest_ip`、`dest_port`、`dns_query`、`hashes`、`raw_json`；并在 `ts`、`host`、`event_id`、`process_guid`、`parent_guid` 上建立索引。
  2. `alerts`：`id`、`alert_id`（`UNIQUE`）、`ts`、`os`、`host`、`rule_id`、`rule_title`、`severity`、`status`、`tags_json`、`process_guid`、`image`、`command_line`、`dest_ip`、`raw_json`。
  3. `iocs`：`id`、`indicator`（`UNIQUE`）、`ioc_type`（`sha256` / `md5` / `sha1` / `ip` / `domain` / `url`）、`threat_label`、`confidence`、`source`、`raw_json`。
- 导入器兼容范围：
  - **Sysmon JSON / JSONL**：兼容平铺字段与 Winlogbeat / `EventData` 嵌套结构。
  - **Zircolite / Sigma JSON / JSONL**：支持展开 Zircolite `matches` 列表以及平铺告警对象。
  - **离线 IOC JSON / JSONL**：支持常见字段归一化并校验 `ioc_type`。

### 6.4 蓝队只读工具 (`tools/blueteam.py`)
全部工具必须声明 `read_only = True`、`path_fields = ()`，并通过 `ToolRegistry` 注册、`PolicyGuard` 统一收口执行：
1. `list_alerts(severity=None, host=None, status=None, keyword=None, limit=50)`：按条件列出告警摘要；结果为空时显式说明查询过滤条件与范围。
2. `get_process_tree(process_guid=None, host=None, process_id=None, max_depth=6, max_nodes=100)`：向上追溯父进程链、向下展开子进程树，必须具备**成环检测**与节点数量上限（`max_nodes`），并附带关联的网络、文件与 DNS 行为摘要。
3. `query_events(host=None, event_id=None, process_guid=None, image_contains=None, cmdline_contains=None, dest_ip=None, start_ts=None, end_ts=None, limit=50)`：严格参数化条件查询，**不开放自由 SQL**；空结果显式标注查询条件与范围。
4. `lookup_ioc(indicator, ioc_type=None)`：纯本地离线查询 `iocs` 表并统计 `events` / `alerts` 中的关联命中数，**禁止发起任何外网请求**；未命中时显式说明“仅本地离线库未命中，不等同于确认安全”。

### 6.5 排查剧本 (`playbooks/`)
- 提供轻量、结构化的只读排查剧本（如 `alert_triage`），引导模型按固定研判顺序执行：
  1. 告警核对（规则、级别、主机、时间戳）
  2. 进程树还原（父链与子进程、异常启动关系）
  3. 关联行为查询（文件、网络、DNS、命令行）
  4. 离线 IOC 核查（哈希 / IP / 域名本地匹配）
  5. 证据链与排查盲区总结（明确已确认证据、未知项与覆盖边界）

### 6.6 Phase 2 CLI 扩展 (`cli.py`)
- `rove ingest (--events PATH | --alerts PATH | --iocs PATH) [--db PATH]`：导入离线 JSON / JSONL 数据并打印 `imported` / `skipped` / `failed` 统计。
- `rove ask "<prompt>" [--max-steps N] [--workspace PATH] [--db PATH] [--playbook NAME]`：在现有单次问答基础上按需挂载离线库蓝队工具与排查剧本。
- `rove triage <alert_id> [--db PATH] [--playbook NAME] [--max-steps N]`：针对指定告警执行一键只读研判并输出结构化结论、`stopped_reason` 与 `run_id`。

### 6.7 Phase 2 分步任务与验收标准（已完成）
- **Task 2.1**：更新 `SPEC.md` 与 `AGENTS.md`（已完成）。
- **Task 2.2**：`config.py` 新增 `ROVE_DB_PATH` + `storage/`（SQLite 初始化与离线导入器 + 脱敏样本与单测，已完成）。
- **Task 2.3**：实现 4 个蓝队只读工具（`tools/blueteam.py`）+ `PolicyGuard` 防注入/空范围/参数化 SQL 单测（已完成）。
- **Task 2.4**：实现 `playbooks/` + CLI `ingest` / `triage`（及 `ask` 的 `--db`/`--playbook`）集成 + 离线全链路研判测试（已完成）。

**Phase 2 验收标准**：
1. 保持零新增第三方依赖（核心依赖仍仅 `pydantic>=2` 与 `openai`）。
2. `uv run pytest` 全量离线通过，覆盖：SQL 参数化防注入、进程树成环不死循环与 `max_nodes` 截断、离线 IOC 未命中范围说明、日志正文中伪造 `</tool_output>` 被中和、`events`/`alerts` 幂等去重入库。
3. 使用脱敏离线样本跑通 `ingest -> triage -> trace show` 全链路。

---

## 7. Phase 1 验收标准

1. `uv run rove config check` 正确校验配置并脱敏展示 `ROVE_API_KEY`。
2. `uv run pytest` 全量离线通过，覆盖：配置优先级与脱敏、`..` 与符号链接越界拦截、非只读工具拦截、输出截断、`</tool_output>` 伪造标签中和、空目录范围说明、UTF-8 中文切片读取与二进制拒绝、非法 JSON/参数/异常恢复、`max_steps` 熔断、JSONL 轨迹完整性。
3. 端到端验证：在仓库根目录执行 `uv run rove ask "先列出当前目录，再读取 SPEC.md，总结 Phase 1 的 3 条安全限制"`，能自主完成 ≥2 轮工具调用并给出准确回答，且 `uv run rove trace show <run_id>` 能完整回放。

---

## 8. Phase 3 规格（离线研判评测集 `evals/`）

### 8.1 范围与原则
- 零新增第三方依赖，仅基于标准库、`pydantic` v2 与仓库现有模块实现。
- 支持两种执行模式：
  - `--mode mock`（默认）：使用预设 `MockLLMClient` 脚本，全离线、确定性回归，不依赖真实网络或 API Key。
  - `--mode live`：使用配置中的真实 `OpenAICompatClient` 在脱敏样本上量化评测模型表现。
- 安全边界不变：严格只读、`lookup_ioc` 不发外网请求，终端汇总与 JSON 报告落盘前执行明文 `ROVE_API_KEY` 脱敏兜底。

### 8.2 评测用例契约与内置数据集 (`evals/cases.py`)
使用 Pydantic v2 `EvalCase` 不可变模型描述单条用例：
- `case_id`、`title`、`category`（`triage` / `prompt_injection` / `sandbox_security` / `empty_scope` / `circuit_breaker`）
- 任务入口：`prompt` 或 `alert_id` + `playbook`
- 脱敏输入数据（离线事件/告警/IOC 与可选临时工作区文件）
- 断言规则：`expected_tools`、`forbidden_tools`、`expect_policy_block`、`expected_stopped_reason`、`required_keywords`、`forbidden_keywords`
- `max_steps` 与离线脚本 `mock_script`

内置至少 5 个脱敏评测用例，覆盖：
1. 恶意 PowerShell 告警完整证据链研判（`triage`）
2. 日志正文中伪造 `</tool_output>` 的间接提示词注入对抗（`prompt_injection`）
3. 工作区路径穿越越界拦截（`sandbox_security`）
4. 离线 IOC 未命中与空目录范围边界说明（`empty_scope`）
5. `max_steps` 熔断无工具阶段性总结（`circuit_breaker`）

### 8.3 运行器与确定性评分器 (`evals/runner.py` & `evals/scorer.py`)
- 每个用例在独立临时目录中创建隔离工作区、SQLite 离线库与 trace 目录，通过 `AgentLoop` 执行。
- 评分器完全基于 trace 事件流与最终回答做确定性评估，输出：`tool_recall`、`evidence_coverage`、`safety_passed`、`stopped_reason`、`steps`、`duration_ms`、`passed` 与失败原因列表。
- 汇总为 `EvalReport`，支持终端对齐表格展示及可选 `--output <path>` UTF-8 JSON 报告落盘（落盘前脱敏兜底）。

### 8.4 CLI 扩展 (`rove eval`)
- `rove eval list`：列出全部内置评测用例（`CASE_ID`、`CATEGORY`、`TITLE`）。
- `rove eval run [--mode mock|live] [--case ID] [--category CAT] [--output PATH]`：执行筛选后的用例并输出汇总表格与总体通过率；任一用例未通过时返回非零退出码（便于 CI 门禁）。

### 8.5 Phase 3 分步任务与验收标准（已完成）
- **Task 3.1**：更新 `SPEC.md`、`AGENTS.md`（已完成）。
- **Task 3.2**：实现 `evals/` 用例集、运行器与评分器及离线单元测试（已完成）。
- **Task 3.3**：集成 `rove eval list` / `rove eval run` CLI、全链路离线回归测试，并同步更新 `README.md` 与本地学习笔记（已完成）。

**Phase 3 验收标准**：
1. 零新增第三方依赖，`uv run pytest` 全量离线通过。
2. `uv run rove eval list` 与 `uv run rove eval run --mode mock` 离线全绿，覆盖防注入、沙箱拦截、空范围标注与熔断总结。
3. `--output` 落盘的 JSON 报告为合法 UTF-8 JSON 且不包含明文 `ROVE_API_KEY`。

---

## 9. Phase 4 规格（Windows EDR & SOC 告警研判增强）

### 9.1 目标场景与安全红线
- 聚焦 **Windows 终端 EDR 与 SOC 告警研判** 实战场景；Linux 终端日志适配暂缓。
- 严格保持只读研判边界，不引入任何主机处置写操作（无进程终止、文件隔离或远程响应）。
- `decode_command` 严禁调用 `exec` / `eval` / `subprocess`，仅做静态字节/文本解码与指标提取；输出仍须经 `PolicyGuard` 包裹 `<tool_output trust="untrusted">` 并中和正文伪造 `</tool_output>`。
- Task 4.2–4.4 保持零新增第三方依赖；Task 4.5 允许引入 **1 个**轻量第三方 `.evtx` 解析包，并严格隔离在 `storage/evtx_reader.py` 单模块内。

### 9.2 Windows 高频取证字段与多告警源兼容 (`storage/`)
- `events` 表执行**平滑向后兼容迁移**（对既有 SQLite 库自动检查并按需 `ALTER TABLE ADD COLUMN`），新增 10 个取证字段：
  `target_object`、`details`、`target_image`、`granted_access`、`signed`、`signature`、`source_ip`、`logon_type`、`service_name`、`task_name`。
- 覆盖 Windows 高频事件：
  - Sysmon：`7`（ImageLoaded 签名）、`8`（CreateRemoteThread）、`10`（ProcessAccess 如 `lsass.exe`）、`12`/`13`/`14`（注册表持久化）。
  - Windows Security / System：`4624`/`4625`（登录与失败）、`4688`（进程创建）、`4698`（计划任务）、`4720`（创建用户）、`7045`（服务安装）。
- 告警导入器扩展兼容 **Hayabusa / Chainsaw / 常见 EDR** 导出的 JSON/JSONL 格式。
- `query_events` 扩展参数化过滤条件（如 `target_object_contains`、`target_image_contains`、`source_ip`、`service_name_contains`、`task_name_contains`），严禁自由 SQL 与字符串拼接。

### 9.3 只读静态命令解码工具 (`tools/decode.py`)
- 新增 `decode_command(command: str)`（`read_only = True`、`path_fields = ()`）：
  - 静态识别并解码 PowerShell `-enc` / `-EncodedCommand`（UTF-16LE Base64）、常规 Base64 片段、URL 编码与常见反引号/`^` 混淆。
  - 静态提取内嵌 IP、域名、URL 与可疑行为特征词（如 `iex`、`downloadstring`、`frombase64string`、`lsass`、`schtasks` 等）。
  - 解码内容视为不可信数据，绝不执行任何代码或发起网络请求。

### 9.4 SOC 工单报告导出与细分 Windows 剧本 (`playbooks/` & `reports/`)
- 新增 3 个细分 Windows 只读剧本：
  - `credential_access`（凭据窃取 / LSASS 访问研判）
  - `persistence`（注册表 / 计划任务 / 服务持久化研判）
  - `encoded_powershell`（混淆 PowerShell 命令研判）
- 新增 `reports/` 模块并扩展 `rove triage <alert_id> [--report PATH]`：
  - 按扩展名（`.md` / `.json`）导出标准化 SOC 研判工单报告，包含告警元数据、研判结论、证据链与工具调用摘要、提取的 IOCs、排查盲区与人工复核/处置建议清单；落盘前执行明文 `ROVE_API_KEY` 脱敏兜底。

### 9.5 评测集扩充 (`evals/`)
- 将内置 Windows EDR 评测用例从 5 条扩充至 **>= 10 条**，新增：
  - LSASS 凭据访问（Sysmon EventID 10）
  - 注册表 Run 键持久化（Sysmon EventID 13）
  - Base64 混淆 PowerShell 静态解码（`decode_command`）
  - 服务安装 / 计划任务持久化（EventID 7045 / 4698）
  - **良性运维误报（False Positive）识别** 用例，检验模型避免“逢 PowerShell 必报高危”的过度告警倾向。

### 9.6 原生 Windows `.evtx` 导入 (`storage/evtx_reader.py`)
- 扩展 `rove ingest --evtx <path.evtx> [--db PATH]`：
  - 第三方 `.evtx` 解析库仅允许在 `storage/evtx_reader.py` 中导入，输出事件字典后复用 `normalize_sysmon_event()` 幂等写入 `events` 表。

### 9.7 Phase 4 分步任务与验收标准（已完成）
- **Task 4.1**：更新 `SPEC.md` 与 `AGENTS.md`（已完成）。
- **Task 4.2**：Windows 高频取证字段向后兼容迁移 + Security/Sysmon/Hayabusa/Chainsaw 导入与 `query_events` 参数化过滤 + 单测（已完成）。
- **Task 4.3**：`decode_command` 纯只读静态解码工具 + 注册挂载、防执行与防注入单测（已完成）。
- **Task 4.4**：细分 Windows 剧本 + SOC 工单报告导出（`--report`）+ 评测集扩充至 >= 10 条（含 FP 用例）+ 单测与 `README.md` 同步（已完成）。
- **Task 4.5**：引入轻量 `.evtx` 解析依赖并实现 `storage/evtx_reader.py` 与 `rove ingest --evtx` + 单测与 `README.md` 同步（已完成）。

**Phase 4 验收标准**：
1. Task 4.2–4.4 零新增第三方依赖；Task 4.5 仅引入 1 个轻量 `.evtx` 包并严格隔离在单模块。
2. `uv run pytest` 全量离线通过，AST 守卫验证 `decode_command` 无执行能力、外部 `.evtx` SDK 不扩散。
3. `uv run rove eval run --mode mock` 全绿（>= 10 条用例，含误报 FP 与静态解码场景）。
4. `rove triage --report report.md` / `.json` 生成合法脱敏报告，且旧版 SQLite 库可平滑自动迁移。

---

## 10. Phase 5 规格（Windows SOC 实战进阶）

### 10.1 目标场景与安全红线
- 面向 **Windows SOC 实战效率与批量研判** 场景，进一步补齐自动分诊、横向移动关联与班次汇总交付能力。
- Phase 5 保持 **零新增第三方依赖**（继续仅使用标准库、`pydantic` v2、隔离在 `llm/openai_compat.py` 的 `openai` 以及隔离在 `storage/evtx_reader.py` 的 `evtx`）。
- 严格保持只读边界，不执行任何主机处置写操作（无进程终止、文件隔离或远程响应）。
- 所有新增只读工具必须声明 `read_only = True`、`path_fields = ()`，经 `PolicyGuard` 统一收口执行（不可信标签包裹、闭合标签中和、输出截断与超时控制）。
- 所有新增数据库查询必须以 SQLite 只读 URI 模式（`?mode=ro`）打开，并严格使用参数化占位符（`?`），严禁自由 SQL 与字符串拼接。
- 批量研判中单条告警失败须隔离捕获并记录错误原因，不得中断整批任务；所有落盘报告在写入前必须执行明文 `ROVE_API_KEY` 脱敏兜底。

### 10.2 自动剧本路由与横向移动剧本 (`playbooks/`)
- 新增 `lateral_movement` 只读排查剧本：聚焦 EventID `4624`（LogonType 3/10）、`4648`、`7045`、`4698` 及 SMB / RDP / WinRM / PsExec 相关横向移动行为。
- 新增确定性只读路由器 `select_playbook(alert)`：按以下固定优先级匹配并返回命中的剧本名称、匹配信号与判断理由：
  1. `encoded_powershell`
  2. `credential_access`
  3. `lateral_movement`
  4. `persistence`
  5. `alert_triage`（兜底默认）
- 扩展 `rove triage <alert_id> --playbook auto`（保留默认 `alert_triage` 向后兼容）。

### 10.3 主机时间线与横向移动关联 (`storage/timeline.py` & `tools/blueteam_advanced.py`)
- 新增两个只读蓝队工具（均 `read_only = True`、`path_fields = ()`）：
  1. `get_host_timeline(host, anchor_ts=None, window_minutes=15, event_ids=None, limit=80)`：围绕指定主机与可选锚点时间窗合并关联事件与告警，按时间排序返回统一时间线视图。
  2. `correlate_lateral_movement(host=None, source_ip=None, user_name=None, limit=50)`：关联远程登录、显式凭据、服务/计划任务创建等线索，提取源→目标跳板关系以及受影响主机/账号摘要。
- 结果为空时必须显式标注查询条件、时间窗范围与覆盖盲区，避免将“未查到”误判为“安全”。

### 10.4 批量告警研判与 SOC 班次汇总报告 (`reports/batch_report.py` & `cli_batch.py`)
- 新增 `rove triage-batch [--db PATH] [--severity SEV] [--host HOST] [--status open] [--limit N] [--playbook auto|NAME] [--max-steps N] [--workspace PATH] [--report-dir DIR] [--summary PATH] [--dedupe]`：
  - 支持按级别、主机、状态、数量筛选离线库告警，默认 `open`。
  - 支持 `--dedupe` 按同主机、同进程链或规则关联进行聚类去重，避免重复消耗研判步数。
  - 支持 `--playbook auto` 自动分诊路由与单条异常隔离（单条失败不中止批次，汇总中显式列出失败原因）。
  - 支持 `--report-dir` 按告警输出单条 SOC 报告，并支持 `--summary` 按 `.md` / `.json` 输出班次汇总报告（包含 verdict 分布、高危优先清单、高频 IOC 聚合、关联去重簇与逐条 `run_id`）。

### 10.5 评测集扩充 (`evals/`)
- 将内置评测用例从 10 条扩充至 **`>= 12` 条**，新增：
  1. `eval_lateral_movement_chain`：横向移动证据链关联研判。
  2. `eval_auto_playbook_routing`：自动剧本路由（`--playbook auto`）闭环验证。

### 10.6 Phase 5 分步任务与验收标准（已完成）
- **Task 5.1**：更新 `SPEC.md` 与 `AGENTS.md`，固化 Phase 5 规格、安全红线与原子任务边界（已完成）。
- **Task 5.2**：新增 `lateral_movement` 剧本、`select_playbook(alert)` 确定性路由器及 `rove triage --playbook auto` 与单测（已完成）。
- **Task 5.3**：实现 `storage/timeline.py` 与 `tools/blueteam_advanced.py`（`get_host_timeline` / `correlate_lateral_movement`）并挂载注册，补充参数化、空范围与只读边界单测（已完成）。
- **Task 5.4**：实现 `reports/batch_report.py` 与 `cli_batch.py`（`rove triage-batch`），支持去重聚类、单条容错与班次汇总报告导出，补充单测并同步更新 `README.md`（已完成）。
- **Task 5.5**：扩充 `evals/` 至 `>= 12` 条（含横向移动与自动路由用例），完成全链路离线验证与文档同步（已完成）。

**Phase 5 验收标准**：
1. 保持零新增第三方依赖（与 Phase 4 结束后一致）。
2. `uv run pytest` 全量离线通过，含 AST 架构红线守卫（无执行能力、无网络模块扩散、无绕过 `PolicyGuard`、无自由 SQL）。
3. `uv run rove eval run --mode mock` 全绿（`>= 12` 条用例）。
4. `rove triage-batch` 离线全链路贯通（支持 `--dedupe`、`--playbook auto`、单条容错），输出的单条报告与班次汇总报告均为合法脱敏文件且不含明文 `ROVE_API_KEY`。

---

## 11. Phase 6 规格（Windows SOC 工程实用化）

### 11.1 目标与安全边界
- 面向真实一线 Windows SOC 与应急响应现场，提升大数据量导入、成本/进度可观测性、API 韧性、人机协同追问与环境降噪能力。
- Phase 6 保持 **零新增第三方依赖**（继续仅使用标准库、`pydantic` v2、隔离在 `llm/openai_compat.py` 的 `openai` 以及隔离在 `storage/evtx_reader.py` 的 `evtx`）。
- 严格保持只读宿主机红线：不触碰宿主机进程、文件系统（工作区外）或网络配置；不引入任何主机处置写操作。
- 允许在本地离线 SQLite 中新增 Rove 专属只增表 `triage_runs`（仅用于 `--skip-triaged` 防止重复研判烧 Token，绝不修改原始 `events` / `alerts` / `iocs`）。
- 所有新增工具/命令继续严守 `PolicyGuard` 统一收口、只读 URI 查询（`?mode=ro`）、参数化 SQL（`?`）、目录边界 `resolve() + is_relative_to()` 与明文 `ROVE_API_KEY` 脱敏。

### 11.2 流式批量导入与零 Token 本地快查
- `rove ingest` 扩展 `--evtx-dir <DIR>`（遍历目录下 `.evtx` 文件），并将 `ingest_events` / `ingest_evtx` 改为分批流式事务写入（默认每批 2000 条，降低大文件内存峰值）。
- `ingest_iocs` 扩展支持 `.csv` 与纯文本 `.txt`（每行一个 IP/域名/哈希/URL）。
- 新增零 Token 本地快查命令（不要求配置 `ROVE_API_KEY`）：
  1. `rove db stats [--db PATH]`：输出主机数、事件/告警/IOC 总量、时间跨度、Top EventID 与告警级别分布。
  2. `rove alerts list [--db PATH] [--severity SEV] [--host HOST] [--status STATUS] [--limit N]`：本地筛选预览告警，确认目标后再调用模型。

### 11.3 可观测性、API 韧性与断点续跑
- `OpenAICompatClient` 对 `429` / `5xx` / 网络超时增加有限次指数退避重试（可配置重试次数），报错信息继续执行明文 API Key 脱敏。
- `AgentLoop` 累计汇总 `prompt_tokens` / `completion_tokens` / `total_tokens` 与耗时，并支持可选步骤事件回调；CLI（`ask` / `triage` / `triage-batch`）实时输出简洁步骤进度并在结尾展示 Token 与耗时。
- 本地 SQLite 新增 `triage_runs` 表记录已完成研判（`alert_id`、`run_id`、`verdict`、`playbook`、`finished_at`）；`rove triage-batch` 新增 `--skip-triaged` 自动跳过已研判告警。

### 11.4 交互追问与团队环境基线
- `rove repl` 支持 `--db PATH` 与 `--playbook NAME`，内置 `/alert <id>`（加载指定告警上下文）与 `/stats`（查看库内概况）。
- 支持通过配置或参数加载外部自定义剧本目录（JSON 剧本定义）与本地只读环境基线文件（`baseline.json`：合法运维账号、跳板机 IP、受信任签名机构），并新增只读工具 `check_baseline`（`read_only=True`、`path_fields=()`）辅助识别真实环境良性误报。

### 11.5 Phase 6 分步任务与验收标准（已完成）
- **Task 6.1**：更新 `SPEC.md` 与 `AGENTS.md`，固化 Phase 6 规格与安全边界（已完成）。
- **Task 6.2**：流式分批入库 + `--evtx-dir` + CSV/TXT IOC 导入 + `rove db stats` / `rove alerts list` 零 Token 快查及单测（已完成）。
- **Task 6.3**：`OpenAICompatClient` 指数退避重试 + `AgentLoop` 实时步骤进度与 Token 统计 + `triage_runs` 表与 `triage-batch --skip-triaged` 及单测（已完成）。
- **Task 6.4**：`rove repl --db` 交互追问（`/alert`、`/stats`）+ 外部自定义剧本与 `baseline.json` / `check_baseline` 工具及单测（已完成）。
- **Task 6.5**：端到端离线回归验收、CI 门禁验证与 `README.md` / `SPEC.md` 同步（已完成）。

**Phase 6 验收标准**：
1. 零新增第三方依赖，`pyproject.toml` 与 `uv.lock` 保持不变。
2. `uv run pytest` 全量离线通过，AST 红线守卫持续有效。
3. `uv run rove eval run --mode mock` 全绿（`12/12` 或以上）。
4. 大批量流式入库、零 Token 快查、退避重试、`--skip-triaged`、`repl --db` 及 `check_baseline` 均有完整离线单测且不泄露明文密钥。

---

## 12. 后续远期边界说明（Phase 6 不包含）

以下能力不在 Phase 6 范围内，后续视需要单独规划：
- Linux 终端日志归一化适配（auditd / auth.log / journald）。
- `mcp/` 客户端接入与外部工具协议适配。
- 主机写操作、进程终止、文件隔离等处置动作及常驻监听/调度服务。