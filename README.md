# Rove

面向安全调查与系统排查的按需运行 CLI Agent（Python `>= 3.12`）。

当前已完成 **Phase 1–6（Windows EDR & SOC 工程实用化）**：无重型框架、默认只读、`PolicyGuard` 单一收口、流式分批入库（含 `--evtx-dir` 与 CSV/TXT IOC）、零 Token 本地快查（`db stats` / `alerts list`）、API 指数退避重试、实时进度与 Token/耗时统计、本地只增 `triage_runs` 断点跳过、`rove repl --db` 交互追问、外部自定义 JSON 剧本、按需挂载的只读 `check_baseline` 环境基线工具、12 条回归评测集、全仓库架构守卫与 JSONL 轨迹审计（详见 [SPEC.md](./SPEC.md)）。

## 核心安全边界

- **默认只读、无 Shell**：提供 `list_dir`、`read_file`、`system_info` 以及 Windows 蓝队工具 `list_alerts`、`get_process_tree`、`query_events`、`lookup_ioc`、`decode_command`（纯静态解码，严禁 `exec`/`eval`/`subprocess`）、`get_host_timeline`、`correlate_lateral_movement`（配置基线时按需挂载只读 `check_baseline`），严禁 `run_shell` 与处置写操作。
- **单一策略收口**：所有工具调用必经 `PolicyGuard`，统一执行只读拦截、`resolve() + is_relative_to()` 路径沙箱（阻断 `..` 与符号链接逃逸）、超时控制与超长截断。
- **参数化查询与纯离线情报**：SQLite 查询一律使用 `?` 占位符且以只读模式打开（不开放自由 SQL）；`lookup_ioc` 仅查本地离线库，禁止外网请求；日志中 Windows 路径字符串不接触本机文件系统。
- **防间接提示词注入**：工具输出与告警上下文统一包裹 `<tool_output name="..." trust="untrusted">...</tool_output>` 并中和正文伪造闭合标签；空结果与未命中强制附带范围说明。
- **凭据脱敏与审计留痕**：进程环境变量优先级高于 `.env`；终端、异常与 `<ROVE_TRACE_DIR>/<run_id>.jsonl` 轨迹均不落盘明文 `ROVE_API_KEY`。

## 快速开始

### 1. 安装依赖

```bash
uv sync
```

### 2. 配置环境变量

复制模板并填入模型与密钥（也可直接通过进程环境变量覆盖）：

```bash
cp .env.example .env
```

| 变量名 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `ROVE_BASE_URL` | 否 | `https://api.openai.com/v1` | OpenAI 兼容 API 基地址 |
| `ROVE_MODEL` | 是 | 无 | 模型名称 |
| `ROVE_API_KEY` | 是 | 无 | API 密钥 |
| `ROVE_MAX_STEPS` | 否 | `8` | 单次最大工具调用轮数（正整数） |
| `ROVE_TRACE_DIR` | 否 | `./.rove/traces` | JSONL 轨迹目录 |
| `ROVE_WORKSPACE` | 否 | 当前工作目录 | 只读文件工具允许访问的根目录 |
| `ROVE_DB_PATH` | 否 | `./.rove/rove.db` | Phase 2 本地 SQLite 离线研判库路径 |
| `ROVE_PLAYBOOKS_DIR` | 否 | 无 | 可选外部自定义 JSON 排查剧本目录 |
| `ROVE_BASELINE_PATH` | 否 | 无 | 可选本地只读环境白名单基线 `baseline.json` 路径 |

校验配置并确认密钥脱敏输出：

```bash
uv run rove config check
```

## 常用命令

```bash
# 校验配置（脱敏打印）
uv run rove config check

# 执行单次排查任务（可选挂载离线库、外部剧本与环境基线）
uv run rove ask "先列出当前目录，再读取 SPEC.md，总结 Phase 1 的 3 条安全限制" [--max-steps N] [--workspace PATH] [--db PATH] [--playbook NAME] [--playbooks-dir DIR] [--baseline baseline.json]

# 导入离线 Sysmon / Security / 原生 .evtx（单文件或目录） / 告警 / IOC（JSON/JSONL/CSV/TXT，无需 API Key）
uv run rove ingest --events <sysmon.jsonl> --evtx <Sysmon.evtx> --evtx-dir <evtx_dir> --alerts <alerts.json> --iocs <iocs.csv|iocs.txt> [--db PATH]

# 零 Token 本地快查（无需 API Key，先看规模与告警再调模型）
uv run rove db stats [--db PATH] [--top 10] [--json]
uv run rove alerts list [--db PATH] [--severity SEV] [--host HOST] [--status open] [--keyword KW] [--limit 30] [--json]

# 按排查剧本一键只读研判指定告警（支持 --playbook auto 自动路由），可选导出 SOC 报告（.md 或 .json）
uv run rove triage <alert_id> [--db PATH] [--playbook alert_triage|auto|NAME] [--max-steps N] [--workspace PATH] [--playbooks-dir DIR] [--baseline baseline.json] [--report report.md]

# 批量只读研判离线告警（支持聚类去重、自动路由、断点跳过、单条容错与 SOC 班次汇总报告）
uv run rove triage-batch [--db PATH] [--severity SEV] [--host HOST] [--status open] [--limit 20] [--playbook auto|NAME] [--playbooks-dir DIR] [--baseline baseline.json] [--dedupe] [--skip-triaged] [--report-dir DIR] [--summary summary.md]

# 进入多轮交互取证模式（支持 /exit、/reset、/trace、/stats、/alert <id>）
uv run rove repl [--workspace PATH] [--db PATH] [--playbook NAME|auto] [--playbooks-dir DIR] [--baseline baseline.json]

# 列出与回放历史运行轨迹
uv run rove trace list [--limit N]
uv run rove trace show <run_id>

# 交互确认后清理当前目录下的 .rove 运行数据
uv run rove clean

# 查看并运行离线研判评测集（--mode mock 无需 API Key）
uv run rove eval list [--category CAT]
uv run rove eval run [--mode mock|live] [--case ID] [--category CAT] [--output report.json]
```

## 蓝队离线演练与内置剧本

内置 6 个 Windows 只读排查剧本（`triage` 与 `triage-batch` 均支持 `--playbook auto` 按告警特征确定性路由）：
- `alert_triage`（默认）：告警核对 → 进程树还原 → 关联行为查询 → 离线 IOC 核查 → 证据链与排查盲区总结。
- `suspicious_process`：围绕指定 `process_guid` / `process_id` 展开上下游行为与离线指标核查。
- `credential_access`：面向 LSASS 访问（Sysmon 10）与远程线程注入（Sysmon 8）。
- `persistence`：面向注册表 Run 键（Sysmon 12/13/14）、服务安装（7045）与计划任务（4698）。
- `encoded_powershell`：面向 `-enc` / 混淆 PowerShell 静态解码研判。
- `lateral_movement`：面向远程登录（4624 Type 3/10）、显式凭据（4648）、远程服务/任务（7045/4698）及 SMB/RDP/WinRM/PsExec 横向扩散。

使用仓库内置脱敏样本体验离线研判闭环（`ingest` 无需 API Key）：

```bash
uv run rove ingest --events tests/fixtures/sysmon_events.jsonl --alerts tests/fixtures/zircolite_alerts.json --iocs tests/fixtures/offline_iocs.jsonl
uv run rove db stats
uv run rove alerts list
uv run rove triage alert_win_001 --playbook auto
uv run rove triage-batch --dedupe --skip-triaged --summary .rove/shift.md
uv run rove trace list
```

## 开发与离线测试

全部单元测试不依赖真实网络与真实 API Key（通过 `LLMClient` 协议注入 Mock 客户端）：

```bash
uv run pytest
```

设计规格与开发红线见 [SPEC.md](./SPEC.md) 与 [AGENTS.md](./AGENTS.md)（外部 `evtx` 解析依赖严格隔离在 `src/rove/storage/evtx_reader.py` 单模块内）。
