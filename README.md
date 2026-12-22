# Rove

面向安全调查与系统排查的按需运行 CLI Agent（Python `>= 3.12`）。

当前已完成 **Phase 1（通用 Agent 核心）**：无重型框架、默认只读、策略护栏统一收口、全过程 JSONL 可审计；后续 **Phase 2** 将在此底座上扩展 Windows Sysmon 离线告警研判能力（详见 [SPEC.md](./SPEC.md)）。

## 核心安全边界

- **默认只读、无 Shell**：Phase 1 仅提供 `list_dir`、`read_file`、`system_info` 三个内置只读工具，严禁 `run_shell` 等任意命令执行能力。
- **单一策略收口**：所有工具调用必经 `PolicyGuard`，统一执行只读拦截、`resolve() + is_relative_to()` 路径沙箱（阻断 `..` 与符号链接逃逸）、超时控制与超长截断。
- **防间接提示词注入**：工具返回内容统一包裹 `<tool_output name="..." trust="untrusted">...</tool_output>` 并中和正文伪造闭合标签；空结果强制附带查询范围说明。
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

校验配置并确认密钥脱敏输出：

```bash
uv run rove config check
```

## 常用命令

```bash
# 校验配置（脱敏打印）
uv run rove config check

# 执行单次排查任务
uv run rove ask "先列出当前目录，再读取 SPEC.md，总结 Phase 1 的 3 条安全限制" [--max-steps N] [--workspace PATH]

# 进入多轮交互模式（支持 /exit、/reset、/trace）
uv run rove repl [--workspace PATH]

# 列出与回放历史运行轨迹
uv run rove trace list [--limit N]
uv run rove trace show <run_id>

# 交互确认后清理当前目录下的 .rove 运行数据
uv run rove clean
```

## 开发与离线测试

全部单元测试不依赖真实网络与真实 API Key（通过 `LLMClient` 协议注入 Mock 客户端）：

```bash
uv run pytest
```

设计规格与开发红线见 [SPEC.md](./SPEC.md) 与 [AGENTS.md](./AGENTS.md)。
