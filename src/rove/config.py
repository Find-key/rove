"""配置加载、.env 解析、参数校验与密钥脱敏。"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MAX_STEPS = 8
DEFAULT_TRACE_DIR = "./.rove/traces"
DEFAULT_DB_PATH = "./.rove/rove.db"

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INT_RE = re.compile(r"^-?[0-9]+$")
_INLINE_COMMENT_RE = re.compile(r"\s+#")
_DOUBLE_QUOTE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


class ConfigError(ValueError):
    """配置加载或校验失败时抛出的异常。"""


class RoveConfig(BaseModel):
    """Rove 经校验的运行时配置。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    base_url: str
    model: str
    api_key: str = Field(repr=False)
    max_steps: int
    trace_dir: Path
    workspace: Path
    db_path: Path
    playbooks_dir: Path | None = None
    baseline_path: Path | None = None

    def masked_dict(self) -> dict[str, str | int]:
        """返回脱敏后的配置字典（ROVE_API_KEY 已遮蔽）。"""
        data: dict[str, str | int] = {
            "ROVE_BASE_URL": self.base_url,
            "ROVE_MODEL": self.model,
            "ROVE_API_KEY": mask_secret(self.api_key),
            "ROVE_MAX_STEPS": self.max_steps,
            "ROVE_TRACE_DIR": str(self.trace_dir),
            "ROVE_WORKSPACE": str(self.workspace),
            "ROVE_DB_PATH": str(self.db_path),
        }
        if self.playbooks_dir is not None:
            data["ROVE_PLAYBOOKS_DIR"] = str(self.playbooks_dir)
        if self.baseline_path is not None:
            data["ROVE_BASELINE_PATH"] = str(self.baseline_path)
        return data

    def format_masked(self) -> str:
        """格式化脱敏后的配置文本，用于终端展示。"""
        return "\n".join(f"{key}={value}" for key, value in self.masked_dict().items())


def mask_secret(value: str) -> str:
    """密钥脱敏：长度 > 8 时保留前 4 后 4 中间替换为 ****，否则全替换为 ****。"""
    if len(value) > 8:
        return f"{value[:4]}****{value[-4:]}"
    return "****"


def _parse_quoted_value(raw_value: str, lineno: int, key: str) -> str:
    quote = raw_value[0]
    chars: list[str] = []
    idx = 1
    length = len(raw_value)
    closed = False

    while idx < length:
        ch = raw_value[idx]
        if quote == '"' and ch == "\\" and idx + 1 < length:
            nxt = raw_value[idx + 1]
            if nxt in _DOUBLE_QUOTE_ESCAPES:
                chars.append(_DOUBLE_QUOTE_ESCAPES[nxt])
                idx += 2
                continue
        if ch == quote:
            closed = True
            idx += 1
            break
        chars.append(ch)
        idx += 1

    if not closed:
        raise ConfigError(f".env 第 {lineno} 行（{key}）：引号未闭合。")

    trailing = raw_value[idx:].strip()
    if trailing and not trailing.startswith("#"):
        raise ConfigError(f".env 第 {lineno} 行（{key}）：闭合引号后存在非法内容。")

    return "".join(chars)


def _parse_unquoted_value(raw_value: str) -> str:
    if raw_value.startswith("#"):
        return ""
    return _INLINE_COMMENT_RE.split(raw_value, maxsplit=1)[0].rstrip()


def parse_env_file(path: Path) -> dict[str, str]:
    """仅使用标准库解析可选的 UTF-8 .env 文件。"""
    if not path.exists():
        return {}
    if not path.is_file():
        raise ConfigError(f".env 路径不是普通文件: {path}")

    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"无法以 UTF-8 读取 .env 文件 ({path}): {type(exc).__name__}") from exc

    values: dict[str, str] = {}
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.removeprefix("\ufeff") if lineno == 1 else raw_line
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in line:
            raise ConfigError(f".env 第 {lineno} 行格式无效：缺少 '=' 分隔符。")

        raw_key, raw_value = line.split("=", 1)
        key = raw_key.strip()
        if not _ENV_KEY_RE.fullmatch(key):
            raise ConfigError(f".env 第 {lineno} 行格式无效：变量名非法。")

        value_part = raw_value.lstrip()
        if value_part and value_part[0] in ('"', "'"):
            values[key] = _parse_quoted_value(value_part, lineno, key)
        else:
            values[key] = _parse_unquoted_value(value_part)

    return values


def _resolve_path(raw: str, base_dir: Path, field_name: str, errors: list[str]) -> Path:
    if "\x00" in raw:
        errors.append(f"{field_name} 包含非法空字节。")
        return base_dir
    stripped = raw.strip()
    if not stripped:
        errors.append(f"{field_name} 不能为空。")
        return base_dir
    path = Path(stripped).expanduser()
    if not path.is_absolute():
        return (base_dir / path).resolve()
    return path.resolve()


def _validate_base_url(raw: str | None, errors: list[str]) -> str:
    if raw is None:
        return DEFAULT_BASE_URL
    stripped = raw.strip()
    if not stripped:
        errors.append("ROVE_BASE_URL 不能为空。")
        return ""
    if any(ch.isspace() for ch in stripped):
        errors.append("ROVE_BASE_URL 格式无效：不能包含空白字符。")
        return ""
    parsed = urlsplit(stripped)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        errors.append("ROVE_BASE_URL 格式无效：须为合法的 http 或 https URL。")
        return ""
    return stripped


def _validate_required(raw: str | None, field_name: str, errors: list[str]) -> str:
    if raw is None:
        errors.append(f"缺少必填配置项：{field_name}。")
        return ""
    stripped = raw.strip()
    if not stripped:
        errors.append(f"{field_name} 不能为空（必填项）。")
        return ""
    return stripped


def _validate_max_steps(raw: str | None, errors: list[str]) -> int:
    if raw is None:
        return DEFAULT_MAX_STEPS
    stripped = raw.strip()
    if not stripped or not _INT_RE.fullmatch(stripped):
        errors.append("ROVE_MAX_STEPS 格式无效：须为正整数。")
        return DEFAULT_MAX_STEPS
    value = int(stripped)
    if value <= 0:
        errors.append("ROVE_MAX_STEPS 须为正整数（>= 1）。")
        return DEFAULT_MAX_STEPS
    return value


def load_config(
    env: Mapping[str, str] | None = None,
    env_file: Path | None = None,
    cwd: Path | None = None,
) -> RoveConfig:
    """从可选 .env 与环境变量加载并校验 RoveConfig。

    进程环境变量优先级高于 .env 中的同名配置。
    """
    base_dir = (cwd if cwd is not None else Path.cwd()).resolve()
    dotenv_path = env_file if env_file is not None else base_dir / ".env"

    merged: dict[str, str] = parse_env_file(dotenv_path)
    process_env = os.environ if env is None else env
    merged.update(process_env)

    errors: list[str] = []
    base_url = _validate_base_url(merged.get("ROVE_BASE_URL"), errors)
    model = _validate_required(merged.get("ROVE_MODEL"), "ROVE_MODEL", errors)
    api_key = _validate_required(merged.get("ROVE_API_KEY"), "ROVE_API_KEY", errors)
    max_steps = _validate_max_steps(merged.get("ROVE_MAX_STEPS"), errors)

    raw_trace_dir = merged.get("ROVE_TRACE_DIR")
    trace_dir = _resolve_path(
        DEFAULT_TRACE_DIR if raw_trace_dir is None else raw_trace_dir,
        base_dir,
        "ROVE_TRACE_DIR",
        errors,
    )

    raw_workspace = merged.get("ROVE_WORKSPACE")
    workspace = (
        base_dir
        if raw_workspace is None
        else _resolve_path(raw_workspace, base_dir, "ROVE_WORKSPACE", errors)
    )

    raw_db_path = merged.get("ROVE_DB_PATH")
    db_path = _resolve_path(
        DEFAULT_DB_PATH if raw_db_path is None else raw_db_path,
        base_dir,
        "ROVE_DB_PATH",
        errors,
    )

    raw_playbooks_dir = merged.get("ROVE_PLAYBOOKS_DIR")
    playbooks_dir = (
        None
        if raw_playbooks_dir is None
        else _resolve_path(raw_playbooks_dir, base_dir, "ROVE_PLAYBOOKS_DIR", errors)
    )

    raw_baseline_path = merged.get("ROVE_BASELINE_PATH")
    baseline_path = (
        None
        if raw_baseline_path is None
        else _resolve_path(raw_baseline_path, base_dir, "ROVE_BASELINE_PATH", errors)
    )

    if errors:
        raise ConfigError("\n".join(errors))

    return RoveConfig(
        base_url=base_url,
        model=model,
        api_key=api_key,
        max_steps=max_steps,
        trace_dir=trace_dir,
        workspace=workspace,
        db_path=db_path,
        playbooks_dir=playbooks_dir,
        baseline_path=baseline_path,
    )
