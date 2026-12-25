"""纯只读静态命令解码工具（严禁 exec / eval / subprocess 与任何网络请求）。"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from typing import Any
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field

from rove.tools.base import Tool, ToolContext, ToolOutput

_PS_ENC_RE = re.compile(
    r"(?:^|\s)-(?:e|ec|enc|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{12,})['\"]?",
    re.IGNORECASE,
)
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|info|biz|ru|cn|xyz|top|cc|invalid|local|ps1|exe|dll|zip)\b",
    re.IGNORECASE,
)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")

_SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "iex",
    "invoke-expression",
    "downloadstring",
    "downloadfile",
    "invoke-webrequest",
    "frombase64string",
    "hidden",
    "bypass",
    "lsass",
    "vssadmin",
    "schtasks",
    "reg add",
    "sc create",
    "certutil",
    "bitsadmin",
    "mshta",
    "rundll32",
    "mimikatz",
)


def _deobfuscate(text: str) -> tuple[str, list[str]]:
    """静态移除常见 PowerShell 反引号与 cmd ^ 字符混淆（仅作文本归一）。"""
    notes: list[str] = []
    cleaned = text
    if "`" in cleaned:
        cleaned = cleaned.replace("`", "")
        notes.append("removed_backticks")
    if "^" in cleaned:
        cleaned = cleaned.replace("^", "")
        notes.append("removed_carets")
    return cleaned, notes


def _is_readable_text(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return printable / len(text) >= 0.85


def _try_decode_base64(token: str) -> tuple[str, str] | None:
    """尝试补齐填充并按 UTF-16LE（PowerShell）或 UTF-8 静态解码 Base64。"""
    pad_len = (-len(token)) % 4
    padded = token + ("=" * pad_len)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None

    # PowerShell -EncodedCommand 固定使用 UTF-16LE
    if len(raw) % 2 == 0 and b"\x00" in raw:
        try:
            text_u16 = raw.decode("utf-16le").strip("\x00")
            if _is_readable_text(text_u16):
                return text_u16, "base64_utf16le"
        except UnicodeDecodeError:
            pass

    try:
        text_u8 = raw.decode("utf-8")
        if _is_readable_text(text_u8):
            return text_u8, "base64_utf8"
    except UnicodeDecodeError:
        return None
    return None


def _extract_indicators(corpus: str) -> dict[str, list[str]]:
    """从原文与解码文本中静态提取 IP、URL、域名、哈希与可疑行为特征词。"""
    urls = sorted(set(_URL_RE.findall(corpus)))
    ips: list[str] = []
    for cand in sorted(set(_IPV4_RE.findall(corpus))):
        try:
            ipaddress.IPv4Address(cand)
            ips.append(cand)
        except ValueError:
            continue

    domains = sorted(
        {
            d.lower()
            for d in _DOMAIN_RE.findall(corpus)
            if not d.lower().endswith((".ps1", ".exe", ".dll", ".zip"))
        }
    )
    sha256s = sorted({h.lower() for h in _SHA256_RE.findall(corpus)})
    md5s = sorted({h.lower() for h in _MD5_RE.findall(corpus) if all(h.lower() not in s for s in sha256s)})
    lower_corpus = corpus.lower()
    keywords = [kw for kw in _SUSPICIOUS_KEYWORDS if kw in lower_corpus]
    return {
        "urls": urls,
        "ips": ips,
        "domains": domains,
        "sha256": sha256s,
        "md5": md5s,
        "suspicious_keywords": keywords,
    }


def decode_command_static(command: str) -> dict[str, Any]:
    """执行纯静态命令反混淆、Base64/URL 解码与指标提取。"""
    deob, transforms = _deobfuscate(command)
    decoded_segments: list[dict[str, str]] = []
    seen_values: set[str] = set()

    # 1. URL 百分号编码解码
    if "%" in deob:
        url_decoded = unquote(deob)
        if url_decoded != deob:
            transforms.append("url_decoded")
            decoded_segments.append({"encoding": "url", "decoded": url_decoded})
            seen_values.add(url_decoded)

    # 2. 优先识别 PowerShell -enc / -EncodedCommand 参数
    for match in _PS_ENC_RE.finditer(deob):
        token = match.group(1)
        result = _try_decode_base64(token)
        if result is not None:
            text, enc = result
            if text not in seen_values:
                seen_values.add(text)
                decoded_segments.append({"encoding": f"ps_{enc}", "decoded": text})

    # 3. 扫描其余独立 Base64 片段（如 FromBase64String('...')）
    for match in _B64_TOKEN_RE.finditer(deob):
        token = match.group(1)
        result = _try_decode_base64(token)
        if result is not None:
            text, enc = result
            if text not in seen_values:
                seen_values.add(text)
                decoded_segments.append({"encoding": enc, "decoded": text})

    combined = "\n".join([command, deob, *(seg["decoded"] for seg in decoded_segments)])
    indicators = _extract_indicators(combined)
    return {
        "original": command,
        "deobfuscated": deob,
        "transforms": transforms,
        "decoded_segments": decoded_segments,
        "indicators": indicators,
    }


class DecodeCommandInput(BaseModel):
    """decode_command 工具入参模型。"""

    model_config = ConfigDict(extra="forbid")

    command: str = Field(..., min_length=1, max_length=32000, description="待静态解码的命令行文本")


class DecodeCommandTool(Tool):
    """纯只读静态解码混淆命令（Base64/URL/反引号/^）并提取可疑 IOC 与特征词。"""

    name = "decode_command"
    description = "纯静态解码 PowerShell -enc（UTF-16LE Base64）、URL 编码与字符混淆并提取 IOC，绝不执行代码。"
    input_model = DecodeCommandInput
    read_only = True
    timeout_sec = 10.0
    path_fields = ()

    def execute(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        """执行纯静态解码并输出结构化摘要。"""
        assert isinstance(args, DecodeCommandInput)
        result = decode_command_static(args.command)
        lines = [f"transforms: {', '.join(result['transforms']) or 'none'}"]
        if result["deobfuscated"] != result["original"]:
            lines.append(f"deobfuscated: {result['deobfuscated']}")

        if result["decoded_segments"]:
            lines.append(f"decoded_segments (count={len(result['decoded_segments'])}):")
            for seg in result["decoded_segments"]:
                lines.append(f"- [{seg['encoding']}] {seg['decoded']}")
        else:
            lines.append("decoded_segments: none (no valid encoded payload detected)")

        ind = result["indicators"]
        for key in ("urls", "ips", "domains", "sha256", "md5", "suspicious_keywords"):
            if ind[key]:
                lines.append(f"{key}: {', '.join(ind[key])}")
        return ToolOutput.success("\n".join(lines), data=result)
