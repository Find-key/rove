"""外部自定义 JSON 排查剧本加载器（含目录边界与契约校验）。"""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import ValidationError

from rove.playbooks.loader import Playbook, PlaybookError

_PLAYBOOK_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")


def load_custom_playbooks(playbooks_dir: Path) -> dict[str, Playbook]:
    """从指定目录加载全部 *.json 自定义剧本并严格校验契约与目录边界。"""
    resolved_dir = playbooks_dir.expanduser().resolve()
    if not resolved_dir.exists():
        raise PlaybookError(f"自定义剧本目录不存在：{resolved_dir}")
    if not resolved_dir.is_dir():
        raise PlaybookError(f"自定义剧本路径不是目录：{resolved_dir}")

    loaded: dict[str, Playbook] = {}
    for candidate in sorted(resolved_dir.glob("*.json"), key=lambda p: p.name.lower()):
        resolved_file = candidate.resolve()
        # 防止目录内符号链接逃逸到剧本目录之外
        if not resolved_file.is_relative_to(resolved_dir):
            raise PlaybookError(f"拒绝加载目录外符号链接剧本：{candidate.name}")
        if not resolved_file.is_file():
            continue

        try:
            raw_text = resolved_file.read_text(encoding="utf-8").removeprefix("\ufeff")
            data = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PlaybookError(f"自定义剧本读取或解析失败 ({candidate.name})：{exc}") from exc

        if not isinstance(data, dict):
            raise PlaybookError(f"自定义剧本顶层必须是 JSON 对象：{candidate.name}")

        raw_name = data.get("name")
        if isinstance(raw_name, str):
            data = {**data, "name": raw_name.strip().lower()}

        try:
            playbook = Playbook.model_validate(data)
        except ValidationError as exc:
            raise PlaybookError(f"自定义剧本字段校验失败 ({candidate.name})：{exc}") from exc

        if playbook.name == "auto" or not _PLAYBOOK_NAME_RE.fullmatch(playbook.name):
            raise PlaybookError(
                f"自定义剧本名称非法 ({candidate.name})：{playbook.name!r}（须匹配 ^[a-z][a-z0-9_]{{1,40}}$ 且不得为 'auto'）"
            )
        if not playbook.steps:
            raise PlaybookError(f"自定义剧本 steps 不能为空：{candidate.name}")
        loaded[playbook.name] = playbook

    return loaded
