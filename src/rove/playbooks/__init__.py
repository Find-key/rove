"""Phase 2/5/6 轻量结构化只读排查剧本、自定义加载与自动路由模块。"""

from rove.playbooks.custom import load_custom_playbooks
from rove.playbooks.loader import (
    Playbook,
    PlaybookError,
    build_playbook_system_prompt,
    build_triage_prompt,
    get_playbook,
    list_playbooks,
)
from rove.playbooks.router import (
    PlaybookRouteResult,
    resolve_playbook_for_alert,
    select_playbook,
)

__all__ = [
    "Playbook",
    "PlaybookError",
    "PlaybookRouteResult",
    "build_playbook_system_prompt",
    "build_triage_prompt",
    "get_playbook",
    "list_playbooks",
    "load_custom_playbooks",
    "resolve_playbook_for_alert",
    "select_playbook",
]
