"""Rove 命令行入口。"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from rove.config import ConfigError, load_config


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rove",
        description="Rove: generic, read-only, auditable CLI agent.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    config_parser = subparsers.add_parser("config", help="Configuration commands.")
    config_subparsers = config_parser.add_subparsers(dest="config_command", required=True)
    config_subparsers.add_parser("check", help="Validate configuration and print masked values.")
    return parser


def _cmd_config_check() -> int:
    try:
        config = load_config()
    except ConfigError as exc:
        print(f"Configuration error:\n{exc}", file=sys.stderr)
        return 1

    print(config.format_masked())
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """运行 Rove CLI 并返回退出状态码。"""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "config" and args.config_command == "check":
        return _cmd_config_check()

    parser.error("Unsupported command.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
