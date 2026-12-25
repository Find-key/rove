"""Phase 4 Task 4.5 原生 Windows .evtx 隔离读取器与 CLI 导入测试。"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from rove import cli
from rove.storage import RoveDatabase, StorageError, ingest_evtx, query_events
from rove.storage import evtx_reader


def _imports_evtx(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name == "evtx" or alias.name.startswith("evtx.") for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == "evtx" or node.module.startswith("evtx."):
                return True
    return False


def test_only_evtx_reader_imports_evtx() -> None:
    """AST 守卫：全仓库仅 storage/evtx_reader.py 允许导入外部 evtx 解析包。"""
    src_root = Path(__file__).resolve().parent.parent / "src" / "rove"
    importers = [p.relative_to(src_root) for p in sorted(src_root.rglob("*.py")) if _imports_evtx(p)]
    assert importers == [Path("storage/evtx_reader.py")]


def test_ingest_evtx_missing_dir_and_corrupt_binary(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "evtx.db")
    with pytest.raises(StorageError, match="不存在"):
        ingest_evtx(db, tmp_path / "missing.evtx")
    with pytest.raises(StorageError, match="不是普通文件"):
        ingest_evtx(db, tmp_path)

    bad_evtx = tmp_path / "corrupt.evtx"
    bad_evtx.write_bytes(b"NOT_A_REAL_EVTX_HEADER_0000")
    with pytest.raises(StorageError, match="无法解析 EVTX"):
        ingest_evtx(db, bad_evtx)


def test_ingest_evtx_normalization_idempotency_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_evtx = tmp_path / "sample.evtx"
    fake_evtx.write_bytes(b"placeholder")
    db_path = tmp_path / "evtx.db"

    fake_records = [
        (
            1,
            {
                "Event": {
                    "System": {
                        "EventID": {"#text": 1},
                        "EventRecordID": 9001,
                        "Computer": "WIN-EVTX-01",
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "TimeCreated": {"#attributes": {"SystemTime": "2026-12-25T08:00:00Z"}},
                    },
                    "EventData": {
                        "Image": r"C:\Windows\System32\powershell.exe",
                        "CommandLine": "powershell.exe -nop",
                        "ProcessGuid": "{99990000-0000-0000-0000-000000000001}",
                    },
                }
            },
            None,
        ),
        (
            2,
            {
                "Event": {
                    "System": {
                        "EventID": 4624,
                        "EventRecordID": 9002,
                        "Computer": "WIN-EVTX-01",
                        "Channel": "Security",
                        "TimeCreated": {"#attributes": {"SystemTime": "2026-12-25T08:01:00Z"}},
                    },
                    "EventData": {
                        "TargetUserName": "admin_ops",
                        "LogonType": "10",
                        "IpAddress": "198.51.100.12",
                    },
                }
            },
            None,
        ),
        (3, None, "EVTX JSON 解码失败：模拟损坏记录"),
    ]
    monkeypatch.setattr(evtx_reader, "_iter_evtx_json_records", lambda _path: iter(fake_records))

    code = cli.main(["ingest", "--evtx", str(fake_evtx), "--db", str(db_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "[evtx] imported=2 skipped=0 failed=1" in out

    # 二次导入验证幂等去重
    code2 = cli.main(["ingest", "--evtx", str(fake_evtx), "--db", str(db_path)])
    out2 = capsys.readouterr().out
    assert code2 == 0
    assert "[evtx] imported=0 skipped=2 failed=1" in out2

    db = RoveDatabase(db_path)
    assert query_events(db, source_ip="198.51.100.12")["items"][0]["logon_type"] == "10"
