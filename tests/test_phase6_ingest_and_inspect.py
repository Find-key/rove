"""Phase 6 Task 6.2 流式分批入库、EVTX 目录、CSV/TXT IOC 与零 Token 本地快查测试。"""

from __future__ import annotations

import ast
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from rove import cli
from rove.storage import (
    RoveDatabase,
    StorageError,
    evtx_reader,
    infer_ioc_type,
    ingest_events,
    ingest_evtx,
    ingest_evtx_dir,
    ingest_iocs,
)

_FORBIDDEN_NET_MODULES = frozenset({"socket", "urllib", "http", "httpx", "requests", "openai"})


def test_task62_ast_guards() -> None:
    """AST 守卫：stats / ingest / cli_inspect 无网络、无 openai、无 evtx 且不直接调用 tool.execute。"""
    src_root = Path(__file__).resolve().parent.parent / "src" / "rove"
    for rel in (Path("storage/stats.py"), Path("storage/ingest.py"), Path("cli_inspect.py")):
        tree = ast.parse((src_root / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in _FORBIDDEN_NET_MODULES
                    assert top != "evtx"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in _FORBIDDEN_NET_MODULES
                assert top != "evtx"
            elif rel == Path("cli_inspect.py") and isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr != "execute"


def test_streaming_batch_ingest_and_multiline_single_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = RoveDatabase(tmp_path / "stream.db")
    batch_sizes: list[int] = []
    orig_insert = db.insert_events

    def _spy_insert(records: Any) -> tuple[int, int]:
        batch_sizes.append(len(records))
        return orig_insert(records)

    monkeypatch.setattr(db, "insert_events", _spy_insert)

    events_file = tmp_path / "events_17.jsonl"
    rows = [
        {
            "EventID": 1,
            "EventRecordID": i,
            "Computer": f"WIN-S-{i % 2}",
            "UtcTime": f"2026-12-29T01:00:{i:02d}Z",
            "Image": r"C:\Windows\System32\cmd.exe",
        }
        for i in range(1, 18)
    ]
    events_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    first = ingest_events(db, events_file, batch_size=7)
    assert first.imported == 17 and first.skipped == 0 and first.failed == 0
    assert batch_sizes == [7, 7, 3]

    second = ingest_events(db, events_file, batch_size=7)
    assert second.imported == 0 and second.skipped == 17

    # 兼容多行格式化单个 JSON 对象
    pretty_file = tmp_path / "pretty_event.json"
    pretty_file.write_text(
        json.dumps(
            {
                "EventID": 3,
                "EventRecordID": 99,
                "Computer": "WIN-PRETTY",
                "UtcTime": "2026-12-29T02:00:00Z",
                "DestinationIp": "198.51.100.5",
                "DestinationPort": 443,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    pretty_stats = ingest_events(db, pretty_file)
    assert pretty_stats.imported == 1 and pretty_stats.failed == 0


def test_evtx_streaming_batch_and_dir_symlink_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    evtx_dir = tmp_path / "evtx_bundle"
    sub_dir = evtx_dir / "sub"
    sub_dir.mkdir(parents=True)
    good_a = evtx_dir / "a.evtx"
    good_b = sub_dir / "b.evtx"
    bad_file = evtx_dir / "broken.evtx"
    for f in (good_a, good_b, bad_file):
        f.write_bytes(b"ElfFile\x00dummy")

    outside = tmp_path / "outside.evtx"
    outside.write_bytes(b"ElfFile\x00outside")
    symlink_created = False
    try:
        (evtx_dir / "escape.evtx").symlink_to(outside)
        symlink_created = True
    except (OSError, NotImplementedError):
        symlink_created = False

    class _FakeParser:
        def __init__(self, path: str) -> None:
            if Path(path).name == "broken.evtx":
                raise RuntimeError("corrupted header")
            self._name = Path(path).name

        def records_json(self) -> Iterator[dict[str, Any]]:
            base_id = 100 if self._name == "a.evtx" else 200
            for idx in range(5):
                yield {
                    "data": json.dumps(
                        {
                            "Event": {
                                "System": {
                                    "EventID": 1 if idx < 3 else 4624,
                                    "EventRecordID": base_id + idx,
                                    "Computer": "WIN-DIR-01",
                                    "TimeCreated": {"#attributes": {"SystemTime": f"2026-12-29T03:0{idx}:00Z"}},
                                },
                                "EventData": {"Image": r"C:\Windows\System32\whoami.exe"},
                            }
                        }
                    )
                }

    monkeypatch.setattr(evtx_reader.evtx, "PyEvtxParser", _FakeParser)
    db = RoveDatabase(tmp_path / "evtx_dir.db")
    batch_sizes: list[int] = []
    orig_insert = db.insert_events
    monkeypatch.setattr(db, "insert_events", lambda recs: (batch_sizes.append(len(recs)), orig_insert(recs))[1])

    single = ingest_evtx(db, good_a, batch_size=2)
    assert single.imported == 5 and single.failed == 0
    assert batch_sizes == [2, 2, 1]

    dir_stats = ingest_evtx_dir(db, evtx_dir, batch_size=2)
    assert dir_stats.imported == 5 and dir_stats.skipped == 5
    # broken.evtx 必计 1 失败；若创建了目录外符号链接则额外拦下 1 个逃逸文件
    expected_failed = 2 if symlink_created else 1
    assert dir_stats.failed == expected_failed
    assert any("broken.evtx" in e for e in dir_stats.errors)
    if symlink_created:
        assert any("符号链接逃逸" in e for e in dir_stats.errors)

    empty_dir = tmp_path / "empty_evtx"
    empty_dir.mkdir()
    with pytest.raises(StorageError, match="未找到任何 .evtx"):
        ingest_evtx_dir(db, empty_dir)


def test_ioc_csv_and_txt_ingest_with_type_inference(tmp_path: Path) -> None:
    assert infer_ioc_type("198.51.100.9") == "ip"
    assert infer_ioc_type("https://bad.example.invalid/a") == "url"
    assert infer_ioc_type("a" * 64) == "sha256"
    assert infer_ioc_type("b" * 40) == "sha1"
    assert infer_ioc_type("c" * 32) == "md5"
    assert infer_ioc_type("evil.example.invalid") == "domain"
    with pytest.raises(ValueError, match="无法推断"):
        infer_ioc_type("not_a_valid_ioc")

    db = RoveDatabase(tmp_path / "iocs.db")
    csv_path = tmp_path / "feed.csv"
    csv_path.write_text(
        "\ufeffindicator,ioc_type,threat_label,confidence,source\n"
        "198.51.100.20,,auto-ip,high,soc-csv\n"
        "drop.example.invalid,domain,loader,medium,soc-csv\n"
        ",ip,missing,low,soc-csv\n",
        encoding="utf-8",
    )
    csv_stats = ingest_iocs(db, csv_path, batch_size=1)
    assert csv_stats.imported == 2 and csv_stats.failed == 1

    txt_path = tmp_path / "list.txt"
    txt_path.write_text(
        "# 注释行应跳过\n"
        "\n"
        "203.0.113.55\n"
        "https://c2.example.invalid/stage\n"
        "invalid token!\n"
        + ("d" * 64)
        + "\n",
        encoding="utf-8",
    )
    txt_stats = ingest_iocs(db, txt_path, batch_size=2)
    assert txt_stats.imported == 3 and txt_stats.failed == 1
    assert db.table_counts()["iocs"] == 5


def test_cli_db_stats_and_alerts_list_without_api_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "inspect.db"
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ROVE_API_KEY", raising=False)
    monkeypatch.delenv("ROVE_MODEL", raising=False)
    monkeypatch.setenv("ROVE_DB_PATH", str(db_path))

    events_file = tmp_path / "ev.jsonl"
    alerts_file = tmp_path / "al.jsonl"
    events_file.write_text(
        json.dumps({"EventID": 1, "EventRecordID": 1, "Computer": "WIN-INS-1", "UtcTime": "2026-12-29T01:00:00Z"})
        + "\n"
        + json.dumps({"EventID": 4624, "EventRecordID": 2, "Computer": "WIN-INS-2", "SystemTime": "2026-12-29T02:00:00Z"})
        + "\n",
        encoding="utf-8",
    )
    alerts_file.write_text(
        json.dumps(
            {
                "alert_id": "al_ins_1",
                "ts": "2026-12-29T02:05:00Z",
                "host": "WIN-INS-2",
                "rule_title": "Test Network Logon",
                "severity": "high",
                "status": "open",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    assert cli.main(["ingest", "--events", str(events_file), "--alerts", str(alerts_file)]) == 0
    capsys.readouterr()

    assert cli.main(["db", "stats"]) == 0
    stats_out = capsys.readouterr().out
    assert "events=2, alerts=1, iocs=0" in stats_out
    assert "hosts (2):" in stats_out
    assert "WIN-INS-1" in stats_out and "WIN-INS-2" in stats_out

    assert cli.main(["db", "stats", "--json"]) == 0
    stats_json = json.loads(capsys.readouterr().out)
    assert stats_json["counts"]["events"] == 2
    assert stats_json["alert_severities"]["high"] == 1

    assert cli.main(["alerts", "list", "--severity", "high"]) == 0
    list_out = capsys.readouterr().out
    assert "al_ins_1" in list_out and "Test Network Logon" in list_out

    assert cli.main(["alerts", "list", "--host", "NO-SUCH-HOST"]) == 0
    assert "不等同于无风险" in capsys.readouterr().out

    assert cli.main(["alerts", "list", "--json", "--limit", "5"]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 1
