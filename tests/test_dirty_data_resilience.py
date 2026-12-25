"""工程化前真实脏数据、2000 条批量导入与 EVTX 异常隔离韧性测试。"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from rove.storage import (
    RoveDatabase,
    correlate_lateral_movement,
    evtx_reader,
    ingest_events,
    ingest_evtx,
    query_events,
    query_host_timeline,
)


def test_bulk_2000_events_ingest_idempotent_and_queryable(tmp_path: Path) -> None:
    """2000 条混合 Sysmon/Security JSONL 批量入库、幂等重导与只读查询验证。"""
    db = RoveDatabase(tmp_path / "bulk.db")
    events_path = tmp_path / "bulk_events.jsonl"
    lines: list[str] = []
    for i in range(2000):
        minute = (i // 60) % 60
        second = i % 60
        ts = f"2026-12-25T10:{minute:02d}:{second:02d}Z"
        host = f"WIN-BULK-{i % 5:02d}"
        if i % 10 == 0:
            ev: dict[str, Any] = {
                "EventID": 4624,
                "EventRecordID": 10000 + i,
                "Computer": host,
                "SystemTime": ts,
                "TargetUserName": r"CORP\svc_batch",
                "IpAddress": f"10.20.30.{(i % 20) + 1}",
                "LogonType": "3",
            }
        else:
            ev = {
                "EventID": 1,
                "EventRecordID": 10000 + i,
                "Computer": host,
                "UtcTime": ts,
                "Image": r"C:\Windows\System32\cmd.exe",
                "CommandLine": f"cmd.exe /c echo item_{i}",
                "ProcessGuid": f"{{00000000-0000-0000-0000-{i:012d}}}",
            }
        lines.append(json.dumps(ev, ensure_ascii=False))
    events_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    first = ingest_events(db, events_path)
    assert first.imported == 2000
    assert first.skipped == 0
    assert first.failed == 0

    second = ingest_events(db, events_path)
    assert second.imported == 0
    assert second.skipped == 2000
    assert second.failed == 0

    q_res = query_events(db, host="WIN-BULK-00", limit=50)
    assert q_res["total"] == 400
    assert q_res["returned"] == 50
    assert q_res["truncated"] is True

    tl_res = query_host_timeline(db, host="WIN-BULK-00", anchor_ts="2026-12-25T10:05:00Z", window_minutes=5, limit=100)
    assert tl_res["event_count"] > 0

    lat_res = correlate_lateral_movement(db, limit=50)
    assert lat_res["total"] == 200
    assert lat_res["returned"] == 50
    assert lat_res["truncated"] is True


def test_dirty_jsonl_isolates_corrupted_rows_without_swallowing(tmp_path: Path) -> None:
    """JSONL 中混入空行、损坏 JSON、非对象数组与缺字段记录时，不崩溃且明确记录失败原因。"""
    db = RoveDatabase(tmp_path / "dirty.db")
    dirty_path = tmp_path / "dirty.jsonl"
    valid_1 = json.dumps(
        {
            "EventID": 1,
            "EventRecordID": 1,
            "Computer": "WIN-DIRTY-01",
            "UtcTime": "2026-12-25T10:00:00Z",
            "Image": r"C:\Windows\System32\whoami.exe",
        }
    )
    valid_2 = json.dumps(
        {
            "EventID": 3,
            "EventRecordID": 2,
            "Computer": "WIN-DIRTY-01",
            "UtcTime": "2026-12-25T10:01:00Z",
            "DestinationIp": "198.51.100.10",
            "DestinationPort": 443,
        }
    )
    content = "\ufeff" + "\n".join(
        [
            valid_1,
            "",
            "{bad json line",
            '["not", "an", "object"]',
            json.dumps({"EventID": "not_an_int", "Computer": "WIN-DIRTY-01"}),
            "   ",
            valid_2,
        ]
    )
    dirty_path.write_text(content, encoding="utf-8")

    stats = ingest_events(db, dirty_path)
    assert stats.imported == 2
    assert stats.skipped == 0
    assert stats.failed == 3
    assert len(stats.errors) == 3
    assert any("JSONL 解析失败" in e for e in stats.errors)
    assert any("不是 JSON 对象" in e for e in stats.errors)


def test_mixed_timestamps_null_fields_and_nested_eventdata(tmp_path: Path) -> None:
    """混合毫秒/时区偏移时间戳、null/空字符串字段、反斜杠路径与嵌套 EventData 兼容验证。"""
    db = RoveDatabase(tmp_path / "mixed.db")
    mixed_path = tmp_path / "mixed.jsonl"
    rows = [
        {
            "Event": {
                "System": {
                    "EventID": 10,
                    "EventRecordID": 9001,
                    "Computer": "WIN-MIX-01",
                    "TimeCreated": {"#attributes": {"SystemTime": "2026-12-25T10:00:00.123456+08:00"}},
                },
                "EventData": {
                    "SourceImage": r"C:\Temp\a\b\tool.exe",
                    "TargetImage": r"C:\Windows\System32\lsass.exe",
                    "GrantedAccess": "0x1010",
                    "CommandLine": None,
                    "User": "",
                    "SourceIp": None,
                },
            }
        },
        {
            "EventID": 1,
            "EventRecordID": 9002,
            "Computer": "WIN-MIX-01",
            "UtcTime": "2026-12-25 02:00:05.500",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": r"powershell.exe -c Write-Host 'hi\there'",
            "ParentImage": None,
            "Hashes": None,
            "DestinationPort": "",
        },
    ]
    mixed_path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")

    stats = ingest_events(db, mixed_path)
    assert stats.imported == 2
    assert stats.failed == 0

    res = query_events(db, host="WIN-MIX-01", limit=20)
    assert res["total"] == 2
    tl = query_host_timeline(db, host="WIN-MIX-01", limit=20)
    assert tl["event_count"] == 2
    lat = correlate_lateral_movement(db, host="WIN-MIX-01")
    assert lat["total"] == 0


def test_evtx_reader_isolates_malformed_records(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """EVTX 流中混入 None、非字典、坏 JSON 与合法记录时，合法记录正常入库且异常显式报错。"""
    evtx_file = tmp_path / "mixed.evtx"
    evtx_file.write_bytes(b"ElfFile\x00dummy")

    class _FakeParser:
        def __init__(self, _path: str) -> None:
            pass

        def records_json(self) -> Iterator[Any]:
            yield {
                "data": json.dumps(
                    {
                        "Event": {
                            "System": {
                                "EventID": 1,
                                "EventRecordID": 42,
                                "Computer": "WIN-EVTX-01",
                                "TimeCreated": {"#attributes": {"SystemTime": "2026-12-25T10:00:00Z"}},
                            },
                            "EventData": {
                                "Image": r"C:\Windows\System32\cmd.exe",
                                "CommandLine": "cmd.exe /c dir",
                            },
                        }
                    }
                )
            }
            yield {"data": None}
            yield {"data": "{not valid json"}
            yield {"data": '["array_not_object"]'}
            yield {"data": 12345}

    monkeypatch.setattr(evtx_reader.evtx, "PyEvtxParser", _FakeParser)
    db = RoveDatabase(tmp_path / "evtx_dirty.db")
    stats = ingest_evtx(db, evtx_file)
    assert stats.imported == 1
    assert stats.skipped == 0
    assert stats.failed == 4
    assert len(stats.errors) == 4
