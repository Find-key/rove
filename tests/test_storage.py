"""rove.storage SQLite 存储与离线 JSON/JSONL 导入器的单元测试。"""

from __future__ import annotations

import json
from contextlib import closing
from pathlib import Path

import pytest

from rove.storage import (
    RoveDatabase,
    StorageError,
    ingest_alerts,
    ingest_events,
    ingest_iocs,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_init_schema_creates_tables_and_indexes(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "nested" / "rove.db")
    db.init_schema()
    db.init_schema()

    with closing(db.connect()) as conn:
        tables = {
            row["name"]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        indexes = {
            row["name"]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }

    assert {"events", "alerts", "iocs"}.issubset(tables)
    assert {
        "idx_events_ts",
        "idx_events_host",
        "idx_events_event_id",
        "idx_events_process_guid",
        "idx_events_parent_guid",
        "idx_events_dest_ip",
        "idx_alerts_severity",
        "idx_alerts_host",
        "idx_alerts_status",
        "idx_alerts_process_guid",
        "idx_iocs_type",
    }.issubset(indexes)
    assert db.table_counts() == {"events": 0, "alerts": 0, "iocs": 0}


def test_ingest_fixtures_normalization_and_idempotency(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "rove.db")

    ev_stats = ingest_events(db, FIXTURES / "sysmon_events.jsonl")
    assert ev_stats.imported == 7
    assert ev_stats.skipped == 0
    assert ev_stats.failed == 0

    al_stats = ingest_alerts(db, FIXTURES / "zircolite_alerts.json")
    assert al_stats.imported == 1
    assert al_stats.skipped == 0
    assert al_stats.failed == 0

    ioc_stats = ingest_iocs(db, FIXTURES / "offline_iocs.jsonl")
    assert ioc_stats.imported == 3
    assert ioc_stats.skipped == 0
    assert ioc_stats.failed == 0

    assert db.table_counts() == {"events": 7, "alerts": 1, "iocs": 3}

    # 再次导入相同文件应全部跳过，验证幂等去重
    assert ingest_events(db, FIXTURES / "sysmon_events.jsonl").skipped == 7
    assert ingest_alerts(db, FIXTURES / "zircolite_alerts.json").skipped == 1
    assert ingest_iocs(db, FIXTURES / "offline_iocs.jsonl").skipped == 3
    assert db.table_counts() == {"events": 7, "alerts": 1, "iocs": 3}

    with closing(db.connect()) as conn:
        # 校验嵌套 EventData 字段（EventRecordID 1003）正确展平并保留 Windows 路径原值
        cmd_row = conn.execute(
            "SELECT * FROM events WHERE process_guid = ?",
            ("{11111111-1111-1111-1111-111111111103}",),
        ).fetchone()
        assert cmd_row is not None
        assert cmd_row["host"] == "WIN-LAB-01"
        assert cmd_row["image"] == r"C:\Windows\System32\cmd.exe"
        assert cmd_row["parent_guid"] == "{11111111-1111-1111-1111-111111111102}"

        # 校验 Zircolite matches 展开后的告警与 tags_json
        alert_row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", ("alert_win_001",)).fetchone()
        assert alert_row is not None
        assert alert_row["severity"] == "high"
        assert alert_row["process_guid"] == "{11111111-1111-1111-1111-111111111104}"
        assert json.loads(alert_row["tags_json"]) == ["attack.execution", "attack.t1059.001"]

        # 校验 IOC 指标小写归一化
        domain_row = conn.execute(
            "SELECT indicator, ioc_type FROM iocs WHERE ioc_type = ?",
            ("domain",),
        ).fetchone()
        assert domain_row is not None
        assert domain_row["indicator"] == "c2.example.invalid"


def test_ingest_flat_alerts_json_array_and_error_reporting(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "rove.db")

    # 1. JSON 数组形式事件（含 1 条缺时间戳坏记录）
    events_file = tmp_path / "events.json"
    events_file.write_text(
        json.dumps(
            [
                {"EventID": 1, "UtcTime": "2026-12-20T09:00:00Z", "Computer": "H1", "Image": "a.exe"},
                {"EventID": 1, "Computer": "H1"},
            ]
        ),
        encoding="utf-8",
    )
    ev_stats = ingest_events(db, events_file)
    assert ev_stats.imported == 1
    assert ev_stats.failed == 1
    assert len(ev_stats.errors) == 1

    # 2. 平铺告警 JSONL（含 1 条损坏 JSON 行与 1 条缺标题行）
    alerts_file = tmp_path / "alerts.jsonl"
    alerts_file.write_text(
        '{"title":"Flat Rule","level":"med","ts":"2026-12-20T09:01:00Z","host":"H1"}\n'
        "{broken-json\n"
        '{"level":"high","ts":"2026-12-20T09:02:00Z"}\n',
        encoding="utf-8",
    )
    al_stats = ingest_alerts(db, alerts_file)
    assert al_stats.imported == 1
    assert al_stats.failed == 2
    assert len(al_stats.errors) == 2

    # 3. IOC 含非法 ioc_type
    ioc_file = tmp_path / "iocs.jsonl"
    ioc_file.write_text(
        '{"indicator":"https://Example.INVALID/Path","ioc_type":"url","source":"feed"}\n'
        '{"indicator":"bad-val","ioc_type":"email"}\n',
        encoding="utf-8",
    )
    ioc_stats = ingest_iocs(db, ioc_file)
    assert ioc_stats.imported == 1
    assert ioc_stats.failed == 1
    assert "ioc_type" in ioc_stats.errors[0]

    with closing(db.connect()) as conn:
        # URL 保留原始大小写路径，不被强制 lower()
        url_row = conn.execute("SELECT indicator FROM iocs WHERE ioc_type = ?", ("url",)).fetchone()
        assert url_row is not None
        assert url_row["indicator"] == "https://Example.INVALID/Path"


def test_ingest_missing_or_directory_raises_storage_error(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "rove.db")
    with pytest.raises(StorageError, match="不存在"):
        ingest_events(db, tmp_path / "missing.jsonl")
    with pytest.raises(StorageError, match="不是普通文件"):
        ingest_alerts(db, tmp_path)


def test_sql_injection_payload_stored_as_literal(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "rove.db")
    payload = "cmd.exe '; DROP TABLE events; --"
    events_file = tmp_path / "sqli.jsonl"
    events_file.write_text(
        json.dumps(
            {
                "EventID": 1,
                "EventRecordID": 99,
                "UtcTime": "2026-12-20T10:00:00Z",
                "Computer": "WIN-LAB-01",
                "CommandLine": payload,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    stats = ingest_events(db, events_file)
    assert stats.imported == 1
    assert db.table_counts()["events"] == 1

    with closing(db.connect()) as conn:
        row = conn.execute("SELECT command_line FROM events WHERE event_uid = ?", ("sysmon:WIN-LAB-01:99",)).fetchone()
        assert row is not None
        assert row["command_line"] == payload
