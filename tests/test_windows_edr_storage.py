"""Phase 4 Task 4.2 Windows EDR 取证字段、旧库迁移与多告警源兼容性测试。"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from rove.policy import PolicyGuard
from rove.storage import RoveDatabase, ingest_alerts, ingest_events, query_events
from rove.tools import ToolContext, create_blueteam_registry


def test_legacy_db_migrates_without_data_loss(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    # 构造仅含 Phase 2 旧 20 列的 SQLite 库并写入一条历史事件
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_uid TEXT NOT NULL UNIQUE,
                ts TEXT NOT NULL,
                os TEXT NOT NULL DEFAULT 'windows',
                host TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'sysmon',
                event_id INTEGER,
                user_name TEXT NOT NULL DEFAULT '',
                image TEXT NOT NULL DEFAULT '',
                command_line TEXT NOT NULL DEFAULT '',
                process_id INTEGER,
                process_guid TEXT NOT NULL DEFAULT '',
                parent_image TEXT NOT NULL DEFAULT '',
                parent_command_line TEXT NOT NULL DEFAULT '',
                parent_guid TEXT NOT NULL DEFAULT '',
                target_filename TEXT NOT NULL DEFAULT '',
                dest_ip TEXT NOT NULL DEFAULT '',
                dest_port INTEGER,
                dns_query TEXT NOT NULL DEFAULT '',
                hashes TEXT NOT NULL DEFAULT '',
                raw_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO events (event_uid, ts, host, event_id, image, raw_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("old_1", "2026-12-01T00:00:00Z", "WIN-OLD", 1, "cmd.exe", "{}"),
        )
        conn.commit()

    db = RoveDatabase(db_path)
    db.init_schema()
    db.init_schema()  # 重复迁移应幂等

    with closing(db.connect()) as conn:
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
        old_row = conn.execute("SELECT * FROM events WHERE event_uid = ?", ("old_1",)).fetchone()

    expected_new = {
        "target_object", "details", "target_image", "granted_access",
        "signed", "signature", "source_ip", "logon_type", "service_name", "task_name",
    }
    assert expected_new.issubset(cols)
    assert old_row is not None
    assert old_row["host"] == "WIN-OLD"
    assert old_row["target_object"] == ""


def test_windows_edr_events_normalization_and_parameterized_filters(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "edr.db")
    events_file = tmp_path / "win_edr.jsonl"
    samples = [
        # Sysmon EventID 13 注册表 Run 键持久化
        {
            "EventID": 13,
            "EventRecordID": 201,
            "Computer": "WIN-EDR-01",
            "UtcTime": "2026-12-21T08:00:01Z",
            "Image": r"C:\Windows\System32\reg.exe",
            "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
            "Details": r"C:\Users\Public\update.exe",
        },
        # Sysmon EventID 10 访问 LSASS
        {
            "EventID": 10,
            "EventRecordID": 202,
            "Computer": "WIN-EDR-01",
            "UtcTime": "2026-12-21T08:01:00Z",
            "SourceImage": r"C:\Temp\dump.exe",
            "TargetImage": r"C:\Windows\System32\lsass.exe",
            "GrantedAccess": "0x1010",
        },
        # Sysmon EventID 7 模块加载签名
        {
            "EventID": 7,
            "EventRecordID": 203,
            "Computer": "WIN-EDR-01",
            "UtcTime": "2026-12-21T08:02:00Z",
            "ImageLoaded": r"C:\Temp\evil.dll",
            "Signed": "false",
            "Signature": "unsigned",
        },
        # Windows Security 4624 嵌套 Event XML-to-JSON 结构
        {
            "Event": {
                "System": {
                    "EventID": {"#text": 4624},
                    "EventRecordID": 204,
                    "Computer": "WIN-EDR-01",
                    "Channel": "Security",
                    "TimeCreated": {"#attributes": {"SystemTime": "2026-12-21T08:03:00Z"}},
                },
                "EventData": {
                    "TargetUserName": "svc_backup",
                    "LogonType": "3",
                    "IpAddress": "198.51.100.55",
                },
            }
        },
        # Windows System 7045 服务安装
        {
            "EventID": 7045,
            "EventRecordID": 205,
            "Computer": "WIN-EDR-01",
            "SystemTime": "2026-12-21T08:04:00Z",
            "ServiceName": "EvilPersistSvc",
            "ImagePath": r"cmd.exe /c C:\Temp\evil.exe",
        },
        # Windows Security 4698 计划任务创建
        {
            "EventID": 4698,
            "EventRecordID": 206,
            "Computer": "WIN-EDR-01",
            "SystemTime": "2026-12-21T08:05:00Z",
            "TaskName": r"\Microsoft\Windows\UpdateHelper",
        },
    ]
    events_file.write_text("\n".join(json.dumps(s) for s in samples) + "\n", encoding="utf-8")
    stats = ingest_events(db, events_file)
    assert stats.imported == 6 and stats.failed == 0

    assert query_events(db, target_object_contains="CurrentVersion\\Run")["total"] == 1
    assert query_events(db, target_image_contains="lsass.exe")["items"][0]["granted_access"] == "0x1010"
    assert query_events(db, source_ip="198.51.100.55")["items"][0]["logon_type"] == "3"
    assert query_events(db, service_name_contains="EvilPersist")["total"] == 1
    assert query_events(db, task_name_contains="UpdateHelper")["total"] == 1
    assert query_events(db, target_object_contains="' OR 1=1 --")["total"] == 0

    # 通过 PolicyGuard 验证 query_events 输出包含新取证字段
    tool = create_blueteam_registry(db).get("query_events")
    assert tool is not None
    res = PolicyGuard().execute(
        tool,
        {"target_image_contains": "lsass.exe"},
        ToolContext(workspace=tmp_path),
    )
    assert res.ok is True
    assert "access=0x1010" in res.raw_content
    assert "lsass.exe" in res.raw_content


def test_ingest_hayabusa_and_chainsaw_alerts(tmp_path: Path) -> None:
    db = RoveDatabase(tmp_path / "alerts.db")

    hayabusa = tmp_path / "hayabusa.jsonl"
    hayabusa.write_text(
        json.dumps(
            {
                "Timestamp": "2026-12-21T09:00:00Z",
                "Computer": "WIN-EDR-02",
                "Level": "crit",
                "RuleTitle": "LSASS Memory Access",
                "RuleID": "haya-001",
                "MitreTags": "attack.credential_access, attack.t1003.001",
                "Details": {"TargetImage": r"C:\Windows\System32\lsass.exe"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    chainsaw = tmp_path / "chainsaw.json"
    chainsaw.write_text(
        json.dumps(
            [
                {
                    "timestamp": "2026-12-21T09:05:00Z",
                    "name": "Suspicious Service Install",
                    "level": "high",
                    "tags": ["attack.persistence"],
                    "document": {
                        "data": {
                            "Event": {
                                "System": {"Computer": "WIN-EDR-03", "EventID": 7045},
                                "EventData": {"ServiceName": "BadSvc"},
                            }
                        }
                    },
                }
            ]
        ),
        encoding="utf-8",
    )

    assert ingest_alerts(db, hayabusa).imported == 1
    assert ingest_alerts(db, chainsaw).imported == 1
    assert db.table_counts()["alerts"] == 2
