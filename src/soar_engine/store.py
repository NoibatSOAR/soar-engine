"""SQLite 저장. 지금은 받은 경보(events)만 다룬다."""

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,  -- 저장한 순서
    alert_id     TEXT NOT NULL UNIQUE,               -- Wazuh 경보 id. 같은 경보는 한 줄만 남는다
    rule_id      TEXT NOT NULL,
    kind         TEXT NOT NULL,                      -- waf, admin_login, messenger, screen_release, unknown
    target_type  TEXT,                               -- ip 또는 account
    target_value TEXT,                               -- 조치할 대상. 없으면 NULL
    actor        TEXT,                               -- 화면에서 정지를 푼 사람
    src_ip       TEXT,
    room         TEXT,
    allowed      INTEGER,                            -- 메신저 서버가 요청을 받아 줬으면 1, 거절했으면 0
    returned     INTEGER,                            -- 메신저 서버가 실제로 내준 대화 수
    request_id   TEXT,                               -- 웹 방화벽의 요청 식별자
    occurred_at  TEXT,                               -- 로그에 찍힌 시각 (한국 시간)
    alerted_at   TEXT,                               -- Wazuh가 경보를 낸 시각 (한국 시간)
    received_at  TEXT NOT NULL,                      -- 엔진이 저장한 시각 (한국 시간)
    problem      TEXT,                               -- 값을 못 뽑았거나 믿기 어려운 이유
    file_name    TEXT NOT NULL,
    raw          BLOB NOT NULL                       -- 받은 바이트 그대로
)
"""

COLUMNS = (
    "alert_id", "rule_id", "kind", "target_type", "target_value", "actor", "src_ip", "room",
    "allowed", "returned", "request_id", "occurred_at", "alerted_at", "received_at", "problem", "file_name", "raw",
)  # fmt: skip


class Store:
    def __init__(self, path: Path | str):
        self.db = sqlite3.connect(path, timeout=5)
        self.db.execute("PRAGMA journal_mode=WAL")
        # 커밋이 끝났다고 답한 경보는 전원이 나가도 남아야 한다. 그 뒤에 파일을 지우기 때문이다
        self.db.execute("PRAGMA synchronous=FULL")
        with self.db:
            self.db.execute(SCHEMA)

    def add_event(self, event: dict) -> bool:
        """경보 한 건을 저장한다. 새로 저장했으면 True, 같은 경보 id가 이미 있으면 False."""
        marks = ", ".join("?" * len(COLUMNS))
        with self.db:
            cur = self.db.execute(
                f"INSERT INTO events ({', '.join(COLUMNS)}) VALUES ({marks}) ON CONFLICT (alert_id) DO NOTHING",
                [event[c] for c in COLUMNS],
            )
        return cur.rowcount == 1

    def raw_of(self, alert_id: str) -> bytes:
        return self.db.execute("SELECT raw FROM events WHERE alert_id = ?", (alert_id,)).fetchone()[0]

    def close(self) -> None:
        self.db.close()
