"""SQLite 저장. 받은 경보(events), 테스트 실행, 판단, 조치, 일어난 일, 보낼 알림을 다룬다.

DB의 시각은 모두 한국 시간이고 길이가 같아 글자로 견주어도 순서가 맞다.
조치의 상태는 change_state로만 바꾼다. 상태가 바뀔 때마다 revision이 오르고, 읽어 둔 revision이 그대로일 때만
바꾸므로 엔진과 noibatctl이 같은 조치를 동시에 건드려도 하나만 성공한다.
"""

import json
import re
import sqlite3
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from soar_engine.blocker import Result

KST = timezone(timedelta(hours=9))

# 요청한 지 얼마 안 됐으면 "안 걸려 있음"을 읽어도 끝난 것이 아니다. 메신저는 우리가 기다리기를 그만둔 요청을
# DB 제한 시간(10초)까지 마저 처리하고, AWS는 바꾼 것이 조금 뒤에 보일 수 있다
APPLY_WAIT = timedelta(seconds=30)
# 막은 것을 한 번도 확인하지 못한 IP는 더 오래 본다. AWS에 늦게 보일 뿐인데 닫으면, 규칙이 남은 채 아무도 풀지 않는다
LATE_WAIT = timedelta(minutes=5)

# 실제로 걸려 있거나 걸려 있을 수 있는 상태. 같은 대상에 하나만 있을 수 있다
OPEN = ("planned", "requested", "active", "unknown", "releasing")

# 바뀔 수 있는 길. would_act는 끝난 상태다. 닫은 뒤에 화면 해제 경보가 와서 실제로 언제 누가 풀었는지 알게 되면
# failed와 released도 그 내용으로 고친다
MOVES = {
    "planned": {"planned", "requested", "failed"},  # planned → planned는 상태도 읽지 못해 다시 기다리는 것이다
    "requested": {"active", "failed", "unknown", "planned"},  # planned는 거절되어 기다렸다 다시 하는 것이다
    "active": {"releasing", "released"},
    "unknown": {"active", "failed", "releasing", "released", "requested"},  # requested는 걸려 있지 않아 다시 요청하는 것이다
    "releasing": {"active", "unknown", "released"},
    "failed": {"released"},
    "released": {"released"},
}

# 해제하지 않은 것으로 되돌릴 때 비우는 칸. 해제가 거절되면 시도하기 전의 값으로 되돌린다
WHO = ("release_path", "released_by", "release_reason")
NOT_RELEASED = dict.fromkeys(("releasing_at", "release_from", "doing", *WHO))

# 경보가 난 시각. playbook.time_of와 같은 뜻이다
AT_SQL = "min(coalesce(occurred_at, alerted_at), coalesce(alerted_at, occurred_at))"
_OPEN_SQL = ", ".join(f"'{s}'" for s in OPEN)

UNSENT = "sent_at IS NULL AND skipped IS NULL"
# 한 번에 묶어 보내는 알림의 이름. 묶지 않는 알림은 저마다 다르다. 반드시 알려야 하는 셋은 대상이 비어 있을 수 있어
# 이유가 같으면 묶는다. 상한은 넘은 대상이 수백일 수 있어 IP끼리, 계정끼리 묶는다. 나머지는 대상과 이유가 모두 같아야 묶는다
BUNDLE = (
    "CASE WHEN bundle = 0 THEN 'n ' || notice_id WHEN reason IN ('problem', 'error', 'bad_file') THEN reason"
    " WHEN reason = 'limit' THEN 'limit ' || coalesce(target_type, '')"
    " ELSE reason || ' ' || coalesce(target_type, '') || ' ' || coalesce(target_value, '') END"
)

SCHEMA = (
    """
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
""",
    f"CREATE INDEX IF NOT EXISTS waf_requests ON events (target_value, {AT_SQL}) WHERE kind = 'waf'",
    "CREATE INDEX IF NOT EXISTS screen_releases ON events (target_value) WHERE kind = 'screen_release'",
    "CREATE INDEX IF NOT EXISTS screen_release_order ON events (seq) WHERE kind = 'screen_release'",
    """
CREATE TABLE IF NOT EXISTS runs (
    run_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    started_at TEXT NOT NULL                         -- 이보다 먼저 난 경보로는 조치하지 않는다
)
""",
    """
CREATE TABLE IF NOT EXISTS actions (
    action_id      INTEGER PRIMARY KEY AUTOINCREMENT, -- 화면과 명령에는 A-12처럼 쓴다
    run_id         INTEGER NOT NULL REFERENCES runs,
    target_type    TEXT NOT NULL,
    target_value   TEXT NOT NULL,
    state          TEXT NOT NULL,
    revision       INTEGER NOT NULL DEFAULT 0,        -- 상태나 확인한 시각이 바뀐 횟수
    rule_number    INTEGER,                           -- 네트워크 ACL 규칙 번호. 계정이면 NULL
    before_state   TEXT,                              -- 조치하기 전에 읽은 상태
    alert_ids      TEXT NOT NULL,                     -- 조건을 채운 경보들 (JSON)
    requested_by   TEXT NOT NULL,                     -- engine 또는 사람 이름
    first_alert_at TEXT,                              -- 조건을 채운 경보 가운데 가장 먼저 난 시각
    planned_at     TEXT NOT NULL,
    requested_at   TEXT,
    accepted_at    TEXT,                              -- 모듈이 걸었다고 답한 시각. 답을 못 받았으면 NULL
    confirmed_at   TEXT,                              -- 다시 읽어 걸린 것을 확인한 시각
    effect_at      TEXT,                              -- 연결이 모두 끊긴 것까지 확인한 시각. IP는 볼 수 없어 NULL
    releasing_at   TEXT,
    release_from   TEXT,                              -- 해제하기 전 상태. 해제가 거절되면 이 상태로 돌아간다
    doing          TEXT,                              -- 결과 불명이 된 요청. block 또는 release
    released_at    TEXT,
    release_path   TEXT,                              -- command, screen, outside, expired(엔진이 시간이 되어 풂)
    released_by    TEXT,
    release_reason TEXT,
    release_accepted_at TEXT,                         -- 모듈이 풀었다고 답한 시각. NULL이면 다른 사람이 풀었을 수 있다
    error          TEXT,
    acl_id         TEXT,                              -- IP를 막은 네트워크 ACL. 계정이거나 "했을 것"이면 NULL
    region         TEXT                               -- 그 ACL이 있는 AWS 리전
)
""",
    f"""
CREATE UNIQUE INDEX IF NOT EXISTS one_open_action ON actions (target_type, target_value)
WHERE state IN ({_OPEN_SQL})
""",
    # IP는 시간이 지나면 풀려 같은 실행에서 다시 막을 수 있으므로 넣지 않는다
    """
CREATE UNIQUE INDEX IF NOT EXISTS one_would_suspend ON actions (run_id, target_value)
WHERE state = 'would_act' AND target_type = 'account'
""",
    """
CREATE TABLE IF NOT EXISTS decisions (
    alert_id   TEXT PRIMARY KEY REFERENCES events (alert_id), -- 경보마다 한 줄
    run_id     INTEGER NOT NULL REFERENCES runs,
    outcome    TEXT NOT NULL,                         -- record, notify, would_act, act
    reason     TEXT NOT NULL,
    detail     TEXT,
    alert_ids  TEXT NOT NULL,                         -- 근거가 된 경보들 (JSON)
    action_id  INTEGER REFERENCES actions,
    policy     TEXT NOT NULL,                         -- 판단에 쓴 정책의 판과 해시
    decided_at TEXT NOT NULL
)
""",
    """
CREATE TABLE IF NOT EXISTS timeline (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    at         TEXT NOT NULL,
    what       TEXT NOT NULL,                         -- engine_start, run_start, 또는 조치가 바뀐 상태
    action_id  INTEGER REFERENCES actions,
    from_state TEXT,
    detail     TEXT
)
""",
    """
CREATE TABLE IF NOT EXISTS notices (
    notice_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at   TEXT NOT NULL,
    reason       TEXT NOT NULL,
    target_type  TEXT,
    target_value TEXT,
    body         TEXT NOT NULL,
    bundle       INTEGER NOT NULL,                    -- 같은 대상, 같은 이유끼리 묶어도 되면 1
    alert_id     TEXT,
    action_id    INTEGER,
    sent_as      TEXT,                                -- 메신저에 보낸 알림의 이름. 한 번에 묶어 보낸 줄은 모두 같다
    sent_at      TEXT,                                -- 아직 보내지 않았으면 NULL
    message_id   INTEGER,                             -- 관제 방의 메시지 번호
    skipped      TEXT                                 -- 보내지 않기로 한 이유
)
""",
)

# 알림 보내기보다 먼저 만들어진 DB의 notices에 없는 칸
NOTICE_ADDED = {"sent_as": "TEXT", "message_id": "INTEGER", "skipped": "TEXT"}
# IP를 어느 네트워크 ACL에 막았는지 적기 전에 만들어진 DB의 actions에 없는 칸
ACTION_ADDED = {"acl_id": "TEXT", "region": "TEXT"}
NO_SENDER = "알림을 보내는 기능이 없던 때"
OBSERVING = "관찰 모드"

# 위의 칸을 쓰므로 칸을 더한 다음에 만든다
NOTICE_INDEXES = (
    f"CREATE INDEX IF NOT EXISTS unsent_notices ON notices ({BUNDLE}, notice_id) WHERE {UNSENT}",
    f"CREATE INDEX IF NOT EXISTS going_notices ON notices (sent_as) WHERE {UNSENT} AND sent_as IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS sent_notices ON notices (sent_as) WHERE sent_as IS NOT NULL",
    f"CREATE INDEX IF NOT EXISTS notice_bundles ON notices ({BUNDLE}, notice_id) WHERE sent_at IS NOT NULL",
)

COLUMNS = (
    "alert_id", "rule_id", "kind", "target_type", "target_value", "actor", "src_ip", "room",
    "allowed", "returned", "request_id", "occurred_at", "alerted_at", "received_at", "problem", "file_name", "raw",
)  # fmt: skip

EVENT = "seq, " + ", ".join(c for c in COLUMNS if c != "raw")  # 판단에는 원문이 필요 없다


def is_ours(db: Path, empty: bool = False) -> bool:
    """이미 있는 파일이 엔진의 DB인지. 읽기만 하므로 다른 프로그램의 DB를 바꾸지 않는다.

    empty는 테이블이 하나도 없을 때의 답이다. 엔진이 DB를 처음 만들다가 꺼지면 그런 파일이 남는다.
    """
    con = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        if not con.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]:
            return empty
        columns = {r[1]: r[5] for r in con.execute("PRAGMA table_info(events)")}  # r[5]는 기본 키인지
        # 경보를 옮겨 담은 분석용 DB에도 같은 칸이 있을 수 있다. 그런 사본에는 기본 키가 없다
        return columns.keys() >= {*COLUMNS} and columns.get("seq") == 1
    finally:
        con.close()


def stamp(t: datetime | None = None) -> str:
    """DB에 적는 시각. 주지 않으면 지금."""
    return (t or datetime.now(KST)).astimezone(KST).isoformat(timespec="milliseconds")


def just_asked(action: dict, at: datetime, column: str = "requested_at", wait: timedelta | None = None) -> bool:
    """실제 상태를 읽은 때(at)가 요청한 지 얼마 안 된 때인지. column은 어느 요청인지다."""
    if wait is None:
        wait = _unseen_wait(action) if column == "requested_at" else APPLY_WAIT
    return at - datetime.fromisoformat(action[column]) < wait


def _unseen_wait(action: dict) -> timedelta:
    """요청하고 이만큼 지나야 "안 걸려 있음"을 믿는다."""
    return LATE_WAIT if action["target_type"] == "ip" and not action["confirmed_at"] else APPLY_WAIT


def too_early(action: dict) -> str:
    """요청한 지 얼마 안 돼 "안 걸려 있음"을 믿지 않을 때 쓰는 말."""
    wait = "5분이" if _unseen_wait(action) == LATE_WAIT else "30초가"
    return f"요청한 지 {wait} 안 돼 아직 모름"


class Store:
    def __init__(self, path: Path | str):
        self.db = sqlite3.connect(path, timeout=5)
        self.db.execute("PRAGMA journal_mode=WAL")
        # 커밋이 끝났다고 답한 경보는 전원이 나가도 남아야 한다. 그 뒤에 파일을 지우기 때문이다
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA foreign_keys=ON")  # 연결마다 켜야 REFERENCES를 지킨다
        with self.db:
            for sql in SCHEMA:
                self.db.execute(sql)
        self._add_columns("actions", ACTION_ADDED)
        # 알림을 보내지 않던 엔진이 쌓은 알림은 한꺼번에 나가지 않게 닫아 둔다
        self._add_columns("notices", NOTICE_ADDED, f"UPDATE notices SET skipped = '{NO_SENDER}' WHERE {UNSENT}")
        with self.db:
            for sql in NOTICE_INDEXES:
                self.db.execute(sql)
        self.quiet: str | None = None  # 지금 적는 알림을 보내지 않을 이유. 관찰 모드의 엔진이 정한다
        self._judged = 0  # 여기까지는 모두 판단했다. 다시 훑지 않으려고 둔다

    def _add_columns(self, table: str, added: dict[str, str], then: str = "") -> None:
        """앞선 엔진이 만든 표에 없는 칸을 더한다. then은 칸을 더했을 때만 이어서 하는 일이다."""

        def missing() -> list[str]:
            have = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            return [c for c in added if c not in have]

        if not missing():
            return
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            columns = missing()  # 기다리는 사이에 noibatctl이 먼저 더했을 수 있다
            for c in columns:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {c} {added[c]}")
            if columns and then:
                self.db.execute(then)

    def close(self) -> None:
        self.db.close()

    def _rows(self, sql: str, args: tuple | dict = ()) -> list[dict]:
        cur = self.db.execute(sql, args)
        names = [d[0] for d in cur.description]
        return [dict(zip(names, row, strict=True)) for row in cur]

    def _row(self, sql: str, args: tuple | dict = ()) -> dict | None:
        rows = self._rows(sql, args)
        return rows[0] if rows else None

    def _insert(self, table: str, values: dict) -> int:
        """한 줄을 넣는다. 커밋은 부르는 쪽이 한다. 칸 이름은 코드에서만 온다."""
        marks = ", ".join(f":{k}" for k in values)
        return self.db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({marks})", values).lastrowid

    # ---- 경보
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

    def next_event(self) -> dict | None:
        """아직 판단하지 않은 경보 가운데 먼저 저장한 것. 관리자 화면의 정지 해제는 다른 경보보다 먼저 준다.

        푼 시각을 알아야 같이 받은 경보가 풀기 전의 것인지 뒤의 것인지 가를 수 있다.
        """
        event = self._row(
            f"SELECT {EVENT} FROM events e WHERE kind = 'screen_release' AND NOT EXISTS"
            " (SELECT 1 FROM decisions d WHERE d.alert_id = e.alert_id) ORDER BY seq LIMIT 1"
        )
        if event:
            return event
        event = self._row(
            f"SELECT {EVENT} FROM events e WHERE seq > ? AND NOT EXISTS"
            " (SELECT 1 FROM decisions d WHERE d.alert_id = e.alert_id) ORDER BY seq LIMIT 1",
            (self._judged,),
        )
        if event:
            self._judged = event["seq"] - 1
        return event

    def requests_near(self, target: str, at: str, up_to_seq: int, count: int) -> list[tuple[str, str, str]]:
        """이 주소의 웹 공격 요청 가운데 at의 앞(at 포함)과 뒤에서 가까운 것 count건씩.

        (난 시각, 경보 id, 요청 식별자)의 시각순. 같은 요청의 경보가 여럿이면 앞뒤에서 가장 가까운 것 하나씩만 남긴다.
        up_to_seq보다 뒤에 저장한 경보는 보지 않는다.
        가까운 것만 읽으므로 한 주소가 수천 건을 보내도 느려지지 않는다.
        """
        sides = []
        for op, order in (("<=", "DESC"), (">", "ASC")):
            rows = self.db.execute(
                f"SELECT request_id, {AT_SQL}, alert_id FROM events WHERE kind = 'waf' AND target_value = ?"
                f" AND {AT_SQL} {op} ? AND request_id IS NOT NULL AND seq <= ? ORDER BY {AT_SQL} {order}",
                (target, at, up_to_seq),
            )
            found: dict[str, tuple[str, str, str]] = {}
            for request_id, when, alert_id in rows:
                found.setdefault(request_id, (when, alert_id, request_id))
                if len(found) == count:
                    break
            rows.close()

            sides += found.values()
        return sorted(sides)

    # ---- 테스트 실행
    def start_run(self, name: str, at: str | None = None, only_first: bool = False) -> dict:
        """새 실행을 시작한다. only_first면 실행이 하나도 없을 때만 만든다. 지금의 실행을 돌려준다."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")  # 보고 나서 만드는 사이에 다른 프로그램이 끼어들지 않게 한다
            if not (only_first and self.current_run()):
                now = stamp()
                run_id = self._insert("runs", {"name": name, "started_at": at or now})
                self._insert("timeline", {"at": now, "what": "run_start", "detail": f"{run_id}. {name}"})
        return self.current_run()

    def current_run(self) -> dict | None:
        return self._row("SELECT * FROM runs ORDER BY run_id DESC LIMIT 1")

    def note(self, what: str, detail: str) -> None:
        """조치가 아닌 일을 timeline에 적는다."""
        with self.db:
            self._insert("timeline", {"at": stamp(), "what": what, "detail": detail})

    # ---- 판단에 쓰는 기록
    def open_action(self, target_type: str, target: str) -> dict | None:
        """이 대상에 실제로 걸려 있거나 걸려 있을 수 있는 조치. 많아야 하나다."""
        return self._row(
            f"SELECT * FROM actions WHERE target_type = ? AND target_value = ? AND state IN ({_OPEN_SQL})",
            (target_type, target),
        )

    def would_action(self, run_id: int, target_type: str, target: str) -> dict | None:
        """이 실행에서 이 대상에 마지막으로 적은 "했을 것"."""
        return self._row(
            "SELECT * FROM actions WHERE run_id = ? AND target_type = ? AND target_value = ? AND state = 'would_act'"
            " ORDER BY action_id DESC LIMIT 1",
            (run_id, target_type, target),
        )

    def closed_unseen(self, target_type: str, target: str, at: str) -> dict | None:
        """at에 화면에서 푼 것이 맞는데 그것을 모르는 채 닫은 조치.

        풀었다는 모듈의 답 없이 풀려 있는 것만 보고 닫았거나, 정지의 답을 못 받고 다시 읽었을 때
        이미 풀려 있어 실패로 닫은 것이다.
        """
        return self._row(
            "SELECT * FROM actions a WHERE target_type = :type AND target_value = :target AND requested_at < :at"
            " AND (state = 'released' AND release_path != 'screen' AND release_accepted_at IS NULL AND released_at >= :at"
            " OR state = 'failed' AND doing = 'block' AND :at <="
            " (SELECT max(t.at) FROM timeline t WHERE t.action_id = a.action_id AND t.what = 'failed'))"
            " ORDER BY action_id DESC LIMIT 1",
            {"type": target_type, "target": target, "at": at},
        )

    def last_release(self, target_type: str, target: str, now: str = "") -> str | None:
        """엔진의 조치를 마지막으로 푼 시각. now를 주면 그때까지 받은, 사람이 화면에서 푼 경보도 본다.

        사람이 직접 정지했다가 푼 계정도, 풀기 전에 난 경보로 다시 정지하지 않으려는 것이다.
        받은 때는 저장한 시각이 아니라 Wazuh가 경보를 낸 시각으로 본다. replay의 "지금"도 그 시각이다.
        푼 시각이 적히지 않은 경보는 쓰지 않는다.
        """
        return self.db.execute(
            "SELECT max(at) FROM (SELECT released_at AS at FROM actions"
            " WHERE target_type = :type AND target_value = :target AND state = 'released'"
            f" UNION ALL SELECT {AT_SQL} FROM events"
            " WHERE kind = 'screen_release' AND target_type = :type AND target_value = :target"
            " AND occurred_at IS NOT NULL AND coalesce(alerted_at, received_at) <= :now)",
            {"type": target_type, "target": target, "now": now},
        ).fetchone()[0]

    def count_ip(self, run_id: int | None, since: str = "", acl: tuple[str, str] = ("", "")) -> int:
        """지금 걸려 있는 IP 차단 수. 실행이 바뀌어도 이어서 센다.

        acl은 (네트워크 ACL, 리전)이다. 주면 다른 ACL에 막은 것은 빼고, 어디에 막았는지 모르는 것은 센다.
        run_id를 주면 그 실행에서 since보다 뒤에 적은 "했을 것"도 센다. 그보다 먼저 적은 것은 지금쯤 풀렸을 것이다.
        """
        return self.db.execute(
            "SELECT count(DISTINCT target_value) FROM actions WHERE target_type = 'ip'"
            f" AND (state IN ({_OPEN_SQL}) OR (state = 'would_act' AND run_id = ? AND planned_at > ?))"
            " AND (? = '' OR acl_id IS NULL OR (acl_id = ? AND region = ?))",
            (run_id, since, acl[0], *acl),
        ).fetchone()[0]

    def suspended_since(self, since: str, count_would: bool) -> set[str]:
        """since보다 뒤에 정지했거나 정지했을 수 있는 계정들. 푼 것도 들어가고, 테스트 실행이 바뀌어도 이어서 센다.

        요청하지 않았거나 거절된 실패는 뺀다. 답을 못 받고 다시 읽었을 때 걸려 있지 않아 실패로 닫은 것(doing이 block)은
        센다. 읽기 전에 사람이 풀었을 수 있고, 그 경보가 늦게 오면 그 사이에 상한을 넘긴다.
        마지막으로 요청한 때부터 센다. 다시 하느라 정하고 몇 분 뒤에 정지됐을 수 있다.
        """
        rows = self.db.execute(
            "SELECT target_value FROM actions WHERE target_type = 'account' AND coalesce(requested_at, planned_at) > ?"
            " AND (state != 'failed' OR doing = 'block') AND (state != 'would_act' OR ?)",
            (since, count_would),
        )
        return {r[0] for r in rows}

    def actions_in(self, *states: str) -> list[dict]:
        marks = ", ".join("?" * len(states))
        return self._rows(f"SELECT * FROM actions WHERE state IN ({marks}) ORDER BY action_id", states)

    def backlog(self) -> tuple[int, int]:
        """판단하지 않은 경보 수와 보내지 않은 알림 수."""
        return self.db.execute(
            "SELECT (SELECT count(*) FROM events) - (SELECT count(*) FROM decisions),"
            f" (SELECT count(*) FROM notices WHERE {UNSENT})"
        ).fetchone()

    def is_decided(self, alert_id: str) -> bool:
        return self._row("SELECT 1 FROM decisions WHERE alert_id = ?", (alert_id,)) is not None

    # ---- 판단과 조치
    def save_decision(
        self,
        decision: dict,
        notice: dict | None = None,
        action: dict | None = None,
        close: tuple | None = None,
        same: dict | None = None,
    ) -> int | None:
        """판단 한 건을 저장한다. 같이 남아야 하는 알림, 조치 기록, 닫을 조치도 한 번에 저장한다.

        close는 (읽어 둔 조치, 바꿀 칸들)이고 상태를 released로 바꾼다. same은 판단의 근거로 읽은 조치다.
        그 사이에 바뀌었으면 아무것도 저장하지 않고 StateChanged를 낸다. 새 조치 번호를 돌려준다.
        """
        with self.db:
            action_id = None
            if action:
                action_id = self._insert("actions", action | {"alert_ids": json.dumps(action["alert_ids"])})
                # 위에서 쓰기를 시작했으므로 여기서 읽은 실행은 저장이 끝날 때까지 바뀌지 않는다
                if self.current_run()["run_id"] != action["run_id"]:
                    raise StateChanged(action_id)
                self._insert(
                    "timeline", {"at": decision["decided_at"], "what": action["state"], "action_id": action_id}
                )
            if close:
                old, fields = close
                action_id = old["action_id"]
                if not self._move(old, "released", decision["decided_at"], **fields):
                    raise StateChanged(action_id)  # 그 사이에 noibatctl이 바꿨다. 새 상태로 다시 판단한다
            self._insert(
                "decisions",
                decision | {"alert_ids": json.dumps(decision["alert_ids"]), "action_id": action_id},
            )
            # 위에서 쓰기를 시작했으므로 저장이 끝날 때까지 바뀌지 않는다
            if same and self.get_action(f"A-{same['action_id']}")["revision"] != same["revision"]:
                raise StateChanged(same["action_id"])
            if notice:
                self._insert_notice(notice | {"action_id": action_id})
        return action_id

    def just_released(self, target: str, rule_number: int | None) -> bool:
        """이 IP의 그 번호 규칙을 방금 풀었는지. AWS가 아직 옛 상태를 줄 수 있는 때다."""
        since = stamp(datetime.now(KST) - APPLY_WAIT)
        return self._row(
            "SELECT 1 FROM actions WHERE target_type = 'ip' AND target_value = ? AND rule_number = ?"
            " AND state = 'released' AND released_at > ?",
            (target, rule_number, since),
        ) is not None  # fmt: skip

    def number_used(self, action: dict) -> bool:
        """이 조치의 규칙 번호에 엔진이 다른 IP를 막아 두었는지. 번호 하나에는 규칙이 하나뿐이다."""
        return self._row(
            "SELECT 1 FROM actions WHERE action_id != :action_id AND target_type = 'ip' AND state = 'active'"
            " AND rule_number = :rule_number AND acl_id = :acl_id AND region = :region",
            action,
        ) is not None  # fmt: skip

    def event_of(self, action: dict) -> dict | None:
        """조치의 조건을 채운 경보 가운데 하나. 어느 룰인지 볼 때 쓴다."""
        ids = json.loads(action["alert_ids"])
        return self._row(f"SELECT {EVENT} FROM events WHERE alert_id = ?", (ids[0],)) if ids else None

    def begin_request(self, a: dict, **fields: object) -> bool:
        """조치를 요청하기 직전에 적는다. 그 사이에 새 테스트 실행이 시작됐으면 적지 않고 False."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            now = stamp()
            return self.current_run()["run_id"] == a["run_id"] and self._move(a, "requested", now, **fields | {"requested_at": now})

    def change_state(
        self, a: dict, to: str, notice: dict | None = None, detail: str | None = None, **fields: object
    ) -> bool:
        """읽어 둔 조치 a가 그대로일 때만 to로 바꾼다. 바꿨으면 True. 알림이 있으면 같이 저장한다.

        detail은 timeline에 적을 말이다. 주지 않으면 error를 적는다.
        엔진이 스스로 푸는 것은 될 때까지 되풀이하므로, 글이 같은 알림은 처음 한 번만 남긴다.
        """
        with self.db:
            moved = self._move(a, to, stamp(), detail, **fields)
            if moved and notice and not (a["release_path"] == "expired" and self._told(notice)):
                self._insert_notice(notice)
        return moved

    def set_time(self, a: dict, column: str, at: datetime) -> dict:
        """상태는 그대로 두고 시각 하나만 적는다. 이미 적혀 있으면 두고, 지금의 조치를 돌려준다.

        판단에 쓰는 시각이라 revision도 올린다. 앞서 읽은 기록으로 하던 판단은 다시 하게 된다.
        """
        with self.db:
            self.db.execute(
                f"UPDATE actions SET {column} = ?, revision = revision + 1 WHERE action_id = ? AND revision = ? AND {column} IS NULL",
                (stamp(at), a["action_id"], a["revision"]),
            )
        return self.get_action(f"A-{a['action_id']}")

    def add_notice(self, notice: dict, once: bool = False) -> None:
        """알림 하나를 적는다. once면 이유와 글이 같은 것이 이미 있을 때는 적지 않는다."""
        with self.db:
            if not (once and self._told(notice)):
                self._insert_notice(notice)

    def _insert_notice(self, notice: dict) -> None:
        """보낼지는 적을 때 정한다. 나중에 모드가 바뀌어도 관찰 모드의 것은 나가지 않고, 대응 모드의 것은 남아서 나간다."""
        self._insert("notices", notice | {"skipped": self.quiet})

    def _told(self, notice: dict) -> bool:
        """이유와 글이 같은 알림이 이미 있는지. 보내는 중이면, 보내지 않는 때에 적은 것은 사람이 보지 못했으므로 치지 않는다."""
        return self._row(
            "SELECT 1 FROM notices WHERE reason = :reason AND body = :body"
            " AND (:quiet IS NOT NULL OR coalesce(skipped, '') NOT IN (:no, :ob))",
            {"reason": notice["reason"], "body": notice["body"], "quiet": self.quiet, "no": NO_SENDER, "ob": OBSERVING},
        ) is not None  # fmt: skip

    # ---- 알림 보내기
    def next_notices(self, before: str, now: str, bundled_first: bool = False) -> list[dict]:
        """다음에 한 번에 보낼 알림들. 보낼 것이 없으면 빈 목록.

        보내다가 끝나지 않은 것이 있으면 그것을 그대로 다시 준다. 같은 이름과 글로 보내야 메신저가 한 번만 올린다.
        없으면 새로 고른다. 묶는 알림은 앞의 것을 before보다 늦게 보냈으면 아직 주지 않는다. 마지막에 보낸 시각이 now보다
        뒤면 서버의 시계가 뒤로 간 것이라 기다리지 않는다. bundled_first가 아니면 묶지 않는 것이 먼저다.
        보낼 것을 찾은 다음에만 잠근다. 0.5초마다 불리므로 그러지 않으면 noibatctl이 기다리게 된다.
        """
        # 색인을 적지 않으면 SQLite가 sent_notices를 골라 이미 보낸 것까지 모두 읽는다
        going = self._row(f"SELECT sent_as FROM notices INDEXED BY going_notices WHERE {UNSENT} AND sent_as IS NOT NULL LIMIT 1")
        if not going:
            pick = self._row(
                f"WITH waiting AS (SELECT {BUNDLE} AS name, min(bundle) AS kind, min(notice_id) AS first"
                f" FROM notices WHERE {UNSENT} GROUP BY 1),"
                f" with_last AS (SELECT *, (SELECT sent_at FROM notices WHERE {BUNDLE} = name AND sent_at IS NOT NULL"
                " ORDER BY notice_id DESC LIMIT 1) AS last FROM waiting)"
                " SELECT name FROM with_last WHERE last IS NULL OR last <= ? OR last > ?"
                f" ORDER BY kind {'DESC' if bundled_first else ''}, first LIMIT 1",
                (before, now),
            )
            if not pick:
                return []
            # DB를 새로 만들면 번호가 1부터 다시 시작한다. 메신저가 앞의 알림과 섞지 않게 겹치지 않는 이름을 쓴다
            going = {"sent_as": f"n-{uuid.uuid4().hex}"}
            with self.db:
                self.db.execute(
                    f"UPDATE notices SET sent_as = ? WHERE {UNSENT} AND sent_as IS NULL AND {BUNDLE} = ?",
                    (going["sent_as"], pick["name"]),
                )
        return self._rows("SELECT * FROM notices WHERE sent_as = ? ORDER BY notice_id", (going["sent_as"],))

    def close_notices(self, sent_as: str, message_id: int | None = None, skipped: str | None = None) -> None:
        """보낸 알림을 끝낸다. skipped를 주면 보내지 않기로 한 것이다."""
        with self.db:
            self.db.execute(
                "UPDATE notices SET sent_at = ?, message_id = ?, skipped = ? WHERE sent_as = ?",
                (None if skipped else stamp(), message_id, skipped, sent_as),
            )

    def last_decision(self) -> int:
        """마지막으로 저장한 판단의 순서."""
        return self.db.execute("SELECT coalesce(max(rowid), 0) FROM decisions").fetchone()[0]

    def count_stale(self, after: int) -> int:
        """after 다음에 저장한 판단 가운데 오래되어 기록만 한 경보 수. 시각으로 세면 같은 순간의 것을 가르지 못한다."""
        return self.db.execute(
            "SELECT count(*) FROM decisions WHERE rowid > ? AND reason = 'stale'", (after,)
        ).fetchone()[0]

    # ---- 해제. noibatctl release가 get_action, begin_release, release_answered, finish_release 순서로 부른다
    def get_action(self, ref: str) -> dict | None:
        """A-12 같은 조치 번호로 찾는다. target_type, target_value, rule_number, state 등이 들어 있다. 없으면 None."""
        m = re.fullmatch(r"A-([0-9]{1,9})", ref.strip(), re.I)
        return self._row("SELECT * FROM actions WHERE action_id = ?", (int(m[1]),)) if m else None

    def begin_release(self, ref: str, by: str, reason: str, path: str = "command") -> dict | None:
        """해제를 요청하기 직전에 적고 그 조치를 돌려준다. 걸려 있는 조치(active, unknown)가 아니면 바꾸지 않고 None.

        앞선 해제에서 풀었다는 답을 이미 받은 조치도 None이다. 지금 걸려 있다면 그 뒤에 다른 사람이 건 것이다.
        path는 엔진이 스스로 풀 때만 expired로 준다.
        """
        if not by.strip() or not reason.strip():
            raise ValueError("푼 사람과 이유가 있어야 함")
        a = self.get_action(ref)
        if not a or a["state"] not in ("active", "unknown") or a["release_accepted_at"]:
            return None
        fields = {
            "releasing_at": stamp(), "release_from": a["state"],
            "release_path": path, "released_by": by, "release_reason": reason,
        }  # fmt: skip
        if not self.change_state(a, "releasing", **fields):
            return None
        return a | fields | {"state": "releasing", "revision": a["revision"] + 1, "before": a}

    def release_answered(self, a: dict, sent: Result) -> dict:
        """모듈의 release가 풀었다고 답했으면 확인하기 전에 그 시각을 적는다. finish_release에 넘길 조치를 돌려준다.

        확인하는 동안 명령이 꺼지거나 1분이 지나 엔진이 먼저 확정해도, 이 답이 남아 있어야 언제 풀렸는지 안다.
        """
        if sent.status != "accepted":
            return a
        now = self.set_time(a, "release_accepted_at", sent.at)
        if now["release_accepted_at"] != stamp(sent.at):
            return a  # 엔진이 먼저 확정했다. finish_release도 아무것도 바꾸지 않는다
        # 지금의 revision이 아니라 내가 올린 것을 준다. 그 사이에 엔진이 확정했으면 finish_release가 바꾸지 않아야 한다
        return a | {"release_accepted_at": now["release_accepted_at"], "revision": a["revision"] + 1}

    def finish_release(self, a: dict, sent: Result, found: Result | None = None) -> str:
        """begin_release가 돌려준 조치에 해제의 결과를 적고 알림을 남긴다. 바뀐 상태를 돌려준다.

        1분 넘게 걸려 엔진이 먼저 확정했으면 아무것도 바꾸지 않는다. 그 뒤에 다른 사람이 시작한 해제도 건드리지 않는다.

        sent는 모듈의 release가, found는 그 뒤의 verify(…, "absent")가 돌려준 답이다.
        sent가 already_absent, refused, mismatch면 확인할 것이 없으므로 found를 주지 않는다.
        """
        self.close_release(a, sent, found)
        return self.get_action(f"A-{a['action_id']}")["state"]

    def close_release(self, a: dict, sent: Result, found: Result | None = None) -> bool:
        """finish_release가 하는 일. 이 호출이 바꿨으면 True."""
        if a["state"] != "releasing":
            raise ValueError("begin_release가 돌려준 조치가 아님")
        result, fields = found or sent, {}
        if sent.status == "accepted":
            fields["release_accepted_at"] = stamp(sent.at)
        elif sent.status in ("already_absent", "mismatch"):
            # 이 요청으로 바뀐 것이 없으니 푼 사람이 따로 있다. 앞선 해제가 답을 못 받은 것이면 그 사람이고,
            # 아니면 엔진 밖이다. 엔진 밖의 누구인지는 화면 해제 경보가 오면 고친다
            earlier = a["before"]["doing"] == "release"
            fields |= {k: a["before"][k] for k in WHO} if earlier else dict.fromkeys(WHO) | {"release_path": "outside"}
        ours = fields.get("release_accepted_at") or a["release_accepted_at"]  # 풀었다고 답한 시각
        if sent.status == "already_absent" and (result.status != "absent" or not just_asked(a, sent.at)):
            result = replace(sent, status="absent")  # 풀려 있다는 확답이다. 믿을 수 있는 가장 이른 답을 쓴다
        if result.status == "absent" and not ours and just_asked(a, result.at):
            result = Result("unreadable", error=f"걸려 있지 않으나 {too_early(a)}")  # 여기서 닫으면 뒤늦게 걸린 것이 기록 없이 남는다
        if result.status == "absent":
            to, by = "released", a | fields
            # 확인하는 동안에 난 경보를 풀기 전의 것으로 거르지 않도록, 풀었다는 답을 받은 때로 적는다
            fields["released_at"] = ours or stamp(result.seen_at or result.at)
            if by["release_path"] == "outside":
                who = "엔진" if a["release_path"] == "expired" else a["released_by"]
                text = f"[풀려 있음] {who}이(가) 풀기 전에 이미 엔진 밖에서 {{}} 푼 것으로 보입니다."
                note = action_notice(a, "released_outside", "block", text)
            else:
                who = f"푼 사람 {by['released_by']}, 이유 {by['release_reason']}"
                if by["release_path"] == "expired":
                    who = "막아 두는 시간이 지나 엔진이 풀었습니다."
                note = action_notice(a, "released", "release", f"[풀림] {{}} 확인했습니다. {who}")
        elif ours and result.status == "present" and not just_asked(a, result.at, "releasing_at"):
            to, note, fields["released_at"] = "released", blocked_again_notice(a), ours
        elif result.status == "refused":
            # 앞선 해제도 결과를 모르면 그 해제를 한 사람과 이유가 남아 있어야 한다
            to, fields = a["release_from"], {k: a["before"][k] for k in NOT_RELEASED}
            why = result.error or "거절됨"
            note = action_notice(a, "release_failed", "release", f"[해제 실패] {{}} 하지 못했습니다. {why}")
            fields["error"] = a["before"]["error"]  # 이번에 거절된 이유는 timeline과 알림에 남는다
        else:
            to = "unknown"
            fields["doing"] = "release"
            note = unsure_notice(a, "release", result.error)
        return self.change_state(a, to, note, detail=result.error, **{"error": result.error} | fields)

    def _move(self, a: dict, to: str, at: str, detail: str | None = None, **fields: object) -> bool:
        action_id, state = a["action_id"], a["state"]
        if to not in MOVES.get(state, ()):
            raise ValueError(f"조치의 상태를 {state}에서 {to}로 바꿀 수 없음")
        sets = "".join(f", {k} = :{k}" for k in fields)
        # 결과 불명 → 해제 → 결과 불명처럼 같은 상태로 돌아올 수 있어 상태가 아니라 바뀐 횟수를 견준다
        cur = self.db.execute(
            f"UPDATE actions SET state = :to_, revision = revision + 1{sets} WHERE action_id = :id_ AND revision = :rev_",
            fields | {"to_": to, "id_": action_id, "rev_": a["revision"]},
        )
        if cur.rowcount != 1:
            return False
        detail = detail or fields.get("error")
        if to == "releasing":  # 두 번 넘게 시도하면 조치에는 마지막 것만 남으므로 여기에도 적는다
            detail = f"{fields.get('released_by')}, {fields.get('release_reason')}"
        self._insert(
            "timeline",
            {"at": at, "what": to, "action_id": action_id, "from_state": state, "detail": detail},
        )
        return True


# 대상 종류와 한 일에 따라 알림에 쓰는 말
WORDS = {
    ("ip", "block"): "차단을",
    ("account", "block"): "계정 정지를",
    ("ip", "release"): "차단 해제를",
    ("account", "release"): "계정 정지 해제를",
}


def blocked_again_notice(action: dict) -> dict:
    """풀었다는 답을 받았는데 30초 뒤에도 걸려 있을 때. 엔진의 조치로 되살리면 남이 건 것을 이 번호로 풀게 된다."""
    text = "[풀림] {} 하였습니다. 지금 걸려 있는 것은 그 뒤에 엔진 밖에서 건 것으로 보입니다."
    return action_notice(action, "released", "release", text)


def action_notice(action: dict, reason: str, doing: str, text: str) -> dict:
    """조치의 결과 알림. 묶지 않고 하나씩 보낸다. 글의 {}에는 대상과 한 일이 들어간다."""
    rule = f", 규칙 {action['rule_number']}번" if action["rule_number"] is not None else ""
    what = f"{action['target_value']} {WORDS[action['target_type'], doing]}"
    return {
        "created_at": stamp(),
        "reason": reason,
        "target_type": action["target_type"],
        "target_value": action["target_value"],
        "action_id": action["action_id"],
        "body": f"{text.replace('{}', what, 1)} (A-{action['action_id']}{rule})",
        "bundle": 0,
    }


def unsure_notice(action: dict, doing: str, error: str | None) -> dict:
    why = f" 마지막 응답: {error}." if error else ""
    text = f"[결과 불명] {{}} 하였으나 확인이 필요합니다.{why} soc-01에서 noibatctl status로 확인하세요."
    return action_notice(action, "unknown", doing, text)


class StateChanged(Exception):
    """판단하는 사이에 다른 프로그램이 조치나 테스트 실행을 바꿨다."""
