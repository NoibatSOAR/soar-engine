"""noibatctl. 엔진의 기록을 사람이 다루는 명령."""

import argparse
import logging
import sqlite3
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from soar_engine import policy
from soar_engine.playbook import Playbook
from soar_engine.store import COLUMNS, KST, Store, stamp


class Failed(Exception):
    """명령을 끝내지 못함. 글은 사람에게 그대로 보여 준다."""


def replay(source: Path, out: Path, rules: policy.Policy, since: datetime | None, name: str) -> tuple[Store, Counter]:
    """저장된 경보를 처음부터 다시 판단해 새 DB에 쓴다. 원본은 읽기만 한다.

    "지금"을 Wazuh가 경보를 낸 시각으로 두고 관찰 모드로만 판단한다. 밖으로 요청을 보내는 코드는 부르지 않는다.
    """
    if out.exists():
        raise Failed(f"이미 있는 파일에는 쓰지 않음: {out}")
    with_wal = source.with_name(source.name + "-wal")
    if with_wal.exists() and with_wal.stat().st_size:
        raise Failed(f"엔진이 쓰고 있는 DB로 보임({with_wal.name}이 있음). 내보낸 사본을 써야 함")
    # immutable로 열면 SQLite가 원본 옆에 파일을 만들지 않는다. 증거로 적은 해시가 그대로 남는다
    src = sqlite3.connect(source.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    store = None
    try:
        columns = ", ".join(("seq", *COLUMNS))
        rows = src.execute(f"SELECT {columns} FROM events ORDER BY seq").fetchall()
        if not rows:
            raise Failed("원본에 경보가 없음")
        store = Store(out)
        with store.db:
            marks = ", ".join("?" * (len(COLUMNS) + 1))
            store.db.executemany(f"INSERT INTO events ({columns}) VALUES ({marks})", rows)
        first = store.db.execute("SELECT min(coalesce(occurred_at, alerted_at, received_at)) FROM events").fetchone()[0]
        store.start_run(name, stamp(since) if since else first)
        store.note("replay", f"원본 {source.name}, 정책 {rules.version} ({rules.digest})")
        book, done = Playbook(store, rules), Counter()
        while event := store.next_event():
            now = datetime.fromisoformat(event["alerted_at"] or event["received_at"])
            done[(event["rule_id"], *book.handle(event, now))] += 1
        return store, done
    except BaseException:
        if store:
            store.close()
            _remove(out)
        raise
    finally:
        src.close()


def _remove(db: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        db.with_name(db.name + suffix).unlink(missing_ok=True)


def _replay(args: argparse.Namespace) -> None:
    rules = policy.load(args.policy, mode="observe")
    if not args.source.is_file():
        raise Failed(f"원본이 없음: {args.source}")
    store, done = replay(args.source, args.out, rules, args.since, args.name)
    try:
        run = store.current_run()
        print(f"경보 {done.total()}건, 정책 {rules.version} ({rules.digest}), 시작 {run['started_at']}")
        print_table(
            ("룰", "처리", "이유", "건수"), [(*key, n) for key, n in sorted(done.items())]
        )  # fmt: skip
        acts = store._rows("SELECT * FROM actions ORDER BY action_id")
        print(f"\n했을 것 {len(acts)}건")
        if acts:
            print_table(
                ("조치", "대상", "첫 공격", "판단"),
                [(f"A-{a['action_id']}", a["target_value"], a["first_alert_at"], a["planned_at"]) for a in acts],
            )
        store.db.execute("PRAGMA journal_mode=DELETE")  # 결과를 파일 하나로 남긴다
    finally:
        store.close()


def print_table(head: tuple, rows: list[tuple]) -> None:
    """칸을 맞춰 적는다. 한글은 화면에서 두 칸이다."""
    lines = [tuple("-" if c is None else str(c) for c in row) for row in (head, *rows)]
    widths = [max(_width(line[i]) for line in lines) for i in range(len(head))]
    for line in lines:
        print("  ".join(c + " " * (w - _width(c)) for c, w in zip(line, widths, strict=True)).rstrip())


def _width(text: str) -> int:
    return sum(2 if ord(c) >= 0x1100 else 1 for c in text)


def _when(text: str) -> datetime:
    """시간대가 없으면 한국 시간으로 읽는다."""
    t = datetime.fromisoformat(text)
    return t if t.tzinfo else t.replace(tzinfo=KST)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="noibatctl", description="대응 엔진의 기록을 다룬다")
    sub = p.add_subparsers(required=True, metavar="명령")

    c = sub.add_parser("replay", help="저장된 경보로 판단만 다시 한다. 조치하지 않는다")
    c.add_argument("--from", dest="source", type=Path, required=True, help="내보낸 DB 사본. 읽기만 한다")
    c.add_argument("--out", type=Path, required=True, help="결과를 쓸 새 DB")
    c.add_argument("--policy", type=Path, required=True, help="정책 파일. 적힌 모드와 상관없이 관찰 모드로 돈다")
    c.add_argument("--since", type=_when, help="테스트를 시작한 시각. 이보다 먼저 난 경보는 기록만 한다")
    c.add_argument("--name", default="다시 판단", help="테스트 실행의 이름")
    c.set_defaults(run=_replay)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    try:
        args.run(args)
        return 0
    except policy.PolicyError as e:
        for problem in e.problems:
            print(f"정책 파일이 틀림: {problem}", file=sys.stderr)
        return 2
    except (Failed, sqlite3.Error, OSError) as e:
        print(f"끝내지 못함: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
