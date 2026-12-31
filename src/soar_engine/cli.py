"""noibatctl. 엔진의 기록을 사람이 다루는 명령."""

import argparse
import hashlib
import logging
import os
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from soar_engine import policy, report
from soar_engine.blocker import call, verify
from soar_engine.engine import connect
from soar_engine.playbook import RELEASE_WAIT, Playbook
from soar_engine.store import AT_SQL, COLUMNS, KST, OBSERVING, OPEN, Store, is_ours, just_asked, stamp, too_early

DB_ENV, POLICY_ENV = "SOAR_ENGINE_DB", "SOAR_ENGINE_POLICY"

STATES = {
    "would_act": "미실행",
    "planned": "예정",
    "requested": "요청함",
    "active": "조치됨",
    "failed": "실패",
    "unknown": "결과 불명",
    "releasing": "해제 요청함",
    "released": "풀림",
}
SEE_STATUS = "실제로 풀렸는지는 잠시 뒤 noibatctl status로 확인해야 함"


class Failed(Exception):
    """명령을 끝내지 못함. 글은 사람에게 그대로 보여 준다."""


def replay(source: Path, out: Path, rules: policy.Policy, since: datetime | None, name: str) -> tuple[Store, Counter]:
    """저장된 경보를 처음부터 다시 판단해 새 DB에 쓴다. 원본은 읽기만 한다.

    "지금"을 Wazuh가 경보를 낸 시각으로 두고 관찰 모드로만 판단한다. 밖으로 요청을 보내는 코드는 부르지 않는다.
    """
    with_wal = source.with_name(source.name + "-wal")
    if with_wal.exists() and with_wal.stat().st_size:
        raise Failed(f"엔진이 쓰고 있는 DB로 보임({with_wal.name}이 있음). 내보낸 사본을 써야 함")
    # immutable로 열면 SQLite가 원본 옆에 파일을 만들지 않는다. 증거로 적은 해시가 그대로 남는다
    src = sqlite3.connect(source.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    store, claimed = None, False
    try:
        columns = ", ".join(("seq", *COLUMNS))
        rows = src.execute(f"SELECT {columns} FROM events ORDER BY seq").fetchall()
        if not rows:
            raise Failed("원본에 경보가 없음")
        _claim(out)
        claimed = True
        store = Store(out)
        store.quiet = OBSERVING  # 이 DB로 엔진을 켜도 다시 돌려 본 알림이 관제 방에 나가지 않게 한다
        with store.db:
            marks = ", ".join("?" * (len(COLUMNS) + 1))
            store.db.executemany(f"INSERT INTO events ({columns}) VALUES ({marks})", rows)
        first = store.db.execute(f"SELECT min(coalesce({AT_SQL}, received_at)) FROM events").fetchone()[0]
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
        if claimed:  # 남이 만든 파일은 지우지 않는다
            _remove(out)
        raise
    finally:
        src.close()


def _claim(path: Path) -> None:
    """새 파일을 만들어 이름을 차지한다. 이미 있으면 Failed. 같은 이름으로 둘이 시작해도 하나만 계속한다."""
    for old in _parts(path)[1:]:  # 지워진 DB가 남긴 것이면 새 DB에 섞이고, 실패했을 때 _remove가 지우게 된다
        if old.exists():
            raise Failed(f"이미 있는 파일이 새 DB에 섞일 수 있음: {old}")
    try:
        path.open("x").close()
    except FileExistsError:
        raise Failed(f"이미 있는 파일에는 쓰지 않음: {path}") from None


def _parts(db: Path) -> list[Path]:
    return [db.with_name(db.name + suffix) for suffix in ("", "-wal", "-shm")]


def _remove(db: Path) -> None:
    for path in _parts(db):
        path.unlink(missing_ok=True)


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
        print(f"\n미실행 {len(acts)}건")
        if acts:
            print_table(
                ("조치", "대상", "첫 공격", "판단"),
                [(f"A-{a['action_id']}", a["target_value"], a["first_alert_at"], a["planned_at"]) for a in acts],
            )
        store.db.execute("PRAGMA journal_mode=DELETE")  # 결과를 파일 하나로 남긴다
    finally:
        store.close()


def open_store(db: Path | None) -> Store:
    """엔진의 DB를 연다. 없으면 만들지 않는다."""
    if not db:
        raise Failed(f"DB를 알 수 없음. --db나 환경 변수 {DB_ENV}로 알려 줘야 함")
    if not db.is_file():
        raise Failed(f"DB가 없음: {db}")
    if hasattr(os, "geteuid") and db.stat().st_uid != os.geteuid():
        # root로 열면 DB 옆의 파일이 root 것이 되어 엔진이 쓰지 못할 수 있다
        raise Failed("DB의 주인과 다른 계정임. 엔진을 돌리는 계정으로, sudo 없이 실행해야 함")
    if not is_ours(db):  # Store를 열면 테이블을 만들므로 먼저 본다
        raise Failed(f"엔진의 DB가 아님: {db}")
    return Store(db)


def _status(args: argparse.Namespace) -> None:
    rules = policy.load(args.policy) if args.policy else None
    store = open_store(args.db)
    try:
        notes, read = {}, {}
        waiting = [
            a
            for a in store.actions_in("unknown", "releasing", *(["active"] if args.check else []))
            if a["state"] != "releasing" or datetime.now(KST) - _when(a["releasing_at"]) > RELEASE_WAIT
        ]
        if waiting and rules and rules.mode == "respond":
            # 다른 ACL에 있는 IP는 읽지 않으므로, 그것만 있으면 AWS를 준비하지 않는다
            kinds = {a["target_type"] for a in waiting if rules.covers(a)}
            book = Playbook(store, rules, connect(rules, kinds))
            for a in waiting:
                notes[a["action_id"]] = _read_back(book, a)
                read[a["action_id"]] = store.get_action(f"A-{a['action_id']}")["revision"]
        elif waiting:
            why = "관찰 모드라" if rules else "정책 파일을 주지 않아"
            notes = {a["action_id"]: f"{why} 실제 상태는 확인하지 않음" for a in waiting}

        run = store.current_run()
        print(f"실행: {run['run_id']}. {run['name']} ({run['started_at']}부터)" if run else "실행: 아직 없음")
        left, unsent = store.backlog()
        print(f"판단하지 않은 경보 {left}건, 보내지 않은 알림 {unsent}건")
        # 끝난 조치는 방금 읽어서 끝난 것을 알게 된 것만 보여 준다
        rows = [a for a in store.actions_in(*STATES) if args.all or a["state"] in OPEN or a["action_id"] in notes]
        if rules and rules.mode == "respond":  # 읽지 않는 조치됨에도 적는다. 엔진이 풀지 않는다
            notes |= {a["action_id"]: _elsewhere(a) for a in rows if a["state"] in OPEN[1:] and not rules.covers(a)}
        for a in rows:  # 다른 조치를 읽는 동안 바뀌었으면 앞서 적은 말이 지금 상태와 맞지 않는다
            if read.get(a["action_id"], a["revision"]) != a["revision"]:
                notes[a["action_id"]] = "읽는 사이에 바뀜"
        if not rows:
            print("걸려 있는 조치 없음")
            return
        warn = rules.warn_after if rules else timedelta(minutes=30)
        warns = {"account": warn, "ip": max(warn, rules.ip_release_after) if rules else warn}  # IP는 엔진이 풀 때까지 정상이다
        now = datetime.now(KST)  # 읽는 데 걸린 시간까지 넣는다. 앞에서 재면 방금 확인한 조치가 음수로 나온다
        print()
        print_table(("조치", "대상", "상태", "규칙", "경과", "비고"), [_line(a, now, warns[a["target_type"]], notes) for a in rows])
    finally:
        store.close()


def _read_back(book: Playbook, a: dict) -> str:
    """실제 상태를 한 번 읽고, 표에 적을 말을 돌려준다."""
    if not book.policy.covers(a):
        return _elsewhere(a)
    if a["state"] == "active":
        found = book.confirm(a)
        wait = f"{too_early(a)}. 잠시 뒤 다시 봐야 함"
        says = {"present": "방금 확인함", "absent": "엔진 밖에서 풀려 있음", "changed": "읽는 사이에 바뀜", "too_early": wait}
        return says.get(found, "확인하지 못함")
    before = STATES[a["state"]]
    now = datetime.now(KST)  # 읽기 전에 잰다. 30초 전에 읽은 답을 "확인하지 못함"이라고 하지 않는다
    done = book.recheck(a)
    if done is None:
        return "걸려 있지 않음. 엔진이 다시 요청함"
    after = book.store.get_action(f"A-{a['action_id']}")
    if done and after["state"] != "unknown":
        return f"방금 확인함({before}이었음)"
    if not done and after["revision"] != a["revision"]:
        return "읽는 사이에 바뀜"
    if just_asked(a, now):
        return f"{too_early(a)}. 잠시 뒤 다시 봐야 함"
    if a["doing"] == "release" and just_asked(a, now, "releasing_at"):
        return "해제를 요청한 지 30초가 안 돼 아직 모름. 잠시 뒤 다시 봐야 함"
    return "확인하지 못함"


def _elsewhere(a: dict) -> str:
    return f"다른 네트워크 ACL({a['acl_id'] or '모름'})에 있어 엔진이 확인하거나 풀지 않음"


def _line(a: dict, now: datetime, warn: timedelta, notes: dict) -> tuple:
    since = now - _when(a["confirmed_at"] or a["requested_at"] or a["planned_at"])
    note = [notes[a["action_id"]]] if a["action_id"] in notes else []
    if a["state"] in ("active", "unknown", "releasing") and since > warn:
        note.append(f"{warn.total_seconds() // 60:.0f}분 넘게 풀리지 않음")
    if a["state"] in ("planned", "failed", "unknown") and a["error"]:
        note.append(a["error"])
    ended = a["state"] in ("would_act", "failed", "released")
    return (
        f"A-{a['action_id']}", a["target_value"], STATES[a["state"]], a["rule_number"],
        "-" if ended else f"{since.total_seconds() // 60:.0f}분", ", ".join(note),
    )  # fmt: skip


def _release(args: argparse.Namespace) -> None:
    """걸려 있는 조치 하나를 풀고 결과를 기록·알린다."""
    if not args.policy:
        raise Failed(f"정책 파일을 알 수 없음. --policy나 환경 변수 {POLICY_ENV}로 알려 줘야 함")
    rules = policy.load(args.policy)
    if rules.mode != "respond":
        raise Failed("관찰 모드의 정책으로는 해제할 수 없음")
    by, reason = args.by.strip(), args.reason.strip()
    if not by:
        raise Failed("푼 사람이 비었음")
    if reason not in rules.release_reasons:
        raise Failed(f"이유는 {', '.join(rules.release_reasons)} 가운데 하나여야 함")
    store = open_store(args.db)
    try:
        a = store.get_action(args.action)
        if not a:
            raise Failed(f"조치를 찾을 수 없음: {args.action}")
        ref = f"A-{a['action_id']}"
        if a["state"] not in ("active", "unknown"):
            raise Failed(f"해제할 수 없는 상태임: {ref} ({STATES[a['state']]})")
        if a["release_accepted_at"]:
            raise Failed(f"이미 해제가 접수된 조치임: {ref}. {SEE_STATUS}")
        if not rules.covers(a):
            raise Failed(_elsewhere(a))
        module = connect(rules, {a["target_type"]})[a["target_type"]]
        a = store.begin_release(ref, by, reason)
        if not a:
            raise Failed(f"해제를 시작하지 못함(상태가 바뀜): {ref}")
        sent, found = call(module.release, a["target_value"], a["rule_number"], broken="no_answer"), None
        a = store.release_answered(a, sent)
        if sent.status in ("accepted", "no_answer"):
            found = verify(
                module, a["target_value"], a["rule_number"], "absent", rules.verify_attempts, rules.verify_interval_s
            )
        state = store.finish_release(a, sent, found)
        after = store.get_action(ref)
        rule = f" (규칙 {after['rule_number']}번)" if after["rule_number"] is not None else ""
        if state == "released":
            note = " [엔진 밖에서 이미 풀려 있음]" if after["release_path"] == "outside" else ""
            print(f"풀림: {ref} {after['target_value']}{rule}{note}")
            return
        why = (found or sent).error or after["error"]
        tail = f" ({why})" if why else ""
        if state == "unknown" and found:  # 요청은 갔다. 실패로 읽으면 이미 풀린 것을 다시 풀려고 한다
            asked = f"해제를 요청했으나 풀렸는지 확인하지 못함{tail}"
            raise Failed(f"{STATES[state]}: {ref} {after['target_value']}{rule} — {asked}. {SEE_STATUS}")
        raise Failed(f"풀지 못함: {ref} {after['target_value']} — 현재 상태 {STATES[state]}{tail}")
    finally:
        store.close()


def _run_start(args: argparse.Namespace) -> None:
    if not args.name.strip():
        raise Failed("실행의 이름이 비었음")
    store = open_store(args.db)
    try:
        run = store.start_run(args.name.strip())
        left = store.actions_in(*OPEN)  # 시작한 뒤에 봐야 바로 앞에서 저장한 조치도 들어온다
        print(f"시작함: {run['run_id']}. {run['name']} ({run['started_at']}부터)")
        if left:
            names = ", ".join(f"A-{a['action_id']} {a['target_value']}" for a in left)
            print(f"주의: 앞에서 풀지 않은 조치 {len(left)}건이 남아 있음: {names}")
    finally:
        store.close()


def _export(args: argparse.Namespace) -> None:
    """엔진을 끄지 않고 DB를 파일 하나로 내보내고 해시를 적는다."""
    open_store(args.db).close()
    out = args.to / f"engine-{datetime.now(KST):%Y%m%d-%H%M}.db"
    digest = out.with_name(out.name + ".sha256")
    _claim(digest)
    try:
        _claim(out)  # SQLite는 빈 파일에는 내보낸다
    except BaseException:
        digest.unlink()
        raise
    try:
        con = sqlite3.connect(args.db, timeout=5)
        try:
            con.execute("VACUUM INTO ?", (str(out),))
        finally:
            con.close()
        copy = sqlite3.connect(out.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            if (bad := copy.execute("PRAGMA integrity_check").fetchone()[0]) != "ok":
                raise Failed(f"사본이 깨짐: {bad}")
            tables = ("events", "decisions", "actions")
            counts = [copy.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in tables]
        finally:
            copy.close()
        value = hashlib.sha256(out.read_bytes()).hexdigest()
        digest.write_text(f"{value}  {out.name}\n", encoding="utf-8", newline="\n")
    except BaseException:
        _remove(out)
        digest.unlink()
        raise
    print(f"{out}\n경보 {counts[0]}건, 판단 {counts[1]}건, 조치 {counts[2]}건\nSHA-256 {value}")


def _report(args: argparse.Namespace) -> None:
    """내보낸 DB 사본과 수동 증거 파일로 대응 기록 HTML 보고서를 만든다."""
    data = report.generate(
        args.source,
        args.out,
        run_id=args.run_id,
        evidence_paths=args.evidence,
        title=args.title,
    )
    bad = sum(1 for item in data.evidence if item.status in ("mismatch", "missing"))
    tail = f" (무결성 이상 {bad}건)" if bad else ""
    real = sum(1 for a in data.actions if a["state"] != "would_act")
    would = len(data.actions) - real
    would_part = f", 미실행 {would}건" if would else ""
    print(
        f"{args.out}\n"
        f"실행 {data.run['run_id']}. {data.run['name']} — "
        f"판단 {len(data.decisions)}건, 조치 {real}건{would_part}, "
        f"알림 {len(data.notices)}건, 증거 {len(data.evidence)}건{tail}"
    )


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

    def db_option(c: argparse.ArgumentParser) -> None:
        default = os.environ.get(DB_ENV)
        c.add_argument("--db", type=Path, default=default, help=f"엔진의 DB. 환경 변수 {DB_ENV}로도 줄 수 있다")

    c = sub.add_parser("status", help="걸려 있는 조치를 보여 준다. 결과 불명인 조치는 한 번 읽어 확정한다")
    db_option(c)
    c.add_argument("--policy", type=Path, default=os.environ.get(POLICY_ENV), help="실제 상태를 읽을 때 쓰는 정책 파일")
    c.add_argument("--check", action="store_true", help="조치됨도 모두 실제 상태와 대조한다. 메신저 서버에 조회 기록이 남는다")
    c.add_argument("--all", action="store_true", help="끝난 조치와 '미실행'도 보여 준다")
    c.set_defaults(run=_status)

    c = sub.add_parser("release", help="걸려 있는 IP 차단이나 계정 정지를 푼다")
    db_option(c)
    c.add_argument("--policy", type=Path, default=os.environ.get(POLICY_ENV), help="해제에 쓸 대응 모드 정책 파일")
    c.add_argument("action", help="조치 번호. 예: A-12")
    c.add_argument("--by", required=True, help="푼 사람")
    c.add_argument("--reason", required=True, help="푼 이유. 정책 파일의 release.reasons 가운데 하나")
    c.set_defaults(run=_release)

    c = sub.add_parser("run", help="테스트 실행을 다룬다").add_subparsers(required=True, metavar="명령")
    c = c.add_parser("start", help="새 테스트 실행을 시작한다. 이보다 먼저 난 경보로는 조치하지 않는다")
    db_option(c)
    c.add_argument("name", help="실행의 이름. 예: '2차 테스트'")
    c.set_defaults(run=_run_start)

    c = sub.add_parser("export", help="엔진을 끄지 않고 DB를 파일 하나로 내보내고 해시를 적는다")
    db_option(c)
    c.add_argument("--to", type=Path, required=True, help="사본을 놓을 폴더. 미리 있어야 한다")
    c.set_defaults(run=_export)

    c = sub.add_parser("report", help="내보낸 DB 사본과 수동 증거로 대응 기록 HTML 보고서를 만든다")
    c.add_argument("--from", dest="source", type=Path, required=True, help="내보낸 DB 사본. 읽기만 한다")
    c.add_argument("--out", type=Path, required=True, help="생성할 HTML 파일 경로")
    c.add_argument("--run", dest="run_id", type=int, help="보고서에 담을 테스트 실행 번호. 생략하면 마지막 실행")
    c.add_argument(
        "--evidence",
        type=Path,
        action="append",
        default=[],
        help="함께 담을 수동 수집 증거(파일, 폴더, .sha256이나 SHA256SUMS 목록). 여러 번 줄 수 있다",
    )
    c.add_argument("--title", help="보고서 제목")
    c.set_defaults(run=_report)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    try:
        args.run(args)
        return 0
    except policy.PolicyError as e:
        for problem in e.problems:
            print(f"정책 파일이 틀림: {problem}", file=sys.stderr)
        return 2
    except (Failed, report.ReportError, sqlite3.Error, OSError) as e:
        print(f"끝내지 못함: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
