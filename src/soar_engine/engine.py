"""엔진의 반복. 0.5초마다 inbox를 확인해 경보를 저장하고, 정책이 있으면 판단한다.

종료 코드: 0 정상, 1 DB나 inbox를 열지 못함(기다리면 풀릴 수 있음), 2 설정이 틀림(다시 켜도 같음).
"""

import argparse
import logging
import signal
import sqlite3
import time
from collections import Counter
from pathlib import Path

from soar_engine import policy
from soar_engine.ingest import Ingestor
from soar_engine.playbook import Playbook
from soar_engine.store import Store

log = logging.getLogger("soar_engine")
INTERVAL_S = 0.5
RETRY_S = 5.0  # DB나 inbox에 닿지 못했을 때 쉬는 시간


class Stop:
    """종료 신호를 받았는지. 신호 처리 중에는 값만 바꾼다."""

    requested = False

    def request(self, *_: object) -> None:
        self.requested = True

    def wait(self, seconds: float) -> None:
        until = time.monotonic() + seconds
        while not self.requested and (left := until - time.monotonic()) > 0:
            time.sleep(min(left, INTERVAL_S))


def run(ingestor: Ingestor, playbook: Playbook | None, stop: Stop) -> None:
    while not stop.requested:
        wait = INTERVAL_S
        try:
            ingestor.poll(lambda: stop.requested)
            if playbook:
                playbook.step(lambda: stop.requested)
        except (sqlite3.Error, OSError) as e:
            # 저장하지 못한 파일은 inbox에, 판단하지 못한 경보는 DB에 그대로 있으므로 기다렸다가 다시 한다
            log.error("저장하지 못함. %.0f초 뒤 다시 함: %s: %s", RETRY_S, type(e).__name__, e)
            wait = RETRY_S
        stop.wait(wait)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="soar-engine", description="Wazuh 경보 파일을 받아 저장하고 판단한다")
    p.add_argument("--inbox", type=Path, help="경보 파일이 놓이는 폴더")
    p.add_argument("--db", type=Path, help="SQLite DB 파일. 없으면 만든다")
    p.add_argument("--policy", type=Path, help="정책 파일. 주지 않으면 받아서 저장만 한다")
    p.add_argument("--check", action="store_true", help="정책 파일만 확인하고 끝낸다")
    p.add_argument("--once", action="store_true", help="지금 있는 파일만 처리하고 끝낸다")
    args = p.parse_args(argv)
    if args.check and not args.policy:
        p.error("--check에는 --policy가 필요함")
    if not args.check and not (args.inbox and args.db):
        p.error("--inbox와 --db가 필요함")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    rules = None
    if args.policy:
        try:
            rules = policy.load(args.policy)
            if rules.mode == "respond":
                raise policy.PolicyError(["mode: 대응 모드는 아직 만들지 않음"])
        except policy.PolicyError as e:
            for problem in e.problems:
                log.error("정책 파일이 틀림: %s", problem)
            return 2
        log.info("정책: %s, 판 %s (%s), 모드 %s", rules.name, rules.version, rules.digest, rules.mode)
        if args.check:
            return 0

    try:
        store = Store(args.db)
        ingestor = Ingestor(args.inbox, store)
        playbook = Playbook(store, rules) if rules else None
        if playbook:
            store.note("engine_start", f"모드 {rules.mode}, 정책 {rules.version} ({rules.digest})")
    except (sqlite3.Error, OSError) as e:
        log.error("시작하지 못함: %s: %s", type(e).__name__, e)
        return 1
    try:
        if args.once:
            c = ingestor.poll()
            log.info("새로 저장 %d, 중복 %d, 깨짐 %d, 남김 %d", c.saved, c.duplicate, c.bad, c.skipped)
            if playbook:
                done = playbook.step()
                log.info("판단 %d건: %s", done.total(), _summary(done))
            return 0
        stop = Stop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, stop.request)
        log.info("시작: inbox %s, DB %s", args.inbox, args.db)
        run(ingestor, playbook, stop)
        log.info("종료")
        return 0
    except (sqlite3.Error, OSError) as e:
        log.error("저장하지 못함: %s: %s", type(e).__name__, e)
        return 1
    finally:
        store.close()


def _summary(done: Counter) -> str:
    return ", ".join(f"{outcome}/{reason} {n}" for (outcome, reason), n in sorted(done.items())) or "없음"
