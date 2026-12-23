"""엔진의 반복. 0.5초마다 inbox를 확인한다. 지금은 경보를 받아 저장하는 것까지 한다."""

import argparse
import logging
import signal
import sqlite3
import time
from pathlib import Path

from soar_engine.ingest import Ingestor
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


def run(ingestor: Ingestor, stop: Stop) -> None:
    while not stop.requested:
        wait = INTERVAL_S
        try:
            ingestor.poll(lambda: stop.requested)
        except (sqlite3.Error, OSError) as e:
            # 저장하지 못한 파일은 inbox에 그대로 있으므로 기다렸다가 다시 한다
            log.error("저장하지 못함. %.0f초 뒤 다시 함: %s: %s", RETRY_S, type(e).__name__, e)
            wait = RETRY_S
        stop.wait(wait)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="soar-engine", description="Wazuh 경보 파일을 받아 저장한다")
    p.add_argument("--inbox", type=Path, required=True, help="경보 파일이 놓이는 폴더")
    p.add_argument("--db", type=Path, required=True, help="SQLite DB 파일. 없으면 만든다")
    p.add_argument("--once", action="store_true", help="지금 있는 파일만 처리하고 끝낸다")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    try:
        store = Store(args.db)
        ingestor = Ingestor(args.inbox, store)
    except (sqlite3.Error, OSError) as e:
        log.error("시작하지 못함: %s: %s", type(e).__name__, e)
        return 1
    try:
        if args.once:
            c = ingestor.poll()
            log.info("새로 저장 %d, 중복 %d, 깨짐 %d, 남김 %d", c.saved, c.duplicate, c.bad, c.skipped)
            return 0
        stop = Stop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, stop.request)
        log.info("시작: inbox %s, DB %s", args.inbox, args.db)
        run(ingestor, stop)
        log.info("종료")
        return 0
    except (sqlite3.Error, OSError) as e:
        log.error("저장하지 못함: %s: %s", type(e).__name__, e)
        return 1
    finally:
        store.close()
