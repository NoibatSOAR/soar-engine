"""엔진의 반복. 0.5초마다 inbox를 확인해 경보를 저장하고, 정책이 있으면 판단하고 조치하고 알린다.

종료 코드: 0 정상, 1 DB나 inbox를 열지 못함(기다리면 풀릴 수 있음), 2 설정이 틀림(다시 켜도 같음).
"""

import argparse
import importlib
import logging
import os
import signal
import sqlite3
import time
from collections import Counter
from pathlib import Path

from soar_engine import msgacct, policy
from soar_engine.blocker import BlockModule, where
from soar_engine.ingest import Ingestor
from soar_engine.notify import Notifier
from soar_engine.playbook import Playbook
from soar_engine.store import OBSERVING, OPEN, Store, is_ours, stamp

log = logging.getLogger("soar_engine")
INTERVAL_S = 0.5
TOKEN_ENV = "MSG_ENGINE_TOKEN"  # 메신저 API의 토큰. 정책 파일이나 명령줄에 적지 않는다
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


def run(ingestor: Ingestor, playbook: Playbook | None, stop: Stop, notifier: Notifier | None = None) -> None:
    # 하나씩 따로 한다. inbox를 읽지 못해도 이미 저장한 경보는 오래되기 전에 판단해야 한다
    parts = [ingestor.poll, *([playbook.step] if playbook else [])]
    if notifier:
        parts.append(lambda stopping: notifier.step(stopping, judged=wait == INTERVAL_S))  # 앞의 둘이 실패했으면 RETRY_S다
    while not stop.requested:
        wait = INTERVAL_S
        for part in parts:
            try:
                part(lambda: stop.requested)
            except (sqlite3.Error, OSError) as e:
                # 저장하지 못한 파일은 inbox에, 판단하지 못한 경보와 보내지 못한 알림은 DB에 있으므로 기다렸다가 다시 한다
                log.error("저장하지 못함. %.0f초 뒤 다시 함: %s: %s", RETRY_S, type(e).__name__, e)
                wait = RETRY_S
            except Exception as e:
                # 하나가 고장 나도 나머지는 계속한다. 여기서 꺼지면 다시 켜질 때마다 같은 곳에서 또 꺼진다
                log.error("예상 밖의 오류. %.0f초 뒤 다시 함: %s (%s)", RETRY_S, type(e).__name__, where(e))
                wait = RETRY_S
        stop.wait(wait)
    if notifier:
        notifier.finish()


def connect(rules: policy.Policy, kinds: set[str]) -> dict[str, BlockModule]:
    """대상 종류(ip, account)마다 부를 모듈을 만든다. 설정이 틀렸으면 PolicyError. 아직 아무 요청도 보내지 않는다."""
    modules: dict[str, BlockModule] = {}
    problems = []
    if "account" in kinds:
        try:
            modules["account"] = msgacct.MessengerAccounts(
                rules.api_host, rules.api_port, rules.api_ca_file, os.environ.get(TOKEN_ENV, ""), rules.api_timeout_s
            )
        except (OSError, ValueError) as e:  # 인증서 파일이 없거나 읽을 수 없음, 토큰이 없음
            problems.append(f"메신저 API를 준비하지 못함({rules.api_ca_file}, 환경 변수 {TOKEN_ENV}): {e}")
    if "ip" in kinds:
        try:
            modules["ip"] = importlib.import_module("soar_engine.nacl").connect(rules.acl_id, rules.region)
        except Exception as e:  # 모듈이 없거나 AWS 설정이 틀림
            problems.append(f"IP 차단 모듈을 준비하지 못함: {type(e).__name__}: {e}")
    if problems:
        raise policy.PolicyError(problems)
    return modules


def connect_left(store: Store, rules: policy.Policy | None, modules: dict[str, BlockModule]) -> None:
    """막아 둔 IP가 남아 있는데 IP를 막지 않는 설정으로 켰으면, 풀 수 있게 IP 모듈도 준비한다. 못 하면 사람에게 알린다."""
    # planned는 아직 요청하지 않아 막히지 않았다
    left = [a for a in store.actions_in(*OPEN) if a["target_type"] == "ip" and a["state"] != "planned"]
    ready = bool(rules and rules.mode == "respond" and rules.acl_id and rules.region)
    if ready and (away := [a for a in left if not rules.covers(a)]):
        left = [a for a in left if rules.covers(a)]
        names = ", ".join(
            f"A-{a['action_id']} {a['target_value']} ({a['acl_id'] or 'ACL 모름'}, 규칙 {a['rule_number']}번)" for a in away
        )
        _tell_left(store, f"[알림] 지금 설정과 다른 네트워크 ACL에 막아 둔 IP {len(away)}개는 엔진이 풀지 않습니다."
                   f" acl_id를 되돌려 켜거나 AWS에서 규칙을 지우세요: {names}")  # fmt: skip
    if not left or "ip" in modules:
        return
    if ready:
        try:
            modules |= connect(rules, {"ip"})
            return
        except policy.PolicyError as e:
            log.error("남은 IP 차단을 풀 준비를 하지 못함: %s", e)
    names = ", ".join(f"A-{a['action_id']} {a['target_value']}" for a in left)
    _tell_left(store, f"[알림] 엔진이 막아 둔 IP {len(left)}개를 지금 설정으로는 엔진이 풀지 못합니다. 사람이 풀어야 합니다: {names}")


def _tell_left(store: Store, body: str) -> None:
    log.warning("%s", body)
    store.add_notice({"created_at": stamp(), "reason": "not_released", "body": body, "bundle": 0}, once=True)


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

    rules, modules = None, {}
    if args.policy:
        try:
            rules = policy.load(args.policy)
            if rules.mode == "respond":
                modules = connect(rules, {"account", "ip"} if rules.blocks_ip else {"account"})
        except policy.PolicyError as e:
            for problem in e.problems:
                log.error("정책 파일이 틀림: %s", problem)
            return 2
        log.info("정책: %s, 판 %s (%s), 모드 %s", rules.name, rules.version, rules.digest, rules.mode)
        if args.check:
            return 0

    try:
        if args.db.is_file() and not is_ours(args.db, empty=True):
            log.error("엔진의 DB가 아님: %s", args.db)
            return 2
        store = Store(args.db)
        if rules and rules.mode == "observe":
            store.quiet = OBSERVING
        ingestor = Ingestor(args.inbox, store)
        connect_left(store, rules, modules)
        playbook = Playbook(store, rules, modules) if rules else None
        notifier = Notifier(store, modules.get("account"), rules.notice_window) if rules else None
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
                log.info("알림 %d건 보냄", notifier.drain())
            return 0
        stop = Stop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, stop.request)
        log.info("시작: inbox %s, DB %s", args.inbox, args.db)
        run(ingestor, playbook, stop, notifier)
        log.info("종료")
        return 0
    except (sqlite3.Error, OSError) as e:
        log.error("저장하지 못함: %s: %s", type(e).__name__, e)
        return 1
    except Exception as e:
        log.error("예상 밖의 오류로 끝남: %s (%s)", type(e).__name__, where(e))
        return 1
    finally:
        store.close()


def _summary(done: Counter) -> str:
    return ", ".join(f"{outcome}/{reason} {n}" for (outcome, reason), n in sorted(done.items())) or "없음"
