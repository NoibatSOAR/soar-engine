"""쌓인 알림(notices)을 메신저의 관제 방으로 보낸다.

한 번 불릴 때 메시지 하나만 보낸다. 엔진이 0.5초마다 부르므로 메신저의 한도(10초에 20건)를 넘지 않는다.
답은 다른 스레드에서 기다리고 다음에 불릴 때 적는다. 메신저가 느려도 판단과 IP 차단이 밀리지 않는다. DB는 엔진의 스레드에서만 쓴다.
보내지 못한 알림은 DB에 남아 있다가 다시 나간다.
"""

import logging
import time
from collections.abc import Callable
from concurrent.futures import Executor, Future, ThreadPoolExecutor
from datetime import datetime, timedelta

from soar_engine.blocker import where
from soar_engine.msgacct import MessengerAccounts
from soar_engine.store import KST, Store, stamp

log = logging.getLogger("soar_engine.notify")

RETRY_S = 10.0  # 보내지 못했을 때 쉬는 시간. 메신저가 횟수를 세는 창과 같다
MAX_TEXT = 1000  # 메신저가 받는 글자 수
TARGETS = 10  # 상한을 넘은 대상을 묶어 보낼 때 글에 적는 이름의 수
IN_A_ROW = 9  # 조치 결과를 이만큼 이어서 보냈으면 묶는 알림도 하나 보낸다. 조치 결과가 끊이지 않아도 밀려나지 않게 한다
BROKEN_MAX = 3  # 같은 알림에서 예외가 이만큼 이어서 나면 넘어간다. 두면 뒤의 알림이 모두 막힌다
ONCE_MAX = 20  # --once에서 한꺼번에 보내는 수. 메신저의 한도와 같다


class Notifier:
    def __init__(self, store: Store, api: MessengerAccounts | None, window: timedelta, pool: Executor | None = None):
        """api가 없으면 관찰 모드다. 아무것도 보내지 않는다."""
        self.store, self.api, self.window = store, api, window
        self._before: int | None = store.last_decision()  # 켜지기 전의 마지막 판단. 켜졌다는 알림을 적고 나면 None
        self._pool = pool or ThreadPoolExecutor(1, "notice")
        self._asked: tuple[str, int, Future] | None = None  # 보내고 답을 기다리는 것: 이름, 묶는 알림인지, 답
        self._wait_until = 0.0
        self._failing = False
        self._in_a_row = 0
        self._broken = ("", 0)  # 예외를 낸 알림의 이름과 이어서 낸 횟수

    def step(self, stopping: Callable[[], bool] = lambda: False, judged: bool = True) -> bool:
        """앞에 보낸 것의 답이 왔으면 적고 다음 하나를 보낸다. 올라간 것을 적었으면 True. DB 오류는 그대로 올린다.

        judged는 이번 바퀴의 수집과 판단이 오류 없이 끝났는지다. 처음으로 그렇게 됐을 때 켜졌다는 알림을 적는다.
        그 전에 적으면 켜면서 본 오래된 경보의 수가 빠진다.
        """
        if self._before is not None and judged:
            self.store.add_notice(_started_notice(self.store.count_stale(self._before)))
            self._before = None
        done = self._collect()
        if not stopping():
            self._ask()
        return self._collect() or done

    def finish(self) -> None:
        """보내던 것이 있으면 답을 기다려 적는다. 엔진이 꺼질 때 부른다."""
        self._collect(wait=True)

    def drain(self) -> int:
        """지금 보낼 수 있는 것을 모두 보내고 그 수를 돌려준다. 하나라도 못 보내면 멈춘다."""
        sent = 0
        while sent < ONCE_MAX:
            self._ask()
            if not self._collect(wait=True):
                break
            sent += 1
        return sent

    def _ask(self) -> None:
        if self._asked or not self.api or time.monotonic() < self._wait_until:
            return
        now = datetime.now(KST)
        rows = self.store.next_notices(stamp(now - self.window), stamp(now), self._in_a_row >= IN_A_ROW)
        if not rows:
            return
        name = rows[0]["sent_as"]
        try:
            text = text_of(rows)
        except Exception as e:
            self._broke(name, e)
            return
        try:
            self._asked = name, rows[0]["bundle"], self._pool.submit(self.api.post, name, text)
        except Exception as e:  # 스레드를 만들지 못했다. 이 알림의 탓이 아니므로 횟수를 세지 않는다
            # 맡긴 일이 남아 있어, 그대로 쓰면 스레드가 생겼을 때 밀린 것이 한꺼번에 나간다
            self._pool.shutdown(wait=False, cancel_futures=True)
            self._pool = ThreadPoolExecutor(1, "notice")
            self._later(f"{type(e).__name__} ({where(e)})")

    def _collect(self, wait: bool = False) -> bool:
        """답이 왔으면 적는다. 올라갔으면 True. 적다가 DB 오류가 나면 다음에 같은 이름과 글로 다시 보낸다."""
        if not self._asked or not (wait or self._asked[2].done()):
            return False
        (name, bundle, future), self._asked = self._asked, None
        if e := future.exception():
            self._broke(name, e)
            return False
        answer, self._broken = future.result(), ("", 0)
        if answer.message_id is not None:
            self.store.close_notices(name, answer.message_id)
            self._in_a_row = 0 if bundle else self._in_a_row + 1
            if self._failing:
                log.info("알림을 다시 보낼 수 있음")
            self._failing = False
            return True
        if answer.never:  # 두면 뒤의 알림이 모두 막힌다
            log.error("메신저가 받지 않는 알림이라 보내지 않음: %s (%s)", name, answer.error)
            self.store.close_notices(name, skipped=answer.error)
            return False
        self._later(answer.error)
        return False

    def _later(self, why: str) -> None:
        if not self._failing:
            log.error("알림을 보내지 못함. %.0f초마다 다시 함: %s", RETRY_S, why)
        self._failing, self._wait_until = True, time.monotonic() + RETRY_S

    def _broke(self, name: str, e: BaseException) -> None:
        """글을 만들거나 보내다가 예외가 났다. 다시 해 보고, 같은 알림에서 이어지면 이유를 적고 넘어간다."""
        why, count = f"{type(e).__name__} ({where(e)})", self._broken[1] + 1 if self._broken[0] == name else 1
        self._broken = name, count
        self._later(why)
        if count >= BROKEN_MAX:
            log.error("오류가 %d번 이어져 보내지 않음: %s (%s)", count, name, why)
            self.store.close_notices(name, skipped=f"오류 {count}번: {why}")


def text_of(rows: list[dict]) -> str:
    """관제 방에 올릴 글. 늦게 나가도 언제 일인지 알 수 있게 알림이 생긴 시각을 붙이고, 여럿이면 건수도 붙인다.

    같은 줄에서는 늘 같은 글이 나와야 한다. 다시 보낼 때 글이 다르면 메신저가 거절하므로 지금 시각은 쓰지 않는다.
    """
    first, last = (_when(r["created_at"]) for r in (rows[0], rows[-1]))
    more = f"\n알림이 생긴 시각 {last}"
    if len(rows) > 1:
        more = f"\n이유가 같은 알림 {len(rows)}건을 묶음({first}~{last}). 위는 마지막 것"
        targets = list(dict.fromkeys(r["target_value"] for r in reversed(rows) if r["target_value"]))
        if rows[0]["reason"] == "limit" and len(targets) > 1:  # 사람이 봐야 한다. 늦게 나가면 그 사이에 조치된 것도 있다
            names = ", ".join(targets[:TARGETS]) + (" 등" if len(targets) > TARGETS else "")
            where = "AWS 네트워크 ACL" if rows[0]["target_type"] == "ip" else "메신저 관리자 화면"  # noibatctl에는 조치한 것만 나온다
            more += f"\n그때 조치하지 않은 대상 {len(targets)}개: {names}. 지금 상태는 {where}에서 확인하세요."
    body = rows[-1]["body"]
    room = MAX_TEXT - len(more)
    return (body if len(body) <= room else body[: room - 1] + "…") + more


def _when(at: str) -> str:
    """DB의 시각을 12/29 09:16:40처럼 적는다."""
    return f"{at[5:7]}/{at[8:10]} {at[11:19]}"


def _started_notice(stale: int) -> dict:
    """켜졌다는 알림. 꺼졌다 켜지기를 되풀이해도 5분에 한 번만 나가게 묶는다. 놓친 경보가 있는 것과는 따로 묶는다."""
    text = "[엔진] 엔진이 켜졌습니다."
    if stale:
        text += f" 켜면서 본 경보 {stale}건은 오래되어 기록만 했습니다."
    return {"created_at": stamp(), "reason": "engine_start_missed" if stale else "engine_start", "body": text, "bundle": 1}
