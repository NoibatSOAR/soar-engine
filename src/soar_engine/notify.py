"""쌓인 알림(notices)을 메신저의 관제 방으로 보낸다.

한 번 불릴 때 메시지 하나만 보낸다. 엔진이 0.5초마다 부르므로 메신저의 한도(10초에 20건)를 넘지 않고, 메신저가
답하지 않아도 판단과 조치가 제한 시간보다 오래 밀리지 않는다. 보내지 못한 알림은 DB에 남아 있다가 다시 나간다.
"""

import logging
import time
from collections.abc import Callable
from datetime import datetime, timedelta

from soar_engine.msgacct import MessengerAccounts
from soar_engine.store import KST, OBSERVING, Store, stamp

log = logging.getLogger("soar_engine.notify")

RETRY_S = 10.0  # 보내지 못했을 때 쉬는 시간. 메신저가 횟수를 세는 창과 같다
MAX_TEXT = 1000  # 메신저가 받는 글자 수
TARGETS = 10  # 상한을 넘은 대상을 묶어 보낼 때 글에 적는 이름의 수
ONCE_MAX = 20  # --once에서 한꺼번에 보내는 수. 메신저의 한도와 같다


class Notifier:
    def __init__(self, store: Store, api: MessengerAccounts | None, window: timedelta):
        """api가 없으면 관찰 모드다. 보내지 않고, 나중에 대응 모드로 켰을 때 한꺼번에 나가지 않게 닫아 둔다."""
        self.store, self.api, self.window = store, api, window
        self._before: int | None = store.last_decision()  # 켜지기 전의 마지막 판단. 켜졌다는 알림을 적고 나면 None
        self._wait_until = 0.0
        self._failing = False

    def step(self, stopping: Callable[[], bool] = lambda: False) -> bool:
        """메시지 하나를 보낸다. 보냈으면 True. 첫 번째에는 켜졌다는 알림도 적는다. DB 오류는 그대로 올린다."""
        if self._before is not None:  # 첫 판단이 끝난 뒤에 불리므로 꺼져 있던 동안의 경보 수를 안다
            self.store.add_notice(_started_notice(self.store.count_stale(self._before)))
            self._before = None
        return False if stopping() else self.send()

    def drain(self) -> int:
        """지금 보낼 수 있는 것을 모두 보내고 그 수를 돌려준다. 하나라도 못 보내면 멈춘다."""
        sent = 0
        while sent < ONCE_MAX and self.send():
            sent += 1
        return sent

    def send(self) -> bool:
        if not self.api:
            self.store.close_notices(None, skipped=OBSERVING)
            return False
        if time.monotonic() < self._wait_until:
            return False
        rows = self.store.next_notices(stamp(datetime.now(KST) - self.window))
        if not rows:
            return False
        name = rows[0]["sent_as"]
        answer = self.api.post(name, text_of(rows))
        if answer.message_id is not None:
            self.store.close_notices(name, answer.message_id)
            if self._failing:
                log.info("알림을 다시 보낼 수 있음")
            self._failing = False
            return True
        if answer.never:  # 두면 뒤의 알림이 모두 막힌다
            log.error("메신저가 받지 않는 알림이라 보내지 않음: %s (%s)", name, answer.error)
            self.store.close_notices(name, skipped=answer.error)
            return False
        if not self._failing:
            log.error("알림을 보내지 못함. %.0f초마다 다시 함: %s", RETRY_S, answer.error)
        self._failing, self._wait_until = True, time.monotonic() + RETRY_S
        return False


def text_of(rows: list[dict]) -> str:
    """관제 방에 올릴 글. 늦게 나가도 언제 일인지 알 수 있게 알림이 생긴 시각을 붙이고, 여럿이면 건수도 붙인다.

    같은 줄에서는 늘 같은 글이 나와야 한다. 다시 보낼 때 글이 다르면 메신저가 거절하므로 지금 시각은 쓰지 않는다.
    """
    first, last = (_when(r["created_at"]) for r in (rows[0], rows[-1]))
    more = f"\n알림이 생긴 시각 {last}"
    if len(rows) > 1:
        more = f"\n이유가 같은 알림 {len(rows)}건을 묶음({first}~{last}). 위는 마지막 것"
        targets = list(dict.fromkeys(r["target_value"] for r in reversed(rows) if r["target_value"]))
        if rows[0]["reason"] == "limit" and len(targets) > 1:  # 조치하지 않은 대상이라 사람이 봐야 한다
            names = ", ".join(targets[:TARGETS]) + (" 등" if len(targets) > TARGETS else "")
            more += f"\n조치하지 않은 대상 {len(targets)}개: {names}"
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
        text += f" 꺼져 있던 동안의 경보 {stale}건은 기록만 했습니다."
    return {"created_at": stamp(), "reason": "engine_start_missed" if stale else "engine_start", "body": text, "bundle": 1}
