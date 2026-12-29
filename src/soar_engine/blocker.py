"""차단 모듈의 약속. IP 차단(nacl)과 계정 정지(msgacct)를 엔진이 같은 방법으로 부른다.

실패를 예외로 던지지 않고 Result로 돌려준다. refused는 바뀐 것이 없다고 확실할 때만 쓰고,
조금이라도 모르면 no_answer를 쓴다. 엔진은 no_answer를 받으면 먼저 읽어 보고, 걸려 있지 않을 때만 다시 요청한다.

모듈 안에서도 요청을 다시 보내지 않는다. 라이브러리가 스스로 다시 보내면(boto3의 기본값이 그렇다) 끈다.
첫 요청이 처리됐는데 답만 못 받았을 때 다시 보내면 "이미 있음"으로 거절되어, 막아 놓고 refused로 답하게 된다.
"""

import logging
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Protocol

log = logging.getLogger("soar_engine.blocker")


@dataclass(frozen=True)
class Result:
    """함수 넷의 답.

    lookup:  blocked, not_blocked, unreadable
             IP만 no_free_number, 계정만 protected(정지하지 않는 계정)와 no_account(없거나 승인 전인 계정)
    block:   accepted, already_present(요청하기 전에 남이 이미 걸어 둠), refused, no_answer
    check:   present, absent, unreadable
    release: accepted, already_absent, mismatch, refused, no_answer
    """

    status: str
    rule_number: int | None = None  # 찾은 규칙 번호
    free_number: int | None = None  # lookup의 not_blocked만. 넣을 수 있는 가장 작은 번호
    error: str | None = None  # 거절되거나 읽지 못한 이유. 기록과 알림에만 쓴다
    # lookup의 unreadable과 block의 refused만. 기다렸다 다시 하면 될 수 있는 실패면 적어도 기다릴 초.
    # 권한 없음처럼 다시 해도 같은 실패면 None
    retry_after: float | None = None
    cleared: bool | None = None  # check의 present만. 효과까지 확인했으면 True, 아니면 False, 볼 수 없으면 None
    seen_at: datetime | None = None  # verify가 채운다. 바라던 상태를 처음 읽은 시각
    at: datetime = field(default_factory=lambda: datetime.now().astimezone(), compare=False)  # 이 답을 받은 시각


class BlockModule(Protocol):
    """target은 공인 IPv4 주소나 계정 이름 하나다. 계정에는 규칙 번호가 없어 rule_number가 None이다."""

    def lookup(self, target: str) -> Result: ...

    def block(self, target: str, rule_number: int | None) -> Result: ...

    def check(self, target: str, rule_number: int | None) -> Result: ...

    def release(self, target: str, rule_number: int | None) -> Result: ...


def call(function: Callable[..., Result], *args: object, broken: str) -> Result:
    """모듈의 함수를 부른다. 약속과 달리 예외가 나면 broken 상태로 바꿔, 엔진이 멈추지 않게 한다.

    예외의 글은 로그와 DB에 남기지 않는다. AWS의 권한 오류에는 계정 ID가 든 ARN이 들어 있다.
    """
    try:
        return function(*args)
    except Exception as e:
        name = type(e).__name__
        log.error("차단 모듈에서 예외가 남: %s (%s)", name, where(e, skip=1))
        return Result(broken, error=name)


def where(e: BaseException, skip: int = 0) -> str:
    """예외가 난 곳의 파일 이름과 줄 번호. 라이브러리 안에서 났으면 그것을 부른 엔진의 줄이다.

    skip은 앞에서 뺄 줄 수다. call처럼 늘 같은 줄에서 남의 함수를 부르는 곳은 그 줄을 적어도 알 수 있는 것이 없다.
    빼고 남는 것이 없으면 빼지 않는다.

    예외의 글에는 계정 ID 같은 것이 들어 있을 수 있어, 예상 밖의 예외는 종류와 이것만 남긴다.
    """
    frames = traceback.extract_tb(e.__traceback__)
    frames = frames[skip:] or frames
    if not frames:
        return "위치 모름"
    ours = [f for f in frames if Path(f.filename).parent == Path(__file__).parent]
    mine = ours or [f for f in frames if f.filename == frames[0].filename]
    return f"{Path(mine[-1].filename).name}:{mine[-1].lineno}"


def verify(
    module: BlockModule, target: str, rule_number: int | None, want: str, attempts: int = 5, interval_s: float = 1.0
) -> Result:
    """상태가 want(present 또는 absent)가 될 때까지 다시 읽고, 마지막으로 읽은 답을 돌려준다.

    첫 번째는 바로 읽는다. 돌려받은 상태가 want가 아니면 끝까지 확인하지 못한 것이다.
    """
    last, seen_at = Result("unreadable"), None
    for i in range(attempts):
        if i:
            time.sleep(interval_s)
        now = call(module.check, target, rule_number, broken="unreadable")
        if now.status != "unreadable" or last.status == "unreadable":
            last = now  # 읽지 못한 답으로 앞서 읽은 답을 덮지 않는다
            seen_at = (seen_at or now.at) if now.status == want else None
        if now.status == want and now.cleared is not False:
            break
    return replace(last, seen_at=seen_at)
