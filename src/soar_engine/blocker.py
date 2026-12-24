"""차단 모듈의 약속. IP 차단(nacl)과 계정 정지(msgacct)를 엔진이 같은 방법으로 부른다.

실패를 예외로 던지지 않고 Result로 돌려준다. refused는 바뀐 것이 없다고 확실할 때만 쓰고,
조금이라도 모르면 no_answer를 쓴다. 엔진은 no_answer를 받으면 다시 요청하지 않고 읽어서 확인한다.
"""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Result:
    """함수 넷의 답.

    lookup:  blocked, not_blocked, unreadable
             IP만 no_free_number, 계정만 protected(정지하지 않는 계정)와 no_account(없거나 승인 전인 계정)
    block:   accepted, refused, no_answer
    check:   present, absent, unreadable
    release: accepted, already_absent, mismatch, refused, no_answer
    """

    status: str
    rule_number: int | None = None  # 찾은 규칙 번호
    free_number: int | None = None  # lookup의 not_blocked만. 넣을 수 있는 가장 작은 번호
    error: str | None = None  # 거절되거나 읽지 못한 이유. 기록과 알림에만 쓴다
    cleared: bool | None = None  # check의 present만. 효과까지 확인했으면 True, 아니면 False, 볼 수 없으면 None


class BlockModule(Protocol):
    """target은 공인 IPv4 주소나 계정 이름 하나다. 계정에는 규칙 번호가 없어 rule_number가 None이다."""

    def lookup(self, target: str) -> Result: ...

    def block(self, target: str, rule_number: int | None) -> Result: ...

    def check(self, target: str, rule_number: int | None) -> Result: ...

    def release(self, target: str, rule_number: int | None) -> Result: ...
