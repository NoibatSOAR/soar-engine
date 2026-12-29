"""저장된 경보마다 기록, 알림, 자동 조치 가운데 하나를 고른다.

judge는 계산만 한다. 경보, 정책, DB에서 읽은 기록, 지금 시각을 받아 결과를 돌려주고
네트워크와 시계를 쓰지 않는다. 그래서 저장된 경보를 나중에 다시 돌려도 같은 답이 나온다.

조치는 조회 → 판단과 "예정" 저장 → "요청함" 저장 → 요청 → 확인 순서로 한다. 저장을 끝낸 뒤에 요청을 보내므로
언제 꺼져도 무엇을 하던 중인지 DB에 남는다. 요청을 보냈으면 다시 켜졌을 때 먼저 읽어서 확정한다.

기다렸다 다시 하면 될 수 있는 실패는 "예정"으로 두고, upkeep이 때가 되면 다시 한다. 자면서 기다리지 않으므로
그동안 다른 경보의 판단과 IP 해제가 이어진다. 요청의 답을 못 받았으면 읽어서 걸려 있지 않을 때만 다시 요청한다.
"""

import ipaddress
import logging
import sqlite3
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from soar_engine.blocker import BlockModule, Result, call, verify, where
from soar_engine.msgacct import NAME
from soar_engine.policy import NO_ACCOUNT_RULE, Policy
from soar_engine.store import (
    APPLY_WAIT,
    KST,
    NOT_RELEASED,
    OPEN,
    StateChanged,
    Store,
    action_notice,
    blocked_again_notice,
    just_asked,
    stamp,
    too_early,
    unsure_notice,
)

log = logging.getLogger("soar_engine.playbook")

RELEASE_WAIT = timedelta(seconds=60)  # 해제 명령이 보통 이 안에 끝난다. 넘으면 도중에 꺼진 것으로 본다
OTHER_ACL = "지금 설정과 다른 네트워크 ACL에 막은 것이라 실제 상태를 확인하지 않음"
NEW_RUN = "요청하기 전에 새 테스트 실행이 시작됨"
AGAIN_S = 60.0  # 결과 불명인 조치를 다시 읽거나, 풀지 못한 IP를 다시 푸는 간격
BACKOFF_S = (5.0, 15.0, 30.0, 60.0)  # 실패한 조치를 다시 하기까지 쉬는 시간. 마지막 것을 되풀이한다

REASONS = {
    "unknown_rule": "코드가 모르는 룰",
    "screen_release": "관리자 화면에서 정지 해제",
    "no_time": "경보가 난 시각을 알 수 없음",
    "stale": "오래된 경보",
    "no_login": "로그인하지 않은 접속",
    "no_target": "조치할 대상이 없음",
    "no_request_id": "요청 식별자가 없어 요청 수를 셀 수 없음",
    "before_release": "마지막으로 풀기 전에 난 경보",
    "below_repeat": "아직 조치할 횟수가 아님",
    "by_policy": "정책에서 알림만 하기로 한 룰",
    "bad_target": "조치할 수 없는 대상",
    "exempt": "엔진이 조치하지 않는 예외 대상",
    "already": "이미 조치한 대상",
    "still_after": "조치한 뒤에도 계속됨",
    "released_outside": "엔진 밖에서 풀려 있음. 다음 경보부터 다시 판단함",
    "state_unreadable": "앞선 조치가 걸려 있는지 확인하지 못해 새로 조치하지 않음",
    "limit": "조치 수의 상한에 닿음",
    "already_outside": "이미 엔진 밖에서 조치됨",
    "no_free_number": "쓸 수 있는 규칙 번호가 없어 막지 못함",
    "lookup_failed": "지금 상태를 읽지 못해 조치하지 않음",
    "repeat": "공격 요청 반복",
    "rule": "한 건으로 조치하는 룰",
    "problem": "경보에서 값을 뽑지 못했거나 믿기 어려움",
    "error": "판단하다가 오류",
}


@dataclass(frozen=True)
class Facts:
    """판단에 쓰는 DB의 기록."""

    run_start: datetime
    released_at: datetime | None = None  # 이 대상을 마지막으로 푼 시각
    requests: list[tuple[str, str, str]] = field(default_factory=list)  # 이 주소의 가까운 웹 공격 요청. requests_near의 답
    open: dict | None = None  # 이 대상에 걸려 있는 조치
    closed_unseen: dict | None = None  # 이 화면 해제로 풀린 것을 모르는 채 닫은 조치
    would: dict | None = None  # 관찰 모드에서 이 실행에 "했을 것"으로 적은 조치
    blocked_ips: int = 0
    suspended: frozenset[str] = frozenset()  # 최근에(policy.suspend_window) 정지한 계정들


@dataclass(frozen=True)
class Verdict:
    outcome: str  # record, notify, would_act, act. read는 실제 상태를 읽은 뒤 다시 판단하라는 뜻이다
    reason: str
    detail: str = ""
    alert_ids: tuple[str, ...] = ()  # 비우면 판단한 경보 하나
    first_at: str | None = None
    closes: str = ""  # 걸려 있는 조치를 풀린 것으로 닫는다. screen은 관리자 화면, outside는 그 밖에서 풀림
    closing: dict | None = None  # 판단할 때 읽은, 걸려 있는 조치. closes가 있으면 이것을 닫는다
    closed_at: datetime | None = None  # outside만. 풀려 있다는 답을 받은 시각


def time_of(event: dict) -> datetime | None:
    """경보가 난 시각. 로그에 찍힌 시각을 쓰고, 못 읽었으면 Wazuh가 경보를 낸 시각을 쓴다.

    로그가 경보보다 늦을 수는 없다. 그렇게 적혀 있으면 로그를 남긴 서버의 시계가 앞선 것이라 경보의 시각을 쓴다.
    """
    return min((_time(t) for t in (event["occurred_at"], event["alerted_at"]) if t), default=None)


def judge(event: dict, policy: Policy, facts: Facts, now: datetime) -> Verdict:
    """위에서부터 보고 처음 맞는 데서 끝난다. 모드는 마지막에 본다."""
    kind, rule, target = event["kind"], event["rule_id"], event["target_value"]
    at = time_of(event)

    if kind == "unknown":
        return Verdict("notify", "unknown_rule")
    if kind == "screen_release":
        return _screen_release(event, facts, at)
    if at is None:
        return Verdict("notify", "no_time")
    if at < facts.run_start:
        return Verdict("record", "stale", "테스트 실행을 시작하기 전의 경보")
    if now - at > policy.stale_after:
        return Verdict("record", "stale", f"난 지 {(now - at).total_seconds():.0f}초 지남")
    if rule == NO_ACCOUNT_RULE:
        return Verdict("notify", "no_login")
    if rule in policy.notify_only_rules and target:
        return Verdict("notify", "by_policy")
    if not target:
        return Verdict("notify", "no_target")
    if kind == "waf" and not event["request_id"]:
        return Verdict("notify", "no_request_id")
    if facts.released_at and at < facts.released_at:
        return Verdict("record", "before_release", f"푼 시각 {stamp(facts.released_at)}")

    reason, detail, near = "rule", "", []
    if kind == "waf":
        near = _burst(facts, at, policy.repeat_window, policy.repeat_count)
        detail = f"{policy.repeat_window.total_seconds():.0f}초 안에 서로 다른 요청 {len(near)}건"
        if len(near) < policy.repeat_count:
            return Verdict("record", "below_repeat", detail)
        reason = "repeat"
    # 무엇을 근거로 했는지는 여기서부터 어느 줄에서 끝나든 남긴다
    evidence = {
        "alert_ids": tuple(r[1] for r in near) or (event["alert_id"],),
        "first_at": near[0][0] if near else stamp(at),
    }

    if {"waf": policy.waf_action, "admin_login": policy.admin_login_action}.get(kind) == "notify":
        return Verdict("notify", "by_policy", detail, **evidence)
    if bad := _bad_target(event):
        return Verdict("notify", "bad_target", bad, **evidence)
    if _is_exempt(event, policy):
        return Verdict("notify", "exempt", detail, **evidence)
    if facts.open:
        outcome, detail = _already(facts.open, policy, at, now)
        return Verdict(outcome, "already", detail, closing=facts.open, **evidence)
    if facts.would:
        return Verdict("record", "already", f"A-{facts.would['action_id']} 했을 것", **evidence)
    if event["target_type"] == "ip" and facts.blocked_ips >= policy.ip_max_active:
        return Verdict("notify", "limit", f"동시에 차단한 주소 {facts.blocked_ips}개", **evidence)
    if event["target_type"] == "account" and target not in facts.suspended:
        if len(facts.suspended) >= policy.max_suspend:
            minutes = f"{policy.suspend_window.total_seconds() / 60:g}"
            detail = f"최근 {minutes}분에 정지한 계정 {len(facts.suspended)}개. 정지하려면 관리자 화면에서 해야 함"
            return Verdict("notify", "limit", detail, **evidence)
    if policy.mode == "respond":
        return Verdict("act", reason, detail, **evidence)
    if event["target_type"] == "account":
        detail = "계정 상태 확인 안 함"  # 메신저에 묻지 않으므로 owner인지, 이미 정지됐는지 모른다
    return Verdict("would_act", reason, detail, **evidence)


def _screen_release(event: dict, facts: Facts, at: datetime | None) -> Verdict:
    """사람이 관리자 화면에서 정지를 풀었다. 엔진이 정지한 계정이면 기록을 닫는다. 오래된 경보여도 한다."""
    action = facts.open
    who = f"푼 사람 {event['actor'] or '모름'}, 주소 {event['src_ip'] or '모름'}"
    if not event["occurred_at"]:  # 경보가 난 시각은 푼 시각보다 늦을 수 있어, 그 사이에 새로 건 조치를 닫게 된다
        return Verdict("notify", "no_time", who)
    if facts.closed_unseen:
        # 발견한 시각이 아니라 실제로 푼 시각으로 고친다. 그 사이에 난 경보는 풀고 나서 난 것이다.
        # 실패로 닫은 것이면 실제로는 정지했던 것이므로 상한에도 세게 된다
        return Verdict("notify", "screen_release", who, closes="screen", closing=facts.closed_unseen)
    if not action:
        return Verdict("record", "screen_release", f"걸려 있는 엔진의 조치가 없음. {who}")
    ours = action["release_accepted_at"]  # 해제 명령으로 이미 풀었다. 그 뒤에 사람이 걸었다가 푼 것이다
    open_now = action["state"] in ("active", "unknown", "releasing")
    if at is None or ours or not open_now or at <= _time(action["requested_at"]):
        return Verdict("record", "screen_release", f"A-{action['action_id']}과 맞지 않음. {who}")
    return Verdict("notify", "screen_release", who, closes="screen", closing=action)


def _burst(facts: Facts, at: datetime, window: timedelta, count: int) -> list[tuple[str, str, str]]:
    """at의 요청을 끼고 window 안에 이어진 서로 다른 요청들. count건이 되면 그 count건, 안 되면 가장 많은 것.

    한 요청의 경보가 여럿이면 하나로 친다. 테스트 실행 전과 풀기 전의 요청은 세지 않는다.
    """
    since = max(facts.run_start, facts.released_at or facts.run_start)
    near = [(t, r) for r in facts.requests if (t := _time(r[0])) >= since]
    best, most = [], 0
    for i, (first, _) in enumerate(near):
        if first > at or most == count:
            break
        seen = set()
        for j in range(i, len(near)):
            t, (_, _, request_id) = near[j]
            if t - first > window:
                break
            seen.add(request_id)
            if t >= at and most < len(seen) <= count:
                best, most = near[i : j + 1], len(seen)
    picked: dict[str, tuple[str, str, str]] = {}
    for _, r in best:
        picked.setdefault(r[2], r)
    return list(picked.values())


def _bad_target(event: dict) -> str:
    if event["target_type"] == "account":
        return "" if NAME.fullmatch(event["target_value"]) else "계정 이름이 될 수 없는 글자"
    ip = ipaddress.ip_address(event["target_value"])
    # is_global은 멀티캐스트에도 참이라 따로 본다
    return "" if ip.version == 4 and ip.is_global and not ip.is_multicast else "공인 IPv4 주소가 아님"


def _is_exempt(event: dict, policy: Policy) -> bool:
    if event["target_type"] == "account":
        return event["target_value"] in policy.exempt_users
    ip = ipaddress.ip_address(event["target_value"])
    return any(ip in net for net in policy.exempt_nets)


def _already(action: dict, policy: Policy, at: datetime, now: datetime) -> tuple[str, str]:
    """이미 조치한 대상의 경보. 조치를 확인한 뒤에 난 것이면 실제로 아직 걸려 있는지 읽어 봐야 한다. 처리와 설명."""
    name, state = f"A-{action['action_id']}", action["state"]
    if state == "planned":
        return "record", f"{name} 조치를 다시 하려고 기다리는 중"
    if state == "active" and at <= _time(action["effect_at"] or action["confirmed_at"]):
        return "record", f"{name} 조치를 확인하기 전의 경보"
    if state == "releasing" and now - _time(action["releasing_at"]) <= RELEASE_WAIT:
        # 해제를 시작한 뒤에 났으면 풀린 뒤의 공격일 수 있다. 어느 쪽인지 아직 모르므로 사람에게 알린다
        return "notify" if at > _time(action["releasing_at"]) else "record", f"{name} 푸는 중"
    if policy.mode == "observe":
        return "record", f"{name} 관찰 모드라 실제 상태는 확인하지 않음"
    if not policy.covers(action):
        return "notify", f"{name} {OTHER_ACL}. 지금 ACL에서는 막혀 있지 않을 수 있음"
    return "read", ""


def _doing(action: dict) -> str:
    """결과를 모르는 요청이 차단(block)인지 해제(release)인지."""
    return action["doing"] if action["state"] == "unknown" else "release" if action["state"] == "releasing" else "block"


def _can_ask(kind: str, found: Result) -> bool:
    """조회한 답이 조치를 요청해도 되는 상태인지."""
    return found.status == "not_blocked" and (kind != "ip" or found.free_number is not None)


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text)


def _overdue(action: dict) -> bool:
    """해제 명령이 끝났어야 할 시간이 지났는지."""
    return datetime.now().astimezone() - _time(action["releasing_at"]) > RELEASE_WAIT



def label(event: dict) -> str:
    """알림에 쓰는 대상 이름. 경보에서 온 글자라 줄을 바꾸는 글자와 긴 이름을 그대로 넣지 않는다."""
    target = event["target_value"]
    if not target:
        return "대상 없음"
    return "".join(c if c.isprintable() else "?" for c in target)[:64]


class Playbook:
    def __init__(self, store: Store, policy: Policy, modules: dict[str, BlockModule] | None = None):
        """modules는 대상 종류(ip, account)마다 부를 모듈. 관찰 모드에서는 받아도 쓰지 않으므로 밖으로 요청하지 않는다."""
        self.store, self.policy = store, policy
        self.modules = (modules or {}) if policy.mode == "respond" else {}
        self.run = store.start_run("첫 실행", only_first=True)
        self._not_before: dict[int, float] = {}  # 조치 번호마다 다시 볼 때(time.monotonic). 껐다 켜면 처음부터 센다
        self._tries: Counter = Counter()  # 조치 번호마다 다시 하기로 한 횟수
        self._no_more: set[int] = set()  # 다시 요청해도 같은 오류가 나는 조치. 읽기만 한다
        self._looked: dict[int, tuple[int, datetime, str, str]] = {}  # 조치를 읽은 때의 revision과 시각, 그때의 이유와 설명
        self._broken: dict[int, float] = {}  # recover가 예외를 낸 조치를 다시 볼 때

    def _module(self, a: dict) -> BlockModule | None:
        """이 조치를 읽고 풀 수 있는 모듈. 관찰 모드이거나 지금 설정과 다른 네트워크 ACL에 있으면 None."""
        return self.modules.get(a["target_type"]) if self.policy.covers(a) else None

    def step(self, stopping: Callable[[], bool] = lambda: False) -> Counter:
        """아직 판단하지 않은 경보를 저장한 순서대로 모두 판단한다. DB 오류는 그대로 올린다."""
        done: Counter = Counter()
        self.recover()
        while not stopping():
            self.upkeep()  # 경보가 많이 쌓여 있어도 밀리지 않게 사이사이에 한다
            if not (event := self.store.next_event()):
                break
            result = self.handle(event)
            if result[0] != "again":
                done[result] += 1
        return done

    def handle(self, event: dict, now: datetime | None = None) -> tuple[str, str]:
        """경보 한 건을 판단하고 저장한다. 처리와 이유를 돌려준다."""
        now = now or datetime.now().astimezone()
        try:
            return self._handle(event, now)
        except StateChanged:
            return "again", "state_changed"  # 판단을 저장하지 않았으므로 새 상태로 다시 판단한다
        except Exception as e:
            if _is_db_down(e):
                raise
            # 여기서 꺼지면 다시 켜질 때마다 같은 경보에서 꺼져 뒤의 경보가 모두 막힌다
            why = f"{type(e).__name__}, {where(e)}"
            log.error("판단하다가 오류: 경보 %s (%s)", event["alert_id"], why)
            v = Verdict("notify", "error", why)
            if self.store.is_decided(event["alert_id"]):  # 조치하던 중이었다. 조치는 다음에 읽어서 확정한다
                self.store.add_notice(self._notice(event, v, now))
                return v.outcome, v.reason
            return self._save(event, v, now)

    def _handle(self, event: dict, now: datetime) -> tuple[str, str]:
        self.run = self.store.current_run()  # noibatctl이 새 실행을 시작했을 수 있다
        self._drop_called_off(event)
        for _ in range(5):
            v = judge(event, self.policy, self._facts(event, now), now)
            if v.outcome == "act":
                return self._act(event, v, now)
            if v.outcome == "read":
                v = self._look(event, v)
            elif v.closes == "screen":
                v = self._look_released(v)
            if v:
                return self._save(event, v, now)
        return self._save(event, Verdict("notify", "state_unreadable"), now)

    def _drop_called_off(self, event: dict) -> None:
        """이 대상에 기다리는 조치가 있는데 이제 하지 않을 것이면 먼저 닫는다. 두면 새 경보가 "이미 조치한 대상"이 되어 묻힌다."""
        a = self.store.open_action(event["target_type"], event["target_value"]) if event["target_value"] else None
        if a and a["state"] == "planned" and self._module(a) and (why := self._called_off(a)):
            self._give_up(a, why)

    # ---- 조치. 대응 모드에서만 온다
    def _act(self, event: dict, v: Verdict, now: datetime) -> tuple[str, str]:
        kind, target = event["target_type"], event["target_value"]
        found = self._lookup(kind, target)
        ready = _can_ask(kind, found)
        if not ready and found.retry_after is None:
            outcome, reason = {
                "blocked": ("record", "already_outside"),
                "protected": ("notify", "exempt"),
                "no_account": ("notify", "bad_target"),
                "no_free_number": ("notify", "no_free_number"),
            }.get(found.status, ("notify", "lookup_failed"))
            detail = ", ".join(x for x in (v.detail, found.error) if x)
            return self._save(event, replace(v, outcome=outcome, reason=reason, detail=detail), now)

        action = self._new_action(event, v, "planned", now)
        if ready:
            action |= {"rule_number": found.free_number, "before_state": found.status}
        if kind == "ip":
            action |= {"acl_id": self.policy.acl_id, "region": self.policy.region}
        action = self.store.get_action(f"A-{self._write(event, v, now, action)}")
        wait = self._request(action) if ready else self._later(action, found)
        if wait is not None:
            self._not_before[action["action_id"]] = time.monotonic() + wait
        return v.outcome, v.reason

    def _lookup(self, kind: str, target: str) -> Result:
        """조치하기 전에 지금 상태를 읽는다. 방금 푼 규칙이 아직 보이는 것은 옛 답이므로 다시 읽게 한다."""
        found = call(self.modules[kind].lookup, target, broken="unreadable")
        if kind == "ip" and found.status == "blocked" and self.store.just_released(target, found.rule_number):
            return Result("unreadable", error="방금 푼 규칙이 아직 보임", retry_after=0.0)
        return found

    def _request(self, a: dict, **fields: object) -> float | None:
        """예정이거나 걸려 있지 않은 조치를 요청하고 확인한다. 기다렸다 다시 할 것이면 그때까지의 초를 돌려준다."""
        change = self.store.change_state
        if not self.store.begin_request(a, **fields):  # 새 실행보다 먼저 난 경보로는 조치하지 않는다
            if a["state"] == "planned":
                self._give_up(a, NEW_RUN)
            return None
        module, a = self.modules[a["target_type"]], self.store.get_action(f"A-{a['action_id']}")
        sent = call(module.block, a["target_value"], a["rule_number"], broken="no_answer")
        a = self.store.get_action(f"A-{a['action_id']}")
        if sent.status == "already_present" and not a["doing"]:
            # 조회한 뒤에 사람이 먼저 걸었다. 엔진의 조치로 적으면 그 사람의 것을 풀게 된다
            why = "[이미 조치됨] {} 하려 했으나 그 사이에 엔진 밖에서 먼저 조치했습니다."
            change(a, "failed", action_notice(a, "already_outside", "block", why), error="그 사이에 엔진 밖에서 조치됨")
        elif sent.status == "refused" and sent.retry_after is not None:
            return self._later(a, sent)
        elif sent.status == "refused" and a["doing"]:  # 앞서 답을 못 받은 요청이 늦게 보일 수 있어 닫지 않고 읽기만 한다
            self._no_more.add(a["action_id"])
            change(a, "unknown", error=sent.error)
        elif sent.status == "refused":
            why = f"[실패] {{}} 하지 못했습니다. {sent.error or '거절됨'}"
            change(a, "failed", action_notice(a, "failed", "block", why), error=sent.error)
        else:
            if sent.status == "accepted":  # 확인하지 못한 채 풀려도 걸었던 것은 사실이라 상한에 세야 한다
                a = self.store.set_time(a, "accepted_at", sent.at)
            self.settle(a, self.policy.verify_attempts)
        return None

    def _later(self, a: dict, result: Result) -> float:
        """기다렸다 다시 하기로 하고 이유를 적는다. 다시 할 때까지의 초를 돌려준다. 알림은 처음 한 번만 남긴다."""
        error, tried = result.error or "실패함", self._tries[a["action_id"]]
        self._tries[a["action_id"]] += 1
        fields = {"error": error}
        if a["doing"] and self._number_taken(a):
            fields["doing"] = None  # 그 번호에 다른 IP가 들어갔으니 앞의 요청은 걸리지 않았다. 새 번호로 처음부터 한다
        elif a["doing"]:  # 답을 못 받은 요청이 앞에 있다. 상태를 읽어 보고 다시 요청해야 한다
            self.store.change_state(a, "unknown", error=error)
            # 메신저가 아주 긴 시간을 알려 줘도 상태는 계속 읽는다
            return min(max(AGAIN_S, result.retry_after), self.policy.stale_after.total_seconds())
        until, note = _time(a["planned_at"]) + self.policy.stale_after, None
        if a["error"] is None:
            text = f"[다시 하는 중] {{}} 아직 하지 못했습니다. {error}. {until.astimezone(KST):%H:%M:%S}까지 다시 합니다."
            note = action_notice(a, "retrying", "block", text)
        self.store.change_state(a, "planned", note, **fields)
        left = (until - datetime.now().astimezone()).total_seconds()  # 끝날 때가 되면 바로 끝맺는다
        return min(max(BACKOFF_S[min(tried, len(BACKOFF_S) - 1)], result.retry_after), max(left, 0.0))

    def _number_taken(self, a: dict) -> bool:
        """이 조치의 규칙 번호를 다른 IP가 차지하고 있는지. 번호 하나에는 규칙이 하나뿐이라, 그러면 앞의 요청은 걸리지 않았다.

        기록만 보면 안 된다. 그 IP의 규칙을 사람이 지웠으면 그 번호에 있는 것은 답을 못 받은 내 규칙일 수 있다.
        """
        if not (other := self.store.number_user(a)):
            return False
        module = self.modules["ip"]
        return call(module.check, other["target_value"], other["rule_number"], broken="unreadable").status == "present"

    def _try(self, a: dict) -> float | None:
        """예정으로 남은 조치를 다시 해 본다. 또 기다려야 하면 그때까지의 초를 돌려준다."""
        if why := self._called_off(a):
            self._give_up(a, why)
            return None
        kind, found = a["target_type"], self._lookup(a["target_type"], a["target_value"])
        if _can_ask(kind, found):
            return self._request(a, rule_number=found.free_number, before_state=found.status)
        if found.retry_after is not None:
            return self._later(a, found)
        if found.status == "blocked":
            text = "[이미 조치됨] {} 하려 했으나 이미 엔진 밖에서 조치돼 있습니다."
            note = action_notice(a, "already_outside", "block", text)
            self.store.change_state(a, "failed", note, error="이미 엔진 밖에서 조치됨")
        else:
            self._give_up(a, found.error or found.status)
        return None

    def _give_up(self, a: dict, why: str) -> None:
        note = action_notice(a, "failed", "block", f"[실패] {{}} 하지 않았습니다. {why}")
        self.store.change_state(a, "failed", note, error=why)

    def _called_off(self, a: dict) -> str:
        """기다리는 사이에 하지 않아야 할 까닭이 생겼으면 그 이유. 껐다 켜며 정책이 바뀌었을 수도 있다."""
        now, policy = datetime.now().astimezone(), self.policy
        if now - _time(a["planned_at"]) >= policy.stale_after:
            minutes = f"{policy.stale_after.total_seconds() / 60:g}"
            return f"{minutes}분 안에 하지 못함. 마지막 이유: {a['error'] or '요청 전에 꺼짐'}"
        if a["run_id"] != self.store.current_run()["run_id"]:
            return NEW_RUN
        if _is_exempt(a, policy):
            return REASONS["exempt"]
        if not (event := self.store.event_of(a)):  # 어느 룰인지 모르면 지금 정책이 허락하는지 알 수 없다
            return "근거가 된 경보를 찾지 못함"
        actions = {"waf": policy.waf_action, "admin_login": policy.admin_login_action}
        if actions.get(event["kind"]) == "notify" or event["rule_id"] in policy.notify_only_rules:
            return REASONS["by_policy"]
        released = self.store.last_release(a["target_type"], a["target_value"], stamp(now))
        if released and released > (a["first_alert_at"] or a["planned_at"]):
            return "그 사이에 사람이 풂"
        return ""

    def _look(self, event: dict, v: Verdict) -> Verdict | None:
        """걸려 있는 조치의 실제 상태를 읽어 판단 v를 끝맺는다. None이면 기록이 바뀌었으니 다시 판단하라는 뜻이다.

        이 경보가 난 뒤에 이미 읽어서 걸려 있었거나 읽지 못했으면 다시 읽지 않는다. 경보마다 읽으면 메신저의 조회 한도를
        다 쓰거나 답을 기다리느라 다른 대상의 조치가 늦어진다.
        """
        a, name = v.closing, f"A-{v.closing['action_id']}"
        if self.store.get_action(name) != a:
            return None
        revision, read_at, reason, detail = self._looked.get(a["action_id"], (None, None, "", ""))
        if revision == a["revision"] and time_of(event) <= read_at:
            return replace(v, outcome="notify", reason=reason, detail=detail)

        now, keep, reason, detail = datetime.now().astimezone(), False, "state_unreadable", name
        if a["state"] != "active":
            found = self._read(a, 1)
            if self._conclude(a, found) or self.store.get_action(name) != a:  # 내가 못 바꿨어도 noibatctl이 먼저 확정했을 수 있다
                return None
        else:
            found = call(self.modules[a["target_type"]].check, a["target_value"], a["rule_number"], broken="unreadable")
            if found.status == "present":
                if self._effect_seen(a, found):  # 효과를 지금 처음 봤으면 그보다 먼저 난 이 경보는 "조치한 뒤에도"가 아니다
                    return None
                reason = "still_after"
                keep = found.cleared is not False  # 연결이 남아 있으면 끊긴 때를 알아야 하므로 다음에도 읽는다
            elif found.status == "absent" and not just_asked(a, found.at):
                return replace(v, outcome="notify", reason="released_outside", detail=name, closes="outside", closed_at=found.at)
            else:
                why = f"걸려 있지 않으나 {too_early(a)}" if found.status == "absent" else found.error or "읽지 못함"
                detail = f"{name}, {why}"
        if keep or found.status == "unreadable":  # 걸려 있지 않다는 답은 시간이 지나야 믿을 수 있으므로 다시 쓰지 않는다
            self._looked[a["action_id"]] = a["revision"], now, reason, detail
        return replace(v, outcome="notify", reason=reason, detail=detail)

    def _look_released(self, v: Verdict) -> Verdict:
        """화면 해제로 닫으려는 조치가 정말 풀려 있는지 읽는다. 풀려 있지 않으면 닫지 않고 알리기만 한다.

        푼 시각은 메신저의 시계로, 조치한 시각은 이 서버의 시계로 적힌다. 메신저의 시계가 앞서면 조치하기 전에 푼 것이
        뒤에 푼 것으로 보인다. 그대로 닫으면 걸려 있는 정지가 "풀림"으로 남고, 그 뒤로는 읽지 않아 바로잡히지 않는다.
        """
        a = v.closing
        module = self.modules.get(a["target_type"])
        if a["state"] not in OPEN or not module:  # 이미 닫은 조치에 푼 사람을 적는 것이거나, 관찰 모드라 읽지 않는다
            return v
        rules = self.policy
        found = verify(module, a["target_value"], a["rule_number"], "absent", rules.verify_attempts, rules.verify_interval_s)
        if found.status == "absent" and (a["confirmed_at"] or not just_asked(a, found.at)):
            return v
        if found.status == "present":
            why = "아직 걸려 있어 기록을 닫지 않음. 조치하기 전에 풀었거나, 푼 뒤에 다시 건 것"
        else:
            seen = f"걸려 있지 않으나 {too_early(a)}" if found.status == "absent" else found.error or "읽지 못함"
            why = f"기록을 닫지 않음. {seen}"
        return replace(v, closes="", detail=f"A-{a['action_id']}, {why}. {v.detail}")

    def recover(self) -> None:
        """도중에 꺼졌거나 DB 오류로 멈춘 조치를 정리한다. 요청을 다시 보내지 않는다."""
        for a in self.store.actions_in("planned", "requested", "releasing"):
            if a["state"] == "planned" and self._module(a):
                continue  # 아직 요청하지 않은 것이라 upkeep이 이어서 한다
            if a["state"] == "releasing":  # 해제 명령이 아직 하고 있을 수 있다
                if not self._module(a):
                    continue
                if not _overdue(a):
                    continue
            if time.monotonic() < self._broken.get(a["action_id"], 0):
                continue
            log.warning("끝나지 않은 조치를 확인함: A-%d, %s", a["action_id"], a["state"])
            try:
                self.settle(a, self.policy.verify_attempts)
                self._broken.pop(a["action_id"], None)
            except Exception as e:
                self._broken[a["action_id"]] = time.monotonic() + AGAIN_S
                self._broke(a, e)

    def _broke(self, a: dict, e: Exception) -> None:
        """조치 하나를 다루다가 예외가 났다. 알리고 넘어가 다른 조치와 판단이 멈추지 않게 한다. DB 오류는 그대로 올린다."""
        if _is_db_down(e):
            raise e
        why = f"{type(e).__name__}, {where(e)}"
        log.error("조치를 다루다가 오류: A-%d (%s)", a["action_id"], why)
        doing = "release" if a["state"] == "active" else _doing(a)  # 조치됨을 다루는 것은 풀 때뿐이다
        text = f"[오류] {{}} 다루다가 오류가 났습니다({why}). {AGAIN_S:.0f}초마다 다시 합니다."
        self.store.add_notice(action_notice(a, "error", doing, text), once=True)

    def upkeep(self) -> None:
        """시간이 된 IP 차단을 풀고, 결과 불명인 조치를 다시 읽고, 실패한 조치를 다시 한다.

        실패한 조치는 정해 둔 때에, 나머지는 같은 조치를 1분에 한 번만 다룬다.

        결과 불명을 두면 새 경보가 올 때까지 확정되지 않고 상한의 자리를 차지한다.
        한 번에 하나만 한다. 몇 초가 걸릴 수 있어, 여럿을 이어서 하면 그동안 새 경보를 판단하지 못한다.
        """
        now, waiting, ready = time.monotonic(), {}, []
        for a in self.store.actions_in("planned", "active", "unknown") if self.modules else []:
            if not self._module(a) or a["state"] == "active" and not self._expired(a):
                continue
            first = now + AGAIN_S if a["state"] == "unknown" else now  # 결과 불명은 방금 끝까지 읽어 본 것이다
            waiting[a["action_id"]] = at = self._not_before.get(a["action_id"], first)
            if at <= now:
                ready.append((at, a["action_id"], a))
        self._not_before = waiting
        self._tries = Counter({i: n for i, n in self._tries.items() if i in waiting})
        self._no_more &= waiting.keys()
        if ready:
            due = min(ready)[2]  # 가장 오래 기다린 것부터. 번호순이면 AWS가 느릴 때 뒤쪽은 차례가 오지 않는다
            wait = None
            try:
                if due["state"] == "active":
                    self._release_expired(due)
                elif due["state"] == "planned":
                    wait = self._try(due)
                else:
                    found = self._read(due, 1)
                    if self._not_there(due, found):
                        wait = self._request(due)
                    else:
                        self._conclude(due, found)
            except Exception as e:
                self._broke(due, e)
            finally:
                waiting[due["action_id"]] = time.monotonic() + (AGAIN_S if wait is None else wait)

    def _not_there(self, a: dict, found: Result) -> bool:
        """답을 못 받은 요청이 걸리지 않은 것으로 보여 다시 요청해도 되는지. 늦게 보이는 것일 수 있어 30초는 지나야 한다."""
        lost = a["doing"] == "block" and not a["accepted_at"] and found.status == "absent"
        return (
            lost and not just_asked(a, found.at, wait=APPLY_WAIT) and a["action_id"] not in self._no_more
            and not self._called_off(a)
        )  # fmt: skip

    def _expired(self, a: dict) -> bool:
        held = datetime.now().astimezone() - _time(a["confirmed_at"])
        return a["target_type"] == "ip" and held >= self.policy.ip_release_after

    def _release_expired(self, a: dict) -> None:
        """막아 두는 시간이 지난 IP를 푼다. 답을 모르면 다시 요청하지 않고, 읽어서 걸려 있는 것을 본 다음에만 다시 푼다."""
        a = self.store.begin_release(f"A-{a['action_id']}", "engine", "expired", path="expired")
        if not a:  # 사람이 먼저 풀기 시작했다
            return
        module, rules, where = self.modules["ip"], self.policy, (a["target_value"], a["rule_number"])
        sent, found = call(module.release, *where, broken="no_answer"), None
        a = self.store.release_answered(a, sent)
        if sent.status in ("accepted", "no_answer"):
            found = verify(module, *where, "absent", rules.verify_attempts, rules.verify_interval_s)
        self.store.finish_release(a, sent, found)

    def confirm(self, a: dict) -> str:
        """조치됨으로 적힌 조치가 실제로 걸려 있는지 읽는다. 풀려 있으면 기록을 닫고 알린다. 다시 걸지 않는다.

        읽은 답을 돌려준다. 읽는 사이에 기록이 바뀌었으면 changed, 요청한 지 얼마 안 돼 믿기 어려우면 too_early,
        지금 설정과 다른 네트워크 ACL에 있어 읽지 않았으면 other_acl.
        """
        if not self.policy.covers(a):
            return "other_acl"
        found = call(self.modules[a["target_type"]].check, a["target_value"], a["rule_number"], broken="unreadable")
        if self.store.get_action(f"A-{a['action_id']}")["revision"] != a["revision"]:
            return "changed"
        if found.status == "absent" and just_asked(a, found.at):
            return "too_early"
        if found.status == "absent":
            return "absent" if self._released_outside(a, found) else "changed"
        if found.status == "present":
            self._effect_seen(a, found)
        return found.status

    def _effect_seen(self, a: dict, found: Result) -> bool:
        """조치할 때는 못 본 효과(연결이 모두 끊김)를 나중에 읽었으면 그 시각을 적는다. 적었으면 True."""
        if not found.cleared or a["effect_at"]:
            return False
        self.store.set_time(a, "effect_at", found.at)
        return True

    def _released_outside(self, a: dict, found: Result) -> bool:
        note = action_notice(a, "released_outside", "block", "[풀려 있음] 엔진 밖에서 {} 푼 것으로 보입니다.")
        return self.store.change_state(a, "released", note, released_at=stamp(found.seen_at or found.at), release_path="outside")

    def settle(self, a: dict, attempts: int) -> bool:
        """결과를 모르는 조치를 읽어서 확정한다. 요청을 다시 보내지 않는다. 상태가 바뀌었으면 True."""
        if a["state"] == "planned":
            why = a["error"] or "요청 전에 꺼짐"
            note = action_notice(a, "failed", "block", f"[실패] {{}} 하지 못했습니다. {why}")
            return self.store.change_state(a, "failed", note, error=why)
        return self._conclude(a, self._read(a, attempts))

    def recheck(self, a: dict) -> bool | None:
        """noibatctl이 결과를 모르는 조치를 한 번 읽는다. 상태가 바뀌었으면 True. 엔진이 다시 요청할 것이면 닫지 않고 None."""
        found = self._read(a, 1)
        return None if a["state"] == "unknown" and self._not_there(a, found) else self._conclude(a, found)

    def _read(self, a: dict, attempts: int) -> Result:
        """하던 일이 됐는지 읽는다."""
        want = "present" if _doing(a) == "block" else "absent"
        if module := self._module(a):
            return verify(module, a["target_value"], a["rule_number"], want, attempts, self.policy.verify_interval_s)
        return Result("unreadable", error="관찰 모드라 확인하지 않음" if self.policy.covers(a) else OTHER_ACL)

    def _conclude(self, a: dict, found: Result) -> bool:
        """읽은 답으로 확정한다. 상태가 바뀌었으면 True."""
        state, doing, change = a["state"], _doing(a), self.store.change_state
        if state == "releasing":
            # 풀었다는 답을 받았으면 release_accepted_at에 있다. 없으면 답을 모르는 것이다
            return self.store.close_release(a, Result("no_answer"), found)
        if doing == "block" and found.status == "present":
            effect = {"effect_at": stamp(found.at)} if found.cleared else {}  # 연결은 정지한 뒤에 끊기므로 더 늦을 수 있다
            note = self._active_notice(a, found)
            return change(a, "active", note, confirmed_at=stamp(found.seen_at), error=None, **effect)
        ours = a["release_accepted_at"]  # 해제 요청이 풀었다고 답한 시각
        if state == "unknown" and found.status == "absent" and not ours and just_asked(a, found.at):
            return False
        if state == "unknown" and doing == "release" and found.status == "present" and just_asked(a, found.at, "releasing_at"):
            return False  # 답을 못 받은 해제가 늦게 처리되거나, 푼 것이 아직 안 보일 수 있다
        if state == "unknown" and ours and found.status in ("absent", "present"):
            note = action_notice(a, "released", "release", "[풀림] {} 확인했습니다.")
            if found.status == "present":
                note = blocked_again_notice(a)
            return change(a, "released", note, released_at=ours)
        if state == "unknown" and doing == "release" and found.status == "present":
            note = action_notice(a, "release_failed", "release", "[해제 실패] {} 하였으나 아직 걸려 있습니다.")
            at = stamp(found.at)  # 정지를 확인하지 못한 채 해제를 요청했으면 걸린 것을 지금 처음 확인한 것이다
            seen = {"confirmed_at": a["confirmed_at"] or at}
            if found.cleared:
                seen["effect_at"] = a["effect_at"] or at
            return change(a, "active", note, **NOT_RELEASED, **seen)
        if state == "unknown" and doing == "release" and found.status == "absent" and a["release_path"] != "outside":
            note = action_notice(a, "released", "release", "[풀림] {} 확인했습니다.")
            return change(a, "released", note, released_at=stamp(found.seen_at or found.at))

        if state == "unknown" and found.status == "absent" and (doing == "release" or a["accepted_at"]):
            return self._released_outside(a, found)
        if state == "unknown" and found.status == "absent":
            note = action_notice(a, "failed", "block", "[실패] {} 하였으나 걸려 있지 않습니다.")
            return change(a, "failed", note)
        if state == "unknown":
            return False
        error = found.error or "다시 읽었으나 걸려 있지 않음"
        # 다시 요청한 것이면 결과 불명은 이미 알렸다
        note = None if a["doing"] == "block" else unsure_notice(a, "block", error)
        return change(a, "unknown", note, doing="block", error=error)

    def _active_notice(self, a: dict, found: Result) -> dict:
        text = "[조치됨] {} 확인했습니다."
        if found.cleared is False:
            text += " 연결이 모두 끊긴 것은 아직 확인하지 못했습니다."
        if not a["accepted_at"]:
            text += " 요청의 답을 받지 못해, 사람이 먼저 조치한 것일 수도 있습니다."
        if self.store.last_release(a["target_type"], a["target_value"]):
            text += " 해제 후 재발입니다."
        if a["target_type"] == "ip":
            ends = (found.seen_at or found.at) + self.policy.ip_release_after  # 알림이 늦게 나갈 수 있어 시각으로 적는다
            text += f" {ends.astimezone(KST):%m/%d %H:%M}에 엔진이 풉니다."
        else:
            text += " 사람이 풀 때까지 이어집니다."
        return action_notice(a, "active", "block", text)

    def _facts(self, event: dict, now: datetime) -> Facts:
        kind, target, at = event["target_type"], event["target_value"], time_of(event)
        start = _time(self.run["started_at"])
        if not target:
            return Facts(start)
        observe, run_id = self.policy.mode == "observe", self.run["run_id"]
        # 걸린 조치를 먼저 읽는다. 뒤에 읽으면 그 사이에 풀렸을 때 푼 시각을 모르는 채 앞선 경보로 다시 조치한다
        found = self.store.open_action(kind, target)
        released = self.store.last_release(kind, target, stamp(now))
        would = self.store.would_action(run_id, kind, target) if observe else None
        if would and kind == "ip" and (ends := _time(would["planned_at"]) + self.policy.ip_release_after) <= now:
            would, released = None, max(released or "", stamp(ends))  # 실제로 막았다면 이때 풀었을 것이다
        requests, screen = [], event["kind"] == "screen_release"
        # 오래된 경보는 judge가 먼저 거르므로 세지 않는다. 꺼져 있던 동안 쌓인 수만 건에서 새 경보가 밀리지 않게 한다
        if event["kind"] == "waf" and at and at >= start and now - at <= self.policy.stale_after:
            requests = self.store.requests_near(target, stamp(at), event["seq"], self.policy.repeat_count)
        return Facts(
            run_start=start,
            released_at=_time(released) if released else None,
            requests=requests,
            open=found,
            closed_unseen=self.store.closed_unseen(kind, target, stamp(at)) if screen and at else None,
            would=would,
            blocked_ips=self.store.count_ip(
                run_id if observe else None, stamp(now - self.policy.ip_release_after), (self.policy.acl_id, self.policy.region)
            ),
            suspended=frozenset(self.store.suspended_since(stamp(now - self.policy.suspend_window), count_would=observe)),
        )

    def _save(self, event: dict, v: Verdict, now: datetime) -> tuple[str, str]:
        """여기서 끝나는 판단을 저장한다. 처리와 이유를 돌려준다."""
        self._write(event, v, now, self._new_action(event, v, "would_act", now) if v.outcome == "would_act" else None)
        return v.outcome, v.reason

    def _write(self, event: dict, v: Verdict, now: datetime, action: dict | None) -> int | None:
        close = None
        if v.closes:
            screen = v.closes == "screen"
            close = (v.closing, {
                "released_at": stamp(time_of(event) if screen else v.closed_at), "release_path": v.closes,
                "released_by": event["actor"] if screen else None,
                "release_reason": "false_positive_screen" if screen else None,
            })  # fmt: skip
        action_id = self.store.save_decision(
            self._decision(event, v, now), self._notice(event, v, now), action, close, None if close else v.closing
        )
        log.info("판단: 경보 %s, 룰 %s, %s (%s)", event["alert_id"], event["rule_id"], v.outcome, v.reason)
        return action_id

    def _decision(self, event: dict, v: Verdict, now: datetime) -> dict:
        return {
            "alert_id": event["alert_id"],
            "run_id": self.run["run_id"],
            "outcome": v.outcome,
            "reason": v.reason,
            "detail": v.detail or None,
            "alert_ids": v.alert_ids or (event["alert_id"],),
            "policy": f"{self.policy.version} ({self.policy.digest})",
            "decided_at": stamp(now),
        }

    def _new_action(self, event: dict, v: Verdict, state: str, now: datetime) -> dict:
        return {
            "run_id": self.run["run_id"],
            "target_type": event["target_type"],
            "target_value": event["target_value"],
            "state": state,
            "alert_ids": v.alert_ids or (event["alert_id"],),
            "requested_by": "engine",
            "first_alert_at": v.first_at,
            "planned_at": stamp(now),
        }

    def _notice(self, event: dict, v: Verdict, now: datetime) -> dict | None:
        """알림으로 끝난 경보와, 값을 못 뽑은 이유가 적힌 경보에 남긴다."""
        problem = event["problem"]
        if v.outcome != "notify" and not problem:
            return None
        reason = v.reason if v.outcome == "notify" else "problem"
        extra = ". ".join(x for x in (v.detail, problem) if x)
        body = f"[알림] {label(event)}: {REASONS[reason]}" + (f" ({extra})" if extra else "")
        return {
            "created_at": stamp(now),
            "reason": reason,
            "target_type": event["target_type"],
            "target_value": event["target_value"],
            "body": f"{body}. 룰 {event['rule_id']}, 경보 {event['alert_id']}",
            "bundle": 0 if v.closes else 1,
            "alert_id": event["alert_id"],
        }


def _is_db_down(e: Exception) -> bool:
    """DB에 닿지 못한 오류인지. 코드의 잘못(같은 줄을 두 번 넣음 등)은 기다려도 풀리지 않으므로 가른다."""
    return isinstance(e, sqlite3.OperationalError) or type(e) is sqlite3.DatabaseError
