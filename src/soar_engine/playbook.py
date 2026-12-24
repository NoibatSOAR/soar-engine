"""저장된 경보마다 기록, 알림, 자동 조치 가운데 하나를 고른다.

judge는 계산만 한다. 경보, 정책, DB에서 읽은 기록, 지금 시각을 받아 결과를 돌려주고
네트워크와 시계를 쓰지 않는다. 그래서 저장된 경보를 나중에 다시 돌려도 같은 답이 나온다.
"""

import ipaddress
import logging
import re
import sqlite3
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from soar_engine.policy import Policy
from soar_engine.store import StateChanged, Store, stamp

log = logging.getLogger("soar_engine.playbook")

ACCOUNT = re.compile(r"[a-z0-9_]{3,32}")  # 메신저가 받아 주는 계정 이름
RELEASE_WAIT = timedelta(seconds=60)  # 해제 명령이 보통 이 안에 끝난다. 넘으면 도중에 꺼진 것으로 본다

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
    "limit": "조치 수의 상한에 닿음",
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
    requests: list[tuple[str, str]] = field(default_factory=list)  # 이 주소의 가까운 웹 공격 요청 (시각, 경보 id)
    open: dict | None = None  # 이 대상에 걸려 있는 조치
    would: dict | None = None  # 관찰 모드에서 이 실행에 "했을 것"으로 적은 조치
    blocked_ips: int = 0
    suspended: frozenset[str] = frozenset()  # 이 실행에서 정지한 계정들


@dataclass(frozen=True)
class Verdict:
    outcome: str  # record, notify, would_act, act. read는 실제 상태를 읽은 뒤 다시 판단하라는 뜻이다
    reason: str
    detail: str = ""
    alert_ids: tuple[str, ...] = ()  # 비우면 판단한 경보 하나
    first_at: str | None = None
    closes: bool = False  # 걸려 있는 조치를 "화면에서 풀림"으로 닫는다


def time_of(event: dict) -> datetime | None:
    """경보가 난 시각. 로그에 찍힌 시각을 쓰고, 못 읽었으면 Wazuh가 경보를 낸 시각을 쓴다."""
    text = event["occurred_at"] or event["alerted_at"]
    return datetime.fromisoformat(text) if text else None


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
    if rule in policy.notify_only_rules:
        return Verdict("notify", "by_policy" if target else "no_login")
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
        "alert_ids": tuple(alert_id for _, alert_id in near) or (event["alert_id"],),
        "first_at": near[0][0] if near else stamp(at),
    }

    if {"waf": policy.waf_action, "admin_login": policy.admin_login_action}.get(kind) == "notify":
        return Verdict("notify", "by_policy", detail, **evidence)
    if bad := _bad_target(event):
        return Verdict("notify", "bad_target", bad, **evidence)
    if _is_exempt(event, policy):
        return Verdict("notify", "exempt", detail, **evidence)
    if facts.open:
        return _already(facts.open, policy, at, now)
    if facts.would:
        return Verdict("record", "already", f"A-{facts.would['action_id']} 했을 것")
    if event["target_type"] == "ip" and facts.blocked_ips >= policy.ip_max_active:
        return Verdict("notify", "limit", f"동시에 차단한 주소 {facts.blocked_ips}개", **evidence)
    if event["target_type"] == "account" and target not in facts.suspended:
        if len(facts.suspended) >= policy.max_suspend_per_run:
            return Verdict("notify", "limit", f"이번 실행에서 정지한 계정 {len(facts.suspended)}개", **evidence)
    if policy.mode == "respond":
        return Verdict("act", reason, detail, **evidence)
    if event["target_type"] == "account":
        detail = "계정 상태 확인 안 함"  # 메신저에 묻지 않으므로 owner인지, 이미 정지됐는지 모른다
    return Verdict("would_act", reason, detail, **evidence)


def _screen_release(event: dict, facts: Facts, at: datetime | None) -> Verdict:
    """사람이 관리자 화면에서 정지를 풀었다. 엔진이 정지한 계정이면 기록을 닫는다. 오래된 경보여도 한다."""
    action = facts.open
    who = f"푼 사람 {event['actor'] or '모름'}, 주소 {event['src_ip'] or '모름'}"
    if not action:
        return Verdict("record", "screen_release", f"엔진이 정지한 계정이 아님. {who}")
    if at is None or action["state"] not in ("active", "unknown") or at <= _time(action["requested_at"]):
        return Verdict("record", "screen_release", f"A-{action['action_id']}과 맞지 않음. {who}")
    return Verdict("notify", "screen_release", who, closes=True)


def _burst(facts: Facts, at: datetime, window: timedelta, count: int) -> list[tuple[str, str]]:
    """at의 요청을 끼고 window 안에 이어진 요청들. count건이 되면 그 count건, 안 되면 가장 많은 것.

    테스트 실행 전과 풀기 전의 요청은 세지 않는다.
    """
    since = max(facts.run_start, facts.released_at or facts.run_start)
    near = [(t, r) for r in facts.requests if (t := _time(r[0])) >= since]
    for size in range(min(count, len(near)), 0, -1):
        for i in range(len(near) - size + 1):
            part = near[i : i + size]
            if part[0][0] <= at <= part[-1][0] and part[-1][0] - part[0][0] <= window:
                return [r for _, r in part]
    return []


def _bad_target(event: dict) -> str:
    if event["target_type"] == "account":
        return "" if ACCOUNT.fullmatch(event["target_value"]) else "계정 이름이 될 수 없는 글자"
    ip = ipaddress.ip_address(event["target_value"])
    # is_global은 멀티캐스트에도 참이라 따로 본다
    return "" if ip.version == 4 and ip.is_global and not ip.is_multicast else "공인 IPv4 주소가 아님"


def _is_exempt(event: dict, policy: Policy) -> bool:
    if event["target_type"] == "account":
        return event["target_value"] in policy.exempt_users
    ip = ipaddress.ip_address(event["target_value"])
    return any(ip in net for net in policy.exempt_nets)


def _already(action: dict, policy: Policy, at: datetime, now: datetime) -> Verdict:
    """이미 조치한 대상의 경보. 조치를 확인한 뒤에 난 것이면 실제로 아직 걸려 있는지 읽어 봐야 한다."""
    name, state = f"A-{action['action_id']}", action["state"]
    if state == "active" and at <= _time(action["effect_at"] or action["confirmed_at"]):
        return Verdict("record", "already", f"{name} 조치를 확인하기 전의 경보")
    if state == "releasing" and now - _time(action["releasing_at"]) <= RELEASE_WAIT:
        return Verdict("record", "already", f"{name} 푸는 중")
    if policy.mode == "observe":
        return Verdict("record", "already", f"{name} 관찰 모드라 실제 상태는 확인하지 않음")
    return Verdict("read", "already")


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text)


def label(event: dict) -> str:
    """알림에 쓰는 대상 이름. 경보에서 온 글자라 줄을 바꾸는 글자와 긴 이름을 그대로 넣지 않는다."""
    target = event["target_value"]
    if not target:
        return "대상 없음"
    return "".join(c if c.isprintable() else "?" for c in target)[:64]


class Playbook:
    def __init__(self, store: Store, policy: Policy):
        self.store, self.policy = store, policy
        self.run = store.current_run() or store.start_run("첫 실행")

    def step(self, stopping: Callable[[], bool] = lambda: False) -> Counter:
        """아직 판단하지 않은 경보를 저장한 순서대로 모두 판단한다. DB 오류는 그대로 올린다."""
        done: Counter = Counter()
        while not stopping() and (event := self.store.next_event()):
            done[self.handle(event)] += 1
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
            log.exception("판단하다가 오류: 경보 %s", event["alert_id"])
            return self._save(event, Verdict("notify", "error", f"{type(e).__name__}: {e}"[:200]), now)

    def _handle(self, event: dict, now: datetime) -> tuple[str, str]:
        self.run = self.store.current_run()  # noibatctl이 새 실행을 시작했을 수 있다
        return self._save(event, judge(event, self.policy, self._facts(event), now), now)

    def _facts(self, event: dict) -> Facts:
        kind, target, at = event["target_type"], event["target_value"], time_of(event)
        start = _time(self.run["started_at"])
        if not target:
            return Facts(start)
        observe, run_id = self.policy.mode == "observe", self.run["run_id"]
        released = self.store.last_release(kind, target)
        requests = []
        if event["kind"] == "waf" and at:
            requests = self.store.requests_near(target, stamp(at), event["seq"], self.policy.repeat_count)
        return Facts(
            run_start=start,
            released_at=_time(released) if released else None,
            requests=requests,
            open=self.store.open_action(kind, target),
            would=self.store.would_action(run_id, kind, target) if observe else None,
            blocked_ips=self.store.count_ip(run_id if observe else None),
            suspended=frozenset(self.store.suspended_in(run_id, count_would=observe)),
        )

    def _save(self, event: dict, v: Verdict, now: datetime) -> tuple[str, str]:
        action = close = None
        if v.outcome == "would_act":
            action = self._new_action(event, v, "would_act", now)
        if v.closes:
            old = self.store.open_action(event["target_type"], event["target_value"])
            close = (old["action_id"], old["state"], {
                "released_at": stamp(time_of(event)), "release_path": "screen",
                "released_by": event["actor"], "release_reason": "false_positive_screen",
            })  # fmt: skip
        self.store.save_decision(self._decision(event, v, now), self._notice(event, v, now), action, close)
        log.info("판단: 경보 %s, 룰 %s, %s (%s)", event["alert_id"], event["rule_id"], v.outcome, v.reason)
        return v.outcome, v.reason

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
