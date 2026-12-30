"""대응 모드. 가짜 모듈로 조치 순서, 도중에 꺼진 경우, 해제를 본다."""

import json
import sqlite3
import threading
import unittest
from dataclasses import replace
from datetime import datetime, timedelta
from unittest import mock

from soar_engine import blocker, playbook, store
from soar_engine.blocker import Result, verify
from soar_engine.playbook import Playbook
from soar_engine.store import KST, stamp
from tests.test_playbook import IP, IP2, T0, Base


class Fake:
    """실제 상태를 on에 들고 있는 모듈. answers에 넣은 답이나 예외는 상태보다 먼저 쓴다."""

    def __init__(self, log, ip):
        self.log, self.ip, self.on, self.answers = log, ip, {}, {}

    def _do(self, name, target, real):
        self.log.append(name)
        queue = self.answers.get(name)
        answer = queue.pop(0) if queue else real
        if isinstance(answer, BaseException):
            raise answer
        return answer() if callable(answer) else answer

    def lookup(self, target):
        free = next(n for n in range(10, 51) if n not in self.on.values()) if self.ip else None
        return self._do("lookup", target, lambda: (
            Result("blocked", rule_number=self.on[target]) if target in self.on
            else Result("not_blocked", free_number=free)
        ))  # fmt: skip

    def block(self, target, number):
        def real():
            self.on[target] = number
            return Result("accepted")

        return self._do("block", target, real)

    def check(self, target, number):
        cleared = None if self.ip else True
        there = target in self.on and self.on[target] == number
        return self._do("check", target, lambda: Result("present", cleared=cleared) if there else Result("absent"))

    def release(self, target, number):
        return self._do("release", target, lambda: Result("accepted" if self.on.pop(target, 0) != 0 else "already_absent"))


class ActBase(Base):
    mode = "respond"

    def setUp(self):
        super().setUp()
        self.log = []
        self.ip, self.account = Fake(self.log, True), Fake(self.log, False)
        self.restart()
        patch = mock.patch.object(blocker.time, "sleep")
        self.sleep = patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(playbook.time, "monotonic", return_value=1000.0)
        self.clock = patch.start()
        self.addCleanup(patch.stop)

    def restart(self):
        self.book = Playbook(self.store, self.policy, {"ip": self.ip, "account": self.account})

    def action(self):
        return self.last("actions")

    def finish(self, result):
        sent = Result("accepted" if result.status == "absent" else "no_answer")
        return self.store.finish_release(self.store.get_action("A-1"), sent, result)

    def states(self, action_id=1):
        return [t["what"] for t in self.rows("timeline", where=f"action_id = {action_id}")]

    def waited(self, wait=store.APPLY_WAIT):
        """요청한 지 오래 지난 것으로 한다."""
        with self.store.db:
            old = stamp(datetime.now(KST) - wait)
            self.store.db.execute(
                "UPDATE actions SET requested_at = ?, releasing_at = iif(doing = 'release', ?, releasing_at)", (old, old)
            )

    def pass_time(self, seconds):
        """엔진이 다시 보는 간격을 재는 시계를 앞으로 돌린다."""
        self.clock.return_value += seconds

    def suspend(self, user="user1", at=None):
        """지금 난 경보로 계정을 정지한다."""
        return self.judge("102002", user, at or datetime.now(KST))


class ActTest(ActBase):
    def test_account(self):
        self.assertEqual(self.suspend(), ("act", "rule"))
        self.assertEqual(self.log, ["lookup", "block", "check"])
        a = self.action()
        self.assertEqual((a["state"], a["rule_number"], a["before_state"]), ("active", None, "not_blocked"))
        self.assertTrue(a["planned_at"] <= a["requested_at"] <= a["confirmed_at"] <= a["effect_at"])
        self.assertEqual(self.states(), ["planned", "requested", "active"])
        self.assertEqual(self.last("decisions")["action_id"], a["action_id"])
        n = self.rows("notices")
        self.assertEqual(len(n), 1)
        self.assertEqual((n[0]["reason"], n[0]["bundle"], n[0]["action_id"]), ("active", 0, 1))
        self.assertEqual(n[0]["body"], "[조치됨] user1 계정 정지를 확인했습니다. 사람이 풀 때까지 이어집니다. (A-1)")
        self.sleep.assert_not_called()

    def test_ip_uses_the_free_number(self):
        self.ip.on["9.9.9.9"] = 10
        self.assertEqual(self.judge("100150", IP, datetime.now(KST)), ("act", "rule"))
        a = self.action()
        self.assertEqual((a["state"], a["rule_number"], self.ip.on[IP]), ("active", 11, 11))
        self.assertIsNone(a["effect_at"])  # 공격이 멈췄는지는 관제 서버에서 볼 수 없다
        ends = datetime.fromisoformat(a["confirmed_at"]) + timedelta(minutes=15)
        self.assertIn(f"확인했습니다. {ends:%m/%d %H:%M}에 엔진이 풉니다. (A-1, 규칙 11번)", self.last("notices")["body"])

    def test_saved_before_request(self):
        """요청을 보내는 순간에는 무엇을 하려는지가 이미 저장돼 있어야 한다."""
        seen = []

        def look():
            seen.append((self.action()["state"], self.action()["rule_number"], self.store.db.in_transaction))
            self.ip.on[IP] = 10
            return Result("accepted")

        self.ip.answers["block"] = [look]
        self.judge("100150", IP, datetime.now(KST))
        self.assertEqual(seen, [("requested", 10, False)])

    def test_lookup_answers(self):
        for i, (answer, want) in enumerate([
            (Result("blocked"), ("record", "already_outside")),
            (Result("protected", error="owner"), ("notify", "exempt")),
            (Result("no_account", error="pending"), ("notify", "bad_target")),
            (Result("unreadable", error="x"), ("notify", "lookup_failed")),
            (RuntimeError("모듈의 버그"), ("notify", "lookup_failed")),
            (Result("새 값"), ("notify", "lookup_failed")),
        ]):  # fmt: skip
            self.account.answers["lookup"] = [answer]
            with self.subTest(answer=answer), mock.patch.object(blocker.log, "error"):
                self.assertEqual(self.suspend(f"user{i}"), want)
        self.ip.answers["lookup"] = [Result("no_free_number"), Result("not_blocked")]
        self.assertEqual(self.judge("100150", IP, datetime.now(KST)), ("notify", "no_free_number"))
        self.assertEqual(self.judge("100150", IP, datetime.now(KST)), ("notify", "lookup_failed"))
        self.assertNotIn("block", self.log)
        self.assertEqual(self.rows("actions"), [])

    def test_new_run_during_lookup(self):
        """조회하는 사이에 새 테스트 실행이 시작되면, 앞선 실행의 경보로 조치하지 않는다."""
        def started():
            self.store.start_run("2차", stamp(datetime.now(KST) + timedelta(seconds=1)))
            return Result("not_blocked")

        self.account.answers["lookup"] = [started]
        self.add("102002", "user1", datetime.now(KST))
        self.assertEqual(self.book.step(), {("record", "stale"): 1})
        self.assertEqual((self.rows("actions"), self.log), ([], ["lookup"]))

    def test_refused(self):
        self.account.answers["block"] = [Result("refused", error="429 rate_limited, 59초 뒤에 다시 받음")]
        self.suspend()
        self.assertEqual((self.action()["state"], self.log), ("failed", ["lookup", "block"]))
        self.assertIn("59초", self.last("notices")["body"])
        self.assertEqual(self.suspend(), ("act", "rule"))  # 바뀐 것이 없으므로 다음 경보로 다시 한다
        self.assertEqual(self.action()["state"], "active")

    def test_someone_else_was_first(self):
        """조회와 정지 사이에 사람이 먼저 정지했으면 엔진의 조치로 적지 않는다. 상한에도 세지 않는다."""
        self.account.answers["block"] = [Result("already_present")]
        self.assertEqual(self.suspend(), ("act", "rule"))
        self.assertEqual((self.action()["state"], self.last("notices")["reason"]), ("failed", "already_outside"))
        self.assertEqual((self.log, self.store.suspended_since("", False)), (["lookup", "block"], set()))
        self.assertIsNone(self.store.begin_release("A-1", "팀원", "test"))

    def test_new_run_before_the_request(self):
        """예정을 저장한 뒤 요청하기 전에 새 실행이 시작되면 요청하지 않는다."""
        real = self.book._write

        def raced(*args):
            written = real(*args)
            self.store.start_run("다음 실행")
            return written

        with mock.patch.object(self.book, "_write", raced):
            self.suspend()
        self.assertEqual((self.log, self.action()["state"]), (["lookup"], "failed"))
        self.assertIn("새 테스트 실행", self.last("notices")["body"])

    def test_effect_seen_later(self):
        """5회 안에 연결이 끊긴 것을 못 봤으면, 나중에 읽어서 본 시각을 적는다. 한 번 적은 시각은 바꾸지 않는다."""
        def again():
            return self.suspend(self.action()["target_value"], datetime.now(KST) + timedelta(seconds=1))

        for read in (lambda: self.book.confirm(self.action()), again):
            self.account.answers["check"] = [Result("present", cleared=False)] * 6
            self.suspend(f"user{len(self.rows('actions'))}")
            self.assertEqual((self.action()["state"], self.action()["effect_at"]), ("active", None))
            read()
            self.assertIsNone(self.action()["effect_at"])  # 여섯 번째도 아직 남아 있다
            read()
            seen = self.action()["effect_at"]
            self.assertIsNotNone(seen)
            read()
            with mock.patch("soar_engine.store.stamp", return_value="나중"):
                self.store.set_time(self.action(), "effect_at", datetime.now(KST))  # 두 프로그램이 같이 읽어도 먼저 적은 것이 남는다
            self.assertEqual(self.action()["effect_at"], seen)

    def test_accepted_but_released_before_it_was_seen(self):
        """걸었다는 답을 받았으면, 확인하지 못한 사이에 풀렸어도 실패가 아니다. 계정 상한에 센다."""
        self.account.answers["check"] = [Result("unreadable", error="503 busy")] * 5
        self.suspend()
        self.assertEqual(self.action()["state"], "unknown")
        self.account.on.clear()
        self.waited()
        self.assertTrue(self.book.settle(self.action(), 1))
        a = self.action()
        self.assertEqual((a["state"], a["release_path"], self.last("notices")["reason"]),
                         ("released", "outside", "released_outside"))  # fmt: skip
        self.assertEqual(self.store.suspended_since("", False), {"user1"})

    def test_not_there_right_after_asking_is_not_the_end(self):
        """응답을 못 받은 요청은 늦게 처리될 수 있다. 바로 실패로 닫으면 엔진이 건 정지가 기록 없이 남는다."""
        self.account.answers["block"] = [Result("no_answer")]
        self.suspend()
        self.assertFalse(self.book.settle(self.action(), 1))
        self.account.on["user1"] = None  # 서버가 뒤늦게 처리했다
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual(self.action()["state"], "active")
        self.assertIn("사람이 먼저", self.last("notices")["body"])
        self.suspend("user2")
        self.assertNotIn("사람이 먼저", self.last("notices")["body"])

    def test_no_answer_and_not_there_is_a_failure(self):
        self.account.answers["block"] = [Result("no_answer")]
        self.suspend()
        self.waited()
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual((self.action()["state"], self.action()["accepted_at"]), ("failed", None))
        self.assertEqual(self.store.suspended_since("", False), {"user1"})  # 읽기 전에 사람이 풀었을 수 있어 상한에는 센다

    def test_no_answer_is_read_not_sent_again(self):
        def lost():  # 정지는 됐는데 응답을 받지 못했다
            self.account.on["user1"] = None
            return Result("no_answer", error="응답 없음")

        self.account.answers["block"] = [lost]
        self.suspend()
        self.assertEqual((self.action()["state"], self.log), ("active", ["lookup", "block", "check"]))

    def test_module_that_raises_is_read_not_trusted(self):
        """약속과 달리 예외가 나도, 보내졌을 수 있으므로 읽어서 확정한다."""

        def broken():
            self.account.on["user1"] = None
            raise RuntimeError("모듈의 버그")

        self.account.answers["block"] = [broken]
        with self.assertLogs("soar_engine.blocker", "ERROR"):
            self.suspend()
        self.assertEqual((self.action()["state"], self.log.count("block")), ("active", 1))

    def test_message_of_an_exception_is_not_kept(self):
        """예외의 글에 계정 ID 같은 값이 있을 수 있다. 종류와 모듈의 줄 번호만 남긴다."""
        secret = "arn:aws:iam::111122223333:user/engine"

        def denied():
            json.loads(secret)  # 라이브러리 안에서 나는 예외

        for broken in (denied, PermissionError(secret)):
            self.ip.answers["lookup"] = [broken]
            with self.subTest(broken=broken), self.assertLogs("soar_engine.blocker", "ERROR") as logs:
                self.assertEqual(self.judge("100150", IP, datetime.now(KST)), ("notify", "lookup_failed"))
                self.assertRegex(logs.output[0], r"(JSONDecodeError|PermissionError) \(test_actions\.py:\d+\)$")
                self.assertIsNone(logs.records[0].exc_info)
        self.assertEqual(self.last("decisions")["detail"], "PermissionError")
        self.assertNotIn(secret, "\n".join(self.store.db.iterdump()))

    def test_place_is_kept_when_the_call_itself_fails(self):
        with self.assertLogs("soar_engine.blocker", "ERROR") as logs:
            blocker.call(lambda: Result("present"), IP, broken="unreadable")  # 인자의 수가 맞지 않는다
        self.assertRegex(logs.output[0], r"TypeError \(blocker\.py:\d+\)$")

    def test_confirmed_late(self):
        self.account.answers["check"] = [Result("absent"), Result("unreadable"), Result("present", cleared=False)]
        self.suspend()
        self.assertEqual((self.action()["state"], self.log.count("check")), ("active", 4))
        self.assertEqual([c.args for c in self.sleep.call_args_list], [(1.0,)] * 3)

    def test_suspended_but_still_connected(self):
        self.account.answers["check"] = [Result("present", cleared=False)] * 5
        self.suspend()
        self.assertEqual((self.action()["state"], self.action()["effect_at"]), ("active", None))
        self.assertIn("끊긴 것은 아직", self.last("notices")["body"])

    def test_setting_and_effect_have_their_own_times(self):
        """정지된 것을 먼저 보고 연결이 끊긴 것을 나중에 보면 두 시각을 따로 적는다."""
        at = [datetime.now(KST) + timedelta(seconds=n) for n in (10, 11)]
        self.account.answers["check"] = [Result("present", cleared=False, at=t) for t in at]
        self.suspend()
        a = self.action()
        self.assertEqual((a["confirmed_at"], self.log.count("check")), (stamp(at[0]), 3))
        self.assertIsNotNone(a["effect_at"])

    def test_not_confirmed(self):
        for i, answer in enumerate((Result("absent"), Result("unreadable", error="시간 초과"), OSError("버그"))):
            self.account.answers["check"] = [answer] * 5
            with self.subTest(answer=answer), mock.patch.object(blocker.log, "error"):
                self.suspend(f"user{i}")
                self.assertEqual((self.action()["state"], self.action()["doing"]), ("unknown", "block"))
                self.assertIn("[결과 불명]", self.last("notices")["body"])
        self.assertEqual((self.log.count("block"), self.log.count("check")), (3, 15))

    def test_limits_count_released_accounts_but_not_failed(self):
        self.account.answers["block"] = [Result("refused")]
        self.suspend("user0")
        for i in (1, 2, 3):
            self.assertEqual(self.suspend(f"user{i}")[0], "act")
        self.put_release("A-2")
        self.assertEqual(self.suspend("user4"), ("notify", "limit"))
        self.assertEqual(self.suspend("user1")[0], "act")  # 이미 센 계정은 다시 정지할 수 있다
        for i in range(5):
            self.assertEqual(self.judge("100150", f"8.8.8.{i}", datetime.now(KST))[0], "act")
        self.assertEqual(self.judge("100150", IP2, datetime.now(KST)), ("notify", "limit"))
        self.store.start_run("다음 실행")  # IP는 실행이 바뀌어도 걸려 있는 수를 이어서 센다
        self.assertEqual(self.judge("100150", IP2, datetime.now(KST)), ("notify", "limit"))
        self.assertEqual(self.suspend("user4"), ("notify", "limit"))  # 계정도 이어서 센다

    def test_each_account_gives_its_slot_back_after_15_minutes(self):
        t = datetime.now(KST)
        for i, minutes in enumerate((20, 14, 5, 1)):
            self.put_action("active", f"user{i}", "account", at=t - timedelta(minutes=minutes))
        self.assertEqual(self.suspend("user4"), ("notify", "limit"))  # 20분 전의 것은 세지 않아 3개다
        self.assertIn("최근 15분에 정지한 계정 3개", self.last("notices")["body"])
        self.restart()  # 껐다 켜도 0부터 세지 않는다
        self.assertEqual(self.suspend("user4"), ("notify", "limit"))
        self.assertEqual(self.judge("102002", "user4", t + timedelta(seconds=59), t + timedelta(seconds=59))[1], "limit")
        self.assertEqual(self.judge("102002", "user4", t + timedelta(minutes=1), t + timedelta(minutes=1)), ("act", "rule"))
        self.assertEqual(self.judge("102002", "user5", t + timedelta(minutes=1), t + timedelta(minutes=1))[1], "limit")
        self.assertEqual({a["state"] for a in self.rows("actions")}, {"active"})  # 정지는 풀리지 않는다

    def test_observed_accounts_do_not_use_up_the_limit(self):
        """같은 실행에서 관찰 모드로 적은 "했을 것"은 대응 모드로 바꾼 뒤의 상한에 세지 않는다."""
        for user in ("user1", "user2", "user3"):
            self.put_action("would_act", user, "account")
        self.assertEqual(self.suspend("user4"), ("act", "rule"))

    def put_release(self, ref):
        a = self.store.get_action(ref)
        self.assertTrue(self.store.begin_release(ref, "팀원", "test"))
        self.account.release(a["target_value"], a["rule_number"])
        result = verify(self.account, a["target_value"], a["rule_number"], "absent")
        self.assertEqual(self.store.finish_release(self.store.get_action(ref), Result("accepted"), result), "released")

    def test_again_after_release(self):
        self.suspend()
        self.put_release("A-1")
        released = datetime.fromisoformat(self.store.get_action("A-1")["released_at"])
        self.assertEqual(self.suspend(at=released - timedelta(milliseconds=1)), ("record", "before_release"))
        self.assertEqual(self.suspend(at=released), ("act", "rule"))
        self.assertIn("해제 후 재발", self.last("notices")["body"])

    def test_unknown_release_of_a_block_never_confirmed(self):
        """정지도 해제도 확인하지 못했다가 걸려 있는 것을 읽으면, 그때가 처음 확인한 시각이다."""
        self.account.answers["check"] = [Result("unreadable")] * 5
        self.suspend()
        self.store.begin_release("A-1", "팀원", "test")
        self.finish(Result("unreadable"))
        self.waited()
        self.assertTrue(self.book.settle(self.action(), 1))
        a = self.action()
        self.assertEqual((a["state"], a["effect_at"]), ("active", a["confirmed_at"]))
        self.assertEqual(self.suspend(at=datetime.now(KST) + timedelta(seconds=1)), ("notify", "still_after"))


class UpkeepTest(ActBase):
    """새 경보가 없어도 엔진이 스스로 하는 일."""

    def unsure(self, *targets):
        """막았으나 확인하지 못한 주소들."""
        for target in targets:
            self.ip.answers["check"] = [Result("unreadable", error="RequestLimitExceeded")] * 5
            self.judge("100150", target, datetime.now(KST))
        self.assertEqual({a["state"] for a in self.rows("actions")}, {"unknown"})
        self.waited()
        self.log.clear()

    def test_unknown_is_read_every_minute(self):
        self.unsure(IP)
        self.ip.answers["check"] = [Result("unreadable")]
        self.book.step()
        self.pass_time(59)
        self.book.step()
        self.assertEqual(self.log, [])
        self.pass_time(1)
        self.book.step()
        self.book.step()
        self.assertEqual((self.log, self.action()["state"]), (["check"], "unknown"))
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.log, self.action()["state"]), (["check", "check"], "active"))
        self.pass_time(600)
        self.book.step()
        self.assertEqual(len(self.log), 2)  # 확정한 뒤에는 읽지 않는다

    def test_slot_is_free_again_when_it_was_not_blocked(self):
        """결과 불명이 상한을 채워 새 주소를 막지 못하는 일이 사람 없이 풀린다."""
        self.unsure(*(f"8.8.8.{i}" for i in range(5)))
        self.assertEqual(self.judge("100150", IP2, datetime.now(KST)), ("notify", "limit"))
        self.ip.on.clear()
        self.waited(store.LATE_WAIT)
        self.book.step()
        self.pass_time(60)
        self.book.step()
        self.assertEqual(self.log, ["check"])  # 한 번에 하나만 읽어 새 경보를 오래 세워 두지 않는다
        self.assertEqual(self.judge("100150", IP2, datetime.now(KST)), ("act", "rule"))

    def test_done_between_waiting_alerts(self):
        self.unsure(IP)
        self.book.step()
        self.pass_time(60)
        for i in range(2):
            self.add("999999", None, datetime.now(KST))
        states = []
        real = self.book.handle
        with mock.patch.object(self.book, "handle", lambda e: states.append(self.action()["state"]) or real(e)):
            self.book.step()
        self.assertEqual(states, ["active"] * 2)

    def test_nothing_is_read_without_a_module(self):
        self.unsure(IP)
        self.book = Playbook(self.store, self.policy, {"account": self.account})
        for _ in range(3):
            self.book.step()
            self.pass_time(60)
        self.assertEqual((self.log, self.action()["state"]), ([], "unknown"))


BUSY = Result("refused", error="429 rate_limited", retry_after=0.0)
UNREAD = Result("unreadable", error="연결하지 못함", retry_after=0.0)
LOST = Result("no_answer", error="ReadTimeoutError")


class RetryTest(ActBase):
    """실패한 조치를 기다렸다 다시 한다. 기다리는 동안 다른 일은 멈추지 않는다."""

    def told(self, reason):
        return [n["body"] for n in self.rows("notices", where=f"reason = '{reason}'")]

    def planned_ago(self, **by):
        with self.store.db:
            self.store.db.execute("UPDATE actions SET planned_at = ?", (stamp(datetime.now(KST) - timedelta(**by)),))

    def test_refused_or_unread_is_tried_again(self):
        for name, answer in (("lookup", UNREAD), ("block", BUSY)):
            for kind, module, rule, target in (("ip", self.ip, "100150", IP), ("account", self.account, "102002", "user1")):
                with self.subTest(name=name, kind=kind):
                    self.setUp()
                    module = getattr(self, kind)
                    module.answers[name] = [answer]
                    self.assertEqual(self.judge(rule, target, datetime.now(KST)), ("act", "rule"))
                    self.assertEqual((self.action()["state"], self.action()["error"]), ("planned", answer.error))
                    self.log.clear()
                    self.pass_time(4.9)
                    self.book.step()
                    self.assertEqual(self.log, [])
                    self.pass_time(0.1)
                    self.book.step()
                    self.assertEqual((self.log, self.action()["state"]), (["lookup", "block", "check"], "active"))
                    self.assertIsNone(self.action()["error"])
                    self.assertEqual([n["reason"] for n in self.rows("notices")], ["retrying", "active"])
                    self.assertIn(f"{answer.error}. ", self.told("retrying")[0])
        self.sleep.assert_not_called()

    def test_waits_longer_each_time_and_tells_once(self):
        self.account.answers["block"] = [BUSY] * 6
        self.suspend()
        for wait in (5, 15, 30, 60, 60):
            self.log.clear()
            self.pass_time(wait - 1)
            self.book.step()
            self.assertEqual(self.log, [])
            self.pass_time(1)
            self.book.step()
            self.assertEqual(self.log, ["lookup", "block"])
        self.assertEqual(len(self.rows("notices")), 1)

    def test_waits_as_long_as_the_messenger_says(self):
        self.account.answers["block"] = [replace(BUSY, retry_after=59.0)]
        self.suspend()
        self.pass_time(58)
        self.book.step()
        self.assertEqual(self.action()["state"], "planned")
        self.pass_time(1)
        self.book.step()
        self.assertEqual(self.action()["state"], "active")

    def test_ends_after_five_minutes(self):
        self.account.answers["block"] = [BUSY, BUSY]
        self.suspend()
        self.planned_ago(minutes=4, seconds=58)
        self.pass_time(5)
        self.book.step()
        self.assertEqual(self.action()["state"], "planned")
        self.pass_time(2)  # 남은 시간이 정해진 간격보다 짧으면 그때 바로 끝맺는다
        self.planned_ago(minutes=5)
        self.log.clear()
        self.book.step()
        self.assertEqual((self.action()["state"], self.log), ("failed", []))
        self.assertEqual(self.told("failed"), ["[실패] user1 계정 정지를 하지 않았습니다. 5분 안에 하지 못함. 마지막 이유: 429 rate_limited (A-1)"])
        self.assertEqual(self.store.suspended_since("", False), set())  # 정지하지 않았으므로 상한의 자리를 돌려준다

    def test_limit_counts_from_the_request_not_the_decision(self):
        """다시 하느라 늦게 정지된 계정이 상한에서 일찍 빠지면, 15분에 정해 둔 수보다 많이 정지한다."""
        for i in range(self.policy.max_suspend):
            self.suspend(f"user{i}")
        ago = lambda **by: stamp(datetime.now(KST) - timedelta(**by))  # noqa: E731
        for requested, want in ((ago(minutes=12), ("notify", "limit")), (ago(minutes=15, seconds=1), ("act", "rule"))):
            with self.store.db:
                self.store.db.execute("UPDATE actions SET planned_at = ?, requested_at = ?", (ago(minutes=16), requested))
            self.assertEqual(self.suspend("user9"), want)

    def test_same_error_is_not_repeated(self):
        """권한 없음처럼 다시 해도 같은 오류는 바로 끝낸다. 다시 하다가 만나도 그렇다."""
        denied = Result("refused", error="UnauthorizedOperation")
        self.ip.answers["block"] = [denied]
        self.judge("100150", IP, datetime.now(KST))
        self.assertEqual(self.action()["state"], "failed")
        self.ip.answers["block"] = [BUSY, denied]
        self.judge("100150", IP2, datetime.now(KST))
        self.pass_time(5)
        self.book.step()
        self.assertEqual(self.action()["state"], "failed")
        self.log.clear()
        for _ in range(10):
            self.pass_time(60)
            self.book.step()
        self.assertEqual(self.log, [])
        self.assertEqual(len(self.told("failed")), 2)

    def test_what_the_next_lookup_finds(self):
        for answer, reason in ((Result("blocked"), "already_outside"), (Result("protected", error="owner"), "failed"),
                               (Result("no_account", error="404"), "failed"), (Result("unreadable", error="401"), "failed")):  # fmt: skip
            with self.subTest(answer=answer):
                self.setUp()
                self.account.answers["lookup"] = [UNREAD, answer]
                self.suspend()
                self.pass_time(5)
                self.book.step()
                self.assertEqual((self.action()["state"], self.last("notices")["reason"]), ("failed", reason))
                self.assertNotIn("block", self.log)

    def test_called_off_while_waiting(self):
        """기다리는 사이에 하지 않아야 할 까닭이 생기면 요청하지 않는다."""
        def new_run():
            self.store.start_run("2차")

        def exempt():
            self.policy = replace(self.policy, exempt_users=frozenset({"user1"}))
            self.restart()

        def only_notify():
            self.policy = replace(self.policy, notify_only_rules=frozenset({"102001", "102002"}))
            self.restart()

        def person():
            self.judge("102005", "user1", datetime.now(KST), actor="admin1")

        for reason in (new_run, exempt, only_notify, person):
            with self.subTest(reason=reason.__name__):
                self.setUp()
                self.account.answers["block"] = [BUSY]
                self.suspend(at=datetime.now(KST) - timedelta(seconds=1))
                self.log.clear()
                reason()
                self.pass_time(5)
                self.book.step()
                self.assertEqual((self.action()["state"], self.log), ("failed", []))
                self.assertTrue(self.told("failed"))

    def test_ip_rule_changed_to_notify_while_waiting(self):
        self.ip.answers["block"] = [BUSY]
        self.judge("100150", IP, datetime.now(KST))
        self.policy = replace(self.policy, admin_login_action="notify")
        self.restart()
        self.book.step()
        self.assertEqual((self.action()["state"], self.ip.on), ("failed", {}))

    def test_waiting_target_is_not_asked_again_by_new_alerts(self):
        self.account.answers["block"] = [BUSY]
        self.suspend()
        self.log.clear()
        for _ in range(3):
            self.assertEqual(self.suspend(), ("record", "already"))
        self.assertEqual((self.log, len(self.rows("actions"))), ([], 1))

    def test_others_go_on_while_one_waits(self):
        """기다리는 동안 다른 경보를 판단하고, 시간이 된 IP를 푼다."""
        at = datetime.now(KST) - timedelta(minutes=20)
        self.put_action("active", IP2, at=at, rule_number=10, accepted_at=stamp(at))
        self.ip.on[IP2] = 10
        self.account.answers["block"] = [BUSY]
        self.suspend("user1")
        self.add("102002", "user2", datetime.now(KST))
        self.assertEqual(self.book.step(), {("act", "rule"): 1})
        self.assertEqual({a["target_value"]: a["state"] for a in self.rows("actions")},
                         {IP2: "released", "user1": "planned", "user2": "active"})  # fmt: skip
        self.sleep.assert_not_called()

    def test_restart_keeps_trying(self):
        self.account.answers["block"] = [BUSY, BUSY]
        self.suspend()
        self.restart()
        self.book.step()
        self.assertEqual((self.action()["state"], len(self.told("retrying"))), ("planned", 1))
        self.pass_time(5)
        self.book.step()
        self.assertEqual(self.action()["state"], "active")

    def test_lost_answer_is_read_then_asked_again(self):
        self.ip.answers["block"] = [LOST]
        self.judge("100150", IP, datetime.now(KST))
        self.assertEqual(self.action()["state"], "unknown")
        self.log.clear()
        self.book.step()
        self.pass_time(60)
        self.book.step()
        self.assertEqual(self.log, ["check"])  # 요청한 지 30초가 안 됐으면 늦게 보이는 것일 수 있다
        self.waited()
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.log, self.action()["state"], self.ip.on), (["check"] * 2 + ["block", "check"], "active", {IP: 10}))
        self.assertEqual(len(self.told("unknown")), 1)

    def test_lost_answer_but_it_was_there(self):
        """요청이 처리됐는데 답만 잃었으면 다시 요청하지 않는다."""
        self.ip.answers["block"] = [LOST]
        self.judge("100150", IP, datetime.now(KST))
        self.ip.on[IP] = 10
        self.waited()
        self.log.clear()
        self.book.step()
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.log, self.action()["state"]), (["check"], "active"))

    def test_first_request_lands_just_before_the_second(self):
        self.ip.answers["block"] = [LOST, Result("already_present")]
        self.judge("100150", IP, datetime.now(KST))
        self.waited()
        self.ip.answers["check"] = [Result("absent")]
        self.ip.on[IP] = 10
        self.book.step()
        self.pass_time(60)
        self.book.step()
        self.assertEqual(self.action()["state"], "active")  # 남이 막은 것으로 닫으면 아무도 풀지 않는다

    def test_late_rule_is_not_forgotten(self):
        """막혔는데 AWS에 늦게 보인다. 5분까지는 닫지 않고 다시 읽는다."""
        for first in (LOST, Result("accepted")):
            with self.subTest(first=first.status):
                self.setUp()
                self.ip.answers["block"] = [first]
                self.judge("100150", IP, datetime.now(KST))
                self.book._no_more.add(1)
                self.planned_ago(minutes=6)  # 정한 때가 아니라 마지막으로 요청한 때부터 센다
                self.waited(timedelta(minutes=4, seconds=50))
                self.book.step()
                for _ in range(3):
                    self.pass_time(60)
                    self.book.step()
                self.assertEqual(self.action()["state"], "unknown")
                self.ip.on[IP] = 10
                self.pass_time(60)
                self.book.step()
                self.assertEqual(self.action()["state"], "active")

    def test_closed_when_never_seen(self):
        self.ip.answers["block"] = [LOST]
        self.judge("100150", IP, datetime.now(KST))
        self.planned_ago(minutes=6)
        self.waited(store.LATE_WAIT)
        self.book.step()
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.action()["state"], self.log.count("block")), ("failed", 1))

    def test_person_releases_before_the_rule_is_seen(self):
        """막은 것이 아직 안 보일 때 해제 명령을 내려도, 5분까지는 풀린 것으로 닫지 않는다."""
        self.ip.answers["block"] = [LOST]
        self.judge("100150", IP, datetime.now(KST))
        self.waited()
        a = self.store.begin_release("A-1", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("already_absent")), "unknown")

    def test_denied_when_asked_again_is_only_read(self):
        self.ip.answers["block"] = [LOST, Result("refused", error="UnauthorizedOperation")]
        self.judge("100150", IP, datetime.now(KST))
        self.waited()
        self.book.step()
        for _ in range(3):
            self.pass_time(60)
            self.book.step()
            self.waited()
        self.assertEqual((self.action()["state"], self.log.count("block")), ("unknown", 2))

    def test_long_wait_does_not_stop_the_reading(self):
        """답을 못 받은 조치는 메신저가 아무리 오래 기다리라고 해도 5분 뒤에는 다시 읽는다."""
        for limit in (300, 90):  # 정책의 stale_after를 따른다
            with self.subTest(limit=limit):
                self.setUp()
                self.policy = replace(self.policy, stale_after=timedelta(seconds=limit))
                self.restart()
                self.account.answers["block"] = [LOST, replace(BUSY, retry_after=999999.0)]
                self.suspend()
                self.waited()
                self.book.step()
                self.pass_time(60)
                self.book.step()
                self.assertEqual((self.action()["state"], self.log.count("block")), ("unknown", 2))
                self.log.clear()
                self.pass_time(limit - 1)
                self.book.step()
                self.assertEqual(self.log, [])
                self.pass_time(1)
                self.book.step()
                self.assertEqual(self.log, ["check"])

    def test_nothing_is_done_without_an_alert(self):
        """무엇을 보고 정했는지 모르면 지금 정책이 허락하는지도 알 수 없다. 요청하지 않고 끝낸다."""
        self.put_action("planned", "user1", kind="account", at=datetime.now(KST), alert_ids="[]")
        self.assertIsNone(self.store.event_of(self.action()))
        self.book.step()
        self.assertEqual((self.action()["state"], self.log, self.told("error")), ("failed", [], []))
        self.assertIn("근거가 된 경보를 찾지 못함", self.told("failed")[0])

    def test_new_alert_is_not_lost_with_the_old_action(self):
        """기다리던 조치가 쓸모없어졌으면 새 경보를 "이미 조치한 대상"으로 넘기지 않고 새로 조치한다."""
        def new_run():
            self.store.start_run("2차")

        def person_released():
            self.add("102005", "user1", datetime.now(KST), actor="boss", kind="screen_release", target_type="account")

        for change in (new_run, person_released):
            with self.subTest(change=change.__name__):
                self.setUp()
                self.account.answers["block"] = [BUSY]
                self.suspend(at=datetime.now(KST) - timedelta(seconds=1))  # 바로 뒤의 해제와 같은 밀리초에 찍히지 않게 한다
                change()
                self.assertEqual(self.suspend(at=datetime.now(KST) + timedelta(seconds=1)), ("act", "rule"))
                self.assertEqual([a["state"] for a in self.rows("actions")], ["failed", "active"])

    def test_own_rule_is_not_taken_for_another(self):
        """그 번호를 쓰던 IP의 규칙은 사람이 지웠는데 기록에는 남아 있다. 답을 못 받은 내 규칙을 남의 것으로 보면 아무도 풀지 않는다."""
        self.put_action("active", IP2, at=datetime.now(KST), rule_number=10)

        def lost():
            self.ip.on[IP] = 10
            return LOST

        self.ip.answers = {"block": [lost, replace(BUSY, error="RequestLimitExceeded")],
                           "check": [lambda: Result("absent")] * (self.policy.verify_attempts + 1)}  # fmt: skip
        self.judge("100150", IP, datetime.now(KST))
        self.waited()
        self.book.step()
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.log.count("block"), self.action()["state"]), (2, "unknown"))
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.action()["state"], self.action()["rule_number"]), ("active", 10))

    def test_number_went_to_another_ip(self):
        """답을 못 받은 사이 그 번호로 다른 IP를 막았다. 새 번호를 받아 막는다."""
        self.ip.answers["block"] = [LOST]
        self.judge("100150", IP, datetime.now(KST))
        self.judge("100150", IP2, datetime.now(KST))
        self.assertEqual(self.ip.on, {IP2: 10})
        self.waited()
        self.book.step()
        self.ip.answers["block"] = [Result("refused", error="NetworkAclEntryAlreadyExists", retry_after=0.0)]
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.rows("actions")[0]["state"], self.rows("actions")[0]["doing"]), ("planned", None))
        self.pass_time(5)
        self.book.step()
        self.assertEqual((self.ip.on, self.rows("actions")[0]["state"]), ({IP: 11, IP2: 10}, "active"))


class JustReleasedTest(ActBase):
    """방금 푼 IP가 다시 공격한다. AWS가 잠깐 옛 상태를 줄 수 있다."""

    def setUp(self):
        super().setUp()
        at = datetime.now(KST) - timedelta(minutes=20)
        self.put_action("active", IP, at=at, rule_number=10, accepted_at=stamp(at))
        self.ip.on[IP] = 10
        self.book.step()
        self.assertEqual((self.action()["state"], self.ip.on), ("released", {}))

    def attack(self, number=10, times=1):
        self.ip.answers["lookup"] = [Result("blocked", rule_number=number)] * times
        return self.judge("100150", IP, datetime.now(KST) + timedelta(milliseconds=5))

    def test_old_answer_is_read_again(self):
        self.assertEqual(self.attack(), ("act", "rule"))
        self.assertEqual(self.action()["state"], "planned")
        self.pass_time(5)
        self.book.step()
        self.assertEqual((self.action()["state"], self.ip.on), ("active", {IP: 10}))

    def test_another_number_is_a_person(self):
        self.assertEqual(self.attack(number=60), ("record", "already_outside"))

    def test_still_there_after_30_seconds_is_a_person(self):
        self.attack(times=2)
        with self.store.db:
            self.store.db.execute("UPDATE actions SET released_at = ? WHERE action_id = 1", (stamp(datetime.now(KST) - store.APPLY_WAIT),))
        self.pass_time(5)
        self.book.step()
        self.assertEqual((self.action()["state"], self.last("notices")["reason"]), ("failed", "already_outside"))
        self.assertNotIn("block", self.log)


class BrokenTest(ActBase):
    """조치 하나를 다루다가 예상 밖의 예외가 나도 다른 조치와 판단은 계속한다."""

    SECRET = "arn:aws:iam::111122223333:user/engine"

    def break_first(self, name):
        real = getattr(self.book, name)

        def broken(a, *more):
            if a["action_id"] == 1:
                self.log.append("broken")
                raise RuntimeError(self.SECRET)
            return real(a, *more)

        return mock.patch.object(self.book, name, broken)

    def check_told(self, logs):
        told = self.rows("notices", where="reason = 'error'")
        self.assertEqual(len(told), 1)  # 되풀이해도 한 번만 알린다
        self.assertRegex(told[0]["body"], r"^\[오류\] 8\.8\.8\.8 차단.* 다루다가 오류가 났습니다\(RuntimeError, \w+\.py:\d+\)")
        self.assertNotIn(self.SECRET, "\n".join(logs.output) + "\n".join(self.store.db.iterdump()))

    def test_release_that_breaks_does_not_hold_the_others(self):
        at = datetime.now(KST) - timedelta(minutes=20)
        for n, target in ((10, IP), (11, IP2)):
            self.put_action("active", target, at=at, rule_number=n, accepted_at=stamp(at))
            self.ip.on[target] = n
        with self.break_first("_release_expired"), self.assertLogs("soar_engine.playbook", "ERROR") as logs:
            for _ in range(3):
                self.book.step()
            self.pass_time(60)
            self.book.step()
        self.assertEqual((self.ip.on, self.log.count("broken")), ({IP: 10}, 2))
        self.check_told(logs)

    def test_recovery_that_breaks_does_not_hold_judging(self):
        self.put_action("requested", IP, rule_number=10)
        self.put_action("requested", IP2, rule_number=11)
        self.ip.on = {IP: 10, IP2: 11}
        self.add("999999", None, datetime.now(KST))
        with self.break_first("settle"), self.assertLogs("soar_engine.playbook", "WARNING") as logs:
            self.assertEqual(self.book.step(), {("notify", "unknown_rule"): 1})
            self.book.step()
            self.assertEqual(self.log.count("broken"), 1)  # 0.5초마다 되풀이하지 않는다
            self.pass_time(60)
            self.book.step()
        self.assertEqual([a["state"] for a in self.rows("actions")], ["requested", "active"])
        self.assertEqual(self.log.count("broken"), 2)
        self.check_told(logs)
        self.book.step()
        self.assertEqual(self.log.count("broken"), 2)
        self.pass_time(60)
        self.book.step()
        self.assertEqual(self.action()["state"], "active")

    def test_error_says_what_was_being_done(self):
        for n, (state, doing, want) in enumerate((
            ("unknown", "release", "차단 해제를"), ("unknown", "block", "차단을"), ("releasing", None, "차단 해제를"),
            ("active", None, "차단 해제를"), ("requested", None, "차단을"),
        ), 10):  # fmt: skip
            with self.subTest(state=state, doing=doing), self.assertLogs("soar_engine.playbook", "ERROR"):
                self.put_action(state, f"8.8.8.{n}", rule_number=n, doing=doing)
                self.book._broke(self.action(), RuntimeError())
                self.assertIn(f"{want} 다루다가", self.last("notices")["body"])

    def test_db_error_is_not_swallowed(self):
        """DB에 닿지 못한 것은 조치의 탓이 아니다. 엔진의 반복이 쉬었다가 다시 한다."""
        self.put_action("requested", IP, rule_number=10)
        with mock.patch.object(self.book, "settle", side_effect=sqlite3.OperationalError("database is locked")):
            with self.assertRaises(sqlite3.OperationalError), self.assertLogs("soar_engine.playbook", "WARNING"):
                self.book.step()

    def test_judging_error_keeps_only_kind_and_place(self):
        with mock.patch.object(playbook, "judge", side_effect=RuntimeError(self.SECRET)):
            with self.assertLogs("soar_engine.playbook", "ERROR") as logs:
                self.assertEqual(self.suspend(), ("notify", "error"))
        self.assertRegex(self.last("notices")["body"], r"판단하다가 오류 \(RuntimeError, playbook\.py:\d+\)")
        self.assertNotIn(self.SECRET, "\n".join(logs.output) + "\n".join(self.store.db.iterdump()))


class OtherAclTest(ActBase):
    """막아 둔 IP가 있는데 정책의 네트워크 ACL이나 리전을 바꿔 켠 경우. 새 ACL에는 그 규칙이 없다."""

    def setUp(self):
        super().setUp()
        self.policy = replace(self.policy, acl_id="acl-aaaaaaaa", region="ap-northeast-2")
        self.restart()
        self.judge("100150", IP, datetime.now(KST))
        self.assertEqual((self.action()["acl_id"], self.action()["region"]), ("acl-aaaaaaaa", "ap-northeast-2"))
        self.back = self.policy

    def move(self, **where):
        self.policy = replace(self.back, **where)
        self.restart()
        self.old, self.ip.on = dict(self.ip.on), {}  # 새 ACL에는 아무것도 없다
        self.log.clear()

    def set(self, **fields):
        with self.store.db:
            self.store.db.execute(f"UPDATE actions SET {', '.join(f'{k} = :{k}' for k in fields)}", fields)

    def test_account_has_no_acl(self):
        self.suspend()
        self.assertEqual((self.action()["acl_id"], self.action()["region"]), (None, None))
        self.assertTrue(self.policy.covers(self.action()))

    def test_not_recorded_as_released(self):
        old = stamp(datetime.now(KST) - timedelta(minutes=20))
        for where in ({"acl_id": "acl-bbbbbbbb"}, {"region": "us-east-1"}):
            for fields in ({"state": "active"}, {"state": "unknown", "doing": "block"}, {"state": "unknown", "doing": "release"},
                           {"state": "releasing", "releasing_at": old, "release_from": "active"}):  # fmt: skip
                with self.subTest(where=where, fields=fields):
                    self.set(requested_at=old, confirmed_at=old, **fields)
                    before = self.action()
                    self.move(**where)
                    for _ in range(5):
                        self.book.step()
                        self.pass_time(60)
                    self.assertEqual(self.book.confirm(self.action()), "other_acl")
                    self.assertEqual((self.action(), self.log), (before, []))
                    self.ip.on = self.old

    def test_request_cut_short_stays_unsure(self):
        self.set(state="requested", confirmed_at=None)
        self.move(acl_id="acl-bbbbbbbb")
        with self.assertLogs("soar_engine.playbook", "WARNING"):
            self.book.step()
        self.assertEqual((self.action()["state"], self.log), ("unknown", []))
        self.assertIn("다른 네트워크 ACL", self.last("notices")["body"])

    def test_attack_again_is_told(self):
        self.move(acl_id="acl-bbbbbbbb")
        self.assertEqual(self.judge("100150", IP, datetime.now(KST) + timedelta(seconds=1)), ("notify", "already"))
        self.assertIn("A-1 지금 설정과 다른 네트워크 ACL", self.last("notices")["body"])
        self.assertEqual((self.log, self.action()["state"]), ([], "active"))

    def test_does_not_use_up_the_limit(self):
        self.policy = self.back = replace(self.back, ip_max_active=1)
        self.restart()
        self.assertEqual(self.judge("100150", IP2, datetime.now(KST)), ("notify", "limit"))
        self.move(acl_id="acl-bbbbbbbb")
        self.assertEqual(self.judge("100150", IP2, datetime.now(KST)), ("act", "rule"))
        self.assertEqual(self.judge("100150", "9.9.9.9", datetime.now(KST)), ("notify", "limit"))

    def test_released_after_going_back(self):
        self.move(acl_id="acl-bbbbbbbb")
        self.set(confirmed_at=stamp(datetime.now(KST) - timedelta(minutes=20)))
        self.book.step()
        self.policy, self.ip.on = self.back, self.old
        self.restart()
        self.book.step()
        self.assertEqual((self.action()["state"], self.action()["release_path"], self.ip.on), ("released", "expired", {}))


class ExpireTest(ActBase):
    """막아 둔 IP를 시간이 되면 엔진이 푼다. 계정은 풀지 않는다."""

    def blocked(self, *targets, minutes=15, **fields):
        """minutes분 전에 막은 것을 확인한 주소들."""
        for n, target in enumerate(targets, 10):
            at = datetime.now(KST) - timedelta(minutes=minutes)
            self.put_action("active", target, at=at, rule_number=n, accepted_at=stamp(at), **fields)
            self.ip.on[target] = n

    def told(self, reason):
        return [n["body"] for n in self.rows("notices", where=f"reason = '{reason}'")]

    def test_released_after_15_minutes(self):
        self.blocked(IP, minutes=14.9)
        self.book.step()
        self.assertEqual((self.log, self.action()["state"]), ([], "active"))
        with self.store.db:
            self.store.db.execute("UPDATE actions SET confirmed_at = ?", (stamp(datetime.now(KST) - timedelta(minutes=15)),))
        self.book.step()
        a = self.action()
        self.assertEqual((self.log, self.ip.on), (["release", "check"], {}))
        self.assertEqual((a["state"], a["release_path"], a["released_by"]), ("released", "expired", "engine"))
        self.assertEqual(self.told("released"), [f"[풀림] {IP} 차단 해제를 확인했습니다. 막아 두는 시간이 지나 엔진이 풀었습니다. (A-1, 규칙 10번)"])
        self.assertEqual(self.states(), ["releasing", "released"])

    def test_accounts_are_released_only_by_people(self):
        at = datetime.now(KST) - timedelta(days=1)
        self.put_action("active", "user1", "account", at=at)
        self.account.on["user1"] = None
        self.book.step()
        self.assertEqual((self.log, self.action()["state"]), ([], "active"))

    def test_slots_come_back_one_at_a_time(self):
        self.blocked(*(f"8.8.8.{i}" for i in range(5)))
        self.assertEqual(self.judge("100150", IP2, datetime.now(KST)), ("notify", "limit"))
        self.book.step()
        self.assertEqual(self.log.count("release"), 1)  # 여럿을 이어서 풀면 그동안 새 경보를 판단하지 못한다
        self.assertEqual(self.judge("100150", IP2, datetime.now(KST)), ("act", "rule"))
        for _ in range(4):
            self.book.step()
        self.assertEqual(self.ip.on, {IP2: 10})

    def test_attack_that_goes_on_is_blocked_again(self):
        self.blocked(IP)
        early = self.add("100150", IP, datetime.now(KST) - timedelta(seconds=1))
        self.book.upkeep()
        self.assertEqual(self.book.handle(early), ("record", "before_release"))
        self.assertEqual(self.judge("100150", IP, datetime.now(KST)), ("act", "rule"))
        self.assertIn("해제 후 재발", self.told("active")[0])

    def test_refused_release_is_tried_every_minute_and_told_once(self):
        self.blocked(IP)
        self.ip.answers["release"] = [Result("refused", error="UnauthorizedOperation")] * 3
        for _ in range(100):  # 엔진이 50초 동안 도는 횟수
            self.book.step()
        self.assertEqual((self.log, self.action()["state"]), (["release"], "active"))
        for _ in range(2):
            self.pass_time(60)
            self.book.step()
        self.assertEqual(self.log, ["release"] * 3)
        self.assertEqual(len(self.told("release_failed")), 1)
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.action()["state"], self.ip.on), ("released", {}))

    def test_another_block_is_released_while_one_is_refused(self):
        self.blocked(IP, IP2)
        self.ip.answers["release"] = [Result("refused", error="x")]
        self.book.step()
        self.book.step()
        self.assertEqual(self.ip.on, {IP: 10})

    def test_everyone_gets_a_turn_when_aws_is_slow(self):
        """요청 하나가 5초씩 걸려 실패해도, 앞쪽만 되풀이하지 않고 뒤쪽까지 차례가 온다."""
        self.blocked(*(f"8.8.8.{i}" for i in range(18)))
        tried = []

        def slow(target, number):
            tried.append(number)
            self.pass_time(5)
            return Result("refused", error="ReadTimeoutError")

        with mock.patch.object(self.ip, "release", slow):
            for _ in range(36):
                self.book.step()
        self.assertEqual(tried, [*range(10, 28)] * 2)

    def test_failure_told_to_the_person_who_released(self):
        """엔진이 이미 알린 실패라도, 사람이 푼 것의 실패는 다시 알린다."""
        self.blocked(IP)
        self.ip.answers["release"] = [Result("refused", error="x")]
        self.book.step()
        a = self.store.begin_release("A-1", "팀원", "test")
        self.store.finish_release(a, Result("refused", error="x"))
        self.assertEqual(len(self.told("release_failed")), 2)

    def test_no_answer_is_read_before_asking_again(self):
        """해제의 답을 못 받으면 다시 요청하지 않는다. 아직 걸려 있는 것을 읽은 다음에만 다시 요청한다."""
        self.blocked(IP)
        self.ip.answers["release"] = [Result("no_answer", error="ReadTimeout")]
        self.book.step()
        self.assertEqual((self.action()["state"], self.log), ("unknown", ["release"] + ["check"] * 5))
        self.log.clear()
        self.waited()
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.action()["state"], self.log), ("active", ["check"]))
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.action()["state"], self.ip.on), ("released", {}))

    def test_released_without_an_answer(self):
        self.blocked(IP)

        def lost():
            self.ip.on.clear()
            return Result("no_answer", error="ReadTimeout")

        self.ip.answers["release"] = [lost]
        self.book.step()
        self.waited()
        self.pass_time(60)
        self.book.step()
        a = self.action()
        self.assertEqual((a["state"], a["release_path"], self.log.count("release")), ("released", "expired", 1))

    def test_unknown_block_is_released_too(self):
        self.blocked(IP, minutes=60, doing="block")
        with self.store.db:
            self.store.db.execute("UPDATE actions SET state = 'unknown', confirmed_at = NULL")
        self.book.step()
        self.pass_time(60)
        self.book.step()
        self.assertEqual(self.action()["state"], "active")  # 이때부터 15분을 센다
        with self.store.db:
            self.store.db.execute("UPDATE actions SET confirmed_at = ?", (stamp(datetime.now(KST) - timedelta(minutes=15)),))
        self.pass_time(60)
        self.book.step()
        self.assertEqual((self.action()["state"], self.ip.on), ("released", {}))

    def test_rule_that_is_not_ours_is_left(self):
        """그 번호에 다른 규칙이 있으면 지우지 않고, 엔진 밖에서 풀린 것으로 닫는다."""
        self.blocked(IP)
        self.ip.on = {IP2: 10}
        self.ip.answers["release"] = [Result("mismatch")]
        self.book.step()
        self.pass_time(60)
        self.waited()
        self.book.step()
        self.assertEqual((self.action()["state"], self.action()["release_path"], self.ip.on), ("released", "outside", {IP2: 10}))

    def test_already_removed_by_someone(self):
        self.blocked(IP)
        self.ip.on.clear()
        self.ip.answers["release"] = [Result("already_absent")]
        self.book.step()
        self.assertEqual((self.action()["state"], self.action()["release_path"]), ("released", "outside"))
        self.assertIn("엔진이(가) 풀기 전에", self.told("released_outside")[0])

    def test_person_is_releasing_it_now(self):
        self.blocked(IP)
        real = self.store.begin_release

        def raced(*args, **more):
            real("A-1", "팀원", "test")
            return real(*args, **more)

        with mock.patch.object(self.store, "begin_release", raced):
            self.book.step()
        self.assertEqual((self.log, self.action()["released_by"]), ([], "팀원"))

    def test_stopped_while_releasing(self):
        """푸는 도중에 꺼졌으면, 다시 켜진 엔진이 읽어서 확정한다."""
        self.blocked(IP)
        self.ip.answers["release"] = [KeyboardInterrupt()]
        with self.assertRaises(KeyboardInterrupt):
            self.book.step()
        self.assertEqual(self.action()["state"], "releasing")
        self.ip.on.clear()
        self.waited()
        with self.store.db:
            self.store.db.execute("UPDATE actions SET releasing_at = ?", (stamp(datetime.now(KST) - timedelta(minutes=2)),))
        self.restart()
        self.book.step()
        self.assertEqual((self.action()["state"], self.log), ("released", ["release", "check"]))

    def test_new_time_applies_to_what_is_already_blocked(self):
        self.blocked(IP, minutes=20)
        self.policy = replace(self.policy, ip_release_after=timedelta(minutes=30))
        self.restart()
        self.book.step()
        self.assertEqual(self.log, [])


class AlreadyTest(ActBase):
    """이미 조치한 대상. 조치를 확인한 시각과 경보가 난 시각을 견준다."""

    def setUp(self):
        super().setUp()
        self.t = datetime.now(KST)
        long_ago = stamp(self.t - timedelta(minutes=1))
        self.a = self.put_action("active", "user1", "account", at=self.t, requested_at=long_ago, effect_at=stamp(self.t))
        self.account.on["user1"] = None

    def again(self, seconds):
        t = self.t + timedelta(seconds=seconds)
        return self.judge("102050", "user1", t, t)

    def test_alert_before_confirmation(self):
        self.assertEqual((self.again(-1), self.again(0)), (("record", "already"),) * 2)
        self.assertEqual(self.log, [])  # 읽을 필요가 없다

    def test_still_after(self):
        self.assertEqual(self.again(1), ("notify", "still_after"))
        self.assertEqual(self.log, ["check"])

    def active_since(self, seconds):
        """조치를 확인한 지 이만큼 지났다. 그 뒤부터 지금 사이에 난 경보를 만들 수 있다."""
        at = stamp(self.t - timedelta(seconds=seconds))
        with self.store.db:
            self.store.db.execute("UPDATE actions SET confirmed_at = ?, effect_at = ?", (at, at))

    def test_state_read_after_the_alert_is_not_read_again(self):
        """경보가 몰려도 한 번만 읽는다. 경보마다 읽으면 메신저의 조회 한도를 다 써서 다른 계정의 정지가 늦어진다."""
        self.active_since(10)
        self.assertEqual([self.again(n) for n in (-5, -3, -4)], [("notify", "still_after")] * 3)
        self.assertEqual(self.log, ["check"])
        self.assertEqual([d["detail"] for d in self.rows("decisions")], ["A-1"] * 3)
        self.assertEqual(self.again(60), ("notify", "still_after"))  # 읽은 뒤에 난 경보
        self.assertEqual(self.log, ["check"] * 2)

    def test_ip_is_not_read_again(self):
        self.put_action("active", at=self.t - timedelta(seconds=10), rule_number=10)
        self.ip.on[IP] = 10
        got = [self.judge("100150", IP, self.t - timedelta(seconds=n), self.t) for n in (5, 4)]
        self.assertEqual((got, self.log), ([("notify", "still_after")] * 2, ["check"]))
        self.active_since(10)
        self.again(-5)
        self.assertEqual(self.log, ["check"] * 2)  # 다른 대상을 읽은 답은 쓰지 않는다

    def test_released_after_the_last_read(self):
        """앞서 읽은 뒤에 엔진 밖에서 풀렸다. 그 뒤에 난 경보는 다시 읽어서 알아낸다."""
        self.active_since(10)
        self.again(-5)
        self.account.on.clear()
        self.assertEqual(self.again(60), ("notify", "released_outside"))

    def test_alert_while_reading(self):
        """읽는 사이에 난 경보는 그 답이 경보보다 먼저인지 알 수 없으므로 다시 읽는다."""
        self.active_since(10)
        during, wait = [], threading.Event().wait  # time.sleep은 setUp에서 가짜로 바꿔 두었다

        def slow():
            wait(0.02)
            during.append(datetime.now(KST))
            wait(0.02)
            return Result("present", cleared=True)

        self.account.answers["check"] = [slow]
        self.again(-5)
        self.judge("102050", "user1", during[0])
        self.assertEqual(self.log, ["check"] * 2)

    def test_failed_read_is_not_repeated(self):
        """메신저가 답하지 않으면 읽을 때마다 몇 초씩 기다린다. 경보마다 읽으면 그동안 다른 대상을 조치하지 못한다."""
        for state in ("active", "unknown"):
            with self.subTest(state=state):
                self.setUp()
                self.active_since(10)
                if state == "unknown":
                    self.unknown("block")
                self.account.answers["check"] = [Result("unreadable", error="TimeoutError")]
                self.assertEqual([self.again(n) for n in (-5, -3, -4)], [("notify", "state_unreadable")] * 3)
                self.assertEqual((self.log, self.action()["state"]), (["check"], state))
                self.assertEqual(len({d["detail"] for d in self.rows("decisions")}), 1)
                self.assertNotEqual(self.again(60)[1], "state_unreadable")  # 메신저가 돌아온 뒤에 난 경보
                self.assertEqual(self.action()["state"], "active")

    def test_unsure_answer_is_not_used_again(self):
        """시간이 지나면 뜻이 달라지는 답이다."""
        for answer in (Result("absent"), Result("present", cleared=False)):
            with self.subTest(answer=answer.status):
                self.setUp()
                self.active_since(10)
                with self.store.db:  # 요청한 지 얼마 안 돼 걸려 있지 않다는 답은 아직 믿지 않는다
                    self.store.db.execute("UPDATE actions SET requested_at = ?", (stamp(self.t),))
                self.account.answers["check"] = [answer]
                self.again(-5)
                self.assertEqual(self.again(-4), ("notify", "still_after"))
                self.assertEqual(self.log, ["check"] * 2)

    def test_changed_action_is_read_again(self):
        """해제하려다 거절되어 다시 조치됨이 되었다. 그 전에 읽은 답은 쓰지 않는다."""
        self.active_since(10)
        self.again(-5)
        a = self.store.begin_release("A-1", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("refused")), "active")
        self.again(-4)
        self.assertEqual(self.log, ["check"] * 2)

    def test_alert_before_the_effect_was_seen(self):
        """연결이 끊긴 것을 이 경보 때문에 읽어서 처음 봤으면, 그 전에 난 경보는 "조치한 뒤에도"가 아니다."""
        with self.store.db:
            self.store.db.execute(
                "UPDATE actions SET effect_at = NULL, confirmed_at = ?", (stamp(self.t - timedelta(seconds=2)),)
            )
        self.assertEqual(self.again(-1), ("record", "already"))
        self.assertEqual((self.log, self.action()["state"]), (["check"], "active"))

    def test_status_sees_the_effect_first(self):
        """엔진이 읽는 사이에 status가 연결이 끊긴 것을 먼저 적으면, 옛 기록으로 한 판단을 저장하지 않는다."""
        with self.store.db:
            self.store.db.execute("UPDATE actions SET effect_at = NULL")

        def raced():
            self.store.set_time(self.action(), "effect_at", datetime.now(KST))
            return Result("unreadable")

        self.account.answers["check"] = [raced]
        self.assertEqual(self.judge("102050", "user1", self.t + timedelta(milliseconds=1)), ("again", "state_changed"))

    def test_evidence_of_what_came_after(self):
        """조치한 뒤에도 이어진 공격은 그 요청들을 모두 근거로 남긴다."""
        self.put_action("active", at=self.t, rule_number=10)
        self.ip.on[IP] = 10
        got = [self.judge("100001", IP, self.t + timedelta(seconds=n), self.t + timedelta(seconds=9)) for n in (1, 2, 3)]
        self.assertEqual(got[2], ("notify", "still_after"))
        self.assertEqual(len(json.loads(self.last("decisions")["alert_ids"])), 3)

    def test_released_outside(self):
        self.account.on.clear()
        self.assertEqual(self.again(0.001), ("notify", "released_outside"))
        a = self.action()
        self.assertEqual((a["state"], a["release_path"], a["released_by"]), ("released", "outside", None))
        self.assertNotIn("block", self.log)  # 이 경보로는 다시 걸지 않는다
        self.assertEqual(self.last("decisions")["action_id"], self.a)
        self.assertEqual(self.again(60), ("act", "rule"))

    def test_unreadable(self):
        self.account.answers["check"] = [Result("unreadable", error="시간 초과")]
        self.assertEqual(self.again(1), ("notify", "state_unreadable"))
        self.assertEqual(self.action()["state"], "active")

    def unknown(self, doing):
        with self.store.db:
            self.store.db.execute("UPDATE actions SET state = 'unknown', doing = ?", (doing,))
        self.waited()

    def test_unknown_block_is_there(self):
        self.unknown("block")
        self.assertEqual(self.again(-1), ("record", "already"))
        self.assertEqual((self.action()["state"], self.log), ("active", ["check"]))

    def test_unknown_block_is_not_there(self):
        self.unknown("block")
        self.account.on.clear()
        self.assertEqual(self.again(1), ("act", "rule"))
        self.assertEqual([a["state"] for a in self.rows("actions")], ["failed", "active"])

    def test_unknown_release_is_done(self):
        self.unknown("release")
        self.account.on.clear()
        self.assertEqual(self.again(-1), ("record", "before_release"))
        self.assertEqual(self.action()["state"], "released")

    def test_unknown_release_is_not_done(self):
        self.unknown("release")
        self.assertEqual(self.again(1), ("notify", "still_after"))
        self.assertEqual((self.action()["state"], self.action()["doing"]), ("active", None))

    def test_unknown_stays_when_unreadable(self):
        self.unknown("block")
        self.account.answers["check"] = [Result("unreadable")]
        self.assertEqual(self.again(1), ("notify", "state_unreadable"))
        self.assertEqual((self.action()["state"], len(self.rows("actions"))), ("unknown", 1))

    def test_release_command_is_running(self):
        self.store.begin_release("A-1", "팀원", "test")
        self.assertEqual(self.judge("102050", "user1", datetime.now(KST) - timedelta(seconds=1)), ("record", "already"))
        # 해제를 시작한 뒤에 난 경보는 풀린 뒤의 공격일 수 있다
        self.assertEqual(self.again(5), ("notify", "already"))
        self.assertIn("푸는 중", self.last("notices")["body"])
        self.assertEqual(self.log, [])

    def test_released_while_records_are_read(self):
        """판단에 쓸 기록을 읽는 사이에 해제가 끝나도, 풀기 전에 난 경보로 다시 정지하지 않는다."""
        for name in ("open_action", "last_release", "suspended_since"):
            with self.subTest(before=name):
                real, once = getattr(self.store, name), []

                def raced(*args, real=real, once=once, **kwargs):
                    if not once:
                        once.append(1)
                        self.assertTrue(self.store.begin_release("A-1", "팀원", "test"))
                        self.finish(Result("absent"))
                    return real(*args, **kwargs)

                with mock.patch.object(self.store, name, raced):
                    self.assertEqual(self.again(1)[0], "record")
                self.assertNotIn("block", self.log)
                with self.store.db:  # 다음 경우를 위해 되돌린다
                    self.store.db.execute("UPDATE actions SET state = 'active', released_at = NULL, releasing_at = NULL, release_accepted_at = NULL")

    def test_release_begins_just_before_reading(self):
        """엔진이 실제 상태를 읽으려는 순간 해제가 시작되면, 결과는 그 명령이 적게 둔다."""
        real = self.book._look

        def raced(event, v):
            self.store.begin_release("A-1", "팀원", "test")
            return real(event, v)

        with mock.patch.object(self.book, "_look", raced):
            self.assertEqual(self.again(1), ("notify", "already"))
        self.assertEqual((self.action()["state"], self.log), ("releasing", []))
        self.assertEqual(self.finish(Result("absent")), "released")

    def test_old_record_cannot_settle_a_newer_try(self):
        """결과 불명을 읽어 둔 사이에 해제를 시도해 다시 결과 불명이 되면, 읽어 둔 기록으로 확정하지 않는다."""
        self.unknown("block")
        old = self.action()
        self.store.begin_release("A-1", "팀원", "test")
        self.finish(Result("unreadable"))
        self.account.on.clear()
        self.assertFalse(self.book.settle(old, 1))
        self.assertEqual(self.action()["state"], "unknown")
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual(self.action()["state"], "released")

    def test_status_settles_first(self):
        """결과 불명을 읽는 사이에 noibatctl status가 먼저 확정해도 이 경보를 놓치지 않는다."""
        self.unknown("block")
        self.account.on.clear()
        old = self.action()

        def raced():
            self.assertTrue(self.book.settle(old, 1))
            return Result("absent")

        self.account.answers["check"] = [raced]
        self.assertEqual(self.again(1), ("act", "rule"))
        self.assertEqual([a["state"] for a in self.rows("actions")], ["failed", "active"])

    def test_status_settles_between_judging_and_reading(self):
        """판단한 뒤 읽기 전에 status가 조치됨으로 확정하면, 확인하기 전의 경보를 "조치 뒤에도 계속됨"으로 알리지 않는다."""
        self.unknown("block")
        real = self.book._look

        def raced(event, v):
            if self.action()["state"] == "unknown":
                self.book.settle(self.action(), 1)
            return real(event, v)

        with mock.patch.object(self.book, "_look", raced):
            self.assertEqual(self.again(-1), ("record", "already"))

    def test_released_while_reading(self):
        """"걸려 있음"이라는 답이 늦게 와도, 그 사이에 풀린 조치를 "조치 뒤에도 계속됨"으로 알리지 않는다."""
        def late(status):
            def answer():
                if self.action()["state"] == "active":
                    self.store.begin_release("A-1", "팀원", "test")
                    self.finish(Result("absent"))
                return Result(status, cleared=True if status == "present" else None)
            return answer

        for status in ("present", "unreadable"):
            with self.subTest(status=status):
                self.setUp()
                self.account.answers["check"] = [late(status)]
                self.assertEqual(self.again(1), ("again", "state_changed"))
                self.assertEqual((self.rows("decisions"), self.last("notices")["reason"]), ([], "released"))
                self.setUp()
                self.account.answers["check"] = [late(status)]
                self.assertEqual(self.book.confirm(self.action()), "changed")

    def test_release_begins_after_judging(self):
        """화면 해제로 판단한 뒤 저장하기 전에 해제 명령이 시작되면 그 조치를 닫지 않는다."""
        real = self.book._write

        def raced(*args):
            self.store.begin_release("A-1", "팀원", "test")
            return real(*args)

        t = self.t + timedelta(seconds=1)
        with mock.patch.object(self.book, "_write", raced):
            self.assertEqual(self.judge("102005", "user1", t, actor="admin1"), ("again", "state_changed"))
        self.assertEqual((self.action()["state"], self.rows("decisions")), ("releasing", []))

    def test_screen_release_during_a_command(self):
        """해제 명령이 도는 중에 화면에서 풀리면 그것으로 닫는다. 명령이 거절돼도 걸려 있는 것으로 돌아가지 않는다."""
        a = self.store.begin_release("A-1", "팀원", "test")
        self.account.on.clear()
        t = self.t + timedelta(seconds=1)
        self.assertEqual(self.judge("102005", "user1", t, actor="admin1"), ("notify", "screen_release"))
        self.assertEqual(self.store.finish_release(a, Result("refused", error="429")), "released")
        a = self.action()
        self.assertEqual((a["release_path"], a["released_by"], a["error"]), ("screen", "admin1", None))

    def test_screen_release_while_still_suspended(self):
        """메신저의 시계가 앞서면, 정지하기 전에 푼 것이 뒤에 푼 것으로 보인다. 아직 걸려 있으면 기록을 닫지 않는다."""
        for before in ("active", "unknown", "releasing"):
            with self.subTest(before=before):
                self.setUp()
                if before == "unknown":
                    self.unknown("block")
                elif before == "releasing":
                    self.store.begin_release("A-1", "팀원", "test")
                self.account.on["user1"] = None
                got = self.judge("102005", "user1", self.t + timedelta(seconds=1), actor="admin1")
                self.assertEqual(got, ("notify", "screen_release"))
                a, n = self.action(), self.last("notices")
                self.assertEqual((a["state"], a["released_at"]), (before, None))
                self.assertIn("A-1, 아직 걸려 있어", n["body"])
                self.assertIn("admin1", n["body"])

    def test_screen_release_not_read(self):
        """실제 상태를 읽지 못하면 닫지 않는다. 닫지 않은 것은 다음에 읽어서 바로잡지만 잘못 닫은 것은 그러지 못한다."""
        self.account.answers["check"] = [Result("unreadable", error="503")] * self.policy.verify_attempts
        self.account.on.clear()
        t = self.t + timedelta(seconds=1)
        self.assertEqual(self.judge("102005", "user1", t, actor="admin1"), ("notify", "screen_release"))
        self.assertEqual(self.action()["state"], "active")
        self.assertIn("503", self.last("notices")["body"])
        self.waited()
        self.assertEqual(self.book.confirm(self.action()), "absent")
        self.assertEqual(self.action()["state"], "released")

    def test_screen_release_read_again(self):
        """한 번 못 읽은 것으로 포기하지 않는다."""
        self.account.answers["check"] = [Result("unreadable")]
        self.account.on.clear()
        self.judge("102005", "user1", self.t + timedelta(seconds=1), actor="admin1")
        a = self.action()
        self.assertEqual((a["state"], a["release_path"], a["released_by"]), ("released", "screen", "admin1"))

    def test_screen_release_before_the_request_lands(self):
        """걸린 것을 본 적이 없고 요청한 지 30초가 안 됐으면, 안 걸려 있어도 정지가 뒤늦게 걸릴 수 있다."""
        for late, want in ((False, "unknown"), (True, "released")):
            with self.subTest(late=late):
                self.setUp()
                self.unknown("block")
                self.account.on.clear()
                asked = datetime.now(KST) - (store.APPLY_WAIT if late else timedelta(0))
                with self.store.db:
                    self.store.db.execute("UPDATE actions SET confirmed_at = NULL, requested_at = ?", (stamp(asked),))
                self.judge("102005", "user1", datetime.now(KST) + timedelta(seconds=1), actor="admin1")
                self.assertEqual(self.action()["state"], want)

    def test_command_begins_while_reading_a_screen_release(self):
        """읽는 사이에 해제 명령이 시작되면 새 상태로 다시 판단한다."""
        for status in ("absent", "present"):
            with self.subTest(status=status):
                self.setUp()

                def raced(status=status):
                    self.store.begin_release("A-1", "팀원", "test")
                    return Result(status)

                self.account.answers["check"] = [raced] + [Result(status)] * self.policy.verify_attempts
                got = self.judge("102005", "user1", self.t + timedelta(seconds=1), actor="admin1")
                self.assertEqual((got, self.rows("decisions")), (("again", "state_changed"), []))

    def test_found_released_then_told_who(self):
        """풀린 것을 status가 먼저 발견해도, 실제로 푼 뒤에 난 경보를 버리지 않는다."""
        t = self.t
        self.account.on.clear()
        with mock.patch("soar_engine.playbook.stamp", return_value=stamp(t + timedelta(seconds=10))):
            self.assertEqual(self.book.confirm(self.action()), "absent")
        self.assertEqual(self.judge("102005", "user1", t + timedelta(seconds=11), actor="admin1")[0], "record")  # 뒤의 일
        self.store.db.execute("DELETE FROM decisions")
        self.store.db.execute("DELETE FROM events WHERE kind = 'screen_release'")
        self.store.db.commit()
        now = t + timedelta(seconds=12)
        got = self.judge("102005", "user1", t + timedelta(seconds=5), now, actor="admin1")
        self.assertEqual(got, ("notify", "screen_release"))
        a = self.action()
        self.assertEqual((a["state"], a["release_path"], a["released_by"], a["released_at"]),
                         ("released", "screen", "admin1", stamp(t + timedelta(seconds=5))))  # fmt: skip
        # 누가 풀었는지 이미 아는 조치는 고치지 않는다
        self.judge("102005", "user1", t + timedelta(seconds=3), now, actor="admin2")
        self.assertEqual(self.action()["released_by"], "admin1")
        self.assertEqual(self.judge("102050", "user1", t + timedelta(seconds=4), now), ("record", "before_release"))
        self.assertEqual(self.judge("102050", "user1", t + timedelta(seconds=7), now), ("act", "rule"))

    def test_told_who_after_a_newer_action(self):
        """그 사이에 새 조치가 생겼어도, 앞선 조치를 실제로 푼 시각과 사람을 적는다."""
        for answer, state in ((Result("refused", error="429"), "failed"), (None, "active")):
            with self.subTest(state=state):
                self.setUp()
                self.account.on.clear()
                with mock.patch("soar_engine.playbook.stamp", return_value=stamp(self.t + timedelta(seconds=10))):
                    self.book.confirm(self.action())
                self.account.answers["block"] = [answer] if answer else []
                now = self.t + timedelta(seconds=12)
                self.assertEqual(self.judge("102050", "user1", now), ("act", "rule"))
                with self.store.db:
                    self.store.db.execute("UPDATE actions SET requested_at = ? WHERE action_id = 2", (stamp(now),))
                got = self.judge("102005", "user1", self.t + timedelta(seconds=5), now, actor="admin1")
                self.assertEqual(got, ("notify", "screen_release"))
                a, b = self.rows("actions")
                self.assertEqual((a["released_by"], a["released_at"]), ("admin1", stamp(self.t + timedelta(seconds=5))))
                self.assertEqual((b["state"], b["released_by"]), (state, None))

    def test_release_without_its_own_time(self):
        """푼 시각이 적히지 않은 화면 해제 경보로는 조치를 닫지도, 다른 경보를 거르지도 않는다."""
        t = self.t + timedelta(seconds=5)
        got = self.judge("102005", "user1", t, actor="admin1", occurred_at=None)
        self.assertEqual((got, self.action()["state"]), (("notify", "no_time"), "active"))
        self.assertIn("admin1", self.last("notices")["body"])
        self.assertIsNone(self.store.last_release("account", "user1", stamp(t)))
        self.assertEqual(self.again(3), ("notify", "still_after"))

    def test_release_before_the_action_is_another_one(self):
        self.account.on.clear()
        self.assertEqual(self.book.confirm(self.action()), "absent")
        self.assertEqual(self.judge("102005", "user1", self.t - timedelta(minutes=2), actor="admin1")[0], "record")
        self.assertEqual(self.action()["release_path"], "outside")

    def test_told_it_was_applied_after_all(self):
        """답을 못 받아 실패로 닫았어도, 화면에서 풀었다는 경보가 오면 정지했던 것으로 고친다. 그 전에도 상한에는 센다."""
        self.unknown("block")
        t = datetime.now(KST)
        self.account.on.clear()
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual((self.action()["state"], self.store.suspended_since("", False)), ("failed", {"user1"}))
        after = datetime.now(KST) + timedelta(seconds=5)
        self.assertEqual(self.judge("102005", "user1", after, actor="admin2")[0], "record")  # 닫은 뒤에 남이 걸었다 푼 것
        self.assertEqual(self.judge("102005", "user1", t, after, actor="admin1"), ("notify", "screen_release"))
        a = self.action()
        self.assertEqual((a["state"], a["released_by"], a["released_at"]), ("released", "admin1", stamp(t)))
        self.assertEqual(self.store.suspended_since("", False), {"user1"})

    def test_refused_action_is_not_a_release(self):
        self.account.on.clear()
        self.account.answers["block"] = [Result("refused", error="429")]
        with self.store.db:
            self.store.db.execute("DELETE FROM actions")
        before = datetime.now(KST)
        self.suspend()
        with self.store.db:  # 요청하고 거절되기까지 사이에 푼 것으로 한다
            self.store.db.execute("UPDATE actions SET requested_at = ?", (stamp(before - timedelta(seconds=1)),))
        self.assertEqual(self.judge("102005", "user1", before, actor="admin1"), ("record", "screen_release"))
        self.assertEqual(self.action()["state"], "failed")

    def test_release_is_judged_before_what_came_with_it(self):
        """한꺼번에 받은 경보는 저장된 순서와 상관없이, 푼 뒤에 난 것이면 다시 정지한다."""
        later = [("102050", 7), ("102002", 8)]
        for found_first in (False, True):
            for alerts in ([("102005", 5), *later], [*later, ("102005", 5)]):
                with self.subTest(found_first=found_first, alerts=alerts):
                    self.setUp()
                    self.account.on.clear()
                    if found_first:
                        with mock.patch("soar_engine.playbook.stamp", return_value=stamp(self.t + timedelta(seconds=10))):
                            self.book.confirm(self.action())
                    for rule, s in alerts:
                        self.add(rule, "user1", self.t + timedelta(seconds=s), actor="admin1")
                    self.book.step()
                    self.assertEqual([a["state"] for a in self.rows("actions")], ["released", "active"])
                    a = self.rows("actions")[0]
                    self.assertEqual((a["released_by"], a["released_at"]), ("admin1", stamp(self.t + timedelta(seconds=5))))

    def test_absent_right_after_asking_is_not_trusted(self):
        """AWS는 바꾼 것이 늦게 보일 수 있다. 한 번 걸린 것을 봤어도 요청한 지 30초 안에는 "없음"으로 닫지 않는다."""
        self.account.on.clear()
        with self.store.db:
            self.store.db.execute("UPDATE actions SET requested_at = ?", (stamp(self.t),))
        self.assertEqual(self.again(1), ("notify", "state_unreadable"))
        self.assertIn("30초", self.last("decisions")["detail"])
        self.assertEqual((self.book.confirm(self.action()), self.action()["state"]), ("too_early", "active"))

        def released():
            self.store.finish_release(self.store.begin_release("A-1", "팀원", "test"), Result("accepted"), Result("absent"))
            return Result("absent")

        self.account.answers["check"] = [released]
        self.assertEqual(self.book.confirm(self.action()), "changed")

    def test_release_begins_while_confirming(self):
        def raced():
            self.store.begin_release("A-1", "팀원", "test")
            return Result("absent")

        self.account.answers["check"] = [raced]
        self.assertEqual(self.book.confirm(self.action()), "changed")
        self.assertEqual(self.action()["state"], "releasing")

    def test_observe_mode_sends_nothing(self):
        """모듈을 받아도 쓰지 않는다. 대응 모드에서 끝내지 못한 조치도 읽지 않는다."""
        modules = {"ip": self.ip, "account": self.account}
        book = Playbook(self.store, replace(self.policy, mode="observe"), modules)
        event = self.add("102050", "user1", self.t + timedelta(seconds=1))
        self.assertEqual(book.handle(event, self.t + timedelta(seconds=1)), ("record", "already"))
        self.store.db.execute("UPDATE actions SET state = 'requested'")
        self.store.db.commit()
        book.recover()
        self.assertEqual((self.action()["state"], self.log), ("unknown", []))


class StoppedTest(ActBase):
    """저장과 요청 사이마다 꺼졌다 켜진다. 요청은 한 번만 나가고, 경보는 빠지지 않는다."""

    def crash(self, where, name):
        """where의 name 함수가 불리는 순간에 꺼진다."""
        self.add("102002", "user1", datetime.now(KST))
        with mock.patch.object(where, name, side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.book.step()
        self.restart()

    def test_before_decision_is_saved(self):
        self.crash(self.store, "save_decision")
        self.assertEqual(self.rows("actions"), [])
        self.assertEqual(self.book.step(), {("act", "rule"): 1})
        self.assertEqual((self.action()["state"], self.log.count("block")), ("active", 1))

    def test_before_requested_is_saved(self):
        self.crash(self.store, "begin_request")
        self.assertEqual(self.action()["state"], "planned")
        self.assertEqual(self.book.step(), {})  # 보낸 적이 없으므로 다시 조회해 이어서 한다
        self.assertEqual((self.action()["state"], self.log), ("active", ["lookup", "lookup", "block", "check"]))

    def test_too_long_before_it_was_started_again(self):
        self.crash(self.store, "begin_request")
        with self.store.db:
            self.store.db.execute("UPDATE actions SET planned_at = ?", (stamp(datetime.now(KST) - timedelta(minutes=5)),))
        self.book.step()
        self.assertEqual((self.action()["state"], self.log), ("failed", ["lookup"]))
        self.assertIn("5분 안에 하지 못함. 마지막 이유: 요청 전에 꺼짐", self.last("notices")["body"])

    def test_started_again_in_observe_mode(self):
        """관찰 모드로 바꿔 켰으면 이어서 하지 않고 닫는다."""
        self.crash(self.store, "begin_request")
        self.book = Playbook(self.store, replace(self.policy, mode="observe"), {"account": self.account})
        self.book.step()
        self.assertEqual((self.action()["state"], self.action()["error"], self.log), ("failed", "요청 전에 꺼짐", ["lookup"]))

    def test_before_request_is_sent(self):
        self.crash(self.account, "block")
        self.assertEqual(self.action()["state"], "requested")
        self.book.step()
        self.assertEqual((self.action()["state"], self.log.count("check")), ("unknown", 5))
        self.assertNotIn("block", self.log)
        self.assertEqual(self.suspend(), ("notify", "state_unreadable"))  # 보냈는지 모르므로 30초는 기다린다
        self.waited()
        self.assertEqual(self.suspend(), ("act", "rule"))  # 그 뒤의 경보에서 걸려 있지 않은 것을 확인하고 새로 한다
        self.assertEqual([a["state"] for a in self.rows("actions")], ["failed", "active"])

    def test_after_request_is_sent(self):
        self.crash(self.account, "check")
        self.assertEqual(self.action()["state"], "requested")
        self.book.step()
        self.assertEqual((self.action()["state"], self.log.count("block")), ("active", 1))
        self.assertEqual(self.states(), ["planned", "requested", "active"])

    def test_db_error_after_request(self):
        """요청을 보낸 뒤 DB에 쓰지 못하면, DB가 돌아왔을 때 읽어서 확정한다."""
        self.add("102002", "user1", datetime.now(KST))

        def sent():
            self.account.on["user1"] = None
            self.store.db.execute("PRAGMA query_only = ON")
            return Result("accepted")

        self.account.answers["block"] = [sent]
        with self.assertRaises(sqlite3.OperationalError):
            self.book.step()
        self.store.db.execute("PRAGMA query_only = OFF")
        self.book.step()
        self.assertEqual((self.action()["state"], self.log.count("block")), ("active", 1))

    def test_bug_after_request_does_not_stop_the_engine(self):
        for user in ("user1", "user2"):
            self.add("102002", user, datetime.now(KST))
        with mock.patch.object(self.book, "settle", side_effect=[KeyError("버그"), True]):
            with self.assertLogs("soar_engine.playbook", "ERROR"):
                self.assertEqual(self.book.step(), {("notify", "error"): 1, ("act", "rule"): 1})
        self.book.step()
        self.assertEqual([a["state"] for a in self.rows("actions")], ["active", "active"])
        self.assertEqual(self.log.count("block"), 2)

    def test_release_command_stopped(self):
        self.suspend()
        self.store.begin_release("A-1", "팀원", "test")
        self.log.clear()
        self.book.step()
        self.assertEqual((self.action()["state"], self.log), ("releasing", []))  # 1분까지는 명령이 하고 있다고 본다
        self.waited()
        for on, want in ((False, "released"), (True, "unknown")):
            with self.subTest(on=on):
                old = stamp(datetime.now(KST) - timedelta(seconds=61))
                with self.store.db:
                    self.store.db.execute("UPDATE actions SET state = 'releasing', releasing_at = ?", (old,))
                self.account.on = {"user1": None} if on else {}
                self.book.step()
                self.assertEqual(self.action()["state"], want)
        self.assertNotIn("release", self.log)


class ReleaseTest(ActBase):
    """noibatctl release가 부르는 함수."""

    def setUp(self):
        super().setUp()
        self.judge("100150", IP, datetime.now(KST))
        self.waited()

    def test_get_action(self):
        a = self.store.get_action("A-1")
        self.assertEqual((a["target_type"], a["target_value"], a["rule_number"], a["state"]), ("ip", IP, 10, "active"))
        self.assertEqual(self.store.get_action(" a-1 ")["action_id"], 1)
        for ref in ("A-2", "1", "A-", "A-1; DROP", "", "A-99999999999999999999"):
            with self.subTest(ref=ref):
                self.assertIsNone(self.store.get_action(ref))
                self.assertFalse(self.store.begin_release(ref, "팀원", "test"))

    def test_released(self):
        self.assertTrue(self.store.begin_release("A-1", "팀원", "test"))
        self.assertFalse(self.store.begin_release("A-1", "다른 팀원", "test"))  # 둘이 동시에 풀어도 한 명만 한다
        self.assertEqual(self.finish(Result("absent")), "released")
        a = self.store.get_action("A-1")
        self.assertEqual((a["release_path"], a["released_by"], a["release_reason"]), ("command", "팀원", "test"))
        self.assertTrue(a["releasing_at"] <= a["released_at"])
        self.assertIn("팀원", self.last("notices")["body"])
        self.assertFalse(self.store.begin_release("A-1", "팀원", "test"))
        self.assertEqual(len(self.rows("notices")), 2)

    def test_late_answer_does_not_touch_a_newer_try(self):
        """엔진이 먼저 확정한 뒤에 온 답은 버린다. 그사이에 다른 사람이 시작한 해제에 적용하지 않는다."""
        first = self.store.begin_release("A-1", "팀원1", "test")
        self.finish(Result("unreadable"))
        self.assertEqual(self.store.finish_release(first, Result("accepted"), Result("absent")), "unknown")
        second = self.store.begin_release("A-1", "팀원2", "test")
        for status in ("absent", "refused", "unreadable"):
            self.assertEqual(self.store.finish_release(first, Result(status)), "releasing")
        self.assertEqual(self.store.finish_release(second, Result("accepted"), Result("absent")), "released")
        self.assertEqual(self.store.finish_release(second, Result("refused")), "released")  # 끝난 것은 바꾸지 않는다
        self.assertEqual(self.store.get_action("A-1")["released_by"], "팀원2")

    def test_old_reading_after_two_refused_tries(self):
        """풀었는데 확인하지 못한 뒤 다시 시도한 해제가 거절되면 겉보기에는 처음과 같다. 그래도 앞서 읽은 기록으로 바꾸지 않는다."""
        with self.store.db:
            self.store.db.execute("UPDATE actions SET state = 'unknown', doing = 'block'")
        old = self.store.get_action("A-1")
        for by, status in (("팀원1", "refused"), ("팀원2", "refused")):
            self.store.finish_release(self.store.begin_release("A-1", by, "test"), Result(status))
        same = self.store.get_action("A-1")
        self.assertEqual(same | {"revision": 0}, old | {"revision": 0})
        self.assertFalse(self.store.change_state(old, "failed"))
        self.assertTrue(self.store.change_state(same, "failed"))

    def test_refused_keeps_the_earlier_try(self):
        """앞선 해제의 결과를 모르는데 다음 해제가 거절되면, 실제로 풀었을 수 있는 앞사람의 이름과 이유를 남긴다."""
        a = self.store.begin_release("A-1", "팀원1", "test")
        self.store.finish_release(a, Result("unreadable", error="503"))
        first = self.store.get_action("A-1")
        a = self.store.begin_release("A-1", "팀원2", "false_positive")
        self.assertEqual(self.store.finish_release(a, Result("refused", error="429")), "unknown")
        now = self.store.get_action("A-1")
        self.assertEqual((now["error"], self.last("timeline")["detail"]), ("503", "429"))
        self.assertEqual((now["released_by"], now["release_reason"], now["doing"]), ("팀원1", "test", "release"))
        self.assertEqual(now["releasing_at"], first["releasing_at"])

    def test_refused_goes_back(self):
        a = self.store.begin_release("A-1", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("refused", error="UnauthorizedOperation")), "active")
        a = self.store.get_action("A-1")
        self.assertEqual((a["released_by"], a["releasing_at"], a["release_from"]), (None, None, None))
        self.assertIn("UnauthorizedOperation", self.last("notices")["body"])

    def test_refused_goes_back_to_unknown(self):
        with self.store.db:
            self.store.db.execute("UPDATE actions SET state = 'unknown', doing = 'block'")
        a = self.store.begin_release("A-1", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("refused")), "unknown")
        a = self.store.get_action("A-1")
        self.assertEqual((a["doing"], a["released_by"], a["releasing_at"]), ("block", None, None))

    def test_finish_needs_begin(self):
        with self.assertRaises(ValueError):
            self.finish(Result("absent"))
        self.assertEqual(self.store.get_action("A-1")["state"], "active")

    def test_every_try_is_kept(self):
        for by in ("팀원1", "팀원2"):
            self.store.begin_release("A-1", by, "test")
            self.finish(Result("unreadable"))
        tries = [t["detail"] for t in self.rows("timeline", where="what = 'releasing'")]
        self.assertEqual(tries, ["팀원1, test", "팀원2, test"])

    def test_who_and_why_are_required(self):
        for by, reason in (("", "test"), ("팀원", " ")):
            with self.subTest(by=by, reason=reason), self.assertRaises(ValueError):
                self.store.begin_release("A-1", by, reason)
        self.assertEqual(self.store.get_action("A-1")["state"], "active")

    def test_already_released_by_someone(self):
        """요청하기 전에 이미 풀려 있었으면 명령한 사람이 푼 것이 아니다."""
        self.suspend()
        self.waited()  # 요청과 해제가 같은 밀리초에 찍히지 않게 한다
        released = datetime.now(KST)
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("already_absent"), Result("absent")), "released")
        now = self.action()
        self.assertEqual((now["release_path"], now["released_by"], now["release_reason"]), ("outside", None, None))
        self.assertRegex(self.last("notices")["body"], "팀원.*이미 엔진 밖에서")
        self.assertEqual(self.judge("102005", "user1", released, actor="admin1"), ("notify", "screen_release"))
        self.assertEqual((self.action()["released_by"], self.action()["released_at"]), ("admin1", stamp(released)))

    def test_earlier_try_had_worked(self):
        """답을 못 받은 앞선 해제가 실제로는 됐으면 그 사람이 푼 것이다."""
        a = self.store.begin_release("A-1", "팀원1", "test")
        self.store.finish_release(a, Result("no_answer"), Result("unreadable"))
        a = self.store.begin_release("A-1", "팀원2", "false_positive")
        self.assertEqual(self.store.finish_release(a, Result("already_absent"), Result("absent")), "released")
        a = self.store.get_action("A-1")
        self.assertEqual((a["release_path"], a["released_by"], a["release_reason"]), ("command", "팀원1", "test"))
        self.assertIn("팀원1", self.last("notices")["body"])

    def test_block_may_still_arrive(self):
        """정지 요청이 처리됐는지 모르는 채 바로 해제하면, 걸려 있지 않아도 30초가 지나기 전에는 닫지 않는다."""
        self.account.answers["block"] = [Result("no_answer")]
        self.suspend()
        for sent in ("already_absent", "no_answer"):
            a = self.store.begin_release("A-2", "팀원", "test")
            self.assertEqual(self.store.finish_release(a, Result(sent), Result("absent")), "unknown")
            self.assertFalse(self.book.settle(self.action(), 1))
        self.account.on["user1"] = None  # 정지가 뒤늦게 처리됐다
        self.waited()
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual(self.action()["state"], "active")

    def test_block_that_never_arrived(self):
        self.account.answers["block"] = [Result("no_answer")]
        self.suspend()
        a = self.store.begin_release("A-2", "팀원", "test")
        self.store.finish_release(a, Result("no_answer"), Result("absent"))
        self.waited()
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual(self.action()["state"], "released")

    def test_long_after_the_block_was_asked(self):
        self.account.answers["block"] = [Result("no_answer")]
        self.suspend()
        self.waited()
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("no_answer"), Result("absent")), "released")

    def test_absent_after_an_unanswered_release_is_not_trusted_at_once(self):
        """AWS는 걸린 것을 한 번 본 뒤에도 "없음"을 줄 수 있다. 풀었다는 답이 없으면 정지를 요청한 지 30초까지 기다린다."""
        for sent in ("no_answer", "already_absent"):
            with self.subTest(sent=sent):
                self.setUp()
                self.suspend()
                a = self.store.begin_release("A-2", "팀원", "test")
                self.assertEqual(self.store.finish_release(a, Result(sent), Result("absent")), "unknown")
                self.account.on.clear()
                self.assertFalse(self.book.settle(self.action(), 1))
                self.waited()
                self.assertTrue(self.book.settle(self.action(), 1))
                a = self.action()
                want = ("released", "command", "팀원") if sent == "no_answer" else ("released", "outside", None)
                self.assertEqual((a["state"], a["release_path"], a["released_by"]), want)

    def test_seen_before_the_wait_was_over(self):
        self.suspend()
        a = self.store.begin_release("A-2", "팀원", "test")
        seen = datetime.fromisoformat(a["requested_at"]) + store.APPLY_WAIT
        for ms, want in ((-1, "unknown"), (0, "released")):
            found = Result("absent", at=seen + timedelta(milliseconds=ms))
            self.assertEqual(self.store.finish_release(a, Result("no_answer"), found), want)
            a = self.store.begin_release("A-2", "팀원", "test")

    def test_release_may_still_arrive(self):
        """답을 못 받은 해제는 늦게 처리될 수 있다. 아직 걸려 있어도 바로 해제 실패로 닫지 않는다."""
        self.suspend()
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("no_answer"), Result("present")), "unknown")
        self.assertFalse(self.book.settle(self.action(), 1))
        self.waited()
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual((self.action()["state"], self.last("notices")["reason"]), ("active", "release_failed"))

    def test_command_died_but_a_person_had_released_it(self):
        """명령이 답을 적지 못하고 꺼졌으면, 화면에서 풀었다는 경보로 푼 사람을 고친다."""
        self.suspend()
        self.waited()
        released = datetime.now(KST)
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("no_answer"), Result("absent")), "released")
        self.assertEqual(self.judge("102005", "user1", released, actor="admin1"), ("notify", "screen_release"))
        self.assertEqual((self.action()["release_path"], self.action()["released_by"]), ("screen", "admin1"))

    def test_accepted_release_is_ours(self):
        self.suspend()
        self.waited()
        before = datetime.now(KST)
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("accepted"), Result("unreadable")), "unknown")
        with self.store.db:  # 풀었다는 답을 받았으므로 30초를 기다리지 않는다
            self.store.db.execute("UPDATE actions SET requested_at = ?", (stamp(before - timedelta(seconds=1)),))
        self.account.on.clear()
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual(self.judge("102005", "user1", before, actor="admin1"), ("record", "screen_release"))
        self.assertEqual((self.action()["release_path"], self.action()["released_by"]), ("command", "팀원"))

    def accepted(self, found="unreadable"):
        """1분 전에 정지한 계정을 풀었다는 답은 받았으나 확인하지 못했다. 답을 받은 시각을 돌려준다."""
        self.suspend()
        self.waited()
        a, at = self.store.begin_release("A-2", "팀원", "test"), datetime.now(KST) - timedelta(milliseconds=500)
        self.assertEqual(self.store.finish_release(a, Result("accepted", at=at), Result(found)), "unknown")
        return at

    def answered(self):
        """풀었다는 답을 적은 뒤, 확인이 1분을 넘긴 것으로 한다. 명령이 가진 조치와 답을 받은 시각을 돌려준다."""
        self.suspend()
        self.waited()
        a, at = self.store.begin_release("A-2", "팀원", "test"), datetime.now(KST)
        self.account.on.clear()
        sent = Result("accepted", at=at)
        a = self.store.release_answered(a, sent)
        with self.store.db:
            self.store.db.execute("UPDATE actions SET releasing_at = ? WHERE action_id = 2", (stamp(at - timedelta(minutes=2)),))
        return a, sent

    def test_command_dies_after_the_answer(self):
        """확인하던 명령이 꺼져도 풀었다는 답은 남는다. 그 뒤에 난 경보를 버리지 않는다."""
        _, sent = self.answered()
        self.assertEqual(self.suspend(at=sent.at + timedelta(milliseconds=1)), ("act", "rule"))
        old = self.store.get_action("A-2")
        self.assertEqual((old["state"], old["released_at"], old["released_by"]), ("released", stamp(sent.at), "팀원"))

    def test_engine_settles_while_the_command_verifies(self):
        """확인이 1분을 넘기는 사이에 남이 다시 정지해도, 그것을 앞선 조치로 되살리지 않는다."""
        a, sent = self.answered()
        self.account.on["user1"] = None  # 사람이 다시 정지함
        self.book.recover()
        now = self.store.get_action("A-2")
        self.assertEqual((now["state"], now["released_at"]), ("released", stamp(sent.at)))
        self.assertIn("그 뒤에 엔진 밖에서", self.last("notices")["body"])
        self.assertEqual(self.store.finish_release(a, sent, Result("present")), "released")  # 늦은 결과는 버린다
        self.assertEqual(self.store.get_action("A-2"), now)
        self.assertIsNone(self.store.begin_release("A-2", "팀원2", "test"))

    def test_answer_after_the_engine_settled(self):
        self.suspend()
        self.waited()
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertTrue(self.store.close_release(a, Result("no_answer"), Result("absent")))
        now = self.store.get_action("A-2")
        self.assertEqual(self.store.release_answered(a, Result("accepted")), a)
        self.assertFalse(self.store.close_release(a, Result("accepted"), Result("absent")))
        self.assertEqual(self.store.get_action("A-2"), now)

    def test_engine_settles_right_after_the_answer_is_kept(self):
        """답을 적은 바로 뒤에 엔진이 확정해도, 명령의 늦은 결과가 그것을 덮지 않는다."""
        a, read = self.store.begin_release("A-1", "팀원", "test"), self.store.get_action

        def engine(ref):
            self.store.get_action = read
            self.assertTrue(self.store.close_release(read(ref), Result("no_answer"), Result("absent")))
            return read(ref)

        self.store.get_action = engine
        a = self.store.release_answered(a, Result("accepted"))
        self.assertFalse(self.store.close_release(a, Result("accepted"), Result("unreadable")))
        self.assertEqual(self.store.get_action("A-1")["state"], "released")

    def test_only_an_accepted_answer_is_kept_early(self):
        a = self.store.begin_release("A-1", "팀원", "test")
        for status in ("no_answer", "already_absent", "mismatch", "refused"):
            self.assertEqual(self.store.release_answered(a, Result(status)), a)
        self.assertIsNone(self.store.get_action("A-1")["release_accepted_at"])

    def test_blocked_again_while_verifying(self):
        """확인이 30초를 넘겨 "걸려 있음"으로 끝났으면 그 자리에서 닫는다."""
        for seconds, want in ((29, "unknown"), (31, "released")):
            with self.subTest(seconds=seconds):
                self.setUp()
                a, at = self.store.begin_release("A-1", "팀원", "test"), datetime.now(KST) - timedelta(milliseconds=500)
                found = Result("present", at=at + timedelta(seconds=seconds))
                self.assertEqual(self.store.finish_release(a, Result("accepted", at=at), found), want)
        self.assertEqual(self.store.get_action("A-1")["released_at"], stamp(at))
        self.assertIn("그 뒤에 엔진 밖에서", self.last("notices")["body"])

    def test_the_earliest_answer_that_can_be_trusted(self):
        """이미 풀려 있다는 답이 30초 전, 확인이 30초 뒤면 확인한 답으로 닫는다. 둘 다 뒤면 먼저 온 답을 쓴다."""
        for first, second, want in ((29, 31, 31), (31, 32, 31), (28, 29, None)):
            with self.subTest(first=first, second=second):
                self.setUp()
                self.suspend()
                asked = datetime.fromisoformat(self.action()["requested_at"])
                a = self.store.begin_release("A-2", "팀원", "test")
                sent, found = (Result(s, at=asked + timedelta(seconds=n)) for s, n in (("already_absent", first), ("absent", second)))
                self.assertEqual(self.store.finish_release(a, sent, found), "released" if want else "unknown")
                self.assertEqual(self.action()["released_at"], want and stamp(asked + timedelta(seconds=want)))

    def test_times_are_when_the_answers_came(self):
        """적는 시각이 아니라 답을 받은 시각을 남긴다. 그 사이에 난 경보의 앞뒤가 뒤바뀌지 않는다."""
        t = [datetime.now(KST) + timedelta(seconds=n) for n in (10, 20, 40)]
        self.account.answers["block"] = [Result("accepted", at=t[0])]
        self.account.answers["check"] = [Result("present", cleared=True, at=t[1])]
        self.suspend()
        a = self.action()
        self.assertEqual([a[k] for k in ("accepted_at", "confirmed_at", "effect_at")], [stamp(t[0]), stamp(t[1]), stamp(t[1])])
        self.account.answers["check"] = [Result("absent", at=t[2])]
        self.assertEqual(self.suspend(at=t[2] + timedelta(seconds=1)), ("notify", "released_outside"))
        self.assertEqual(self.store.get_action("A-2")["released_at"], stamp(t[2]))

    def test_web_requests_while_releasing_still_count(self):
        """해제하는 동안의 웹 요청 두 건은 평소처럼 기록만 한다. 버리지 않으므로 풀린 뒤의 한 건과 합쳐 3건이 된다."""
        a, at = self.store.begin_release("A-1", "팀원", "test"), datetime.now(KST)
        a = self.store.release_answered(a, Result("accepted", at=at))
        self.ip.on.clear()
        for n in (1, 2):
            t = at + timedelta(seconds=n)
            self.assertEqual(self.judge("100001", IP, t, request_id=f"r{n}"), ("record", "below_repeat"))
        self.store.finish_release(a, Result("accepted", at=at), Result("absent", at=at + timedelta(seconds=3)))
        self.assertEqual(self.judge("100001", IP, at + timedelta(seconds=4), request_id="r4"), ("act", "repeat"))

    def test_alert_after_an_accepted_release(self):
        """풀었다는 답을 받은 뒤에 난 경보는, 풀린 것을 늦게 확인했어도 버리지 않는다."""
        at = self.accepted()
        self.account.on.clear()
        self.assertEqual(self.suspend(at=at + timedelta(milliseconds=1)), ("act", "rule"))
        self.assertEqual(self.store.get_action("A-2")["released_at"], stamp(at))

    def test_suspended_by_a_person_after_our_release(self):
        """풀었다는 답을 받은 뒤에 걸려 있으면 남이 건 것이다. 이 번호로 그것을 풀 수 있게 되살리지 않는다."""
        at = self.accepted("present")
        self.assertIsNone(self.store.begin_release("A-2", "팀원2", "test"))
        self.assertFalse(self.book.settle(self.action(), 1))  # 아직은 푼 것이 안 보이는 것일 수 있다
        self.waited()
        self.assertTrue(self.book.settle(self.action(), 1))
        a = self.action()
        self.assertEqual((a["state"], a["released_by"], a["released_at"]), ("released", "팀원", stamp(at)))
        self.assertIn("그 뒤에 엔진 밖에서", self.last("notices")["body"])
        self.assertIsNone(self.store.begin_release("A-2", "팀원2", "test"))

    def test_screen_release_after_our_release(self):
        at = self.accepted()
        got = self.judge("102005", "user1", at + timedelta(seconds=1), actor="admin1")
        self.assertEqual((got, self.action()["state"]), (("record", "screen_release"), "unknown"))

    def test_already_released_is_an_answer(self):
        """요청한 지 30초가 지나 받은 "이미 풀려 있음"은 뒤의 확인을 못 했어도 믿는다."""
        self.suspend()
        self.waited()
        a, at = self.store.begin_release("A-2", "팀원", "test"), datetime.now(KST)
        self.assertEqual(self.store.finish_release(a, Result("already_absent", at=at), Result("unreadable")), "released")
        self.assertEqual((self.action()["release_path"], self.action()["released_at"]), ("outside", stamp(at)))

    def test_answer_read_before_the_wait_was_over(self):
        """30초가 되기 전에 읽은 답은, 처리하는 사이에 30초가 지나도 믿지 않는다."""
        self.suspend()
        self.waited()
        early = datetime.fromisoformat(self.action()["requested_at"]) + timedelta(seconds=29)
        absent = [Result("absent", at=early)]
        self.account.answers["check"] = absent * 3
        self.assertEqual(self.book.confirm(self.action()), "too_early")
        self.assertEqual(self.suspend(at=datetime.now(KST) + timedelta(seconds=1)), ("notify", "state_unreadable"))
        with self.store.db:
            self.store.db.execute("UPDATE actions SET state = 'unknown', doing = 'block' WHERE action_id = 2")
        self.assertFalse(self.book.settle(self.action(), 1))
        with self.store.db:
            self.store.db.execute("UPDATE actions SET doing = 'release'")
        self.waited()
        self.account.answers["check"] = [Result("present", at=early)]
        self.assertFalse(self.book.settle(self.action(), 1))

    def test_released_when_it_was_accepted(self):
        """푼 시각은 확인을 마친 때가 아니라 풀었다는 답을 받은 때다. 확인하는 사이에 난 경보를 버리지 않는다."""
        a, at = self.store.begin_release("A-1", "팀원", "test"), datetime.now(KST) - timedelta(seconds=4)
        found = Result("absent", seen_at=at + timedelta(seconds=3))
        self.assertEqual(self.store.finish_release(a, Result("accepted", at=at), found), "released")
        self.assertEqual(self.store.get_action("A-1")["released_at"], stamp(at))

    def test_already_released_needs_no_check(self):
        """이미 풀려 있다는 답이면 다시 읽지 않고 바로 닫는다. 그 뒤에 남이 건 정지는 앞선 조치의 것이 아니다."""
        self.suspend()
        self.waited()
        self.account.on.clear()
        a, sent = self.store.begin_release("A-2", "팀원", "test"), Result("already_absent")
        self.assertEqual(self.store.finish_release(self.store.release_answered(a, sent), sent), "released")
        self.account.on["user1"] = None
        self.book.recover()
        now = self.action()
        self.assertEqual((now["state"], now["release_path"], now["released_at"]), ("released", "outside", stamp(sent.at)))
        self.assertIsNone(self.store.begin_release("A-2", "팀원2", "test"))

    def test_already_released_but_too_early_to_trust(self):
        self.suspend()
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("already_absent")), "unknown")
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("already_absent"), Result("unreadable")), "unknown")

    def test_which_notice_a_late_answer_gets(self):
        """결과 불명이던 해제를 나중에 확인했을 때, 이 명령이 푼 것과 엔진 밖에서 푼 것의 알림이 다르다."""
        for sent, reason in (("no_answer", "released"), ("already_absent", "released_outside")):
            with self.subTest(sent=sent):
                self.setUp()
                self.suspend()
                a = self.store.begin_release("A-2", "팀원", "test")
                self.store.finish_release(a, Result(sent), Result("unreadable"))
                self.account.on.clear()
                self.waited()
                self.assertTrue(self.book.settle(self.action(), 1))
                self.assertEqual(self.last("notices")["reason"], reason)

    def test_unanswered_block_then_mismatch(self):
        """정지도 해제도 확답을 못 받았어도, 해제까지 간 조치는 "정지 실패"로 닫지 않는다."""
        self.account.answers["block"] = [Result("no_answer")]
        self.suspend()
        a = self.store.begin_release("A-2", "팀원", "test")
        self.store.finish_release(a, Result("mismatch"))
        self.account.on.clear()
        self.waited()
        self.assertTrue(self.book.settle(self.action(), 1))
        self.assertEqual((self.action()["state"], self.action()["release_path"]), ("released", "outside"))

    def test_accepted_release_proves_the_block(self):
        self.account.answers["block"] = [Result("no_answer")]
        self.suspend()
        a = self.store.begin_release("A-2", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("accepted"), Result("absent")), "released")
        self.assertEqual(self.action()["released_by"], "팀원")

    def test_rule_was_replaced(self):
        a = self.store.begin_release("A-1", "팀원", "test")
        self.assertEqual(self.store.finish_release(a, Result("mismatch")), "unknown")
        self.ip.on.clear()
        self.assertTrue(self.book.settle(self.store.get_action("A-1"), 1))
        a = self.store.get_action("A-1")
        self.assertEqual((a["state"], a["release_path"], a["released_by"]), ("released", "outside", None))  # 이 명령이 푼 것이 아니다

    def test_not_confirmed(self):
        for status in ("mismatch", "present", "unreadable", "accepted"):
            with self.subTest(status=status):
                self.assertTrue(self.store.begin_release("A-1", "팀원", "test"))
                self.assertEqual(self.finish(Result(status)), "unknown")
                self.assertEqual(self.store.get_action("A-1")["doing"], "release")
                self.assertIn("차단 해제를 하였으나 확인이 필요", self.last("notices")["body"])


class VerifyTest(unittest.TestCase):
    def read(self, *answers, want="present"):
        module = mock.Mock()
        module.check.side_effect = list(answers)
        with mock.patch.object(blocker.time, "sleep") as sleep:
            got = verify(module, "x", 10, want, attempts=len(answers))
        module.check.assert_called_with("x", 10)
        return got.status, module.check.call_count, sleep.call_count

    def test_stops_when_confirmed(self):
        p, a, u = Result("present"), Result("absent"), Result("unreadable")
        self.assertEqual(self.read(p, a, a), ("present", 1, 0))
        self.assertEqual(self.read(a, u, p, a), ("present", 3, 2))
        self.assertEqual(self.read(p, p, a, want="absent"), ("absent", 3, 2))

    def test_last_readable_answer(self):
        p, a, u = Result("present"), Result("absent"), Result("unreadable")
        self.assertEqual(self.read(u, a, u), ("absent", 3, 2))
        self.assertEqual(self.read(u, u), ("unreadable", 2, 1))
        self.assertEqual(self.read(Result("present", cleared=False), u)[0], "present")
        self.assertEqual(self.read(p, u, want="absent")[0], "present")

    def test_first_time_seen(self):
        def read(n, status, cleared=None):
            return Result(status, cleared=cleared, at=T0 + timedelta(seconds=n))

        for answers, first in (
            ([("present", False), ("present", False), ("present",)], 0),
            ([("present", False), ("absent",), ("present", False), ("present",)], 2),
            ([("present", False), ("absent",)], None), ([("absent",)] * 2, None),
        ):  # fmt: skip
            module = mock.Mock()
            module.check.side_effect = [read(n, *a) for n, a in enumerate(answers)]
            with self.subTest(answers=answers), mock.patch.object(blocker.time, "sleep"):
                got = verify(module, "x", None, "present", len(answers))
                self.assertEqual(got.seen_at, None if first is None else T0 + timedelta(seconds=first))
                self.assertEqual(got.at, T0 + timedelta(seconds=len(answers) - 1))


if __name__ == "__main__":
    unittest.main()
