import itertools
import json
import sqlite3
import unittest
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from soar_engine import engine, playbook, policy
from soar_engine.ingest import KINDS
from soar_engine.playbook import Playbook
from soar_engine.store import COLUMNS, KST, OPEN, Store, stamp

EXAMPLE = Path(__file__).parents[1] / "policy.example.toml"
T0 = datetime(2026, 1, 5, 10, 0, tzinfo=KST)
IP, IP2 = "8.8.8.8", "1.1.1.1"  # 문서용 주소는 공인 주소가 아니라서 조치 대상이 되지 않는다


def sec(n):
    return T0 + timedelta(seconds=n)


class Base(unittest.TestCase):
    mode = "observe"

    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.store.start_run("테스트", stamp(T0 - timedelta(hours=1)))
        self.policy = replace(policy.load(EXAMPLE), mode=self.mode)
        self.book = Playbook(self.store, self.policy)
        self.n = 0

    def add(self, rule, target, at, **more):
        """경보 한 건을 저장하고 저장된 줄을 돌려준다."""
        self.n += 1
        kind = KINDS.get(rule, "unknown")
        event = dict.fromkeys(COLUMNS) | {
            "alert_id": f"{int(at.timestamp())}.{self.n}", "rule_id": rule, "kind": kind,
            "target_type": "ip" if kind in ("waf", "admin_login") else "account", "target_value": target,
            "request_id": f"req{self.n}" if kind == "waf" else None,
            "occurred_at": stamp(at), "alerted_at": stamp(at), "received_at": stamp(at),
            "file_name": "x.json", "raw": b"{}",
        } | more  # fmt: skip
        self.assertTrue(self.store.add_event(event))
        return self.store._row("SELECT * FROM events WHERE alert_id = ?", (event["alert_id"],))

    def judge(self, rule, target, at, now=None, **more):
        """경보 한 건을 저장하고 판단한다. 지금은 따로 주지 않으면 경보가 난 시각이다."""
        return self.book.handle(self.add(rule, target, at, **more), now or at)

    def rows(self, table, columns="*", where="1"):
        return self.store._rows(f"SELECT {columns} FROM {table} WHERE {where}")

    def last(self, table):
        return self.store._row(f"SELECT * FROM {table} ORDER BY rowid DESC LIMIT 1")

    def put_action(self, state, target=IP, kind="ip", at=T0, **fields):
        """이미 있는 조치를 만든다."""
        with self.store.db:
            return self.store._insert("actions", {
                "run_id": self.book.run["run_id"], "target_type": kind, "target_value": target, "state": state,
                "alert_ids": "[]", "requested_by": "engine", "planned_at": stamp(at),
                "requested_at": stamp(at), "confirmed_at": stamp(at),
                "acl_id": self.policy.acl_id if kind == "ip" else None, "region": self.policy.region if kind == "ip" else None,
            } | fields)  # fmt: skip


class QueueTest(Base):
    def test_finding_the_next_alert_does_not_scan_them_all(self):
        """경보가 수만 건 쌓여도 다음 것을 찾는 시간이 늘지 않아야 한다."""
        ran = []
        self.store.db.set_trace_callback(ran.append)
        self.store.next_event()
        self.store.db.set_trace_callback(None)
        self.assertEqual(len(ran), 2)
        for sql in ran:
            plan = [r[3] for r in self.store.db.execute(f"EXPLAIN QUERY PLAN {sql}")]
            self.assertRegex(plan[0], r"screen_release_order|SEARCH e USING INTEGER PRIMARY KEY")


class JudgeTest(Base):
    """설계 4절의 표. 위에서부터 보고 처음 맞는 줄에서 끝난다."""

    def test_unknown_rule(self):
        self.assertEqual(self.judge("999999", None, T0), ("notify", "unknown_rule"))

    def test_time(self):
        rule, user = "102002", "user1"
        self.assertEqual(self.judge(rule, user, T0, sec(300)), ("would_act", "rule"))  # 딱 5분은 아직 오래되지 않았다
        self.assertEqual(self.judge(rule, "user2", T0, sec(300.001)), ("record", "stale"))
        run = T0 - timedelta(hours=1)
        self.assertEqual(self.judge(rule, "user3", run), ("would_act", "rule"))
        self.assertEqual(self.judge(rule, "user4", run - timedelta(milliseconds=1)), ("record", "stale"))
        # 로그 시각을 못 읽었으면 경보 시각을 쓰고, 둘 다 없으면 조치하지 않고 알린다
        self.assertEqual(self.judge(rule, user, T0, sec(301), occurred_at=None), ("record", "stale"))
        self.assertEqual(self.judge(rule, user, T0, occurred_at=None, alerted_at=None), ("notify", "no_time"))

    def test_log_time_ahead_of_alert_is_not_trusted(self):
        """서버의 시계가 앞서도 오래된 경보나 풀기 전의 경보가 새 경보처럼 보이지 않는다."""
        ahead = {"occurred_at": stamp(sec(3600)), "alerted_at": stamp(T0)}
        self.assertEqual(self.judge("102002", "user1", T0, sec(301), **ahead), ("record", "stale"))
        self.put_action("released", "user2", "account", released_at=stamp(sec(10)))
        self.assertEqual(self.judge("102002", "user2", T0, sec(20), **ahead), ("record", "before_release"))
        for ip, gap, want in ((IP, 400, "below_repeat"), (IP2, 10, "repeat")):  # 요청 수도 경보의 시각으로 센다
            for n in range(3):
                got = self.judge("100001", ip, sec(gap * n), occurred_at=stamp(sec(3600)))
            self.assertEqual(got[1], want)

    def test_no_login_and_no_target(self):
        self.assertEqual(self.judge("102001", None, T0), ("notify", "no_login"))
        self.assertEqual(self.judge("102002", None, T0), ("notify", "no_target"))
        self.assertEqual(self.judge("100001", None, T0), ("notify", "no_target"))
        self.assertEqual(self.judge("100001", IP, T0, request_id=None), ("notify", "no_request_id"))

    def test_one_request_on_both_sides_is_counted_once(self):
        self.judge("100001", IP, sec(0), request_id="a")
        self.judge("100002", IP, sec(2), request_id="a")
        self.assertEqual(self.judge("100001", IP, sec(1), sec(2), request_id="b"), ("record", "below_repeat"))

    def test_order_of_saving_does_not_hide_a_burst(self):
        """한 요청의 경보가 앞뒤에 나뉘어 있을 때, 5분 안에 드는 쪽을 두고 다른 쪽을 세지 않는다."""
        alerts = (("a", 0), ("a", 2), ("c", 300.5), ("b", 1))  # b, a, c는 299.5초 안의 세 요청
        for n, order in enumerate(itertools.permutations(alerts)):
            with self.subTest(order=order):
                got = [self.judge("100001", f"8.8.4.{n}", sec(s), sec(301), request_id=r) for r, s in order]
                self.assertNotEqual(got[-1][1], "below_repeat")
                ids = json.loads(self.rows("decisions", where="reason = 'repeat'")[-1]["alert_ids"])
                asked = [self.rows("events", where=f"alert_id = '{i}'")[0]["request_id"] for i in ids]
                self.assertEqual(sorted(asked), ["a", "b", "c"])
        self.assertEqual(n, 23)

    def test_evidence_is_the_nearest_alert_of_each_request(self):
        for r, s in (("a", 0), ("b", 1), ("a", 1.5), ("c", 2)):
            got = self.judge("100001", IP, sec(s), request_id=r)
        self.assertEqual(got, ("would_act", "repeat"))
        ids = [e["alert_id"] for e in self.rows("events", where="seq > 1")]  # 첫 a가 아니라 가까운 a
        self.assertEqual(json.loads(self.last("decisions")["alert_ids"]), ids)

    def test_many_alerts_of_one_request_do_not_push_others_out(self):
        for n, r in enumerate(("a", "b", "c", "c", "c")):
            last = self.add("100001", IP, sec(n), request_id=r)
        near = self.store.requests_near(IP, stamp(sec(4)), last["seq"], 3)
        self.assertEqual([r[2] for r in near], ["a", "b", "c"])

    def test_old_alerts_are_not_counted_at_all(self):
        with mock.patch.object(self.store, "requests_near", side_effect=AssertionError):
            self.assertEqual(self.judge("100001", IP, T0, sec(301))[1], "stale")
            self.assertEqual(self.judge("100001", IP, T0 - timedelta(hours=2))[1], "stale")

    def test_three_requests_in_five_minutes(self):
        self.assertEqual(self.judge("100001", IP, sec(0)), ("record", "below_repeat"))
        self.assertEqual(self.judge("100002", IP, sec(10)), ("record", "below_repeat"))
        self.assertEqual(self.judge("100001", IP2, sec(20)), ("record", "below_repeat"))  # 다른 주소는 따로 센다
        self.assertEqual(self.judge("100001", IP, sec(300)), ("would_act", "repeat"))
        d, a = self.last("decisions"), self.last("actions")
        ids = [r["alert_id"] for r in self.rows("events", "alert_id", f"target_value = '{IP}' ORDER BY seq")]
        self.assertEqual((json.loads(d["alert_ids"]), json.loads(a["alert_ids"])), (ids, ids))
        self.assertEqual((a["state"], a["first_alert_at"], a["target_value"]), ("would_act", stamp(sec(0)), IP))
        self.assertEqual((d["action_id"], d["policy"]), (a["action_id"], f"example ({self.policy.digest})"))
        self.assertEqual(self.rows("notices"), [])

    def test_requests_over_five_minutes(self):
        for s in (0, 10, 300.001):
            self.assertEqual(self.judge("100001", IP, sec(s)), ("record", "below_repeat"))
        self.assertIn("2건", self.last("decisions")["detail"])
        self.assertEqual(self.judge("100001", IP, sec(301)), ("would_act", "repeat"))  # 10, 300, 301초
        self.judge("100001", IP, sec(9999))
        self.assertIn("1건", self.last("decisions")["detail"])  # 이 경보가 들지 않은 묶음은 세지 않는다

    def test_same_request_is_counted_once(self):
        for rule in ("100001", "100002", "100001", "100001"):
            self.assertEqual(self.judge(rule, IP, T0, request_id="same"), ("record", "below_repeat"))
        self.assertIn("1건", self.last("decisions")["detail"])

    def test_late_alert_completes_the_count(self):
        """먼저 난 요청의 경보가 늦게 와도 센다."""
        for s in (10, 20):
            self.judge("100001", IP, sec(s))
        self.assertEqual(self.judge("100001", IP, sec(5), sec(25)), ("would_act", "repeat"))

    def test_alerts_saved_later_are_not_counted(self):
        """나중에 다시 판단해도 같은 답이 나오게, 뒤에 저장한 경보는 세지 않는다."""
        events = [self.add("100001", IP, sec(s)) for s in (0, 1, 2)]
        got = [self.book.handle(e, sec(3))[1] for e in events]
        self.assertEqual(got, ["below_repeat", "below_repeat", "repeat"])

    def test_requests_before_the_run_are_not_counted(self):
        for s in (0, 1):
            self.judge("100001", IP, sec(s))
        self.store.start_run("2차", stamp(sec(2)))
        self.assertEqual(self.judge("100001", IP, sec(3)), ("record", "below_repeat"))

    def test_admin_login_acts_at_once(self):
        self.assertEqual(self.judge("100150", IP, T0), ("would_act", "rule"))

    def test_notify_action_in_policy(self):
        self.book.policy = replace(
            self.policy, waf_action="notify", admin_login_action="notify", notify_only_rules=frozenset({"102003"})
        )
        self.assertEqual(self.judge("100150", IP, T0), ("notify", "by_policy"))
        self.assertEqual(self.judge("102003", "user1", T0), ("notify", "by_policy"))
        self.assertEqual(self.judge("102003", None, T0), ("notify", "no_target"))  # 로그인하지 않은 접속은 102001뿐이다
        self.assertEqual([self.judge("100001", IP, T0)[1] for _ in range(3)][1:], ["below_repeat", "by_policy"])

    def test_bad_target(self):
        for ip in ("10.0.0.1", "192.0.2.1", "127.0.0.1", "169.254.169.254", "224.0.0.1", "0.0.0.0", "2606:4700::1"):
            with self.subTest(ip=ip):
                self.assertEqual(self.judge("100150", ip, T0), ("notify", "bad_target"))
        for name in ("ab", "User1", "a/../b", "a b\nc", "가나다", "a" * 33, "user1\n"):
            with self.subTest(name=name):
                self.assertEqual(self.judge("102002", name, T0), ("notify", "bad_target"))
        self.assertNotIn("\n", "".join(n["body"] for n in self.rows("notices")))
        self.assertEqual(self.judge("102002", "null", T0), ("would_act", "rule"))  # 이름이 정말 null인 계정

    def test_exempt(self):
        nets = policy.load(EXAMPLE).exempt_nets + (policy.ipaddress.ip_network("8.8.8.0/24"),)
        self.book.policy = replace(self.policy, exempt_nets=nets, exempt_users=frozenset({"boss"}))
        self.assertEqual(self.judge("100150", IP, T0), ("notify", "exempt"))
        self.assertEqual(self.judge("100150", IP2, T0), ("would_act", "rule"))
        self.assertEqual(self.judge("102002", "boss", T0), ("notify", "exempt"))

    def test_same_target_once_per_run(self):
        self.assertEqual(self.judge("102002", "user1", T0), ("would_act", "rule"))
        self.assertEqual(self.judge("102050", "user1", sec(1)), ("record", "already"))
        self.store.start_run("2차", stamp(sec(2)))
        self.assertEqual(self.judge("102002", "user1", sec(3)), ("would_act", "rule"))
        self.assertEqual(len(self.rows("actions")), 2)

    def test_limits(self):
        got = [self.judge("100150", f"8.8.8.{i}", T0) for i in range(6)]
        self.assertEqual(got, [("would_act", "rule")] * 5 + [("notify", "limit")])
        got = [self.judge("102002", f"user{i}", T0) for i in range(4)]
        self.assertEqual(got, [("would_act", "rule")] * 3 + [("notify", "limit")])
        self.store.start_run("2차", stamp(T0))
        self.assertEqual(self.judge("102002", "user9", sec(899)), ("notify", "limit"))
        self.assertEqual(self.judge("102002", "user9", sec(900)), ("would_act", "rule"))

    def test_observed_block_ends_like_a_real_one(self):
        """관찰 모드의 "막았을 것"도 15분 뒤에는 풀렸을 것으로 본다. 대응 모드와 같은 답이 나와야 한다."""
        for i in range(5):
            self.judge("100150", f"8.8.8.{i}", sec(i))
        self.assertEqual(self.judge("100150", "8.8.8.0", sec(899)), ("record", "already"))
        self.assertEqual(self.judge("100150", IP2, sec(899)), ("notify", "limit"))
        self.assertEqual(self.judge("100150", IP2, sec(900)), ("would_act", "rule"))  # 첫 번째 주소의 자리
        self.assertEqual(self.judge("100150", "8.8.8.0", sec(899.5), sec(900.5)), ("record", "before_release"))
        self.assertEqual(self.judge("100150", "8.8.8.0", sec(900.5)), ("notify", "limit"))
        self.assertEqual(self.judge("100150", "8.8.8.0", sec(901)), ("would_act", "rule"))  # 두 번째 주소의 자리
        self.assertEqual(len(self.rows("actions", where="target_value = '8.8.8.0'")), 2)

    def test_requests_during_an_observed_block_are_not_counted(self):
        self.judge("100150", IP, T0)
        for s in (890, 895):
            self.judge("100001", IP, sec(s))
        for s in (901, 902):
            self.assertEqual(self.judge("100001", IP, sec(s)), ("record", "below_repeat"))
        self.assertEqual(self.judge("100001", IP, sec(903)), ("would_act", "repeat"))
        self.assertEqual(self.judge("100150", IP, sec(1803)), ("would_act", "rule"))  # 딱 15분이 된 때부터 다시 막는다

    def test_observed_suspension_does_not_end(self):
        self.judge("102002", "user1", T0)
        self.assertEqual(self.judge("102002", "user1", sec(9000)), ("record", "already"))

    def test_same_address_is_one_even_after_changing_mode(self):
        """관찰하다가 대응으로 바꿔 막은 주소를 다시 관찰 모드에서 두 번 세지 않는다."""
        self.put_action("would_act", "8.8.8.0")
        self.put_action("active", "8.8.8.0")
        got = [self.judge("100150", f"8.8.8.{i}", T0)[0] for i in range(1, 6)]
        self.assertEqual(got, ["would_act"] * 4 + ["notify"])

    def test_before_release(self):
        self.put_action("released", released_at=stamp(sec(10)))
        self.assertEqual(self.judge("100150", IP, sec(9.999)), ("record", "before_release"))
        self.judge("100001", IP, sec(9))  # 풀기 전의 요청은 3건에 넣지 않는다
        for s in (10, 11):
            self.assertEqual(self.judge("100001", IP, sec(s)), ("record", "below_repeat"))
        self.assertEqual(self.judge("100001", IP, sec(12)), ("would_act", "repeat"))

    def test_order_of_rows(self):
        """여러 줄에 맞으면 위의 줄로 끝난다."""
        old = sec(1000)
        self.assertEqual(self.judge("999999", None, T0, old)[1], "unknown_rule")
        self.assertEqual(self.judge("102001", None, T0, old)[1], "stale")
        self.assertEqual(self.judge("100001", None, T0, request_id=None)[1], "no_target")
        self.assertEqual(self.judge("100001", "10.0.0.1", T0)[1], "below_repeat")
        self.assertEqual(self.judge("100150", "10.0.0.1", T0)[1], "bad_target")  # 예외이기도 하지만 먼저 걸린다


class ScreenReleaseTest(Base):
    def test_alert_before_a_person_released(self):
        """엔진이 정지하지 않은 계정도 사람이 푼 뒤에는, 풀기 전에 난 경보로 정지하지 않는다."""
        early = self.add("102002", "user1", sec(4))
        self.assertEqual(self.judge("102005", "user1", sec(5), actor="admin1"), ("record", "screen_release"))
        self.assertEqual(self.judge("102002", "user1", sec(4), sec(6)), ("record", "before_release"))
        self.assertEqual(self.judge("102002", "user2", sec(4), sec(6)), ("would_act", "rule"))
        # 먼저 저장했지만 늦게 판단하는 경보도 같다. 다시 돌려 볼 때는 그때 아직 받지 않은 해제를 보지 않는다
        self.assertEqual(self.book.handle(early, sec(6)), ("record", "before_release"))
        self.assertEqual(self.judge("102002", "user1", sec(4)), ("would_act", "rule"))

    def test_not_ours(self):
        self.assertEqual(self.judge("102005", "user1", T0, actor="admin1"), ("record", "screen_release"))
        self.assertEqual(self.rows("notices"), [])

    def test_closes_our_action_even_when_old(self):
        for state in ("active", "unknown"):
            a = self.put_action(state, f"{state}_1", "account")
            got = self.judge("102005", f"{state}_1", sec(5), sec(9999), actor="admin1", src_ip="192.0.2.10")
            self.assertEqual(got, ("notify", "screen_release"))
            row = self.rows("actions", where=f"action_id = {a}")[0]
            self.assertEqual(
                (row["state"], row["released_at"], row["release_path"], row["released_by"], row["release_reason"]),
                ("released", stamp(sec(5)), "screen", "admin1", "false_positive_screen"),
            )
            self.assertEqual(self.last("decisions")["action_id"], a)
            n = self.last("notices")
            self.assertEqual((n["bundle"], n["action_id"]), (0, a))
            self.assertIn("admin1", n["body"])

    def test_release_before_our_action_is_ignored(self):
        self.put_action("active", "user1", "account", at=sec(10))
        self.assertEqual(self.judge("102005", "user1", sec(10), actor="admin1"), ("record", "screen_release"))
        self.assertEqual(self.last("actions")["state"], "active")


class KeepTest(Base):
    def test_problem_is_always_noticed(self):
        got = self.judge("102002", "user1", T0, sec(9999), problem="방 칸 없음")
        self.assertEqual(got, ("record", "stale"))
        self.assertEqual(self.last("notices")["reason"], "problem")
        self.assertEqual(self.judge("102002", "user1", T0, problem="방 칸 없음"), ("would_act", "rule"))
        self.assertEqual(self.judge("102001", None, T0, problem="로그 시각 없음"), ("notify", "no_login"))
        self.assertIn("로그 시각 없음", self.last("notices")["body"])
        self.assertEqual(len(self.rows("notices")), 3)

    def test_step_judges_each_alert_once_in_saved_order(self):
        now = datetime.now(KST)
        for i in range(5):
            self.add("100001", IP, now + timedelta(milliseconds=i))
        done = self.book.step()
        self.assertEqual(done, {("record", "below_repeat"): 2, ("would_act", "repeat"): 1, ("record", "already"): 2})
        self.assertEqual(self.book.step(), {})
        self.add("102001", None, now)
        self.assertEqual(self.book.step(), {("notify", "no_login"): 1})
        self.assertEqual(self.book.step(stopping=lambda: True), {})

    def test_unexpected_error_goes_on(self):
        now = datetime.now(KST)
        self.add("102002", "user1", now)
        self.add("102002", "user2", now)
        real = playbook.judge

        def broken(event, *rest):
            if event["target_value"] == "user1":
                raise KeyError("x")
            return real(event, *rest)

        with mock.patch.object(playbook, "judge", broken), self.assertLogs("soar_engine.playbook", "ERROR"):
            self.assertEqual(self.book.step(), {("notify", "error"): 1, ("would_act", "rule"): 1})
        self.assertIn("KeyError", self.rows("notices")[0]["body"])

    def test_db_error_stops_and_is_tried_again(self):
        self.add("102002", "user1", datetime.now(KST))
        self.store.db.execute("PRAGMA query_only = ON")
        with self.assertRaises(sqlite3.OperationalError):
            self.book.step()
        self.store.db.execute("PRAGMA query_only = OFF")
        self.assertEqual((self.rows("decisions"), self.rows("actions"), self.rows("notices")), ([], [], []))
        self.assertEqual(self.book.step(), {("would_act", "rule"): 1})

    def test_decision_action_and_notice_are_saved_together(self):
        self.add("102002", "user1", datetime.now(KST), problem="방 칸 없음")
        real = self.store._insert

        def fail(table, values):
            if table == "notices":
                raise sqlite3.OperationalError("disk I/O error")
            return real(table, values)

        with mock.patch.object(self.store, "_insert", fail), self.assertRaises(sqlite3.OperationalError):
            self.book.step()
        self.assertEqual((self.rows("decisions"), self.rows("actions")), ([], []))

    def test_run_continues_after_restart(self):
        self.judge("102002", "user1", T0)
        again = Playbook(self.store, self.policy)
        self.assertEqual((again.run["name"], len(self.rows("runs"))), ("테스트", 1))
        empty = Store(":memory:")
        self.addCleanup(empty.close)
        self.assertEqual(Playbook(empty, self.policy).run["name"], "첫 실행")


class FirstRunTest(unittest.TestCase):
    def test_does_not_replace_a_run_someone_started(self):
        store = Store(":memory:")
        self.addCleanup(store.close)

        store.start_run("1차 테스트")
        self.assertEqual(Playbook(store, policy.load(EXAMPLE)).run["name"], "1차 테스트")
        self.assertEqual(store.start_run("첫 실행", only_first=True)["run_id"], 1)


class LoopTest(Base):
    def test_judges_even_when_inbox_cannot_be_read(self):
        self.add("102002", "user1", datetime.now(KST))
        ingestor, stop = mock.Mock(), engine.Stop()
        ingestor.poll.side_effect = OSError("inbox")
        with mock.patch.object(stop, "wait", lambda seconds: (self.assertEqual(seconds, engine.RETRY_S), stop.request())):
            with self.assertLogs("soar_engine", "ERROR"):
                engine.run(ingestor, self.book, stop)
        self.assertEqual(self.last("decisions")["outcome"], "would_act")


class StateTest(Base):
    def test_records_must_point_to_something(self):
        with self.assertRaises(sqlite3.IntegrityError), self.store.db:
            self.store._insert("timeline", {"at": stamp(T0), "what": "active", "action_id": 99})

    def test_one_open_action_per_target(self):
        self.put_action("active")
        for state in OPEN:
            with self.subTest(state=state), self.assertRaises(sqlite3.IntegrityError):
                self.put_action(state)
        self.put_action("released")
        self.put_action("active", IP2)

    def test_change_only_from_expected_state(self):
        self.put_action("planned")
        a = self.store.get_action("A-1")
        self.assertTrue(self.store.change_state(a, "requested"))
        self.assertFalse(self.store.change_state(a, "requested"))
        with self.assertRaises(ValueError):
            self.store.change_state(self.store.get_action("A-1"), "released")
        self.assertEqual([t["what"] for t in self.rows("timeline", where="action_id = 1")], ["requested"])

    def test_changed_by_another_program_is_judged_again(self):
        """판단하는 사이에 해제 명령이 상태를 바꾸면, 저장하지 않고 새 상태로 다시 판단한다."""
        now = datetime.now(KST)
        self.put_action("active", "user1", "account", at=now)
        self.add("102005", "user1", now + timedelta(seconds=1), actor="admin1")
        real, calls = self.store.save_decision, []

        def raced(*args):
            if not calls:
                calls.append(1)
                self.store.begin_release("A-1", "팀원", "test")
            return real(*args)

        with mock.patch.object(self.store, "save_decision", raced):
            done = self.book.step()
        self.assertEqual(done, {("notify", "screen_release"): 1})
        self.assertEqual(len(self.rows("decisions")), 1)


if __name__ == "__main__":
    unittest.main()
