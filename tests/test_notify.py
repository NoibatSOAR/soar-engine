"""관제 방 알림 보내기. 메신저는 받은 것을 기억하는 가짜다. 같은 이름의 알림이 다시 오면 실제 메신저처럼 앞의 번호를 준다."""

import linecache
import re
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import Executor, Future, ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from soar_engine import engine, notify
from soar_engine.msgacct import Posted
from soar_engine.notify import BROKEN_MAX, IN_A_ROW, MAX_TEXT, ONCE_MAX, Notifier
from soar_engine.store import ACTION_ADDED, KST, NO_SENDER, NOTICE_ADDED, OBSERVING, Store, stamp
from tests.test_playbook import Base
from tests.test_policy import EXAMPLE, RESPOND

WINDOW = timedelta(minutes=5)


class Room:
    """관제 방. fail에 넣은 답을 먼저 준다. lost면 올려 놓고 답을 잃어버린다."""

    def __init__(self):
        self.posts, self.asked, self.fail = {}, [], []

    def post(self, alert_id, text):
        self.asked.append((alert_id, text))
        answer = self.fail.pop(0) if self.fail else None
        if isinstance(answer, Exception):
            raise answer
        if answer and answer != "lost":
            return answer
        if alert_id in self.posts and self.posts[alert_id] != text:
            return Posted(error="409 alert_id_conflict", never=True)
        self.posts.setdefault(alert_id, text)
        return Posted(error="응답 없음") if answer else Posted(message_id=list(self.posts).index(alert_id) + 1)

    @property
    def texts(self):
        """올라간 글. 한 건짜리에 붙는 시각은 뺀다."""
        return [re.sub(r"\n알림이 생긴 시각 ../.. ..:..:..\Z", "", t) for t in self.posts.values()]


class AtOnce(Executor):
    """맡긴 일을 그 자리에서 끝낸다. 스레드를 기다리지 않고 보내는 순서만 본다."""

    def submit(self, fn, /, *args, **more):
        done = Future()
        try:
            done.set_result(fn(*args, **more))
        except Exception as e:
            done.set_exception(e)
        return done


class NotifyBase(Base):
    def setUp(self):
        super().setUp()
        self.room = Room()
        self.restart()

    def restart(self):
        self.notifier = Notifier(self.store, self.room, WINDOW, AtOnce())
        self.notifier._before = None  # 켜졌다는 알림은 따로 본다

    def notice(self, body, reason="exempt", target="user1", bundle=1, at=None):
        self.store.add_notice({"created_at": stamp(at), "reason": reason, "target_type": target and "account",
                               "target_value": target, "body": body, "bundle": bundle})  # fmt: skip

    def later(self, **by):
        """시간이 이만큼 지난 것으로 한다."""
        self.notifier._wait_until = 0
        for n in self.rows("notices", "notice_id, sent_at", "sent_at IS NOT NULL"):
            at = stamp(datetime.fromisoformat(n["sent_at"]) - timedelta(**by))
            with self.store.db:
                self.store.db.execute("UPDATE notices SET sent_at = ? WHERE notice_id = ?", (at, n["notice_id"]))


class NotifyTest(NotifyBase):
    def test_one_message_each_time(self):
        self.notice("가", bundle=0)
        self.notice("나", bundle=0)
        self.assertTrue(self.notifier.step())
        self.assertEqual(self.room.texts, ["가"])
        self.assertTrue(self.notifier.step())
        self.assertFalse(self.notifier.step())
        self.assertEqual(self.room.texts, ["가", "나"])
        self.assertEqual([n["message_id"] for n in self.rows("notices")], [1, 2])
        self.assertEqual(self.store.backlog()[1], 0)

    def test_once_keeps_the_messenger_limit(self):
        for i in range(ONCE_MAX + 5):
            self.notice(str(i), bundle=0)
        self.assertEqual((self.notifier.drain(), self.notifier.drain()), (ONCE_MAX, 5))

    def test_name_is_accepted_by_the_messenger(self):
        self.notice("가")
        self.notifier.step()
        self.assertRegex(self.room.asked[0][0], r"\A[a-z0-9-]{1,64}\Z")

    def test_first_at_once_then_every_five_minutes_with_count(self):
        self.notice("하나")
        self.assertEqual(self.notifier.drain(), 1)
        for text in ("둘", "셋", "넷"):
            self.notice(text)
        self.later(minutes=4, seconds=59)
        self.assertEqual(self.notifier.drain(), 0)
        self.later(seconds=2)
        self.assertEqual(self.notifier.drain(), 1)
        self.assertRegex(self.room.texts[1], r"\A넷\n이유가 같은 알림 3건을 묶음\(../.. ..:..:..~../.. ..:..:..\)")
        self.later(minutes=6)
        self.assertEqual(self.notifier.drain(), 0)  # 새로 온 것이 없으면 보내지 않는다
        self.assertEqual({n["message_id"] for n in self.rows("notices", where="notice_id > 1")}, {2})
        self.notice("다섯")
        self.assertEqual(self.notifier.drain(), 1)  # 앞의 것을 보낸 지 5분이 지났다
        self.notice("여섯")
        self.assertEqual(self.notifier.drain(), 0)  # 처음이 아니라 마지막으로 보낸 때부터 센다

    def test_bundles_by_target_and_reason(self):
        self.notice("가")
        self.notice("다른 대상", target="user2")
        self.notice("다른 이유", reason="still_after")
        self.notice("같음")
        self.assertEqual(self.notifier.drain(), 3)
        self.assertEqual(len(self.room.texts), 3)
        self.assertIn("2건", self.room.texts[0])

    def test_late_notice_tells_when_it_was_made(self):
        self.notice("[조치됨] user1", bundle=0, at=datetime(2026, 12, 29, 9, 16, 40, tzinfo=KST))
        self.notifier.step()
        self.assertEqual(list(self.room.posts.values()), ["[조치됨] user1\n알림이 생긴 시각 12/29 09:16:40"])

    def test_limit_is_one_message_for_many_targets(self):
        for i in range(300):
            self.notice(f"상한 {i}", reason="limit", target=f"user{i}")
        self.notice("상한 299", reason="limit", target="user299")
        self.assertEqual(self.notifier.drain(), 1)
        self.assertIn("알림 301건을 묶음", self.room.texts[0])
        self.assertIn("그때 조치하지 않은 대상 300개: user299, user298,", self.room.texts[0])
        self.assertIn("user290 등. 지금 상태는 메신저 관리자 화면에서", self.room.texts[0])
        self.assertLess(len(self.room.texts[0]), MAX_TEXT)

    def test_limit_of_ip_and_account_are_apart(self):
        self.notice("계정", reason="limit")
        self.store.add_notice({"created_at": stamp(), "reason": "limit", "target_type": "ip",
                               "target_value": "8.8.8.8", "body": "주소", "bundle": 1})  # fmt: skip
        self.assertEqual(self.notifier.drain(), 2)
        self.assertEqual(self.room.texts, ["계정", "주소"])

    def test_must_tell_reasons_bundle_without_target(self):
        for reason in ("problem", "error", "bad_file"):
            self.notice("가", reason=reason, target="user1")
            self.notice("나", reason=reason, target=None)
        self.assertEqual(self.notifier.drain(), 3)
        self.assertTrue(all("2건" in t for t in self.room.texts))

    def test_action_results_are_never_bundled_and_go_first(self):
        self.notice("경보 알림")
        for text in ("조치됨", "풀림", "결과 불명"):
            self.notice(text, reason="active", bundle=0)
        self.assertEqual(self.notifier.drain(), 4)
        self.assertEqual(self.room.texts, ["조치됨", "풀림", "결과 불명", "경보 알림"])

    def test_failed_notice_stays_and_goes_again(self):
        self.notice("가", bundle=0)
        self.room.fail = [Posted(error="503 busy")] * 2
        with self.assertLogs("soar_engine.notify", "INFO") as log:
            self.assertFalse(self.notifier.step())
            self.assertFalse(self.notifier.step())  # 쉬는 동안에는 부르지 않는다
            self.assertEqual((len(self.room.asked), self.store.backlog()[1]), (1, 1))
            self.later()
            self.assertFalse(self.notifier.step())
            self.later()
            self.assertTrue(self.notifier.step())
            self.assertEqual([r.levelname for r in log.records], ["ERROR", "INFO"])  # 실패할 때마다 적지 않는다
            self.notice("나", bundle=0)
            self.room.fail = [Posted(error="503 busy")]
            self.notifier.step()
            self.assertEqual(log.records[-1].levelname, "ERROR")  # 새로 막히면 다시 적는다
        self.assertEqual(self.room.texts, ["가"])

    def test_lost_answer_does_not_post_twice(self):
        """올라갔는데 답을 못 받았다. 그 사이에 알림이 더 오고 엔진이 다시 켜져도 같은 이름과 글로 보낸다."""
        self.notice("하나")
        self.notice("둘")
        self.room.fail = ["lost"]
        with self.assertLogs("soar_engine.notify"):
            self.notifier.step()
        self.notice("셋")
        self.restart()
        self.assertTrue(self.notifier.step())
        self.assertEqual((len(self.room.asked), len(self.room.posts)), (2, 1))
        self.assertEqual([n["sent_at"] is None for n in self.rows("notices")], [False, False, True])

    def test_refused_for_good_does_not_block_the_rest(self):
        self.notice("나쁜 알림", bundle=0)
        self.notice("좋은 알림", bundle=0)
        self.room.fail = [Posted(error="400 bad_request", never=True)]
        with self.assertLogs("soar_engine.notify", "ERROR"):
            self.notifier.step()
        self.assertTrue(self.notifier.step())
        self.assertEqual(self.room.texts, ["좋은 알림"])
        bad = self.rows("notices")[0]
        self.assertEqual((bad["skipped"], bad["sent_at"], self.store.backlog()[1]), ("400 bad_request", None, 0))

    def test_new_db_does_not_reuse_names(self):
        """같은 순간에 같은 번호로 적어도 이름이 다르다."""
        at = datetime.now(KST)
        self.notice("가", at=at)
        self.notifier.step()
        with self.store.db:
            self.store.db.execute("DELETE FROM notices")
            self.store.db.execute("DELETE FROM sqlite_sequence WHERE name = 'notices'")
        self.notice("나", at=at)
        self.notifier.step()
        self.assertEqual(self.room.texts, ["가", "나"])

    def test_long_text_keeps_the_count(self):
        self.notice("가" * (MAX_TEXT + 1), bundle=0)
        self.notifier.step()
        text = list(self.room.posts.values())[0]
        self.assertEqual(len(text), MAX_TEXT)
        self.assertRegex(text, r"가…\n알림이 생긴 시각 ../.. ..:..:..\Z")
        self.notice("나" * MAX_TEXT)
        self.notice("나" * MAX_TEXT)
        self.notifier.step()
        self.assertEqual(len(self.room.texts[1]), MAX_TEXT)
        self.assertIn("2건", self.room.texts[1])

    def test_mode_is_decided_when_written(self):
        """관찰 모드에서 적은 것은 바로 꺼져도 나중에 나가지 않고, 대응 모드에서 적은 것은 관찰 모드를 거쳐도 남아서 나간다."""
        self.notice("실제 정지", bundle=0)
        self.store.quiet = OBSERVING
        self.notice("관찰 중", bundle=0)
        Notifier(self.store, None, WINDOW).step()
        self.store.quiet = None
        self.assertEqual(self.notifier.drain(), 1)
        self.assertEqual(self.room.texts, ["실제 정지"])

    def test_same_file_is_written_once_in_observe_mode(self):
        self.store.quiet = OBSERVING
        for _ in range(3):  # error로 옮기지 못한 파일은 0.5초마다 다시 본다
            self.store.add_notice({"created_at": stamp(), "reason": "bad_file", "body": "x.json", "bundle": 1}, once=True)
        self.assertEqual(len(self.rows("notices")), 1)

    def test_clock_that_went_back_does_not_hold_notices(self):
        self.notice("가")
        self.notifier.step()
        with self.store.db:
            self.store.db.execute("UPDATE notices SET sent_at = ?", (stamp(datetime.now(KST) + timedelta(days=1)),))
        self.notice("나")
        self.assertTrue(self.notifier.step())

    def test_clock_that_went_back_among_many_sent(self):
        """되돌아간 시각의 바로 앞에 보낸 것이 있어도, 마지막에 보낸 것이 미래면 기다리지 않는다."""
        now = datetime.now(KST)
        for minutes in (-1, 4, 60):
            self.notice("가")
            self.notifier.step()
            with self.store.db:
                last = "(SELECT max(notice_id) FROM notices)"
                self.store.db.execute(f"UPDATE notices SET sent_at = ? WHERE notice_id = {last}", (stamp(now + timedelta(minutes=minutes)),))
            self.notifier.window = timedelta(0)
        self.notifier.window = WINDOW
        self.notice("나")
        self.assertTrue(self.notifier.step())

    def test_action_results_do_not_starve_the_rest(self):
        self.notice("상한", reason="limit")
        for i in range(IN_A_ROW + 5):
            self.notice(f"실패 {i}", bundle=0)
            self.notifier.step()
        self.assertEqual(self.room.texts.index("상한"), IN_A_ROW)
        self.assertEqual(self.room.texts[IN_A_ROW + 1], f"실패 {IN_A_ROW}")

    def test_waiting_costs_the_same_however_many_were_sent(self):
        """묶는 시간을 기다리는 동안 0.5초마다 본다. 보낸 알림이 많아도 읽는 양이 같고 잠그지 않는다."""

        def work():
            steps, asked = [], []
            self.store.db.set_progress_handler(lambda: steps.append(1), 10)
            self.store.db.set_trace_callback(asked.append)
            self.assertFalse(self.notifier.step())
            self.store.db.set_progress_handler(None, 0)
            self.store.db.set_trace_callback(None)
            self.assertFalse([sql for sql in asked if sql.startswith("BEGIN")])
            return len(steps)

        self.notice("가")
        self.notifier.step()
        self.notice("나")
        few = work()
        with self.store.db:
            self.store.db.executemany(
                "INSERT INTO notices (created_at, reason, target_type, target_value, body, bundle, sent_as, sent_at)"
                " SELECT created_at, reason, target_type, target_value, body, bundle, ?, sent_at FROM notices WHERE body = '가' LIMIT 1",
                [(f"n-{i}",) for i in range(3000)],
            )
        self.assertLess(work(), few + 10)

    def test_reads_only_what_is_waiting(self):
        """보낸 알림이 쌓여도 느려지지 않게 색인으로 찾는다. 보낼 것이 없으면 잠그지 않는다."""
        asked = []
        self.notice("가")
        self.store.db.set_trace_callback(asked.append)
        self.notifier.step()
        self.store.db.set_trace_callback(None)
        for sql in asked:
            if sql.startswith(("SELECT", "UPDATE")):
                for step in self.store.db.execute("EXPLAIN QUERY PLAN " + sql).fetchall():
                    whole = step[3].startswith("SCAN notices") and "unsent_notices" not in step[3]
                    self.assertFalse(whole, (step[3], sql))
        asked.clear()
        self.store.db.set_trace_callback(asked.append)
        self.notifier.step()
        self.assertFalse([sql for sql in asked if sql.startswith("BEGIN")])

    def test_told_again_if_nobody_saw_it(self):
        """관찰 모드에서 적은 알림은 아무도 못 봤다. 대응 모드에서 같은 일이 있으면 알린다."""
        left = {"created_at": stamp(), "reason": "not_released", "body": "사람이 풀어야 합니다", "bundle": 0}
        self.store.quiet = OBSERVING
        self.store.add_notice(left, once=True)
        self.store.quiet = None
        for _ in range(2):  # 보내기 전에도, 보낸 뒤에도 다시 적지 않는다
            self.store.add_notice(left, once=True)
            self.store.add_notice(left, once=True)
            self.notifier.drain()
        self.assertEqual(self.room.texts, ["사람이 풀어야 합니다"])

    def test_stopping(self):
        self.notice("가")
        self.assertFalse(self.notifier.step(lambda: True))
        self.assertEqual(self.room.asked, [])


class BrokenTest(NotifyBase):
    """약속과 달리 예외가 날 때. 예외의 글에는 계정 ID 같은 것이 있을 수 있어 종류와 위치만 남긴다."""

    SECRET = "arn:aws:iam::111122223333:user/engine"

    def turns(self, n):
        for _ in range(n):
            self.notifier.step()
            self.notifier._wait_until = 0

    def test_notice_that_keeps_breaking_is_passed_over(self):
        self.notice("고장", target="user1")
        self.notice("다음", target="user2")
        for where, broken in (("보내기", None), ("글 만들기", ValueError(self.SECRET))):
            with self.subTest(where=where), self.assertLogs("soar_engine.notify", "ERROR") as logs:
                if broken:
                    self.notice("고장 2", target="user3")
                    self.notice("다음 2", target="user4")
                    real = notify.text_of
                    fake = lambda rows: real(rows) if "다음" in rows[0]["body"] else (_ for _ in ()).throw(broken)
                    with mock.patch.object(notify, "text_of", fake):
                        self.turns(BROKEN_MAX + 1)
                else:
                    self.room.fail = [RuntimeError(self.SECRET)] * BROKEN_MAX
                    self.turns(BROKEN_MAX + 1)
                self.assertNotIn(self.SECRET, "\n".join(logs.output))
        self.assertEqual(self.room.texts, ["다음", "다음 2"])
        skipped = [n["skipped"] for n in self.rows("notices", where="body LIKE '고장%'")]
        self.assertRegex(skipped[0], r"^오류 3번: RuntimeError \(\w+\.py:\d+\)$")
        self.assertRegex(skipped[1], r"^오류 3번: ValueError \(\w+\.py:\d+\)$")

    def test_breaking_now_and_then_is_not_passed_over(self):
        self.notice("알림")
        self.room.fail = [RuntimeError(), RuntimeError(), Posted(error="503 busy"), RuntimeError(), RuntimeError()]
        with self.assertLogs("soar_engine.notify", "ERROR"):
            self.turns(6)
        self.assertEqual((self.room.texts, self.rows("notices")[0]["skipped"]), (["알림"], None))

    def test_no_thread_is_not_the_fault_of_a_notice(self):
        """스레드를 만들지 못하면 몇 번이든 기다렸다 다시 하고, 풀리면 한 번만 보낸다."""
        self.notice("알림")
        self.notifier._pool = ThreadPoolExecutor(1)
        with mock.patch("threading.Thread.start", side_effect=RuntimeError("can't start new thread")):
            with self.assertLogs("soar_engine.notify", "ERROR") as logs:
                self.turns(BROKEN_MAX * 3)
        line = re.search(r"RuntimeError \(notify\.py:(\d+)\)", logs.output[0])[1]  # 라이브러리의 줄이 아니라 부른 줄
        self.assertIn("_pool.submit(", linecache.getline(notify.__file__, int(line)))
        self.assertEqual(self.room.asked, [])
        self.notifier.step()
        self.notifier.finish()
        self.assertEqual((self.room.texts, len(self.room.asked)), (["알림"], 1))
        self.assertIsNotNone(self.rows("notices")[0]["sent_at"])


class StartTest(NotifyBase):
    def start(self, turns=1):
        """엔진을 켜서 몇 바퀴만 돈다."""
        stop, left = engine.Stop(), iter(range(turns - 1))
        with mock.patch.object(stop, "wait", lambda seconds: next(left, None) is None and stop.request()):
            engine.run(mock.Mock(), self.book, stop, Notifier(self.store, self.room, WINDOW))

    def test_tells_how_many_were_missed(self):
        now = datetime.now(KST)
        self.add("102002", "user1", now - timedelta(minutes=6))
        self.add("102002", "user2", now - timedelta(minutes=7))
        self.add("102002", "user3", now)
        self.start()
        self.assertEqual(self.room.texts, ["[엔진] 엔진이 켜졌습니다. 켜면서 본 경보 2건은 오래되어 기록만 했습니다."])
        self.start(turns=3)  # 다시 켜면 앞에서 센 것은 세지 않는다. 몇 바퀴를 돌아도 한 번만 적는다
        self.assertEqual(self.room.texts[1:], ["[엔진] 엔진이 켜졌습니다."])
        self.assertEqual(len(self.rows("notices")), 2)

    def test_restarting_again_and_again_tells_once_in_five_minutes(self):
        for _ in range(4):
            self.start()
        self.assertEqual(self.room.texts, ["[엔진] 엔진이 켜졌습니다."])
        self.later(minutes=6)
        self.notifier.step()
        self.assertIn("3건", self.room.texts[1])

    def test_missed_alerts_are_told_even_right_after_a_start(self):
        self.start()
        self.add("102002", "user1", datetime.now(KST) - timedelta(minutes=6))
        self.start()
        self.assertIn("1건은 오래되어 기록만", self.room.texts[1])

    def test_count_waits_for_the_first_good_turn(self):
        """첫 바퀴에서 inbox를 읽지 못했으면 켜졌다는 알림을 미룬다. 먼저 적으면 놓친 경보가 없다고 알리게 된다."""

        def poll(_):
            if not self.rows("events"):
                self.add("102002", "user1", datetime.now(KST) - timedelta(minutes=6))
                raise OSError("inbox")

        def step(_):
            if judge.pop(0):
                self.book.step()

        judge = [False, True, True]
        stop, left = engine.Stop(), iter(range(2))
        notifier = Notifier(self.store, self.room, WINDOW)
        turn = mock.patch.object(stop, "wait", lambda s: next(left, None) is None and stop.request())
        with turn, self.assertLogs("soar_engine", "ERROR"):
            engine.run(mock.Mock(poll=poll), mock.Mock(step=step), stop, notifier)
        self.assertEqual(self.room.texts, ["[엔진] 엔진이 켜졌습니다. 켜면서 본 경보 1건은 오래되어 기록만 했습니다."])

    def test_slow_messenger_does_not_hold_judging(self):
        """켜졌다는 알림의 답을 기다리는 동안 온 경보도 바로 판단한다. 끄면 답을 기다려 적는다."""
        answer, judged, turns = threading.Event(), [], iter(range(3))
        post = self.room.post
        self.room.post = lambda *a: (answer.wait(5), post(*a))[1]
        stop = engine.Stop()

        def wait(_):
            turn = next(turns)
            if turn == 0:
                self.add("102002", "user1", datetime.now(KST))
            if turn == 2:
                judged.extend(self.rows("decisions"))
                self.assertEqual(self.room.asked, [])  # 아직 첫 답을 기다리는 중이다
                answer.set()
                stop.request()

        with mock.patch.object(stop, "wait", wait):
            engine.run(mock.Mock(), self.book, stop, Notifier(self.store, self.room, WINDOW))
        self.assertEqual([d["outcome"] for d in judged], ["would_act"])
        self.assertEqual(self.room.texts, ["[엔진] 엔진이 켜졌습니다."])
        self.assertEqual(len(self.room.asked), 1)  # 기다리는 동안 같은 것을 또 보내지 않았다
        self.assertIsNotNone(self.rows("notices")[0]["sent_at"])

    def test_failing_messenger_does_not_stop_judging(self):
        self.room.fail = [Posted(error="연결하지 못함")]
        self.add("102002", "user1", datetime.now(KST))
        with self.assertLogs("soar_engine.notify", "ERROR"):
            self.start()
        self.assertEqual(self.last("decisions")["outcome"], "would_act")

    def test_main_does_not_leave_notices_to_send_in_observe_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox, db = Path(tmp, "inbox"), Path(tmp, "e.db")
            inbox.mkdir()
            Path(inbox, "1.000000000001.json").write_bytes(b"x")
            with self.assertLogs("soar_engine"):
                self.assertEqual(engine.main(["--inbox", str(inbox), "--db", str(db), "--policy", str(EXAMPLE), "--once"]), 0)
            store = Store(db)
            self.addCleanup(store.close)
            self.assertEqual([(n["reason"], n["skipped"]) for n in store._rows("SELECT * FROM notices")], [("bad_file", OBSERVING)])
            store.close()

    def test_main_gives_the_messenger_to_the_notifier(self):
        """--once는 밀린 알림을 보내고 끝난다. 켜졌다는 알림은 서비스로 켤 때만 보낸다."""
        with tempfile.TemporaryDirectory() as tmp:
            inbox, db, rules = Path(tmp, "inbox"), Path(tmp, "e.db"), Path(tmp, "p.toml")
            inbox.mkdir()
            text = EXAMPLE.read_text(encoding="utf-8")
            for old, new in RESPOND.items():
                text = text.replace(old, new)
            rules.write_text(text, encoding="utf-8")
            store = Store(db)
            store.add_notice({"created_at": stamp(), "reason": "released", "body": "풀림", "bundle": 0})
            store.close()
            args = ["--inbox", str(inbox), "--db", str(db), "--policy", str(rules)]
            with mock.patch.object(engine, "connect", return_value={"account": self.room}), self.assertLogs("soar_engine"):
                self.assertEqual(engine.main([*args, "--once"]), 0)
                self.assertEqual(self.room.texts, ["풀림"])
                with mock.patch.object(engine.Stop, "wait", engine.Stop.request), mock.patch.object(engine.signal, "signal"):
                    self.assertEqual(engine.main(args), 0)
            self.assertEqual(self.room.texts[1:], ["[엔진] 엔진이 켜졌습니다."])


class OldDbTest(unittest.TestCase):
    """알림을 보내는 기능이 없던 엔진이 쓰던 DB."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name, "e.db")
        store = Store(self.path)
        store.add_notice({"created_at": stamp(), "reason": "active", "body": "옛 알림", "bundle": 0})
        store.close()
        con = sqlite3.connect(self.path)
        con.execute("DROP INDEX unsent_notices")
        con.execute("DROP INDEX notice_bundles")
        con.execute("DROP INDEX sent_notices")
        con.execute("DROP INDEX going_notices")
        for c in NOTICE_ADDED:
            con.execute(f"ALTER TABLE notices DROP COLUMN {c}")
        con.commit()
        con.close()

    def open(self):
        store = Store(self.path)
        self.addCleanup(store.close)
        return store

    def test_missing_columns_are_added_and_old_notices_are_not_sent(self):
        store, room = self.open(), Room()
        old = store._row("SELECT * FROM notices")
        self.assertEqual((old["body"], old["sent_at"], old["skipped"]), ("옛 알림", None, NO_SENDER))
        store.add_notice({"created_at": stamp(), "reason": "active", "body": "새 알림", "bundle": 0})
        self.assertEqual(Notifier(store, room, WINDOW).drain(), 1)
        self.assertEqual(room.texts, ["새 알림"])

    def test_opening_again_changes_nothing(self):
        self.open().add_notice({"created_at": stamp(), "reason": "active", "body": "새 알림", "bundle": 0})
        self.assertEqual([n["skipped"] for n in self.open()._rows("SELECT * FROM notices")], [NO_SENDER, None])

    def test_two_programs_open_it_at_once(self):
        def read(_):
            store = Store(self.path)
            try:
                return store._row("SELECT skipped FROM notices")["skipped"]
            finally:
                store.close()

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(set(pool.map(read, range(8))), {NO_SENDER})


class OldActionsTest(OldDbTest):
    """IP를 어느 네트워크 ACL에 막았는지 적기 전의 DB. 알림 칸도 없는 더 옛 DB까지 같이 본다."""

    def setUp(self):
        super().setUp()
        con = sqlite3.connect(self.path)
        for c in ACTION_ADDED:
            con.execute(f"ALTER TABLE actions DROP COLUMN {c}")
        con.execute("INSERT INTO runs (name, started_at) VALUES ('1차', ?)", (stamp(),))
        con.execute(
            "INSERT INTO actions (run_id, target_type, target_value, state, alert_ids, requested_by, planned_at)"
            " VALUES (1, 'ip', '8.8.8.8', 'active', '[]', 'engine', ?)", (stamp(),)
        )  # fmt: skip
        con.commit()
        con.close()

    def test_old_block_is_kept_without_an_acl(self):
        a = self.open().get_action("A-1")
        self.assertEqual((a["state"], a["acl_id"], a["region"]), ("active", None, None))


if __name__ == "__main__":
    unittest.main()
