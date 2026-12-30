import contextlib
import hashlib
import io
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from soar_engine import blocker, cli
from soar_engine.blocker import Result
from soar_engine.store import COLUMNS, KST, OBSERVING, Store, stamp
from tests.test_actions import Fake
from tests.test_policy import RESPOND

EXAMPLE = Path(__file__).parents[1] / "policy.example.toml"
T0 = datetime(2026, 1, 5, 10, 0, tzinfo=KST)


class CommandBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def ctl(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([str(a) for a in argv])
        return code, out.getvalue(), err.getvalue()


class ReplayTest(CommandBase):
    def setUp(self):
        super().setUp()
        self.live, self.source, self.out = (self.dir / n for n in ("engine.db", "copy.db", "out.db"))
        store = Store(self.live)
        for i, (rule, kind, target, at) in enumerate([
            ("100001", "waf", "8.8.8.8", 0), ("100001", "waf", "8.8.8.8", 5), ("100001", "waf", "8.8.8.8", 9),
            ("102002", "messenger", "user1", 60), ("102001", "messenger", None, 70),
        ]):  # fmt: skip
            when = stamp(T0 + timedelta(seconds=at))
            store.add_event(dict.fromkeys(COLUMNS) | {
                "alert_id": f"1.{i}", "rule_id": rule, "kind": kind, "target_value": target,
                "target_type": "ip" if kind == "waf" else "account", "request_id": f"r{i}",
                "occurred_at": when, "alerted_at": when, "received_at": when, "file_name": "x", "raw": b"{}",
            })  # fmt: skip
        store.db.execute(f"VACUUM INTO '{self.source.as_posix()}'")
        self.addCleanup(store.close)

    def replay(self, *more, source=None, out=None):
        base = ("replay", "--from", source or self.source, "--out", out or self.out, "--policy", EXAMPLE)
        return self.ctl(*base, *more)

    def test_judges_old_alerts_and_keeps_source(self):
        before = hashlib.sha256(self.source.read_bytes()).digest()
        code, text, err = self.replay("--name", "1차")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("경보 5건", text)
        self.assertIn("했을 것 2건", text)
        self.assertEqual(hashlib.sha256(self.source.read_bytes()).digest(), before)
        self.assertEqual(sorted(p.name for p in self.dir.glob("copy*")), ["copy.db"])  # 원본 옆에 파일이 생기지 않는다
        self.assertEqual(sorted(p.name for p in self.dir.glob("out*")), ["out.db"])
        store = Store(self.out)
        self.addCleanup(store.close)
        acts = store._rows("SELECT target_value, state, planned_at FROM actions ORDER BY action_id")
        self.assertEqual([a["target_value"] for a in acts], ["8.8.8.8", "user1"])
        self.assertEqual({a["state"] for a in acts}, {"would_act"})
        self.assertEqual(acts[1]["planned_at"], stamp(T0 + timedelta(seconds=60)))  # 지금이 아니라 경보가 난 때
        self.assertEqual(store.current_run()["name"], "1차")
        # 이 DB로 엔진을 켜도 지난 일의 알림이 관제 방에 나가지 않는다
        self.assertEqual({n["skipped"] for n in store._rows("SELECT skipped FROM notices")}, {OBSERVING})

    def test_same_answer_every_time(self):
        self.replay()
        _, second, _ = self.replay(out=self.dir / "out2.db")
        _, third, _ = self.replay(source=self.out, out=self.dir / "out3.db")  # 판단이 든 DB에서도 경보만 가져온다
        self.assertEqual(second, third)

    def test_release_saved_late_is_still_seen(self):
        """엔진이 꺼져 있어 늦게 저장한 화면 해제도, 풀기 전에 난 경보를 거르는 데 쓴다."""
        db = sqlite3.connect(self.source)
        db.execute("DELETE FROM events WHERE rule_id != '102002'")
        db.execute(
            "INSERT INTO events (alert_id, rule_id, kind, target_type, target_value, occurred_at, alerted_at, received_at,"
            " file_name, raw) VALUES ('2.1', '102005', 'screen_release', 'account', 'user1', ?, ?, ?, 'x', x'')",
            [stamp(T0 + timedelta(seconds=s)) for s in (61, 62, 90)],
        )
        db.execute(
            "UPDATE events SET alerted_at = ?, received_at = ? WHERE rule_id = '102002'",
            [stamp(T0 + timedelta(seconds=s)) for s in (65, 91)],
        )
        db.commit()
        db.close()
        self.assertRegex(self.replay()[1], r"102002 +record +before_release +1")

    def test_first_alert_starts_the_run_even_when_log_time_is_ahead(self):
        db = sqlite3.connect(self.source)
        db.execute("UPDATE events SET occurred_at = ? WHERE rule_id = '102002'", (stamp(T0 + timedelta(seconds=62)),))
        db.execute("DELETE FROM events WHERE rule_id != '102002'")
        db.commit()
        db.close()
        self.assertRegex(self.replay()[1], r"102002 +would_act +rule +1")

    def test_leftovers_of_an_old_result_are_kept(self):
        old = self.out.with_name(self.out.name + "-wal")
        old.write_bytes(b"old")
        self.assertIn("이미 있는 파일", self.replay()[2])
        self.assertEqual((old.read_bytes(), self.out.exists()), (b"old", False))

    def test_result_someone_else_made_is_kept(self):
        """원본을 읽는 사이에 다른 사람이 같은 이름으로 결과를 만들어도 지우거나 섞지 않는다."""
        real = cli._claim

        def raced(path):
            path.write_bytes(b"theirs")
            return real(path)

        with mock.patch.object(cli, "_claim", raced):
            self.assertIn("이미 있는 파일", self.replay()[2])
        self.assertEqual(self.out.read_bytes(), b"theirs")

    def test_since(self):
        code, text, _ = self.replay("--since", "2026-01-05 10:00:30")
        self.assertEqual(code, 0)
        self.assertIn("했을 것 1건", text)
        self.assertRegex(text, r"100001 +record +stale +3")

    def test_refuses(self):
        self.assertEqual(self.replay(source=self.dir / "none.db")[0], 1)
        self.assertIn("엔진이 쓰고 있는 DB", self.replay(source=self.live)[2])
        self.assertFalse(self.out.exists())
        self.out.write_bytes(b"keep")
        self.assertIn("이미 있는 파일", self.replay()[2])
        self.assertEqual(self.out.read_bytes(), b"keep")
        bad = self.dir / "bad.db"
        bad.write_bytes(b"not a database" * 100)
        self.assertEqual(self.replay(source=bad, out=self.dir / "new.db")[0], 1)
        self.assertFalse((self.dir / "new.db").exists())
        self.assertEqual(self.ctl("replay", "--from", self.source, "--out", self.out, "--policy", bad)[0], 2)


class LiveTest(CommandBase):
    """엔진이 켜져 있는 DB를 보는 명령."""

    def setUp(self):
        super().setUp()
        self.db = self.dir / "engine.db"
        self.store = Store(self.db)
        self.addCleanup(self.store.close)
        self.store.start_run("1차")
        self.log = []
        self.modules = {"ip": Fake(self.log, True), "account": Fake(self.log, False)}
        self.policy = self.dir / "policy.toml"
        text = EXAMPLE.read_text(encoding="utf-8")
        for old, new in RESPOND.items():
            text = text.replace(old, new)
        self.policy.write_text(text, encoding="utf-8")

    def put(self, state, target, minutes=1, **fields):
        if fields.get("target_type") == "ip":  # 따로 주지 않으면 지금 설정의 네트워크 ACL에 막은 것이다
            rules = cli.policy.load(self.policy)
            fields = {"acl_id": rules.acl_id, "region": rules.region} | fields
        at = stamp(datetime.now(KST) - timedelta(minutes=minutes))
        with self.store.db:
            return self.store._insert("actions", {
                "run_id": 1, "target_type": "account", "target_value": target, "state": state, "alert_ids": "[]",
                "requested_by": "engine", "planned_at": at, "requested_at": at, "confirmed_at": at,
            } | fields)  # fmt: skip

    def status(self, *more):
        with mock.patch.object(cli, "connect", lambda rules, kinds: {k: self.modules[k] for k in kinds}):
            code, out, err = self.ctl("status", "--db", self.db, *more)
        self.assertEqual((code, err), (0, ""))
        return out

    def states(self):
        return [a["state"] for a in self.store.actions_in(*cli.STATES)]

    def test_status_shows_open_actions(self):
        self.assertIn("걸려 있는 조치 없음", self.status())
        self.put("active", "user1", 41)
        self.put("active", "8.8.8.8", 12, target_type="ip", rule_number=20)
        self.put("failed", "user2", error="429")
        self.put("would_act", "user3")
        text = self.policy.read_text(encoding="utf-8")
        self.policy.write_text(text.replace("release_after_min = 15 ", "release_after_min = 60 "), encoding="utf-8")
        self.put("active", "1.1.1.1", 41, target_type="ip", rule_number=21)
        self.assertRegex(self.status("--policy", self.policy), r"1\.1\.1\.1 +조치됨 +21 +41분\n")  # 엔진이 아직 풀 때가 아니다
        out = self.status()
        self.assertRegex(out, r"A-1 +user1 +조치됨 +- +41분 +30분 넘게 풀리지 않음")
        self.assertRegex(out, r"A-2 +8\.8\.8\.8 +조치됨 +20 +12분\n")
        self.assertNotIn("user2", out)
        everything = self.status("--all")
        self.assertRegex(everything, r"A-3 +user2 +실패 +- +- +429")
        self.assertRegex(everything, r"A-4 +user3 +했을 것")

    def test_status_says_what_is_in_another_acl(self):
        """지금 ACL에서 찾아보고 "풀려 있음"이라고 하지 않는다."""
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10, acl_id="acl-aaaaaaaa", region="ap-northeast-2")
        self.put("unknown", "1.1.1.1", target_type="ip", rule_number=11, doing="block", acl_id=None)
        for more in ((), ("--check",)):
            out = self.status("--policy", self.policy, *more)
            self.assertRegex(out, r"8\.8\.8\.8 +조치됨 .*다른 네트워크 ACL\(acl-aaaaaaaa\)에 있어")
            self.assertRegex(out, r"1\.1\.1\.1 +결과 불명 .*다른 네트워크 ACL\(모름\)에 있어")
        self.assertEqual((self.log, self.states()), ([], ["active", "unknown"]))

    def test_status_does_not_connect_for_what_it_does_not_read(self):
        """다른 ACL에 막은 IP만 있으면 AWS를 준비하지 않는다. 설정이나 키가 없어도 계정은 볼 수 있어야 한다."""
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10, acl_id="acl-aaaaaaaa", region="ap-northeast-2")
        self.put("unknown", "1.1.1.1", target_type="ip", rule_number=11, doing="block", acl_id=None)
        self.put("unknown", "user1", doing="block")
        self.modules["account"].on = {"user1": None}
        ip = self.modules.pop("ip")
        out = self.status("--policy", self.policy, "--check")
        self.assertRegex(out, r"user1 +조치됨 .*방금 확인함")
        self.assertRegex(out, r"8\.8\.8\.8 +조치됨 .*다른 네트워크 ACL")
        self.put("active", "9.9.9.9", target_type="ip", rule_number=12)  # 지금 ACL의 것이 섞여 있으면 그것은 읽는다
        self.modules["ip"], ip.on = ip, {"9.9.9.9": 12}
        out = self.status("--policy", self.policy, "--check")
        self.assertRegex(out, r"9\.9\.9\.9 +조치됨 .*방금 확인함")
        self.assertRegex(out, r"8\.8\.8\.8 +조치됨 .*다른 네트워크 ACL")

    def test_status_does_not_cancel_a_retry(self):
        """엔진이 곧 다시 요청할 조치를, 보기만 하는 명령이 실패로 닫지 않는다."""
        at = stamp(datetime.now(KST))
        self.store.add_event(dict.fromkeys(COLUMNS) | {
            "alert_id": "1.1", "rule_id": "102002", "kind": "messenger", "target_type": "account", "target_value": "user1",
            "occurred_at": at, "alerted_at": at, "received_at": at, "file_name": "x", "raw": b"{}",
        })  # fmt: skip
        self.put("unknown", "user1", 1, doing="block", alert_ids='["1.1"]')
        self.put("unknown", "user2", 6, doing="block", alert_ids='["1.1"]')  # 5분이 지나 다시 요청하지 않는다
        out = self.status("--policy", self.policy)
        self.assertRegex(out, r"user1 +결과 불명 .*걸려 있지 않음\. 엔진이 다시 요청함")
        self.assertEqual((self.states(), self.log), (["unknown", "failed"], ["check", "check"]))

    def test_status_reads_only_what_is_unsure(self):
        self.put("active", "user1")
        self.put("unknown", "user2", doing="block")
        self.put("unknown", "user3", doing="release")
        self.put("releasing", "user4", releasing_at=stamp())
        self.modules["account"].on = {"user2": None}
        out = self.status("--policy", self.policy)
        self.assertEqual(self.log, ["check", "check"])
        self.assertEqual(self.states(), ["active", "active", "released", "releasing"])
        self.assertRegex(out, r"A-2 +user2 +조치됨 .*방금 확인함\(결과 불명이었음\)")
        self.assertRegex(out, r"A-3 +user3 +풀림 .*방금 확인함")

    def test_status_says_when_it_is_too_early(self):
        self.put("unknown", "user1", 0, doing="block")
        self.assertRegex(self.status("--policy", self.policy), r"결과 불명 .*30초가 안 돼 아직 모름")
        self.assertEqual(self.states(), ["unknown"])
        self.put("unknown", "user2", doing="release", releasing_at=stamp())  # 해제가 늦게 처리될 수 있다
        self.modules["account"].on = {"user2": None}
        self.assertRegex(self.status("--policy", self.policy), r"user2 +결과 불명 .*30초가 안 돼 아직 모름")

    def test_status_says_when_the_engine_was_first(self):
        self.put("unknown", "user1", 0, doing="block")

        def engine():
            self.store.change_state(self.store.get_action("A-1"), "active", confirmed_at=stamp())
            return Result("present", cleared=True)

        self.modules["account"].answers["check"] = [engine]
        self.assertRegex(self.status("--policy", self.policy), r"user1 +조치됨 .*읽는 사이에 바뀜")

    def test_status_notes_match_the_state_shown(self):
        """다른 조치를 읽는 동안 앞의 조치가 바뀌었으면 앞서 적은 말을 그대로 보여 주지 않는다."""
        self.put("unknown", "user1", 0, doing="block")
        self.put("active", "user2")

        def engine():
            self.store.change_state(self.store.get_action("A-1"), "active", confirmed_at=stamp())
            return Result("present", cleared=True)

        self.modules["account"].answers["check"] = [Result("unreadable"), engine]
        text = self.status("--policy", self.policy, "--check")
        self.assertRegex(text, r"user1 +조치됨 .*읽는 사이에 바뀜")
        self.assertRegex(text, r"user2 +조치됨 .*방금 확인함")

    def test_status_does_not_claim_what_the_engine_did(self):
        self.put("releasing", "user1", doing="release", releasing_at=stamp(datetime.now(KST) - timedelta(minutes=2)))

        def engine():
            a = self.store.get_action("A-1")
            self.store.close_release(a, Result("no_answer"), Result("absent"))
            return Result("unreadable")

        self.modules["account"].answers["check"] = [engine]
        self.assertRegex(self.status("--policy", self.policy), r"user1 +풀림 .*읽는 사이에 바뀜")

    def test_status_says_it_was_too_early_to_tell(self):
        """30초가 되기 전에 읽은 답이면, 말을 적을 때 30초가 지났어도 그렇게 알린다."""
        asked = datetime.now(KST) - timedelta(seconds=29)
        self.put("unknown", "user1", 0, doing="block", requested_at=stamp(asked))

        def late():
            early = Result("absent")
            while datetime.now(KST) - asked < timedelta(seconds=30):
                pass
            return early

        self.modules["account"].answers["check"] = [late]
        self.assertRegex(self.status("--policy", self.policy), r"30초가 안 돼 아직 모름")

    def test_status_check_finds_what_was_released_outside(self):
        for user in ("user1", "user2", "user3"):
            self.put("active", user)
        self.modules["account"].on = {"user1": None}
        self.modules["account"].answers["check"] = [Result("unreadable")]
        out = self.status("--policy", self.policy, "--check")
        self.assertEqual(self.states(), ["active", "released", "released"])
        self.assertRegex(out, r"A-1 .*확인하지 못함")
        self.assertRegex(out, r"A-2 +user2 +풀림 .*엔진 밖에서 풀려 있음")
        self.assertEqual(len(self.store._rows("SELECT * FROM notices WHERE reason = 'released_outside'")), 2)
        self.assertNotIn("block", self.log)

    def test_status_sends_nothing_in_observe_mode(self):
        self.put("unknown", "user1", doing="block")
        for more in ((), ("--policy", EXAMPLE, "--check")):
            self.assertIn("확인하지 않음", self.status(*more))
        self.assertEqual((self.log, self.states()), ([], ["unknown"]))

    def test_run_start(self):
        self.put("active", "user1")
        code, out, _ = self.ctl("run", "start", "2차 테스트", "--db", self.db)
        self.assertEqual((code, self.store.current_run()["name"]), (0, "2차 테스트"))
        self.assertIn("풀지 않은 조치 1건", out)
        self.assertEqual(self.ctl("run", "start", " ", "--db", self.db)[0], 1)

    def test_export_while_engine_is_running(self):
        for i in range(3):
            row = {"alert_id": f"1.{i}", "rule_id": "1", "kind": "unknown", "received_at": stamp()}
            self.store.add_event(dict.fromkeys(COLUMNS) | row | {"file_name": "x", "raw": b"{}"})
        out = self.dir / "out"
        out.mkdir()
        code, text, err = self.ctl("export", "--db", self.db, "--to", out)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("경보 3건", text)
        copy, digest = sorted(out.iterdir())
        self.assertRegex(copy.name, r"^engine-\d{8}-\d{4}\.db$")
        value = hashlib.sha256(copy.read_bytes()).hexdigest()
        self.assertEqual(digest.read_text(encoding="utf-8"), f"{value}  {copy.name}\n")
        self.assertIn(value, text)
        # 내보낸 사본은 바로 replay에 쓸 수 있다
        code, text, _ = self.ctl("replay", "--from", copy, "--out", self.dir / "r.db", "--policy", EXAMPLE)
        self.assertEqual(code, 0)
        self.assertEqual(hashlib.sha256(copy.read_bytes()).hexdigest(), value)
        fixed = mock.Mock(wraps=datetime, now=lambda tz: datetime.strptime(copy.name[7:20], "%Y%m%d-%H%M"))
        with mock.patch.object(cli, "datetime", fixed):
            self.assertIn("이미 있는 파일", self.ctl("export", "--db", self.db, "--to", out)[2])
        self.assertEqual(hashlib.sha256(copy.read_bytes()).hexdigest(), value)

    def test_failed_export_leaves_nothing_and_touches_only_its_own(self):
        out = self.dir / "out"
        out.mkdir()
        with mock.patch.object(cli.hashlib, "sha256", side_effect=OSError("디스크")):
            self.assertEqual(self.ctl("export", "--db", self.db, "--to", out)[0], 1)
        self.assertEqual(list(out.iterdir()), [])
        fixed = mock.Mock(wraps=datetime, now=lambda tz: T0)
        for name in ("engine-20260105-1000.db", "engine-20260105-1000.db.sha256"):  # 다른 사람이 만들고 있는 파일
            with self.subTest(name=name), mock.patch.object(cli, "datetime", fixed):
                (out / name).write_bytes(b"theirs")
                self.assertIn("이미 있는 파일", self.ctl("export", "--db", self.db, "--to", out)[2])
                self.assertEqual([(p.name, p.read_bytes()) for p in out.iterdir()], [(name, b"theirs")])
                (out / name).unlink()

    def test_wrong_db_is_not_changed(self):
        other, text = self.dir / "other.db", self.dir / "note.db"
        db = sqlite3.connect(other)
        db.execute(f"CREATE TABLE events (seq INTEGER, {', '.join(COLUMNS)})")  # 경보만 옮겨 담은 다른 프로그램의 DB
        db.close()
        text.write_text("메모" * 100, encoding="utf-8")
        (self.dir / "empty.db").touch()
        for path in (other, text, self.dir / "empty.db"):
            before = path.read_bytes()
            for argv in (
                ("status",),
                ("release", "A-1", "--by", "x", "--reason", "test", "--policy", self.policy),
                ("run", "start", "x"),
                ("export", "--to", self.dir),
            ):
                with self.subTest(path=path.name, argv=argv):
                    self.assertEqual(self.ctl(*argv, "--db", path)[0], 1)
            self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(self.dir.glob("*.sha256")), [])

    def test_missing_db_is_not_created(self):
        none = self.dir / "none.db"
        for argv in (
            ("status",),
            ("release", "A-1", "--by", "x", "--reason", "test", "--policy", self.policy),
            ("run", "start", "x"),
            ("export", "--to", self.dir),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self.ctl(*argv, "--db", none)[0], 1)
                with mock.patch.dict(os.environ):
                    os.environ.pop(cli.DB_ENV, None)
                    self.assertIn(cli.DB_ENV, self.ctl(*argv)[2])
        self.assertFalse(none.exists())
        self.assertEqual(self.ctl("export", "--db", self.db, "--to", self.dir / "no-folder")[0], 1)

    def test_other_account_is_refused(self):
        with mock.patch.object(os, "geteuid", lambda: -1, create=True):
            self.assertIn("다른 계정", self.ctl("status", "--db", self.db)[2])

    def release(self, action, *more, by="analyst", reason="test", policy_path=None):
        pol = self.policy if policy_path is None else policy_path
        argv = ["release", action, "--db", self.db, "--by", by, "--reason", reason]
        if pol is not False:
            argv += ["--policy", pol]
        argv += list(more)
        with (
            mock.patch.object(blocker.time, "sleep"),
            mock.patch.object(cli, "connect", lambda rules, kinds: {k: self.modules[k] for k in kinds}),
        ):
            return self.ctl(*argv)

    def test_release_ip_and_account(self):
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10)
        self.put("active", "user1")
        self.modules["ip"].on = {"8.8.8.8": 10}
        self.modules["account"].on = {"user1": None}

        ip_only = self.modules.pop("account")
        code, out, err = self.release("A-1", by="analyst", reason="test")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("풀림: A-1 8.8.8.8 (규칙 10번)", out)
        self.assertEqual(self.log, ["release", "check"])
        a1 = self.store.get_action("A-1")
        self.assertEqual((a1["state"], a1["release_path"], a1["released_by"], a1["release_reason"]), ("released", "command", "analyst", "test"))

        self.modules["account"] = ip_only
        self.modules.pop("ip")
        self.log.clear()
        code, out, err = self.release("a-2", by="analyst", reason="false_positive")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("풀림: A-2 user1", out)
        self.assertEqual(self.log, ["release", "check"])
        a2 = self.store.get_action("A-2")
        self.assertEqual((a2["state"], a2["release_path"], a2["released_by"], a2["release_reason"]), ("released", "command", "analyst", "false_positive"))
        self.assertEqual(len(self.store._rows("SELECT * FROM notices WHERE reason = 'released'")), 2)

    def test_release_already_absent_skips_verify(self):
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10)
        code, out, err = self.release("A-1")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("엔진 밖에서 이미 풀려 있음", out)
        self.assertEqual(self.log, ["release"])
        a = self.store.get_action("A-1")
        self.assertEqual((a["state"], a["release_path"]), ("released", "outside"))

    def test_release_no_answer_and_exception_verify(self):
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10)
        self.modules["ip"].answers["release"] = [RuntimeError("boom")]
        code, out, err = self.release("A-1")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("풀림: A-1 8.8.8.8", out)
        self.assertEqual(self.log, ["release", "check"])
        self.assertEqual(self.store.get_action("A-1")["state"], "released")

        self.put("active", "1.1.1.1", target_type="ip", rule_number=11)
        self.modules["ip"].on = {"1.1.1.1": 11}
        self.modules["ip"].answers["release"] = [Result("no_answer", error="timeout")]
        self.log.clear()
        code, out, err = self.release("A-2")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("결과 불명: A-2 1.1.1.1 (규칙 11번)", err)
        self.assertEqual(self.log, ["release", "check", "check", "check", "check", "check"])
        a2 = self.store.get_action("A-2")
        self.assertEqual((a2["state"], a2["doing"]), ("unknown", "release"))

    def test_release_accepted_but_still_seen_is_not_called_a_failure(self):
        """해제가 접수됐는데 규칙이 아직 보이면 실패라고 하지 않고, 어디서 확인하는지 알려 준다."""
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10)
        self.modules["ip"].on = {"8.8.8.8": 10}
        self.modules["ip"].answers["release"] = [Result("accepted")]
        code, out, err = self.release("A-1")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("결과 불명: A-1 8.8.8.8 (규칙 10번)", err)
        self.assertIn("noibatctl status", err)
        self.assertNotIn("풀지 못함", err)
        a = self.store.get_action("A-1")
        self.assertEqual((a["state"], a["doing"]), ("unknown", "release"))
        self.assertIsNotNone(a["release_accepted_at"])

        self.log.clear()
        code, _, err = self.release("A-1")  # 다시 실행해도 요청하지 않고 같은 곳을 알려 준다
        self.assertEqual((code, self.log), (1, []))
        self.assertIn("이미 해제가 접수된 조치", err)
        self.assertIn("noibatctl status", err)

    def test_release_refused_and_mismatch(self):
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10)
        self.modules["ip"].answers["release"] = [Result("refused", error="UnauthorizedOperation")]
        code, out, err = self.release("A-1")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("풀지 못함: A-1", err)
        self.assertIn("UnauthorizedOperation", err)
        self.assertEqual(self.log, ["release"])
        self.assertEqual(self.store.get_action("A-1")["state"], "active")

        self.put("active", "1.1.1.1", target_type="ip", rule_number=11)
        self.modules["ip"].answers["release"] = [Result("mismatch", error="11번이 다른 규칙임")]
        self.log.clear()
        code, out, err = self.release("A-2")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("풀지 못함: A-2", err)  # 해제를 요청하지 않았다
        self.assertIn("11번이 다른 규칙임", err)
        self.assertEqual(self.log, ["release"])
        self.assertEqual(self.store.get_action("A-2")["state"], "unknown")

    def test_release_refuses_other_acl_before_begin_release(self):
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10, acl_id="acl-aaaaaaaa", region="ap-northeast-2")
        self.put("unknown", "1.1.1.1", target_type="ip", rule_number=11, doing="block", acl_id=None)
        for ref, want in (("A-1", "acl-aaaaaaaa"), ("A-2", "모름")):
            with self.subTest(ref=ref):
                with mock.patch.object(cli, "connect", side_effect=AssertionError("connect 호출되면 안 됨")):
                    code, out, err = self.ctl(
                        "release", ref, "--db", self.db, "--policy", self.policy, "--by", "analyst", "--reason", "test"
                    )
                self.assertEqual((code, out), (1, ""))
                self.assertIn(f"다른 네트워크 ACL({want})", err)
        self.assertEqual((self.log, self.states()), ([], ["active", "unknown"]))

    def test_release_refuses_bad_inputs_and_states(self):
        self.put("active", "user1")
        with mock.patch.dict(os.environ):
            os.environ.pop(cli.POLICY_ENV, None)
            code, _, err = self.release("A-1", policy_path=False)
        self.assertEqual(code, 1)
        self.assertIn(cli.POLICY_ENV, err)

        code, _, err = self.release("A-1", policy_path=EXAMPLE)
        self.assertEqual(code, 1)
        self.assertIn("관찰 모드", err)

        self.assertEqual(self.release("A-1", by="   ")[0], 1)
        code, _, err = self.release("A-1", reason="bogus")
        self.assertEqual(code, 1)
        self.assertIn("false_positive", err)

        self.assertEqual(self.release("A-99")[0], 1)

        for idx, st in enumerate(("released", "failed", "planned", "would_act", "releasing"), start=2):
            self.put(st, f"u{idx}")
            code, _, err = self.release(f"A-{idx}")
            self.assertEqual(code, 1)
            self.assertIn("해제할 수 없는 상태", err)

        self.put("active", "user_done", release_accepted_at=stamp())
        code, _, err = self.release("A-7")
        self.assertEqual(code, 1)
        self.assertIn("이미 해제가 접수된 조치", err)
        self.assertEqual(self.log, [])

    def test_release_connect_error_and_race_keep_db_clean(self):
        self.put("active", "8.8.8.8", target_type="ip", rule_number=10)
        with mock.patch.object(cli, "connect", side_effect=cli.policy.PolicyError(["자격증명 없음"])):
            code, _, err = self.ctl(
                "release", "A-1", "--db", self.db, "--policy", self.policy, "--by", "analyst", "--reason", "test"
            )
        self.assertEqual(code, 2)
        self.assertIn("자격증명 없음", err)
        self.assertEqual(self.store.get_action("A-1")["state"], "active")

        with mock.patch.object(Store, "begin_release", return_value=None):
            code, _, err = self.release("A-1")
        self.assertEqual(code, 1)
        self.assertIn("상태가 바뀜", err)
        self.assertEqual(self.log, [])


if __name__ == "__main__":
    unittest.main()
