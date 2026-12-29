import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from soar_engine import engine, ingest
from soar_engine.ingest import Counts, Ingestor, extract
from soar_engine.store import Store

ALERTS = Path(__file__).parent / "alerts"


def load(rule):
    return json.loads((ALERTS / f"{rule}.json").read_text(encoding="utf-8"))


class ExtractTest(unittest.TestCase):
    def check(self, rule, **want):
        got = extract(load(rule))
        self.assertEqual({k: got[k] for k in want}, want)

    def test_waf(self):
        self.check(
            "100001", kind="waf", target_type="ip", target_value="198.51.100.7", src_ip="198.51.100.7",
            request_id="TESTexample-id_0000000001", occurred_at="2026-01-05T10:00:01.123+09:00",
            alerted_at="2026-01-05T10:00:01.500+09:00", problem=None,
        )  # fmt: skip
        self.check("100002", kind="waf", target_value="198.51.100.8", request_id="TESTexample@id00000000002")

    def test_admin_login(self):
        self.check(
            "100150", kind="admin_login", target_type="ip", target_value="198.51.100.9",
            request_id=None, occurred_at="2026-01-05T10:00:03.000+09:00", problem=None,
        )  # fmt: skip

    def test_messenger(self):
        self.check("102001", kind="messenger", target_type="account", target_value=None, problem=None)
        self.check("102002", target_value="user1", room="r9", src_ip="192.0.2.10", actor=None)
        self.check("102003", target_value="user1", room="r1")  # 적힌 이름 user2가 아니라 로그인한 계정
        self.check("102050", target_value="user1", room="r5", occurred_at="2026-01-05T10:00:07.200+09:00")

    def test_messenger_result(self):
        self.check("102002", allowed=1, returned=20)  # 대화가 나갔다
        self.check("102050", allowed=0, returned=0)  # 서버가 거절했다. 0은 값이 없는 것과 다르다
        self.check("102003", allowed=1, returned=None)  # 대화를 달라는 요청이 아니다
        self.check("102005", allowed=None, returned=None)
        for bad in ("null", "", "-1", "1.5", "9" * 30, ["20"]):  # 못 읽으면 비워 두고, 정지할 계정은 그대로 뽑는다
            with self.subTest(bad=bad):
                a = load("102002")
                a["data"].update(allowed=bad, returned=bad)
                got = extract(a)
                self.assertEqual((got["allowed"], got["returned"]), (None, None))
                self.assertEqual((got["target_value"], got["problem"]), ("user1", None))

    def test_screen_release_swaps_fields(self):
        self.check("102005", kind="screen_release", target_value="user1", actor="admin1", src_ip="192.0.2.10")

    def test_missing_fields_are_reported(self):
        for rule, field, want in (
            ("102001", "dstuser", "계정 칸 없음"), ("102002", "dstuser", "계정 칸 없음"), ("102002", "room", "방 칸 없음"),
            ("102005", "target", "풀린 계정 없음"), ("102005", "dstuser", "푼 사람 없음"),
        ):  # fmt: skip
            with self.subTest(rule=rule, field=field):
                a = load(rule)
                del a["data"][field]
                self.assertEqual(extract(a)["problem"], want)
        a = load("102003")
        del a["data"]["dstuser"], a["data"]["room"]
        self.assertEqual(extract(a)["problem"], "계정 칸 없음, 방 칸 없음")
        a = load("102002")  # 로그인하지 않은 접속. 칸은 있고 값만 null이라 이유를 적지 않는다
        a["data"].update(dstuser="null", room="null")
        a["full_log"] = a["full_log"].replace('"user":"user1"', '"user":null').replace('"room":"r9"', '"room":null')
        got = extract(a)
        self.assertEqual((got["target_value"], got["room"], got["problem"]), (None, None, None))

    def test_account_really_named_null(self):
        a = load("102002")
        a["data"]["dstuser"] = "null"
        a["full_log"] = a["full_log"].replace('"user":"user1"', '"user":"null"')
        self.assertEqual(extract(a)["target_value"], "null")
        a = load("102005")
        a["data"]["target"] = "null"
        a["full_log"] = a["full_log"].replace('"target":"user1"', '"target":"null"')
        self.assertEqual((extract(a)["target_value"], extract(a)["problem"]), ("null", None))

    def test_address_with_zone_is_not_a_target(self):
        a = load("100001")
        a["data"]["srcip"] = "fe80::1%\ud800"
        self.assertEqual((extract(a)["target_value"], extract(a)["problem"]), (None, "출발지 주소 없음"))

    def test_request_id_edge_cases(self):
        def rid(tail):
            a = load("100001")
            a["full_log"] = a["full_log"].split(' [uri "')[0] + tail
            return extract(a)

        self.assertEqual(rid(' [unique_id "REAL"], referer: http://a/[unique_id "FAKE"]')["request_id"], "REAL")
        self.assertEqual(rid(' [uri "/[unique_id "FAKE"]"] [unique_id "REAL"]')["request_id"], "REAL")
        cut = rid(' [uri "/long')
        self.assertIsNone(cut["request_id"])
        self.assertEqual(cut["problem"], "요청 식별자 없음")

    def test_forged_time_in_user_name(self):
        a = load("100150")
        a["full_log"] = a["full_log"].replace(" - - [", ' - x [01/Jan/2020:00:00:00 +0900] \\"GET [', 1)
        self.assertEqual(extract(a)["occurred_at"], "2026-01-05T10:00:03.000+09:00")

    def test_time_is_read_only_from_its_own_place(self):
        a = load("102002")  # 시각이 없는 메신저 로그에 방 이름으로 넣은 시각
        del a["data"]["ts"]
        a["full_log"] = a["full_log"].replace('"room":"r9"', '"room":"[05/Jan/2026:10:09:00 +0900] "')
        self.assertEqual((extract(a)["occurred_at"], extract(a)["problem"]), (None, "로그 시각 없음"))
        a = load("100001")
        a["data"]["ts"] = "2026-01-05T09:00:00+09:00"
        self.assertEqual(extract(a)["occurred_at"], "2026-01-05T10:00:01.123+09:00")
        a["full_log"] = 'x [05/Jan/2026:10:09:00 +0900] "'
        self.assertIsNone(extract(a)["occurred_at"])

    def test_clock_gap_is_reported(self):
        a = load("100001")  # 웹 서버만 UTC로 찍으면 로그가 9시간 이르다
        a["full_log"] = a["full_log"].replace("10:00:01.123456", "01:00:01.123456", 1)
        got = extract(a)
        self.assertEqual(got["occurred_at"], "2026-01-05T01:00:01.123+09:00")
        self.assertEqual(got["problem"], "로그와 경보의 시각이 5분 넘게 다름")
        a = load("102002")
        a["data"]["ts"] = "2026-01-05T09:55:06+09:00"  # 4분 59.5초 늦게 난 경보
        self.assertIsNone(extract(a)["problem"])
        for ms in (300_000, 300_001):  # 정확히 5분까지는 적지 않는다. 로그가 이르든 늦든 같다
            for gap in (timedelta(milliseconds=ms), -timedelta(milliseconds=ms)):
                with self.subTest(gap=gap):
                    a["data"]["ts"] = (datetime.fromisoformat(a["timestamp"]) - gap).isoformat()
                    self.assertEqual(extract(a)["problem"] is not None, ms > 300_000)

    def test_time_out_of_range(self):
        a = load("102002")
        a["timestamp"] = a["data"]["ts"] = "0001-01-01T00:00:00+0900"
        self.assertEqual(extract(a)["problem"], "경보 시각 없음, 로그 시각 없음")

    def test_bad_values_do_not_raise(self):
        a = load("100001")
        a.update(data=["x"], full_log=None, timestamp="어제")
        got = extract(a)
        self.assertEqual((got["target_value"], got["occurred_at"], got["alerted_at"]), (None, None, None))
        self.assertIn("출발지 주소 없음", got["problem"])


class IngestTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inbox, self.db = Path(tmp.name) / "inbox", Path(tmp.name) / "engine.db"
        self.inbox.mkdir()
        self.store = Store(self.db)
        self.addCleanup(lambda: self.store.close())
        self.ingestor = Ingestor(self.inbox, self.store)

    def put(self, alert, name="1767574800.000000000001.json"):
        raw = alert if isinstance(alert, bytes) else json.dumps(alert, ensure_ascii=False).encode()
        (self.inbox / name).write_bytes(raw)
        return raw

    def rows(self, cols="alert_id"):
        return self.store.db.execute(f"SELECT {cols} FROM events ORDER BY seq").fetchall()

    def files(self, sub="."):
        return sorted(p.name for p in (self.inbox / sub).iterdir() if p.is_file())

    def test_all_rules_saved_as_received(self):
        want = []
        for n, p in enumerate(sorted(ALERTS.glob("*.json"))):
            want.append((self.put(p.read_bytes(), f"{n}.json"),))
        self.assertEqual(self.ingestor.poll(), Counts(saved=8))
        self.assertEqual(self.rows("raw"), want)
        self.assertEqual(self.rows("problem"), [(None,)] * 8)
        messenger = [(1, None), (1, 20), (1, None), (None, None), (0, 0)]  # 102001, 102002, 102003, 102005, 102050
        self.assertEqual(self.rows("allowed, returned"), [(None, None)] * 3 + messenger)
        self.assertEqual(self.files(), [])

    def test_times_are_saved_in_korean_time(self):
        a = load("102002")  # 다른 시간대로 온 시각도 같은 순간의 한국 시간이 된다. 여기서는 날짜도 넘어간다
        a["timestamp"], a["data"]["ts"] = "2026-01-05T16:00:05.500Z", "2026-01-05T16:00:05.200Z"
        self.put(a, "1.json")
        self.ingestor.poll()
        [(occurred, alerted, received)] = self.rows("occurred_at, alerted_at, received_at")
        self.assertEqual((occurred, alerted), ("2026-01-06T01:00:05.200+09:00", "2026-01-06T01:00:05.500+09:00"))
        self.assertTrue(received.endswith("+09:00"))
        self.assertLess(abs(datetime.now().astimezone() - datetime.fromisoformat(received)), timedelta(minutes=1))

    def test_same_alert_stays_one_row(self):
        for name in ("1.json", "1.json", "2.json"):
            self.put(load("102002"), name)
            self.ingestor.poll()
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual((self.files(), self.files("error")), ([], []))

    def test_same_id_with_other_content_is_kept_aside(self):
        first = self.put(load("102002"), "1.json")
        self.ingestor.poll()
        other = load("102002")
        other["data"]["dstuser"] = "user9"
        self.put(other, "1.json")
        self.assertEqual(self.ingestor.poll(), Counts(bad=1))
        self.assertEqual(self.rows("raw"), [(first,)])
        self.assertEqual(self.files("error"), ["1.json"])
        notice = self.store._rows("SELECT * FROM notices")
        self.assertEqual([(n["reason"], n["target_value"]) for n in notice], [("bad_file", None)])
        self.assertIn("1.json", notice[0]["body"])

    def test_broken_files_do_not_stop_the_rest(self):
        good = load("102002")
        broken = [
            b"", b'{"id": "1.1", "rule"', b"\xff\xfe\x00", b"[]", b"null", b"{}", b"[" * 200000,
            b'{"id": 1, "rule": {"id": "102002"}}', b'{"id": "1.1", "rule": "x"}', b'{"id": "1.1", "rule": {"id": "a"}}',
        ]  # fmt: skip
        for n, raw in enumerate(broken):
            self.put(raw, f"a{n}.json")
        self.put(good, "z.json")
        self.assertEqual(self.ingestor.poll(), Counts(saved=1, bad=len(broken)))
        self.assertEqual(len(self.files("error")), len(broken))
        bodies = [n["body"] for n in self.store._rows("SELECT body FROM notices")]
        self.assertEqual((len(bodies), all(b.isprintable() for b in bodies)), (len(broken), True))

    def test_file_set_aside_has_exactly_one_notice(self):
        """DB가 거절하면 파일을 inbox에 두고, 옮기지 못하면 알림을 되풀이하지 않는다."""
        self.put(b"{", "a.json")
        self.store.db.execute("PRAGMA query_only = ON")
        with self.assertRaises(sqlite3.OperationalError):
            self.ingestor.poll()
        self.assertEqual((self.files(), self.files("error")), (["a.json"], []))
        self.store.db.execute("PRAGMA query_only = OFF")
        with mock.patch.object(ingest.os, "replace", side_effect=PermissionError):
            for _ in range(2):
                self.assertEqual(self.ingestor.poll(), Counts(skipped=1))
        self.assertEqual(self.ingestor.poll(), Counts(bad=1))
        self.assertEqual((self.files(), self.files("error")), ([], ["a.json"]))
        self.assertEqual(len(self.store._rows("SELECT 1 FROM notices")), 1)
        self.put(b"{", "a.json")  # 이름과 내용이 같아도 다른 때 놓인 파일은 따로 알린다
        os.utime(self.inbox / "a.json", (0, 0))
        self.assertEqual(self.ingestor.poll(), Counts(bad=1))
        self.assertEqual(len(self.store._rows("SELECT 1 FROM notices")), 2)

    def test_notice_is_one_line(self):
        self.put(load("102002"), "a.json")
        with mock.patch.object(self.store, "add_event", side_effect=ValueError("첫 줄\n둘째 줄")):
            self.assertEqual(self.ingestor.poll(), Counts(bad=1))
        self.assertIn("첫 줄?둘째 줄", self.store._rows("SELECT body FROM notices")[0]["body"])

    def test_unsavable_file_does_not_stop_the_rest(self):
        self.put(load("102002"), "a.json")
        self.put(b" " * (ingest.MAX_BYTES + 1), "b.json")
        self.put(load("102003"), "c.json")
        real = self.store.add_event

        def add(event):  # 첫 파일은 DB가 받지 못하는 글자가 든 것으로 본다
            return real({**event, "room": "\ud800"} if event["file_name"] == "a.json" else event)

        with mock.patch.object(self.store, "add_event", add):
            self.assertEqual(self.ingestor.poll(), Counts(saved=1, bad=2))
        self.assertEqual((self.files("error"), self.files()), (["a.json", "b.json"], []))

    def test_error_while_extracting_is_saved(self):
        raws = [self.put({**load("102002"), "id": f"1.{n}"}, f"{n}.json") for n in "123"]

        def broken(alert):  # 두 번째 경보에서만 미리 생각하지 못한 오류가 나는 것으로 본다
            if alert["id"] == "1.2":
                raise AttributeError("예상하지 못한 오류")
            return extract(alert)

        with mock.patch.object(ingest, "extract", broken), self.assertLogs("soar_engine.ingest", "ERROR"):
            self.assertEqual(self.ingestor.poll(), Counts(saved=3))
        ok, bad = ("102002", "messenger", None), ("102002", "messenger", "값을 뽑다가 오류: AttributeError")
        self.assertEqual(self.rows("rule_id, kind, problem"), [ok, bad, ok])
        extracted = "target_type, target_value, actor, src_ip, room, request_id, occurred_at, alerted_at"
        self.assertEqual(self.rows(extracted)[1], (None,) * 8)
        self.assertEqual(self.rows("raw"), [(raw,) for raw in raws])

    def test_broken_file_does_not_overwrite_earlier_one(self):
        for raw in (b"x", b"y", b"x"):
            self.put(raw, "a.json")
            self.ingestor.poll()
        self.assertEqual(self.files("error"), ["a.json", "a.json.1"])

    def test_unknown_rule_is_saved(self):
        a = load("102002")
        a["rule"]["id"] = "999999"
        self.put(a)
        self.assertEqual(self.ingestor.poll(), Counts(saved=1))
        self.assertEqual(self.rows("rule_id, kind, target_value"), [("999999", "unknown", None)])

    def test_lone_surrogate_is_saved(self):
        a = load("102002")
        a["data"]["room"] = "r\ud800"
        self.put(json.dumps(a).encode())
        self.assertEqual(self.ingestor.poll(), Counts(saved=1))
        self.assertEqual(self.rows("room"), [("r\\ud800",)])

    def test_unfinished_and_other_files_are_left_alone(self):
        for name in (".1.json.123.tmp", ".hidden.json", "readme.txt"):
            self.put(load("102002"), name)
        (self.inbox / "folder.json").mkdir()
        self.assertEqual(self.ingestor.poll(), Counts(skipped=1))
        self.assertEqual(len(self.files()), 3)

    def test_file_from_another_account_is_not_saved(self):
        self.put(load("102002"))
        real = os.stat

        def other_owner(path, **kw):  # 폴더의 주인만 다른 계정인 것으로 본다
            return mock.Mock(st_uid=-1) if path == self.inbox else real(path, **kw)

        with mock.patch.object(os, "stat", other_owner):
            self.assertEqual(self.ingestor.poll(), Counts(skipped=1))
        self.assertEqual((self.rows(), len(self.files()), self.files("error")), ([], 1, []))
        self.assertEqual(self.ingestor.poll(), Counts(saved=1))

    def test_stopped_after_save_before_delete(self):
        self.put(load("102002"))
        with mock.patch.object(Path, "unlink", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.ingestor.poll()
        self.reopen()
        self.assertEqual((len(self.rows()), len(self.files())), (1, 1))
        self.assertEqual(self.ingestor.poll(), Counts(duplicate=1))
        self.assertEqual((len(self.rows()), self.files()), (1, []))

    def test_stopped_before_save(self):
        self.put(load("102002"))
        with mock.patch.object(self.store, "add_event", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.ingestor.poll()
        self.reopen()
        self.assertEqual((len(self.rows()), len(self.files())), (0, 1))
        self.assertEqual(self.ingestor.poll(), Counts(saved=1))

    def test_db_error_leaves_file(self):
        self.put(load("102002"))
        self.store.db.execute("PRAGMA query_only = ON")  # SQLite가 실제로 쓰기를 거절하게 한다
        with self.assertRaises(sqlite3.OperationalError):
            self.ingestor.poll()
        self.assertEqual((len(self.rows()), len(self.files())), (0, 1))
        self.store.db.execute("PRAGMA query_only = OFF")
        self.assertEqual(self.ingestor.poll(), Counts(saved=1))

    def test_delete_error_leaves_file(self):
        self.put(load("102002"))
        with mock.patch.object(Path, "unlink", side_effect=PermissionError):
            self.assertEqual(self.ingestor.poll(), Counts(saved=1, skipped=1))
        self.assertEqual(self.ingestor.poll(), Counts(duplicate=1))
        self.assertEqual((len(self.rows()), self.files()), (1, []))

    def reopen(self):
        self.store.close()
        self.store = Store(self.db)
        self.ingestor = Ingestor(self.inbox, self.store)


class CommandTest(unittest.TestCase):
    def test_wrong_db_is_not_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            other, new = Path(tmp) / "other.db", Path(tmp) / "new.db"
            db = sqlite3.connect(other)
            db.execute("CREATE TABLE notes (x)")
            db.close()
            db = sqlite3.connect(new)
            db.execute("PRAGMA journal_mode=WAL")  # DB를 처음 만들다가 꺼진 모양
            db.close()
            before = other.read_bytes()
            for path, want in ((other, 2), (new, 0), (new, 0)):
                with self.subTest(path=path.name), self.assertLogs("soar_engine", "INFO"):
                    self.assertEqual(engine.main(["--inbox", tmp, "--db", str(path), "--once"]), want)
            self.assertEqual(other.read_bytes(), before)

    def test_killed_again_and_again(self):
        """프로세스를 여러 번 강제로 끝내도 경보가 빠지거나 두 번 저장되지 않는다."""
        with tempfile.TemporaryDirectory() as tmp:
            inbox, db = Path(tmp) / "inbox", Path(tmp) / "engine.db"
            inbox.mkdir()
            cmd = [sys.executable, "-m", "soar_engine", "--inbox", str(inbox), "--db", str(db)]
            env = {**os.environ, "PYTHONPATH": str(Path(ingest.__file__).parents[1])}
            alert, sent, killed_midway = load("102002"), {}, 0

            def left():
                return list(inbox.glob("*.json"))

            for _ in range(4):
                for n in range(len(sent), len(sent) + 100):
                    alert["id"] = f"1767574800.{n}"
                    sent[alert["id"]] = json.dumps(alert).encode()
                    (inbox / f"1767574800.{n:012d}.json").write_bytes(sent[alert["id"]])
                goal, deadline = len(left()) - 10, time.monotonic() + 20
                p = subprocess.Popen(cmd, env=env, stderr=subprocess.DEVNULL)
                try:
                    while len(left()) > goal:  # 몇 건 처리하는 것을 본 뒤에 끝낸다
                        self.assertLess(time.monotonic(), deadline, "엔진이 경보를 처리하지 않음")
                        time.sleep(0.005)
                finally:
                    p.kill()
                    p.wait()
                if os.name == "posix":  # 강제로 끝낸 것이 맞는지 본다. 엔진이 스스로 꺼졌다면 버그다
                    self.assertEqual(p.returncode, -signal.SIGKILL)
                killed_midway += bool(left())
            self.assertGreater(killed_midway, 0)
            subprocess.run([*cmd, "--once"], env=env, check=True, capture_output=True)
            con = sqlite3.connect(db)
            rows = con.execute("SELECT alert_id, raw FROM events").fetchall()
            con.close()
            self.assertEqual((len(rows), dict(rows)), (len(sent), sent))
            self.assertEqual(left(), [])


if __name__ == "__main__":
    unittest.main()
