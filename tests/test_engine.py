"""켤 때 하는 일. 막아 둔 IP가 남아 있는데 설정이 바뀐 경우를 본다."""

import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from soar_engine import engine, policy
from soar_engine.store import Store, stamp

EXAMPLE = Path(__file__).parents[1] / "policy.example.toml"
ACL = {"acl_id": "acl-0123456789abcdef0", "region": "ap-northeast-2"}


class RunTest(unittest.TestCase):
    """수집, 판단, 알림 가운데 하나가 고장 나도 나머지는 계속한다."""

    def test_one_broken_part_does_not_stop_the_rest(self):
        secret = "arn:aws:iam::111122223333:user/engine"
        for broken in range(3):
            for error in (RuntimeError(secret), sqlite3.OperationalError("locked"), OSError("x")):
                with self.subTest(part=broken, error=error):
                    stop, waits = engine.Stop(), []
                    parts = [mock.Mock(), mock.Mock(), mock.Mock()]
                    calls = [parts[0].poll, parts[1].step, parts[2].step]
                    calls[broken].side_effect = error

                    def wait(seconds, stop=stop, waits=waits):
                        waits.append(seconds)
                        stop.requested = len(waits) == 3

                    with mock.patch.object(stop, "wait", wait), self.assertLogs("soar_engine", "ERROR") as logs:
                        engine.run(parts[0], parts[1], stop, parts[2])
                    self.assertEqual([c.call_count for c in calls], [3, 3, 3])
                    self.assertEqual(waits, [engine.RETRY_S] * 3)
                    parts[2].finish.assert_called_once()
                    self.assertNotIn(secret, "\n".join(logs.output))
                    if type(error) is RuntimeError:
                        self.assertRegex(logs.output[0], r"RuntimeError \(\w+\.py:\d+\)$")

    def test_ctrl_c_still_stops(self):
        ingestor = mock.Mock()
        ingestor.poll.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            engine.run(ingestor, None, engine.Stop())


class LeftTest(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.store.start_run("1차")
        self.rules = replace(policy.load(EXAMPLE), mode="respond", waf_action="notify", admin_login_action="notify", **ACL)
        patch = mock.patch.object(engine.importlib, "import_module")
        self.load = patch.start()
        self.addCleanup(patch.stop)

    def put(self, state="active", target="8.8.8.8", kind="ip", **where):
        with self.store.db:
            self.store._insert("actions", {
                "run_id": 1, "target_type": kind, "target_value": target, "state": state,
                "alert_ids": "[]", "requested_by": "engine", "planned_at": stamp(), "rule_number": 10,
            } | (ACL | where if kind == "ip" else {}))  # fmt: skip

    def left(self, rules):
        modules = {}
        engine.connect_left(self.store, rules, modules)
        return modules, [n["body"] for n in self.store._rows("SELECT * FROM notices")]

    def test_module_is_loaded_to_release_what_is_left(self):
        self.put()
        self.assertEqual(self.left(self.rules), ({"ip": self.load.return_value.connect.return_value}, []))

    def test_nothing_left(self):
        self.put("released")
        self.put("would_act")
        self.put("planned", "1.1.1.1")  # 요청하기 전에 꺼진 것. 막히지 않았다
        self.put(target="user1", kind="account")
        self.assertEqual(self.left(self.rules), ({}, []))
        self.load.assert_not_called()

    def test_person_is_told_when_the_engine_cannot_release(self):
        self.put()
        self.load.side_effect = ImportError("boto3")
        for rules in (None, replace(self.rules, mode="observe"), replace(self.rules, acl_id=""), self.rules):
            with self.subTest(rules=rules), self.assertLogs("soar_engine", "WARNING"):
                modules, told = self.left(rules)
                self.assertEqual((modules, len(told)), ({}, 1))  # 켤 때마다 같은 알림을 늘리지 않는다
                self.assertIn("A-1 8.8.8.8", told[0])
        self.load.assert_called_once()  # 관찰 모드이거나 ACL을 적지 않았으면 준비해 보지도 않는다

    def test_person_is_told_what_is_in_another_acl(self):
        """acl_id를 바꾸면 옛 ACL의 규칙은 엔진이 풀지 못한다. 지금 ACL에 막은 것은 그대로 엔진이 푼다."""
        self.put()
        self.put(target="1.1.1.1", acl_id="acl-aaaaaaaa")
        self.put(target="9.9.9.9", region="us-east-1")
        self.put(target="8.8.4.4", acl_id=None, region=None)
        self.put("planned", "1.0.0.1", acl_id="acl-aaaaaaaa")
        for _ in range(2):
            with self.assertLogs("soar_engine", "WARNING"):
                modules, told = self.left(self.rules)
            self.assertEqual((list(modules), len(told)), (["ip"], 1))
        self.assertIn("IP 3개는 엔진이 풀지 않습니다", told[0])
        self.assertIn("A-2 1.1.1.1 (acl-aaaaaaaa, 규칙 10번)", told[0])
        self.assertIn("A-4 8.8.4.4 (ACL 모름, 규칙 10번)", told[0])
        self.assertNotIn("A-1 ", told[0])

    def test_module_is_not_loaded_only_for_another_acl(self):
        self.put(acl_id="acl-aaaaaaaa")
        with self.assertLogs("soar_engine", "WARNING"):
            self.assertEqual(self.left(self.rules)[0], {})
        self.load.assert_not_called()

    def test_engine_starts_anyway(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "engine.db"
            self.put()
            self.store.db.execute("VACUUM INTO ?", (str(db),))
            with self.assertLogs("soar_engine", "INFO") as logs:
                self.assertEqual(engine.main(["--inbox", tmp, "--db", str(db), "--policy", str(EXAMPLE), "--once"]), 0)
            self.assertIn("사람이 풀어야 합니다", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
