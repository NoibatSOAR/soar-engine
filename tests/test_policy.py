import re
import tempfile
import unittest
import unittest.mock
from datetime import timedelta
from pathlib import Path

from soar_engine import engine, policy
from soar_engine.policy import PolicyError

EXAMPLE = Path(__file__).parents[1] / "policy.example.toml"

# 예시 파일을 대응 모드로 쓸 수 있게 채운 값
RESPOND = {
    'mode = "observe"': 'mode = "respond"',
    '"192.0.2.10/32"': '"8.8.8.8/32"',
    'acl_id = ""': 'acl_id = "acl-0123456789abcdef0"',
    'region = ""': 'region = "ap-northeast-2"',
    'host = ""': 'host = "127.0.0.1"',
    'ca_file = ""': 'ca_file = "server.pem"',
}


class PolicyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy.toml"

    def write(self, changes=None):
        text = EXAMPLE.read_text(encoding="utf-8")
        for old, new in (changes or {}).items():
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        self.path.write_text(text, encoding="utf-8")
        return self.path

    def problems(self, changes):
        with self.assertRaises(PolicyError) as c:
            policy.load(self.write(changes))
        return "\n".join(c.exception.problems)

    def test_example(self):
        p = policy.load(EXAMPLE)
        self.assertEqual((p.mode, p.repeat_count, p.repeat_window), ("observe", 3, timedelta(minutes=5)))
        self.assertEqual((p.ip_max_active, p.max_suspend, p.suspend_window), (5, 3, timedelta(minutes=15)))
        self.assertEqual(p.ip_release_after, timedelta(minutes=15))
        self.assertEqual(p.notify_only_rules, {"102001"})
        self.assertRegex(p.digest, r"^[0-9a-f]{12}$")

    def test_missing_unknown_and_wrong_values(self):
        self.assertIn("ip.max_active: 칸이 없음", self.problems({"max_active = 5 ": "# "}))
        got = self.problems({"max_active = 5 ": "max_actve = 5 "})
        self.assertIn("ip.max_active: 칸이 없음", got)
        self.assertIn("ip.max_actve: 모르는 칸", got)
        self.assertIn("nacl2: 모르는 칸", self.problems({"[release]": "[nacl2]\nx = 1\n[release]"}))
        for old, new in {
            "max_active = 5 ": "max_active = true ",
            "max_active = 5  ": "max_active = 19  ",
            "release_after_min = 15 ": "release_after_min = 0 ",
            "repeat_count = 3 ": 'repeat_count = "3" ',
            "attempts = 5": "attempts = 0",
            "interval_s = 1.0": "interval_s = nan",
            "timeout_s = 2.0": "timeout_s = 10.1",
            'mode = "observe"': 'mode = "replay"',
            "exempt_users = []": "exempt_users = [1]",
            'version = "example"': 'version = " "',
        }.items():
            with self.subTest(new=new):
                self.assertIn(re.split(" =", new)[0], self.problems({old: new}))
        self.assertIn("ip.exempt_cidrs", self.problems({'"192.0.2.10/32"': '"192.0.2.10/24"'}))

    def test_verify_does_not_hold_the_engine_for_long(self):
        for old, new in (("attempts = 5", "attempts = 11"), ("interval_s = 1.0", "interval_s = 5.1")):
            with self.subTest(new=new):
                self.assertIn("verify.", self.problems({old: new}))
        p = policy.load(self.write({"attempts = 5": "attempts = 10", "interval_s = 1.0": "interval_s = 5", "timeout_s = 2.0": "timeout_s = 10"}))
        self.assertLess((p.verify_attempts - 1) * p.verify_interval_s + p.verify_attempts * p.api_timeout_s, p.stale_after.total_seconds())

    def test_most_blocks_the_acl_can_hold(self):
        self.assertEqual(policy.load(self.write({"max_active = 5 ": "max_active = 18 "})).ip_max_active, 18)

    def test_names_that_match_no_account(self):
        for name in ("user1 ", "User1", ""):
            with self.subTest(name=name):
                self.assertIn(repr(name), self.problems({"exempt_users = []": f'exempt_users = ["{name}"]'}))

    def test_quoted_name_does_not_replace_a_value(self):
        got = self.problems({"[release]": '["ip.waf"]\nrepeat_count = 1\n[release]'})
        self.assertIn('"ip.waf": 모르는 칸', got)
        self.assertIn('ip."waf.repeat_count": 모르는 칸', self.problems({"[ip.nacl]": '"waf.repeat_count" = 1\n[ip.nacl]'}))

    def test_release_needs_reasons(self):
        old = 'reasons = ["false_positive", "test", "action_done", "other"]'
        for new in ("[]", '["test", " "]'):
            with self.subTest(new=new):
                self.assertIn("release.reasons", self.problems({old: f"reasons = {new}"}))

    def test_all_problems_are_reported_at_once(self):
        got = self.problems({"max_active = 5 ": "max_active = 0 ", "attempts = 5": "attempts = 0"})
        self.assertEqual(len(got.splitlines()), 2)

    def test_unreadable_file(self):
        for raw in (b"name = ", b"\xff\xfe", b""):
            self.path.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(PolicyError):
                policy.load(self.path)
        with self.assertRaises(PolicyError):
            policy.load(self.path.with_name("none.toml"))

    def test_rules_must_match_code(self):
        waf, suspend, only = "rule_ids = [100001, 100002]", "auto_suspend_rules = [102002, 102003, 102050]", (
            "notify_only_rules = [102001]"
        )  # fmt: skip
        self.assertIn("룰 100002(waf)이 어디에도 없음", self.problems({waf: "rule_ids = [100001]"}))
        self.assertIn("코드가 모르는 룰 100003", self.problems({waf: "rule_ids = [100001, 100002, 100003]"}))
        self.assertIn("룰 102002은 이 자리에", self.problems({waf: "rule_ids = [100001, 100002, 102002]"}))
        self.assertIn("에도 있음", self.problems({only: "notify_only_rules = [102001, 102002]"}))
        self.assertIn("에도 있음", self.problems({waf: "rule_ids = [100001, 100002, 100002]"}))
        self.assertIn("notify_only_rules에만", self.problems(
            {suspend: "auto_suspend_rules = [102001, 102002, 102003, 102050]", only: "notify_only_rules = []"}
        ))  # fmt: skip
        # 메신저 룰은 알림만 하는 쪽으로 옮길 수 있다
        p = policy.load(self.write(
            {suspend: "auto_suspend_rules = [102002, 102050]", only: "notify_only_rules = [102001, 102003]"}
        ))  # fmt: skip
        self.assertEqual(p.notify_only_rules, {"102001", "102003"})

    def test_respond_needs_real_values(self):
        got = self.problems({'mode = "observe"': 'mode = "respond"'})
        for part in ("192.0.2.10/32", "ip.nacl.acl_id", "ip.nacl.region", "messenger.api.host", "messenger.api.ca_file"):
            self.assertIn(part, got)
        p = policy.load(self.write(RESPOND))
        self.assertEqual((p.mode, p.blocks_ip, p.api_ca_file), ("respond", True, self.path.parent / "server.pem"))
        # 저장된 경보를 다시 판단할 때는 파일의 모드와 상관없이 관찰 모드로 읽는다
        self.assertEqual(policy.load(self.path, mode="observe").mode, "observe")

    def test_host(self):
        for host in ("msg-01 ", " ", "msg 01", "https://msg-01", "msg-01:9443", "msg..lab", "-msg", "a" * 64, "10.0.0.256", "msg-01\\t"):
            with self.subTest(host=host):
                self.assertIn("messenger.api.host", self.problems({'host = ""': f'host = "{host}"'}))

    def test_acl_and_region(self):
        """오타가 있으면 첫 공격 때가 아니라 켤 때 알아야 한다."""
        for key, wrong, right in (
            ("acl_id", ("acl-0", "acl-0123456789ABCDEF0", "acl-0123456789abcdefg", "vpc-0123456789abcdef0", " "), "acl-1a2b3c4d"),
            ("region", ("ap-northeast", "ap-northeast-2a", "AP-NORTHEAST-2", "seoul", "ap-northeast-2 "), "us-gov-west-1"),
        ):  # fmt: skip
            for value in wrong:
                with self.subTest(value=value):
                    self.assertIn(f"ip.nacl.{key}", self.problems({f'{key} = ""': f'{key} = "{value}"'}))
            policy.load(self.write({f'{key} = ""': f'{key} = "{right}"'}))

    def test_ip_module_is_not_needed_when_ip_rules_only_notify(self):
        text = self.write({old: new for old, new in RESPOND.items() if "acl_id" not in old}).read_text(encoding="utf-8")
        self.path.write_text(re.sub(r'action = "block"', 'action = "notify"', text), encoding="utf-8")
        self.assertFalse(policy.load(self.path).blocks_ip)

    def test_command_ends_with_2(self):
        with self.assertLogs("soar_engine", "ERROR"):
            self.assertEqual(engine.main(["--policy", str(self.write({"attempts = 5": ""})), "--check"]), 2)
        with self.assertLogs("soar_engine", "INFO"):
            self.assertEqual(engine.main(["--policy", str(EXAMPLE), "--check"]), 0)
        for argv in (["--check"], ["--inbox", "x"], []):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as c, unittest.mock.patch("sys.stderr"):
                engine.main(argv)
            self.assertEqual(c.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
