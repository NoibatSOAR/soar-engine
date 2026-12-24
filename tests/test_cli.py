import contextlib
import hashlib
import io
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from soar_engine import cli
from soar_engine.store import COLUMNS, KST, Store, stamp

EXAMPLE = Path(__file__).parents[1] / "policy.example.toml"
T0 = datetime(2026, 1, 5, 10, 0, tzinfo=KST)


class ReplayTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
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

    def ctl(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([str(a) for a in argv])
        return code, out.getvalue(), err.getvalue()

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

    def test_same_answer_every_time(self):
        self.replay()
        _, second, _ = self.replay(out=self.dir / "out2.db")
        _, third, _ = self.replay(source=self.out, out=self.dir / "out3.db")  # 판단이 든 DB에서도 경보만 가져온다
        self.assertEqual(second, third)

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


if __name__ == "__main__":
    unittest.main()
