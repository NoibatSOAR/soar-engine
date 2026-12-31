import contextlib
import hashlib
import io
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from soar_engine import cli, playbook, report
from soar_engine.store import COLUMNS, KST, Store, stamp

T0 = datetime(2026, 1, 5, 10, 0, tzinfo=KST)


def _ts(seconds: float) -> str:
    return stamp(T0 + timedelta(seconds=seconds))


class ReportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.live = self.dir / "live.db"
        self.copy = self.dir / "engine-20260105-1030.db"
        self.out = self.dir / "report.html"
        self._build_sample_db()

    def _ctl(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([str(a) for a in argv])
        return code, out.getvalue(), err.getvalue()

    def _add_event(self, store: Store, alert_id: str, rule_id: str, kind: str, target_type: str | None, target_value: str | None, sec: float, **more):
        when = _ts(sec)
        store.add_event(
            dict.fromkeys(COLUMNS)
            | {
                "alert_id": alert_id,
                "rule_id": rule_id,
                "kind": kind,
                "target_type": target_type,
                "target_value": target_value,
                "occurred_at": when,
                "alerted_at": when,
                "received_at": when,
                "file_name": f"{alert_id}.json",
                "raw": b"{}",
            }
            | more
        )

    def _build_sample_db(self):
        store = Store(self.live)
        self.addCleanup(store.close)

        # 실행 1: 관찰 모드 기록
        store.start_run("1차 테스트", _ts(0))
        self._add_event(store, "1.1", "102002", "messenger", "account", "user1", 10)
        with store.db:
            a1 = store._insert(
                "actions",
                {
                    "run_id": 1,
                    "target_type": "account",
                    "target_value": "user1",
                    "state": "would_act",
                    "alert_ids": json.dumps(["1.1"]),
                    "requested_by": "engine",
                    "first_alert_at": _ts(10),
                    "planned_at": _ts(11),
                },
            )
            store._insert("timeline", {"at": _ts(11), "what": "would_act", "action_id": a1})
            store._insert(
                "decisions",
                {
                    "alert_id": "1.1",
                    "run_id": 1,
                    "outcome": "would_act",
                    "reason": "rule",
                    "detail": None,
                    "alert_ids": json.dumps(["1.1"]),
                    "action_id": a1,
                    "policy": "v1 (abc123)",
                    "decided_at": _ts(11),
                },
            )

        # 실행 2: 2차 대응 모드 (IP 차단 + 만료 해제, 계정 정지 + 화면 해제, 알림 2건)
        store.start_run("2차 테스트", _ts(100))
        self._add_event(store, "2.1", "100002", "waf", "ip", "198.51.100.10", 110, request_id="req1")
        self._add_event(store, "2.2", "100002", "waf", "ip", "198.51.100.10", 112, request_id="req2")
        self._add_event(store, "2.3", "100002", "waf", "ip", "198.51.100.10", 115, request_id="req3")
        self._add_event(store, "2.4", "102002", "messenger", "account", "user2", 130, room="r3")
        self._add_event(store, "2.5", "102001", "messenger", "account", None, 135, problem="방 칸 없음")
        with store.db:
            a2 = store._insert(
                "actions",
                {
                    "run_id": 2,
                    "target_type": "ip",
                    "target_value": "198.51.100.10",
                    "state": "released",
                    "rule_number": 10,
                    "acl_id": "acl-0123456789abcdef0",
                    "region": "ap-northeast-2",
                    "before_state": "absent",
                    "alert_ids": json.dumps(["2.1", "2.2", "2.3"]),
                    "requested_by": "engine",
                    "first_alert_at": _ts(110),
                    "planned_at": _ts(115.2),
                    "requested_at": _ts(115.3),
                    "accepted_at": _ts(115.5),
                    "confirmed_at": _ts(116.8),
                    "released_at": _ts(1016.8),
                    "release_path": "expired",
                    "released_by": "engine",
                    "release_reason": "막아 두는 시간이 지남",
                },
            )
            a3 = store._insert(
                "actions",
                {
                    "run_id": 2,
                    "target_type": "account",
                    "target_value": "user2",
                    "state": "active",
                    "before_state": "absent",
                    "alert_ids": json.dumps(["2.4"]),
                    "requested_by": "engine",
                    "first_alert_at": _ts(130),
                    "planned_at": _ts(130.5),
                    "requested_at": _ts(130.6),
                    "accepted_at": _ts(130.8),
                    "confirmed_at": _ts(131.5),
                    "effect_at": _ts(132.0),
                },
            )
            for aid, outcome, reason, action_id, at in (
                ("2.1", "record", "below_repeat", None, 110.2),
                ("2.2", "record", "below_repeat", None, 112.2),
                ("2.3", "act", "repeat", a2, 115.2),
                ("2.4", "act", "rule", a3, 130.5),
                ("2.5", "notify", "no_login", None, 135.2),
            ):
                store._insert(
                    "decisions",
                    {
                        "alert_id": aid,
                        "run_id": 2,
                        "outcome": outcome,
                        "reason": reason,
                        "detail": None,
                        "alert_ids": json.dumps([aid]),
                        "action_id": action_id,
                        "policy": "v2 (def456)",
                        "decided_at": _ts(at),
                    },
                )
            store._insert("timeline", {"at": _ts(115.2), "what": "planned", "action_id": a2})
            store._insert("timeline", {"at": _ts(116.8), "what": "active", "action_id": a2, "from_state": "requested"})
            store._insert("timeline", {"at": _ts(1016.8), "what": "released", "action_id": a2, "from_state": "releasing"})
            store._insert("timeline", {"at": _ts(131.5), "what": "active", "action_id": a3, "from_state": "requested"})
            store._insert(
                "notices",
                {
                    "created_at": _ts(116.9),
                    "reason": "blocked",
                    "target_type": "ip",
                    "target_value": "198.51.100.10",
                    "body": "[조치됨] 198.51.100.10 차단을 확인했습니다. (A-2, 규칙 10번)",
                    "bundle": 0,
                    "action_id": a2,
                    "sent_at": _ts(117.2),
                    "message_id": 42,
                },
            )
            store._insert(
                "notices",
                {
                    "created_at": _ts(135.3),
                    "reason": "no_login",
                    "target_type": "account",
                    "target_value": None,
                    "body": "[알림] 로그인하지 않은 접속이 있습니다.",
                    "bundle": 1,
                    "alert_id": "2.5",
                },
            )

        store.db.execute(f"VACUUM INTO '{self.copy.as_posix()}'")
        digest = hashlib.sha256(self.copy.read_bytes()).hexdigest()
        self.copy.with_name(self.copy.name + ".sha256").write_text(f"{digest}  {self.copy.name}\n", encoding="utf-8")

    def test_generates_latest_run_report_and_preserves_source(self):
        before = hashlib.sha256(self.copy.read_bytes()).hexdigest()
        code, stdout, stderr = self._ctl("report", "--from", self.copy, "--out", self.out)
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("실행 2. 2차 테스트", stdout)
        self.assertIn("판단 5건, 조치 2건, 알림 2건, 증거 1건", stdout)
        self.assertEqual(hashlib.sha256(self.copy.read_bytes()).hexdigest(), before)
        self.assertEqual(sorted(p.name for p in self.dir.glob("engine-20260105-1030*")), [self.copy.name, f"{self.copy.name}.sha256"])

        html_text = self.out.read_text(encoding="utf-8")
        self.assertIn("2차 테스트", html_text)
        self.assertIn("<dt>모드</dt><dd>대응</dd>", html_text)
        self.assertNotIn("1차 테스트", html_text)
        self.assertIn("198.51.100.10", html_text)
        self.assertIn("user2", html_text)
        self.assertNotIn("user1", html_text)
        self.assertIn("6.8초", html_text)  # 110 -> 116.8
        self.assertIn("1.5초", html_text)  # 130 -> 131.5
        self.assertIn("시간 만료(자동)", html_text)
        self.assertIn("ACL: acl-0123456789abcdef0 (ap-northeast-2)", html_text)
        self.assertIn("2.1, 2.2, 2.3", html_text)
        self.assertIn("탐지→확인 평균", html_text)
        self.assertIn("<dt>적용 정책</dt><dd>v2 (def456)</dd>", html_text)
        # 탭 없이 한 페이지에 정해진 순서로 이어져야 한다
        self.assertEqual(re.findall(r"<h2>(.*?)</h2>", html_text), [
            "실행 결과", "대응 타임라인", "탐지 지표", "대응 조치와 해제", "관제 기록",
            "증거 타임라인", "증거 상세", "조치하지 않은 경보", "참여자",
        ])
        self.assertNotIn("<input", html_text)
        self.assertNotIn("<script", html_text)
        self.assertIn("(#42)", html_text)
        self.assertIn("일치", html_text)
        self.assertIn(before, html_text)

    def test_select_observe_run_shows_warning_banner(self):
        code, stdout, stderr = self._ctl("report", "--from", self.copy, "--out", self.out, "--run", "1")
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("실행 1. 1차 테스트", stdout)
        self.assertIn("판단 1건, 조치 0건, 미실행 1건", stdout)
        html_text = self.out.read_text(encoding="utf-8")
        self.assertIn("<dt>모드</dt><dd>관찰</dd>", html_text)
        self.assertIn("기록만 있습니다", html_text)
        self.assertIn("user1", html_text)
        self.assertNotIn("198.51.100.10", html_text)
        # 관찰 모드에서는 실제 차단·정지 조치가 0건으로 보이고 '미실행'으로 따로 세어져야 한다
        self.assertIn("<dt>차단 · 정지 조치</dt><dd>0건</dd>", html_text)
        self.assertIn('<span class="txt-warn">미실행 <b>1</b></span>', html_text)
        self.assertIn("<b>미실행 1건</b><span>IP 차단 <b>0</b></span><span>계정 정지 <b>1</b></span>", html_text)
        self.assertNotIn("<span>유지 <b>", html_text)
        self.assertIn('<th class="num">미실행</th>', html_text)
        self.assertIn("<h2>미실행 내역 (관찰 모드)</h2>", html_text)
        self.assertIn("실제 조치 <strong>0건</strong>", html_text)

    def test_mixed_run_counts_would_act_separately_and_print_css_avoids_clipping(self):
        # 같은 실행 안에 관찰 모드 '미실행' 1건과 실제 조치 2건이 섞인 경우
        db = sqlite3.connect(self.copy)
        db.execute(
            "INSERT INTO events (alert_id, rule_id, kind, target_type, target_value,"
            " occurred_at, alerted_at, received_at, file_name, raw)"
            " VALUES ('2.9', '102002', 'messenger', 'account', 'user9', ?, ?, ?, '2.9.json', ?)",
            (_ts(105), _ts(105), _ts(105), b"{}"),
        )
        cur = db.execute(
            "INSERT INTO actions (run_id, target_type, target_value, state, alert_ids, requested_by, first_alert_at, planned_at)"
            " VALUES (2, 'account', 'user9', 'would_act', '[\"2.9\"]', 'engine', ?, ?)",
            (_ts(105), _ts(105.2)),
        )
        db.execute(
            "INSERT INTO decisions (alert_id, run_id, outcome, reason, alert_ids, action_id, policy, decided_at)"
            " VALUES ('2.9', 2, 'would_act', 'rule', '[\"2.9\"]', ?, 'v2 (def456)', ?)",
            (cur.lastrowid, _ts(105.2)),
        )
        db.commit()
        db.close()

        code, stdout, stderr = self._ctl("report", "--from", self.copy, "--out", self.out)
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("조치 2건, 미실행 1건", stdout)
        html_text = self.out.read_text(encoding="utf-8")
        self.assertIn("<dt>차단 · 정지 조치</dt><dd>2건</dd>", html_text)
        self.assertIn('<span class="txt-warn">미실행(별도) <b>1</b></span>', html_text)
        self.assertIn("실제 조치 <strong>2건</strong>", html_text)
        self.assertIn("미실행 <strong>1건</strong> (IP 0 · 계정 1)", html_text)
        self.assertIn('<th class="num">미실행</th>', html_text)

        # 인쇄(PDF 저장) 시 표가 잘리지 않도록 @media print 규칙이 들어 있는지 확인
        print_css = html_text.split("@media print", 1)[1].split("</style>", 1)[0]
        self.assertIn(".table-wrap { overflow: visible; }", print_css)
        self.assertIn("white-space: normal;", print_css)
        self.assertIn("font-size: 10px;", print_css)

    def test_unfinished_actions_are_counted_in_overview(self):
        # 해제를 요청했지만 아직 확인하지 못한 조치도 개요에서 빠지지 않아야 한다
        db = sqlite3.connect(self.copy)
        db.execute(
            "UPDATE actions SET state = 'releasing', released_at = NULL WHERE action_id ="
            " (SELECT min(action_id) FROM actions WHERE run_id = 2)"
        )
        db.commit()
        db.close()
        code, _, stderr = self._ctl("report", "--from", self.copy, "--out", self.out)
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("<span>진행 중 <b>1</b></span>", self.out.read_text(encoding="utf-8"))

    def test_evidence_directory_manifest_and_single_file(self):
        ev_dir = self.dir / "evidence"
        (ev_dir / "web").mkdir(parents=True)
        good_log = ev_dir / "web" / "access.log"
        good_log.write_text("GET / HTTP/1.1 200\n", encoding="utf-8")
        bad_log = ev_dir / "pfsense.log"
        bad_log.write_text("modified content\n", encoding="utf-8")
        extra_log = ev_dir / "snort.json"
        extra_log.write_text('{"sid": 1000010}\n', encoding="utf-8")

        good_hash = hashlib.sha256(good_log.read_bytes()).hexdigest()
        wrong_hash = "0" * 64
        missing_hash = "a" * 64
        (ev_dir / "manifest.sha256").write_text(
            f"{good_hash}  web/access.log\n"
            f"{wrong_hash}  pfsense.log\n"
            f"{missing_hash}  db/audit.log\n",
            encoding="utf-8",
        )

        # 같은 폴더에 복사한 DB가 아니라 개별 수동 파일과 해시만 있는 manifest도 함께 전달
        solo = self.dir / "cloudtrail.json"
        solo.write_text('{"event": "CreateNetworkAclEntry"}\n', encoding="utf-8")
        remote_manifest = self.dir / "remote.sha256"
        remote_manifest.write_text(f"{'b' * 64}  binlog.000001\n", encoding="utf-8")

        code, stdout, stderr = self._ctl(
            "report",
            "--from",
            self.copy,
            "--out",
            self.out,
            "--evidence",
            ev_dir,
            "--evidence",
            solo,
            "--evidence",
            remote_manifest,
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("무결성 이상 2건", stdout)
        html_text = self.out.read_text(encoding="utf-8")
        self.assertIn("web/access.log", html_text)
        self.assertIn("pfsense.log", html_text)
        self.assertIn("db/audit.log", html_text)
        self.assertIn("snort.json", html_text)
        self.assertIn("cloudtrail.json", html_text)
        self.assertIn("binlog.000001", html_text)
        self.assertIn("불일치", html_text)
        self.assertIn("파일 없음", html_text)
        self.assertIn("해시만 기재", html_text)

    def test_source_db_inside_evidence_dir_is_not_duplicated(self):
        ev_dir = self.dir / "bundle"
        ev_dir.mkdir()
        bundled_db = ev_dir / "engine.db"
        bundled_db.write_bytes(self.copy.read_bytes())
        db_hash = hashlib.sha256(bundled_db.read_bytes()).hexdigest()
        log_file = ev_dir / "audit.log"
        log_file.write_text("SELECT 1\n", encoding="utf-8")
        log_hash = hashlib.sha256(log_file.read_bytes()).hexdigest()
        (ev_dir / "manifest.sha256").write_text(
            f"{db_hash}  engine.db\n{log_hash}  audit.log\n",
            encoding="utf-8",
        )

        data = report.generate(bundled_db, self.out, evidence_paths=[ev_dir])
        self.assertEqual([(e.category, e.name, e.status) for e in data.evidence], [
            ("엔진 DB", "engine.db", "verified"),
            ("수동 증거", "audit.log", "verified"),
        ])

    def test_html_escapes_untrusted_values(self):
        xss = '<script>alert("xss")</script>'
        db = sqlite3.connect(self.copy)
        db.execute("UPDATE runs SET name = ? WHERE run_id = 2", (f"2차 {xss}",))
        db.execute("UPDATE events SET problem = ? WHERE alert_id = '2.5'", (xss,))
        db.execute("UPDATE notices SET body = ? WHERE notice_id = 1", (xss,))
        db.execute("UPDATE actions SET release_reason = ? WHERE action_id = 2", (xss,))
        db.commit()
        db.close()

        code, _, stderr = self._ctl("report", "--from", self.copy, "--out", self.out, "--title", f"보고서 {xss}")
        self.assertEqual((code, stderr), (0, ""))
        html_text = self.out.read_text(encoding="utf-8")
        self.assertNotIn("<script>", html_text)
        self.assertIn("&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;", html_text)

    def test_without_jinja2_only_the_report_fails(self):
        """Jinja2가 없어도 noibatctl은 켜지고, 보고서만 이유를 적고 끝난다."""
        code = "import sys; sys.modules['jinja2'] = None; from soar_engine import cli; sys.exit(cli.main(sys.argv[1:]))"
        done = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", code, "report", "--from", self.copy, "--out", self.out],
            capture_output=True,
            encoding="utf-8",
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("보고서를 만들려면 Jinja2가 있어야 함", done.stderr)
        self.assertFalse(self.out.exists())

    def test_reads_legacy_db_without_new_notice_columns(self):
        legacy = self.dir / "legacy.db"
        legacy.write_bytes(self.copy.read_bytes())
        db = sqlite3.connect(legacy)
        db.execute("DROP INDEX IF EXISTS unsent_notices")
        db.execute("DROP INDEX IF EXISTS going_notices")
        db.execute("DROP INDEX IF EXISTS sent_notices")
        db.execute("DROP INDEX IF EXISTS notice_bundles")
        db.execute(
            "CREATE TABLE notices_old ("
            "notice_id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, reason TEXT NOT NULL,"
            " target_type TEXT, target_value TEXT, body TEXT NOT NULL, bundle INTEGER NOT NULL,"
            " alert_id TEXT, action_id INTEGER, sent_at TEXT)"
        )
        db.execute(
            "INSERT INTO notices_old SELECT notice_id, created_at, reason, target_type, target_value,"
            " body, bundle, alert_id, action_id, sent_at FROM notices"
        )
        db.execute("DROP TABLE notices")
        db.execute("ALTER TABLE notices_old RENAME TO notices")
        db.commit()
        db.close()

        code, _, stderr = self._ctl("report", "--from", legacy, "--out", self.out)
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("전송 완료", self.out.read_text(encoding="utf-8"))

    def test_nested_bom_manifest_and_empty_run_modes(self):
        # 하위 폴더 안의 UTF-8 BOM .sha256 파일도 정상 대조되는지 확인
        ev_dir = self.dir / "nested_ev"
        (ev_dir / "web").mkdir(parents=True)
        log_file = ev_dir / "web" / "error.log"
        log_file.write_text("ModSecurity 403\n", encoding="utf-8")
        digest = hashlib.sha256(log_file.read_bytes()).hexdigest()
        (ev_dir / "web" / "error.log.sha256").write_text(f"\ufeff{digest}  error.log\n", encoding="utf-8")

        data = report.generate(self.copy, self.out, evidence_paths=[ev_dir])
        self.assertEqual([(e.name, e.status) for e in data.evidence], [
            (self.copy.name, "verified"),
            ("web/error.log", "verified"),
        ])

        # 조치 없는 관찰 모드 실행과 모드 미상 빈 실행 배지 구분 확인
        db = sqlite3.connect(self.copy)
        db.execute("INSERT INTO runs (name, started_at) VALUES (?, ?)", ("관찰 빈 실행", _ts(2000)))
        db.execute("INSERT INTO timeline (at, what, detail) VALUES (?, ?, ?)", (_ts(2000), "run_start", "3. 관찰 빈 실행"))
        db.execute("INSERT INTO timeline (at, what, detail) VALUES (?, ?, ?)", (_ts(2001), "engine_start", "모드 observe, 정책 v2"))
        db.execute("INSERT INTO runs (name, started_at) VALUES (?, ?)", ("빈 실행", _ts(3000)))
        db.execute("INSERT INTO timeline (at, what, detail) VALUES (?, ?, ?)", (_ts(3000), "run_start", "4. 빈 실행"))
        db.commit()
        db.close()

        out3 = self.dir / "r3.html"
        out4 = self.dir / "r4.html"
        self.assertEqual(self._ctl("report", "--from", self.copy, "--out", out3, "--run", "3")[0], 0)
        self.assertIn("<dt>모드</dt><dd>관찰</dd>", out3.read_text(encoding="utf-8"))
        self.assertEqual(self._ctl("report", "--from", self.copy, "--out", out4, "--run", "4")[0], 0)
        self.assertIn("<dt>모드</dt><dd>알 수 없음</dd>", out4.read_text(encoding="utf-8"))

    def test_manual_intervention_tab_includes_command_and_screen_releases(self):
        db = sqlite3.connect(self.copy)
        # 기존 A-3(user2)을 수동 명령(command)으로 해제 처리 + 엔진 외 화면 해제 경보 1건 추가
        db.execute(
            "UPDATE actions SET state = 'released', released_at = ?, release_path = 'command',"
            " released_by = 'analyst', release_reason = 'false_positive' WHERE action_id = 3",
            (_ts(200),),
        )
        db.execute(
            "INSERT INTO events (alert_id, rule_id, kind, target_type, target_value, actor,"
            " occurred_at, alerted_at, received_at, file_name, raw)"
            " VALUES ('2.6', '102005', 'screen_release', 'account', 'other_user', 'admin',"
            " ?, ?, ?, '2.6.json', ?)",
            (_ts(210), _ts(210), _ts(210), b"{}"),
        )
        db.execute(
            "INSERT INTO decisions (alert_id, run_id, outcome, reason, detail, alert_ids, policy, decided_at)"
            " VALUES ('2.6', 2, 'record', 'screen_release', '걸려 있는 엔진의 조치가 없음', '[\"2.6\"]', 'v2 (def456)', ?)",
            (_ts(210.1),),
        )
        db.commit()
        db.close()

        code, _, stderr = self._ctl("report", "--from", self.copy, "--out", self.out)
        self.assertEqual((code, stderr), (0, ""))
        html_text = self.out.read_text(encoding="utf-8")
        self.assertIn("수동 해제 (noibatctl)", html_text)
        self.assertIn("analyst", html_text)
        self.assertIn("false_positive", html_text)
        self.assertIn("관리자 화면 해제 (엔진 외)", html_text)
        self.assertIn("other_user", html_text)

    def test_run_name_stays_on_top_with_a_custom_title(self):
        code, _, stderr = self._ctl("report", "--from", self.copy, "--out", self.out, "--title", "주간 보고")
        self.assertEqual((code, stderr), (0, ""))
        head = self.out.read_text(encoding="utf-8").split("<header", 1)[1].split("</header>", 1)[0]
        self.assertIn("<h1>주간 보고</h1>", head)
        self.assertIn("실행 #2 · 2차 테스트", head)

    def test_every_reason_has_a_korean_name(self):
        self.assertEqual(set(playbook.REASONS) - set(report.REASON_NAMES), set())

    def _evidence(self, *paths: Path) -> dict[str, tuple[str, str]]:
        """증거 이름마다 (상태, 비고)."""
        data = report.load_data(self.copy, evidence_paths=list(paths))
        self.assertEqual(len({e.name for e in data.evidence}), len(data.evidence))
        return {e.name: (e.status, e.note) for e in data.evidence}

    def test_sha256sums_is_checked_like_other_hash_lists(self):
        ev_dir = self.dir / "sums"
        (ev_dir / "web").mkdir(parents=True)
        for name in ("good.log", "bad.log", "web/access.log"):
            (ev_dir / name).write_text(f"{name}\n", encoding="utf-8")

        def digest(name: str) -> str:
            return hashlib.sha256((ev_dir / name).read_bytes()).hexdigest()

        # 옆의 .sha256은 맞고 SHA256SUMS만 틀린 파일도 불일치로 나와야 한다
        (ev_dir / "web" / "access.log.sha256").write_text(f"{digest('web/access.log')}  access.log\n", encoding="utf-8")
        sums = ev_dir / "SHA256SUMS"
        sums.write_text(
            f"{digest('good.log')}  ./good.log\n"
            f"{'0' * 64}  ./bad.log\n"
            f"{'0' * 64}  ./web/access.log\n"
            f"{digest('web/access.log.sha256')}  ./web/access.log.sha256\n"
            f"{'a' * 64}  ./gone.log\n"
            f"{hashlib.sha256(b'').hexdigest()}  ./SHA256SUMS\n",  # sha256sum * > SHA256SUMS로 만들면 자기 이름도 들어간다
            encoding="utf-8",
        )
        found = self._evidence(ev_dir)
        self.assertEqual(found.pop(self.copy.name)[0], "verified")
        self.assertEqual(found, {
            "good.log": ("verified", "SHA256SUMS 대조"),
            "bad.log": ("mismatch", "SHA256SUMS 대조"),
            "web/access.log": ("mismatch", "SHA256SUMS 대조"),
            "web/access.log.sha256": ("verified", "SHA256SUMS 대조"),
            "gone.log": ("missing", "SHA256SUMS에 있으나 파일 없음"),
        })

        # 목록 파일만 넘겨도 같고, 먼저 넘긴 파일도 뒤에 넘긴 목록과 대조한다
        found = self._evidence(ev_dir / "bad.log", sums)
        self.assertEqual(found["bad.log"], ("mismatch", "SHA256SUMS 대조"))
        self.assertEqual(found["./web/access.log.sha256"], ("verified", "SHA256SUMS 대조"))
        self.assertEqual(found["./gone.log"][0], "hash_only")
        self.assertNotIn("./SHA256SUMS", found)

    def test_source_db_is_checked_against_every_hash_list(self):
        # 내보낼 때 만든 .sha256은 맞아도 SHA256SUMS의 값이 다르면 알려야 한다
        sums = self.dir / "SHA256SUMS"
        sums.write_text(f"{'0' * 64}  {self.copy.name}\n", encoding="utf-8")
        self.assertEqual(self._evidence(sums), {self.copy.name: ("mismatch", "SHA256SUMS 대조")})

    def test_hash_list_encodings(self):
        log_file = self.dir / "접속.log"
        log_file.write_text("GET /\n", encoding="utf-8")
        line = f"{hashlib.sha256(log_file.read_bytes()).hexdigest()}  {log_file.name}\r\n"
        manifest = self.dir / "list.sha256"
        # Windows PowerShell의 >는 BOM이 있는 UTF-16 LE로 적는다
        for raw in (line.encode("utf-16"), b"\xfe\xff" + line.encode("utf-16-be"), line.encode("utf-8-sig"), line.encode()):
            with self.subTest(raw=raw[:4]):
                manifest.write_bytes(raw)
                self.assertEqual(self._evidence(manifest)[log_file.name], ("verified", "list.sha256 대조"))

        # 읽을 수 없으면 이유를 적고 끝난다
        for raw in (line.encode("cp949"), b"\xff\xfe\x00", line.encode("utf-16-le")):
            with self.subTest(raw=raw[:4]):
                manifest.write_bytes(raw)
                code, _, stderr = self._ctl("report", "--from", self.copy, "--out", self.out, "--evidence", manifest)
                self.assertEqual(code, 1)
                self.assertIn("list.sha256", stderr)
                self.assertRegex(stderr, "UTF-8이나 UTF-16|형식이 맞지 않음")
                self.assertFalse(self.out.exists())

    def test_refuses_invalid_inputs_and_existing_output(self):
        # 엔진이 쓰고 있는 WAL DB 거부
        self.assertEqual(self._ctl("report", "--from", self.live, "--out", self.out)[0], 1)
        self.assertFalse(self.out.exists())

        # 없는 실행 번호 거부
        self.assertEqual(self._ctl("report", "--from", self.copy, "--out", self.out, "--run", "99")[0], 1)

        # 이미 있는 출력 파일은 덮어쓰지 않음
        self.out.write_text("keep", encoding="utf-8")
        self.assertIn("이미 있는 파일", self._ctl("report", "--from", self.copy, "--out", self.out)[2])
        self.assertEqual(self.out.read_text(encoding="utf-8"), "keep")

        # 없는 증거 경로, 잘못된 해시 파일, 상위 폴더 탈출 경로 거부
        bad_out = self.dir / "r2.html"
        self.assertEqual(self._ctl("report", "--from", self.copy, "--out", bad_out, "--evidence", self.dir / "none")[0], 1)
        bad_mf = self.dir / "bad.sha256"
        bad_mf.write_text("not-a-hash  file.log\n", encoding="utf-8")
        self.assertEqual(self._ctl("report", "--from", self.copy, "--out", bad_out, "--evidence", bad_mf)[0], 1)
        escape_mf = self.dir / "escape.sha256"
        escape_mf.write_text(f"{'c' * 64}  ../outside.log\n", encoding="utf-8")
        self.assertEqual(self._ctl("report", "--from", self.copy, "--out", bad_out, "--evidence", escape_mf)[0], 1)
        self.assertFalse(bad_out.exists())


if __name__ == "__main__":
    unittest.main()
