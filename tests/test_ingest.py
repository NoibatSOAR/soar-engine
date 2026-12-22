import json
import unittest
from pathlib import Path

from soar_engine.ingest import extract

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
            request_id="TESTexample-id_0000000001", problem=None,
        )  # fmt: skip
        self.check("100002", kind="waf", target_value="198.51.100.8", request_id="TESTexample@id00000000002")

    def test_admin_login(self):
        self.check(
            "100150", kind="admin_login", target_type="ip", target_value="198.51.100.9",
            request_id=None, problem=None,
        )  # fmt: skip

    def test_messenger(self):
        self.check("102001", kind="messenger", target_type="account", target_value=None, problem=None)
        self.check("102002", target_value="user1", room="r9", src_ip="192.0.2.10", actor=None)
        self.check("102003", target_value="user1", room="r1")  # 적힌 이름 user2가 아니라 로그인한 계정
        self.check("102050", target_value="user1", room="r5")

    def test_screen_release_swaps_fields(self):
        self.check("102005", kind="screen_release", target_value="user1", actor="admin1", src_ip="192.0.2.10")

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

    def test_bad_values_do_not_raise(self):
        a = load("100001")
        a.update(data=["x"], full_log=None)
        got = extract(a)
        self.assertIsNone(got["target_value"])
        self.assertIn("출발지 주소 없음", got["problem"])


if __name__ == "__main__":
    unittest.main()
