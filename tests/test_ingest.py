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
            request_id="TESTexample-id_0000000001", occurred_at="2026-01-05T01:00:01.123Z",
            alerted_at="2026-01-05T01:00:01.500Z", problem=None,
        )  # fmt: skip
        self.check("100002", kind="waf", target_value="198.51.100.8", request_id="TESTexample@id00000000002")

    def test_admin_login(self):
        self.check(
            "100150", kind="admin_login", target_type="ip", target_value="198.51.100.9",
            request_id=None, occurred_at="2026-01-05T01:00:03.000Z", problem=None,
        )  # fmt: skip

    def test_messenger(self):
        self.check("102001", kind="messenger", target_type="account", target_value=None, problem=None)
        self.check("102002", target_value="user1", room="r9", src_ip="192.0.2.10", actor=None)
        self.check("102003", target_value="user1", room="r1")  # 적힌 이름 user2가 아니라 로그인한 계정
        self.check("102050", target_value="user1", room="r5", occurred_at="2026-01-05T01:00:07.200Z")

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

    def test_forged_time_in_user_name(self):
        a = load("100150")
        a["full_log"] = a["full_log"].replace(" - - [", ' - x [01/Jan/2020:00:00:00 +0900] \\"GET [', 1)
        self.assertEqual(extract(a)["occurred_at"], "2026-01-05T01:00:03.000Z")

    def test_time_is_read_only_from_its_own_place(self):
        a = load("102002")  # 시각이 없는 메신저 로그에 방 이름으로 넣은 시각
        del a["data"]["ts"]
        a["full_log"] = a["full_log"].replace('"room":"r9"', '"room":"[05/Jan/2026:10:09:00 +0900] "')
        self.assertEqual((extract(a)["occurred_at"], extract(a)["problem"]), (None, "로그 시각 없음"))
        a = load("100001")
        a["data"]["ts"] = "2026-01-05T09:00:00+09:00"
        self.assertEqual(extract(a)["occurred_at"], "2026-01-05T01:00:01.123Z")
        a["full_log"] = 'x [05/Jan/2026:10:09:00 +0900] "'
        self.assertIsNone(extract(a)["occurred_at"])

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


if __name__ == "__main__":
    unittest.main()
