"""AWS 네트워크 ACL 모듈. EC2는 규칙을 들고 있는 가짜 서버이고, boto3는 암호화만 뺀 실제 연결로 주고받는다."""

import http.server
import os
import threading
import time
import unittest
from datetime import datetime
from unittest import mock
from urllib.parse import parse_qs
from xml.sax.saxutils import escape

from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError, SSLError

from soar_engine import nacl
from soar_engine.blocker import Result, verify
from soar_engine.store import KST
from tests.test_actions import ActBase

ACL = "acl-0123456789abcdef0"
IP, IP2 = "8.8.8.8", "1.1.1.1"
ARN = "arn:aws:iam::123456789012:user/example"
ALLOW_ALL, DENY_REST = ("allow", "-1", "0.0.0.0/0"), ("deny", "-1", "0.0.0.0/0")


def deny(ip, protocol="-1"):
    return ("deny", protocol, f"{ip}/32")


class Ec2(http.server.BaseHTTPRequestHandler):
    """answers에 넣은 답은 상태보다 먼저 쓴다. (코드, 오류 이름)이나 (코드, 본문), "close", "wait", "lost"."""

    protocol_version = "HTTP/1.1"

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        ask = {k: v[0] for k, v in form.items()}
        server, action = self.server, ask.pop("Action")
        server.seen.append((action, ask))
        queue = server.answers.get(action)
        answer = queue.pop(0) if queue else None
        if answer == "close":
            self.close_connection = True
        elif answer == "wait":
            server.stop.wait(5)
            self.close_connection = True
        elif answer == "lost":  # 규칙은 바뀌었는데 답이 오지 않는다
            getattr(self, action)(ask)
            self.close_connection = True
        elif answer:
            code, what = answer
            self.reply(code, what if isinstance(what, bytes) else self.error(what))
        else:
            self.reply(*getattr(self, action)(ask))

    def DescribeNetworkAcls(self, ask):
        if ask["NetworkAclId.1"] != ACL:
            return 400, self.error("InvalidNetworkAclID.NotFound")
        entries = "".join(
            f"<item><ruleNumber>{n}</ruleNumber><protocol>{protocol}</protocol><ruleAction>{action}</ruleAction>"
            f"<egress>{egress}</egress><cidrBlock>{cidr}</cidrBlock></item>"
            for egress, rules in (("true", self.server.outbound), ("false", self.server.rules))
            for n, (action, protocol, cidr) in reversed(rules.items())
        )
        body = f"<networkAclSet><item><networkAclId>{ACL}</networkAclId><entrySet>{entries}</entrySet></item></networkAclSet>"
        return 200, self.answer("DescribeNetworkAcls", body)

    def CreateNetworkAclEntry(self, ask):
        n = int(ask["RuleNumber"])
        if n in self.server.rules:
            return 400, self.error("NetworkAclEntryAlreadyExists")
        self.server.rules[n] = (ask["RuleAction"], ask["Protocol"], ask["CidrBlock"])
        return 200, self.answer("CreateNetworkAclEntry", "<return>true</return>")

    def DeleteNetworkAclEntry(self, ask):
        if self.server.rules.pop(int(ask["RuleNumber"]), None) is None:
            return 400, self.error("InvalidNetworkAclEntry.NotFound")
        return 200, self.answer("DeleteNetworkAclEntry", "<return>true</return>")

    @staticmethod
    def answer(action, body):
        ns = "http://ec2.amazonaws.com/doc/2016-11-15/"
        return f'<{action}Response xmlns="{ns}"><requestId>r</requestId>{body}</{action}Response>'.encode()

    @staticmethod
    def error(code):
        message = escape(f"User: {ARN} is not authorized")
        return (
            f"<Response><Errors><Error><Code>{code}</Code><Message>{message}</Message></Error></Errors>"
            "<RequestID>r</RequestID></Response>"
        ).encode()

    def reply(self, code, raw):
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def reset(self):
        self.rules, self.outbound = {100: ALLOW_ALL, 32767: DENY_REST}, {100: ALLOW_ALL, 32767: DENY_REST}
        self.seen, self.answers = [], {}

    def asked(self, action=None):
        return [a for a, _ in self.seen if action in (None, a)]


def start(test_class):
    """가짜 EC2를 켜고 connect로 진짜 모듈을 만든다. PC에 있는 AWS 설정은 쓰지 않는다."""
    server = Server(("127.0.0.1", 0), Ec2)
    server.stop = threading.Event()
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    for clean in (server.server_close, server.shutdown, server.stop.set):
        test_class.addClassCleanup(clean)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("AWS_") and not k.upper().endswith("_PROXY")}
    env |= {
        "AWS_ENDPOINT_URL_EC2": f"http://127.0.0.1:{server.server_port}",
        "AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test", "AWS_MAX_ATTEMPTS": "5",
        "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull, "NO_PROXY": "*",
    }  # fmt: skip
    with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(nacl, "READ_TIMEOUT_S", 0.5):
        return server, nacl.connect(ACL, "ap-northeast-2")


class NaclTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.nacl = start(cls)

    def setUp(self):
        self.server.reset()

    def test_connect_asks_nothing(self):
        self.assertEqual(self.server.seen, [])

    def test_the_rule_it_makes(self):
        self.assertEqual(self.nacl.lookup(IP), Result("not_blocked", free_number=10))
        self.assertEqual(self.nacl.block(IP, 10), Result("accepted"))
        self.assertEqual(self.server.rules[10], deny(IP))
        sent = self.server.seen[-1][1]
        self.assertEqual((sent["Egress"], sent["NetworkAclId"]), ("false", ACL))
        self.assertEqual(self.nacl.lookup(IP), Result("blocked", rule_number=10))
        self.assertEqual(self.nacl.check(IP, 10), Result("present"))
        self.assertEqual(self.nacl.lookup(IP2), Result("not_blocked", free_number=11))
        self.assertEqual(self.nacl.release(IP, 10), Result("accepted"))
        self.assertEqual(self.server.seen[-1][1]["Egress"], "false")
        self.assertEqual(self.nacl.check(IP, 10), Result("absent"))
        self.assertEqual(self.server.rules, {100: ALLOW_ALL, 32767: DENY_REST})

    def test_lookup_only_trusts_a_rule_that_blocks(self):
        """허용보다 뒤에 있거나 일부 프로토콜만 막는 거부는 막은 것이 아니다."""
        for n, rule in ((200, deny(IP)), (20, deny(IP, "6")), (20, deny(IP2)), (20, ("allow", "-1", f"{IP}/32"))):
            self.server.reset()
            self.server.rules[n] = rule
            with self.subTest(n=n, rule=rule):
                self.assertEqual(self.nacl.lookup(IP), Result("not_blocked", free_number=10))
        self.server.reset()
        self.server.rules[90] = deny(IP)  # 사람이 엔진 번호 밖에 걸었다
        self.assertEqual(self.nacl.lookup(IP), Result("blocked", rule_number=90))

    def test_free_number(self):
        self.server.rules |= {10: deny(IP2), 11: deny("9.9.9.9"), 13: deny("1.0.0.1")}
        self.server.outbound[12] = ALLOW_ALL  # 나가는 방향의 번호는 따로 센다
        self.assertEqual(self.nacl.lookup(IP).free_number, 12)
        self.server.rules[5] = ("allow", "6", "0.0.0.0/0")  # 엔진 번호를 모두 앞서는 허용. 넣어도 막지 못한다
        self.assertEqual(self.nacl.lookup(IP).status, "no_free_number")

    def test_rule_limit_counts_the_default_rule(self):
        self.server.rules |= {n: deny(f"9.9.9.{n}") for n in range(10, 27)}  # 17 + 허용 + 기본 거부 = 19
        self.assertEqual(self.nacl.lookup(IP), Result("not_blocked", free_number=27))
        self.server.rules[27] = deny("9.9.9.27")
        got = self.nacl.lookup(IP)
        self.assertEqual((got.status, got.error), ("no_free_number", "규칙이 20개라 더 넣을 수 없음"))
        self.assertEqual(self.nacl.lookup("9.9.9.27").status, "blocked")  # 꽉 차도 이미 막은 것은 안다

    def test_all_engine_numbers_used(self):
        with mock.patch.object(nacl, "RULE_LIMIT", 40 + 5):
            self.server.rules |= {n: deny(f"9.9.9.{n}") for n in nacl.NUMBERS}
            self.assertEqual(self.nacl.lookup(IP).status, "no_free_number")
            del self.server.rules[50]
            with mock.patch.object(nacl, "RULE_LIMIT", 100):
                self.assertEqual(self.nacl.lookup(IP), Result("not_blocked", free_number=50))

    def test_block_when_the_number_is_taken(self):
        self.server.rules[10] = deny(IP)  # 조회한 뒤에 사람이 같은 주소를 걸었다
        self.assertEqual(self.nacl.block(IP, 10), Result("already_present"))
        self.server.rules[10] = deny(IP2)
        self.assertEqual(self.nacl.block(IP, 10), Result("refused", error="NetworkAclEntryAlreadyExists", retry_after=0))
        self.server.answers["DescribeNetworkAcls"] = [(500, "InternalError")]
        self.assertEqual(self.nacl.block(IP, 10).status, "refused")  # 확인하지 못해도 이 요청이 바꾼 것은 없다
        self.assertEqual(self.server.rules[10], deny(IP2))

    def test_check_and_release_compare_the_rule(self):
        for rule in (deny(IP2), deny(IP, "6"), ("allow", "-1", f"{IP}/32"), ("deny", "-1", "8.8.8.0/24")):
            self.server.rules[10] = rule
            with self.subTest(rule=rule):
                self.assertEqual(self.nacl.check(IP, 10).status, "absent")
                self.assertEqual(self.nacl.release(IP, 10).status, "mismatch")
                self.assertEqual(self.server.rules[10], rule)
        self.server.rules[11] = deny(IP)  # 같은 주소라도 다른 번호면 엔진이 건 것이 아니다
        self.assertEqual(self.nacl.check(IP, 10).status, "absent")
        self.assertEqual(self.server.asked("DeleteNetworkAclEntry"), [])

    def test_already_released(self):
        self.assertEqual(self.nacl.release(IP, 10), Result("already_absent"))
        self.assertEqual(self.server.asked("DeleteNetworkAclEntry"), [])
        self.server.rules[10] = deny(IP)
        self.server.answers["DeleteNetworkAclEntry"] = [(400, "InvalidNetworkAclEntry.NotFound")]
        self.assertEqual(self.nacl.release(IP, 10), Result("already_absent"))  # 읽은 뒤에 남이 지웠다

    def test_wrong_input_is_not_sent(self):
        bad = [(IP, n) for n in (None, 0, 9, 51, 100, 32767)]
        bad += [(ip, 10) for ip in ("10.0.0.1", "192.0.2.10", "127.0.0.1", "224.0.0.1", "0.0.0.0", "8.8.8.0/24",
                                    "8.8.8.8 ", "2001:4860:4860::8888", "")]  # fmt: skip
        for target, n in bad:
            with self.subTest(target=target, n=n):
                self.assertEqual(self.nacl.block(target, n).status, "refused")
                self.assertEqual(self.nacl.release(target, n).status, "refused")
                self.assertEqual(self.nacl.check(target, n).status, "unreadable")
                if n == 10:
                    self.assertEqual(self.nacl.lookup(target).status, "unreadable")
        self.assertEqual(self.server.seen, [])

    def test_refused_or_unsure(self):
        refused = [(403, "UnauthorizedOperation"), (401, "AuthFailure"), (503, "RequestLimitExceeded"),
                   (400, "NetworkAclEntryLimitExceeded"), (400, "InvalidNetworkAclID.NotFound")]  # fmt: skip
        unsure = [(500, "InternalError"), (503, "Unavailable"), (400, "SomethingNew"), (502, b"<html>"), (500, b""),
                  "close", "wait"]  # fmt: skip
        for answers, want in ((refused, "refused"), (unsure, "no_answer")):
            for answer in answers:
                for function, action in (("block", "CreateNetworkAclEntry"), ("release", "DeleteNetworkAclEntry")):
                    self.server.reset()
                    if function == "release":
                        self.server.rules[10] = deny(IP)
                    self.server.answers[action] = [answer]
                    with self.subTest(answer=answer, function=function):
                        got = getattr(self.nacl, function)(IP, 10)
                        self.assertEqual(got.status, want)
                        self.assertTrue(got.error)
                        self.assertNotIn("arn:", got.error)
                        self.assertEqual(len(self.server.asked(action)), 1)  # 다시 보내지 않는다

    def test_unreadable(self):
        """읽지 못한 것을 풀린 것이나 안 막힌 것으로 보면 안 된다."""
        empty = Ec2.answer("DescribeNetworkAcls", "<networkAclSet/>")
        no_rules = Ec2.answer("DescribeNetworkAcls", "<networkAclSet><item><entrySet/></item></networkAclSet>")
        for answer in ((403, "UnauthorizedOperation"), (500, "InternalError"), (200, b"<html>"), (200, b"{}"), (200, empty),
                       (200, no_rules), "close", "wait"):  # fmt: skip
            for function, args, want in (("lookup", (IP,), "unreadable"), ("check", (IP, 10), "unreadable"),
                                         ("release", (IP, 10), "refused")):  # fmt: skip
                self.server.reset()
                self.server.rules[10] = deny(IP)
                self.server.answers["DescribeNetworkAcls"] = [answer]
                with self.subTest(answer=answer, function=function):
                    got = getattr(self.nacl, function)(*args)
                    self.assertEqual(got.status, want)
                    self.assertTrue(got.error)
                    self.assertEqual(self.server.asked(), ["DescribeNetworkAcls"])

    def test_not_connected(self):
        url = "http://127.0.0.1"
        for error, want in ((EndpointConnectionError(endpoint_url=url), "refused"), (ConnectTimeoutError(endpoint_url=url), "refused"),
                            (SSLError(endpoint_url=url, error="x"), "no_answer")):  # fmt: skip
            with self.subTest(error=error), mock.patch("botocore.httpsession.URLLib3Session.send", side_effect=error):
                again = 0 if want == "refused" else None
                self.assertEqual(self.nacl.block(IP, 10), Result(want, error=type(error).__name__, retry_after=again))
                self.assertEqual(self.nacl.lookup(IP), Result("unreadable", error=type(error).__name__, retry_after=again))

    def test_which_failures_are_worth_trying_again(self):
        """권한 없음처럼 다시 해도 같은 실패에는 retry_after가 없다."""
        for answer, again in (((503, "RequestLimitExceeded"), 0), ((500, "InternalError"), 0), ((503, "Unavailable"), 0), ("close", 0),
                              ("wait", 0), ((403, "UnauthorizedOperation"), None), ((401, "AuthFailure"), None),
                              ((400, "InvalidNetworkAclID.NotFound"), None), ((400, "SomethingNew"), None)):  # fmt: skip
            self.server.reset()
            self.server.answers["DescribeNetworkAcls"] = [answer]
            with self.subTest(answer=answer):
                self.assertEqual(self.nacl.lookup(IP).retry_after, again)
        for answer, again in (((503, "RequestLimitExceeded"), 0), ((403, "UnauthorizedOperation"), None),
                              ((400, "NetworkAclEntryLimitExceeded"), None)):  # fmt: skip
            self.server.answers["CreateNetworkAclEntry"] = [answer]
            with self.subTest(answer=answer):
                self.assertEqual(self.nacl.block(IP, 10).retry_after, again)

    def test_timeout(self):
        self.server.answers["CreateNetworkAclEntry"] = ["wait"]
        start = time.monotonic()
        self.assertEqual(self.nacl.block(IP, 10), Result("no_answer", error="ReadTimeoutError"))
        self.assertLess(time.monotonic() - start, 2)


class ConnectTest(unittest.TestCase):
    def test_no_credentials(self):
        with mock.patch("boto3.Session.get_credentials", return_value=None), self.assertRaisesRegex(ValueError, "자격증명"):
            nacl.connect(ACL, "ap-northeast-2")

    def test_timeouts(self):
        """AWS가 답하지 않을 때 기다리는 시간. 다른 시험은 응답 시간을 줄여 쓰므로 실제 값은 여기서만 본다."""
        env = {"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test"}
        with mock.patch.dict(os.environ, env):
            config = nacl.connect(ACL, "ap-northeast-2")._ec2.meta.config
        self.assertEqual((config.connect_timeout, config.read_timeout), (2, 5))


class EngineTest(ActBase):
    """엔진이 실제 모듈로 막고 푸는 처음부터 끝까지."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server, cls.nacl = start(cls)

    def setUp(self):
        super().setUp()
        self.server.reset()
        self.ip = self.nacl
        self.restart()

    def attack(self, ip):
        return self.judge("100150", ip, datetime.now(KST))

    def release(self, ref):
        a = self.store.begin_release(ref, "담당자", "test")
        sent = self.nacl.release(a["target_value"], a["rule_number"])
        a = self.store.release_answered(a, sent)
        found = verify(self.nacl, a["target_value"], a["rule_number"], "absent") if sent.status == "accepted" else None
        return self.store.finish_release(a, sent, found)

    def test_block_and_release(self):
        self.assertEqual(self.attack(IP), ("act", "rule"))
        self.assertEqual((self.action()["state"], self.action()["rule_number"]), ("active", 10))
        self.attack(IP2)
        self.assertEqual((self.action()["state"], self.action()["rule_number"]), ("active", 11))
        self.assertEqual(self.release("A-1"), "released")
        self.assertEqual(self.server.rules, {11: deny(IP2), 100: ALLOW_ALL, 32767: DENY_REST})

    def test_answer_lost_after_the_rule_is_made(self):
        """막혔는데 답만 못 받았다. 다시 보내지 않고 읽어서 막은 것으로 확정한다."""
        self.server.answers["CreateNetworkAclEntry"] = ["lost"]
        self.attack(IP)
        self.assertEqual((self.action()["state"], self.action()["rule_number"]), ("active", 10))
        self.assertEqual(len(self.server.asked("CreateNetworkAclEntry")), 1)

    def test_refused_keeps_the_account_number_out(self):
        self.server.answers["CreateNetworkAclEntry"] = [(403, "UnauthorizedOperation")]
        self.attack(IP)
        self.assertEqual((self.action()["state"], self.action()["error"]), ("failed", "UnauthorizedOperation"))
        self.assertNotIn("arn:", "\n".join(self.store.db.iterdump()))

    def test_request_limit_then_blocked(self):
        self.server.answers["CreateNetworkAclEntry"] = [(503, "RequestLimitExceeded")]
        self.attack(IP)
        self.assertEqual(self.action()["state"], "planned")
        self.pass_time(5)
        self.book.step()
        self.assertEqual((self.action()["state"], self.server.rules[10]), ("active", deny(IP)))
        self.assertEqual(len(self.server.asked("CreateNetworkAclEntry")), 2)

    def test_lost_request_is_read_before_asking_again(self):
        """답을 못 받았고 규칙도 없다. 읽어 본 다음에 같은 번호로 다시 막는다."""
        self.server.answers["CreateNetworkAclEntry"] = ["close"]
        self.attack(IP)
        self.assertEqual(self.action()["state"], "unknown")
        self.waited()
        self.server.seen.clear()
        self.book.step()
        self.pass_time(60)
        self.book.step()
        self.assertEqual(self.server.asked()[:2], ["DescribeNetworkAcls", "CreateNetworkAclEntry"])
        self.assertEqual((self.action()["state"], self.server.rules[10]), ("active", deny(IP)))

    def test_somebody_changed_the_rule(self):
        self.attack(IP)
        self.server.rules[10] = deny(IP2)
        self.assertEqual(self.release("A-1"), "unknown")
        self.assertEqual(self.server.rules[10], deny(IP2))


if __name__ == "__main__":
    unittest.main()
