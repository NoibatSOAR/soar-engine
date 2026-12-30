"""메신저 API의 응답을 읽는 방법. 서버는 정해 둔 답을 주는 가짜이고, 암호화만 뺀 실제 연결로 주고받는다."""

import contextlib
import errno
import http.client
import http.server
import json
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from soar_engine import engine, msgacct
from soar_engine.blocker import Result
from soar_engine.msgacct import MessengerAccounts, Posted
from tests.test_policy import EXAMPLE, RESPOND

TOKEN = "test-token"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.seen.append((self.command, self.path, self.headers["Authorization"], body))
        code, payload, *headers = self.server.answer
        if code == "close":
            return
        if code == "wait":
            self.server.stop.wait(5)
            return
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        if slow := self.server.slow:
            self.server.stop.wait(slow)
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if slow:
            self.server.stop.wait(slow)
        if drip := self.server.drip:
            with contextlib.suppress(OSError):
                for b in raw:
                    if self.server.stop.wait(drip):
                        return
                    self.wfile.write(bytes([b]))
            return
        self.wfile.write(raw)

    do_POST = do_GET

    def log_message(self, *_):
        pass


class MsgacctTest(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.seen, self.server.stop = [], threading.Event()
        self.server.answer, self.server.slow = (200, {}), 0
        self.server.drip = 0
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.stop.set)

        def plain(host, port, timeout, context):
            return http.client.HTTPConnection(host, port, timeout=timeout)

        patch = mock.patch.object(msgacct.http.client, "HTTPSConnection", plain)
        patch.start()
        self.addCleanup(patch.stop)
        self.api = self.make(self.server.server_port)

    def make(self, port, timeout_s=0.3):
        with mock.patch.object(msgacct.ssl, "create_default_context"):
            return MessengerAccounts("127.0.0.1", port, Path("x.pem"), TOKEN, timeout_s)

    def ask(self, function, *answer):
        self.server.answer = answer
        return getattr(self.api, function)("user1")

    def user(self, function, status, role="user", sessions=0):
        return self.ask(function, 200, {"status": status, "role": role, "session_count": sessions})

    def test_requests(self):
        self.user("lookup", "active")
        self.ask("block", 200, {"status": "disabled", "changed": True})
        self.ask("release", 200, {"status": "active", "changed": True})
        auth = f"Bearer {TOKEN}"
        self.assertEqual(self.server.seen, [
            ("GET", "/engine/users/user1", auth, b""),
            ("POST", "/engine/users/user1/status", auth, b'{"status": "disabled"}'),
            ("POST", "/engine/users/user1/status", auth, b'{"status": "active"}'),
        ])  # fmt: skip

    def test_lookup(self):
        self.assertEqual(self.user("lookup", "active").status, "not_blocked")
        self.assertEqual(self.user("lookup", "active", "admin").status, "not_blocked")  # 관리자도 정지 대상이다
        self.assertEqual(self.user("lookup", "disabled").status, "blocked")
        self.assertEqual(self.user("lookup", "active", "owner").status, "protected")
        self.assertEqual(self.user("lookup", "pending"), Result("no_account", error="pending"))
        self.assertEqual(self.ask("lookup", 404, {"error": "user_not_found"}).status, "no_account")
        self.assertEqual(self.ask("lookup", 404, {"error": "not_found"}).status, "unreadable")  # 주소가 틀렸다

    def test_check(self):
        self.assertEqual(self.user("check", "disabled", sessions=0), Result("present", cleared=True))
        self.assertEqual(self.user("check", "disabled", sessions=2), Result("present", cleared=False))
        self.assertEqual(self.user("check", "active").status, "absent")
        self.assertEqual(self.user("check", "pending").status, "unreadable")
        self.assertEqual(self.ask("check", 404, {"error": "user_not_found"}).status, "unreadable")

    def test_unreadable(self):
        for answer in ((401, {"error": "unauthorized"}), (429, {}), (503, {"error": "db_unavailable"}), (500, b"<html>"),
                       (200, b"[]"), (200, {"status": "active"}), (200, b"\xff"), ("close", None), ("wait", None),
                       (200, {"status": "active", "role": None, "session_count": 0}),
                       (200, {"status": "disabled", "role": "user", "session_count": False}),
                       (200, {"status": "active", "role": "user", "session_count": -1}),
                       (200, {"status": "active", "role": "", "session_count": 0}),
                       (200, {"status": "gone", "role": "user", "session_count": 0}),
                       (503, {"error": []})):  # fmt: skip
            for function in ("lookup", "check"):
                with self.subTest(answer=answer, function=function):
                    got = self.ask(function, *answer)
                    self.assertEqual(got.status, "unreadable")
                    self.assertTrue(got.error)

    def test_change(self):
        for function, status, same in (("block", "disabled", "already_present"), ("release", "active", "already_absent")):
            self.assertEqual(self.ask(function, 200, {"status": status, "changed": True}).status, "accepted")
            self.assertEqual(self.ask(function, 200, {"status": status, "changed": False}).status, same)

    def test_change_refused_or_unsure(self):
        refused = [(c, {"error": "x"}) for c in (400, 401, 403, 404, 405, 408, 409, 413, 415, 429, 431)]
        refused += [(503, {"error": "busy"}), (503, {"error": "exempt_list_unavailable"})]
        unsure = [(503, {"error": "db_unavailable"}), (503, {}), (500, {"error": "internal_error"}), (500, b""),
                  (302, {}), ("close", None), ("wait", None), (503, {"error": []}), (503, {"error": {}}),
                  (200, {}), (200, {"status": "disabled"}), (200, {"status": "pending", "changed": True}),
                  (200, {"status": ["active"], "changed": 1})]  # fmt: skip
        for answers, want in ((refused, "refused"), (unsure, "no_answer")):
            for answer in answers:
                for function in ("block", "release"):
                    with self.subTest(answer=answer, function=function):
                        self.assertEqual(self.ask(function, *answer).status, want)

    def test_retry_after_is_kept_for_the_record(self):
        got = self.ask("block", 429, {"error": "rate_limited"}, ("Retry-After", "59"))
        self.assertEqual(got, Result("refused", error="429 rate_limited, 59초 뒤에 다시 받음", retry_after=59))

    def test_which_failures_are_worth_trying_again(self):
        """권한 없음처럼 다시 해도 같은 실패에는 retry_after가 없다."""
        again = [((429, {"error": "rate_limited"}, ("Retry-After", "7")), 7), ((429, {}, ("Retry-After", "x")), 0),
                 ((408, {}), 0), ((503, {"error": "busy"}, ("Retry-After", "1")), 1)]  # fmt: skip
        never = [(c, {"error": "x"}) for c in (400, 401, 403, 404, 405, 413)] + [(503, {"error": "exempt_list_unavailable"})]
        for function in ("lookup", "block"):
            for answer, wait in again + [(a, None) for a in never]:
                with self.subTest(function=function, answer=answer):
                    self.assertEqual(self.ask(function, *answer).retry_after, wait)
        for answer in ((500, {}), (503, {"error": "db_unavailable"}), ("close", None), ("wait", None)):
            with self.subTest(answer=answer):
                self.assertEqual(self.ask("lookup", *answer).retry_after, 0)
        self.assertIsNone(self.user("lookup", "active", role="owner").retry_after)
        self.assertIsNone(self.ask("lookup", 200, b"[]").retry_after)

    def test_post(self):
        def post(*answer):
            self.server.answer = answer
            return self.api.post("n-1", "알림")

        self.assertEqual(post(200, {"message_id": 7, "duplicate": True}), Posted(message_id=7))
        method, path, auth, body = self.server.seen[0]
        self.assertEqual((method, path, auth), ("POST", "/engine/alert", f"Bearer {TOKEN}"))
        self.assertEqual(json.loads(body), {"alert_id": "n-1", "body": "알림"})
        for code in (400, 409, 413):
            self.assertTrue(post(code, {"error": "x"}).never)
        for answer in ((401, {}), (404, {}), (429, {}), (500, b""), (503, {}), (200, {}), (200, {"message_id": True}),
                       (200, {"message_id": 2**63}), ("close", None), ("wait", None)):  # fmt: skip
            with self.subTest(answer=answer):
                got = post(*answer)
                self.assertEqual((got.message_id, got.never), (None, False))
                self.assertTrue(got.error)

    def test_lookup_cut_off_in_the_middle_is_tried_again(self):
        """200을 받고 본문이 오다가 끊겼다. 조회는 바꾼 것이 없으니 다시 해도 된다."""
        cut = msgacct._NoAnswer("200 응답 없음: TimeoutError")
        cut.status = 200
        with mock.patch.object(self.api, "_send", side_effect=cut):
            self.assertEqual(self.api.lookup("user1"), Result("unreadable", error=str(cut), retry_after=0))
            self.assertEqual(self.api.block("user1"), Result("no_answer", error=str(cut)))  # 정지는 됐을 수 있어 읽어 봐야 한다

    def test_not_connected(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))  # 아무도 듣지 않는 포트
            api = self.make(s.getsockname()[1])
            self.assertEqual(api.block("user1").status, "refused")  # 보내지 못했으니 바뀐 것이 없다
            self.assertEqual(api.lookup("user1").status, "unreadable")
            self.assertEqual((api.block("user1").retry_after, api.lookup("user1").retry_after), (0, 0))
        wrong = ssl.SSLCertVerificationError("x")  # 기다려도 풀리지 않는다
        with mock.patch("http.client.HTTPConnection.connect", side_effect=wrong):
            for got in (self.api.block("user1"), self.api.lookup("user1")):
                self.assertIsNone(got.retry_after)
                self.assertIn("SSLCertVerificationError", got.error)

    def test_timeout(self):
        start = time.monotonic()
        self.ask("block", "wait", None)
        self.assertLess(time.monotonic() - start, 1.5)

    def test_timeout_is_for_the_whole_answer(self):
        """머리와 본문이 따로 늦어도 합쳐서 제한 시간을 넘기면 기다리지 않는다."""
        self.api = self.make(self.server.server_port, 1.0)  # PC가 바빠 연결이 조금 늦어도 결과가 바뀌지 않는 길이
        self.server.slow = 0.7
        self.assertEqual(self.ask("block", 200, {"status": "disabled", "changed": True}).status, "no_answer")
        self.server.slow = 0.05
        self.assertEqual(self.ask("block", 200, {"status": "disabled", "changed": True}).status, "accepted")

    def test_refusal_counts_even_if_the_body_never_comes(self):
        self.server.drip = 1
        self.server.answer = (409, {"error": "alert_id_conflict"})
        got = self.api.post("n-1", "알림")
        self.assertTrue(got.never)
        self.assertTrue(got.error.startswith("409 "))
        self.server.answer = (503, {"error": "busy"})
        self.assertFalse(self.api.post("n-1", "알림").never)
        for function in ("block", "release"):  # 결과 불명으로 보면 정지하지 않은 계정이 정지 상한에 들어간다
            for code, status in ((403, "refused"), (429, "refused"), (503, "no_answer"), (200, "no_answer")):
                with self.subTest(function=function, code=code):
                    self.assertEqual(self.ask(function, code, {"error": "x"}).status, status)

    def test_nothing_is_sent_after_the_time_is_up(self):
        """이름을 찾는 데 제한 시간을 다 썼으면 요청하지 않는다. 보내면 답을 기다릴 시간이 없어 결과를 모르게 된다."""
        find = socket.getaddrinfo

        def slow(*args, **more):
            time.sleep(0.35)
            return find(*args, **more)

        with mock.patch.object(socket, "getaddrinfo", slow):
            self.assertEqual(self.api.block("user1").status, "refused")
        self.assertEqual(self.server.seen, [])

    def test_next_address_is_tried_when_the_first_is_silent(self):
        """이름에 주소가 둘이고 앞의 것이 답하지 않는다. 제한 시간을 앞의 것이 다 쓰면 멀쩡한 뒤의 것에 닿지 못한다."""
        find, real = socket.getaddrinfo, socket.socket.connect
        waited, dead = [], {"127.0.0.2"}

        def two(host, *args, **more):
            return find("127.0.0.2", *args, **more) + find("127.0.0.1", *args, **more)

        def connect(sock, address):
            if address[0] in dead:
                waited.append(sock.gettimeout())
                time.sleep(sock.gettimeout())
                raise TimeoutError
            real(sock, address)

        self.server.answer = (200, {"status": "disabled", "changed": True})
        with mock.patch.object(socket, "getaddrinfo", two), mock.patch.object(socket.socket, "connect", connect):
            self.assertEqual(self.api.block("user1").status, "accepted")
            dead.add("127.0.0.1")
            waited.clear()
            self.assertEqual(self.api.block("user1").status, "refused")
        self.assertLess(sum(waited), 0.32)  # 주소마다 제한 시간을 새로 세지 않는다
        self.assertEqual(len(self.server.seen), 1)

    def test_next_address_is_tried_when_ipv6_is_off(self):
        """이름에 IPv6 주소가 먼저 있는데 서버가 IPv6를 껐다. 연결하기도 전에 실패하지만 IPv4로는 닿는다."""
        find, make = socket.getaddrinfo, socket.socket
        v6 = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 1, 0, 0))

        def no_v6(family=socket.AF_INET, *args, **more):
            if family == socket.AF_INET6:
                raise OSError(errno.EAFNOSUPPORT, "x")
            return make(family, *args, **more)

        self.server.answer = (200, {"status": "disabled", "changed": True})
        with (
            mock.patch.object(socket, "getaddrinfo", lambda *a, **k: [v6, *find(*a, **k)]),
            mock.patch.object(msgacct.socket, "socket", no_v6),
        ):
            self.assertEqual(self.api.block("user1").status, "accepted")

    def test_one_request_at_a_time(self):
        """메신저는 2건까지만 받는다. 알림과 계정 요청이 겹치면 noibatctl이 쓸 자리가 없어져 정지가 거절될 수 있다."""
        inside, most = [], []

        def send(*_):
            inside.append(1)
            most.append(len(inside))
            time.sleep(0.03)
            inside.pop()
            return 200, {"message_id": 7}, "200", 0.0

        with mock.patch.object(self.api, "_send_one", send), ThreadPoolExecutor(3) as pool:
            list(pool.map(self.api.post, ("n-1", "n-2", "n-3"), ("알림",) * 3))
        self.assertEqual(most, [1, 1, 1])

    def test_time_left_is_counted_at_every_read(self):
        self.server.drip = 0.2  # 두 번째 글자는 0.4초에 온다. 제한 시간은 0.3초
        self.server.answer = (200, {"message_id": 7})
        start = time.monotonic()
        self.assertIsNone(self.api.post("n-1", "알림").message_id)
        self.assertLess(time.monotonic() - start, 0.38)

    def test_slow_trickle_is_cut_off(self):
        """제한 시간 안에 조금씩 계속 오는 답. 읽을 때마다 시간을 새로 세면 끝나지 않는다."""
        self.server.drip = 0.05  # 제한 시간은 0.3초
        self.server.answer = (200, {"message_id": 7, "x": "y" * 100})
        start = time.monotonic()
        self.assertIsNone(self.api.post("n-1", "알림").message_id)
        self.assertEqual(self.ask("block", 200, {"status": "disabled", "changed": True, "x": "y" * 100}).status, "no_answer")
        self.assertLess(time.monotonic() - start, 1.5)

    def test_name_is_checked_before_sending(self):
        for name in ("../alert", "a", "User1", "user1/status", "user1\r\nX: y", ""):
            with self.subTest(name=name):
                self.assertEqual(self.api.block(name).status, "refused")
                self.assertEqual(self.api.release(name).status, "refused")
                self.assertEqual(self.api.lookup(name).status, "no_account")
                self.assertEqual(self.api.check(name).status, "unreadable")
        self.assertEqual(self.server.seen, [])


class TrickleTest(unittest.TestCase):
    """답의 머리와 TLS 연결도 조금씩 흘려 보낼 수 있다. 바이트를 직접 보내는 서버로 본다."""

    def serve(self, first, more):
        stop, server = threading.Event(), socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        self.addCleanup(stop.set)

        def run():
            with contextlib.suppress(OSError):
                conn, _ = server.accept()
                with conn:
                    conn.sendall(first)
                    while not stop.wait(0.05):
                        conn.sendall(more)

        threading.Thread(target=run, daemon=True).start()
        return server.getsockname()[1]

    def took(self, port, tls):
        api = MessengerAccounts.__new__(MessengerAccounts)
        api._address, api._timeout, api._auth, api._tls = ("127.0.0.1", port), 0.3, {}, tls
        api._one = threading.Lock()
        start = time.monotonic()
        got = api.post("n-1", "알림")
        self.assertIsNone(got.message_id)
        self.assertLess(time.monotonic() - start, 0.6)
        return got

    def test_headers(self):
        port = self.serve(b"HTTP/1.1 409 Conflict\r\nX: ", b"y")

        def plain(host, port, timeout, context):
            return http.client.HTTPConnection(host, port, timeout=timeout)

        with mock.patch.object(msgacct.http.client, "HTTPSConnection", plain):
            self.assertTrue(self.took(port, None).never)  # 코드는 받았으므로 거절이다

    def test_tls_handshake(self):
        self.took(self.serve(b"\x16\x03\x03\x40\x00\x02", b"\x00"), ssl.create_default_context())


class ConnectTest(unittest.TestCase):
    """대응 모드로 켤 때 설정이 모자라면 종료 코드 2로 끝난다."""

    def check(self, token, *parts):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.toml"
            text = EXAMPLE.read_text(encoding="utf-8")
            for old, new in RESPOND.items():
                text = text.replace(old, new)
            path.write_text(text, encoding="utf-8")
            no_aws = mock.patch("boto3.Session.get_credentials", return_value=None)  # PC에 있는 자격증명을 쓰지 않는다
            env = mock.patch.dict(os.environ, {engine.TOKEN_ENV: token})
            with env, no_aws, self.assertLogs("soar_engine", "ERROR") as log:
                self.assertEqual(engine.main(["--policy", str(path), "--check"]), 2)
        for part in parts:
            self.assertIn(part, "\n".join(log.output))
        self.assertNotIn("secret", "\n".join(log.output))

    def test_missing(self):
        self.check("", "토큰이 비었거나", "IP 차단 모듈", "AWS 자격증명을 찾지 못함")
        self.check("bad secret\n", "토큰이 비었거나")
        self.check("secret", "server.pem")

    def test_observe_needs_nothing(self):
        with mock.patch.object(engine, "connect") as connect, self.assertLogs("soar_engine", "INFO"):
            self.assertEqual(engine.main(["--policy", str(EXAMPLE), "--check"]), 0)
        connect.assert_not_called()

    def test_ip_module_is_given_acl_and_region(self):
        rules = mock.Mock(acl_id="acl-0", region="ap-northeast-2")
        nacl = mock.Mock()
        with mock.patch.object(engine.importlib, "import_module", return_value=nacl):
            self.assertEqual(engine.connect(rules, {"ip"}), {"ip": nacl.connect.return_value})
        nacl.connect.assert_called_once_with("acl-0", "ap-northeast-2")



if __name__ == "__main__":
    unittest.main()
