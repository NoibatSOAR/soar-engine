"""메신저 계정의 조회, 정지, 확인, 해제와 관제 방 알림. 메신저 서버의 엔진 전용 API(HTTPS)를 부른다.

요청 하나에 연결 하나를 쓰고 다시 보내지 않는다. 다시 보내는 일은 엔진이 정한다.
모듈의 약속(blocker.BlockModule)과 같은 모양이고, 계정에는 규칙 번호가 없어 rule_number는 쓰지 않는다.
"""

import http.client
import io
import json
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from soar_engine.blocker import Result

NAME = re.compile(r"[a-z0-9_]{3,32}")  # 메신저가 받아 주는 계정 이름. 주소에 넣기 전에 본다
TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{1,512}")
MAX_BODY = 64 * 1024

# 메신저 서버가 계정을 바꾸기 전에 거절하는 응답. 이 밖의 실패는 바뀌었는지 알 수 없다
REFUSED = {400, 401, 403, 404, 405, 408, 409, 413, 415, 429, 431}
REFUSED_503 = {"busy", "exempt_list_unavailable"}
# 기다렸다 다시 하면 될 수 있는 응답. 5xx도 그렇지만, 예외 계정 목록이 틀린 것은 사람이 고쳐야 한다
AGAIN, NOT_AGAIN_503 = {408, 429}, "exempt_list_unavailable"

# 같은 알림을 다시 보내도 결과가 같은 거절. 알림의 이름이나 글이 틀렸다
NEVER = {400, 409, 413}

STATUSES, ROLES = {"active", "disabled", "pending"}, {"owner", "admin", "user"}


@dataclass(frozen=True)
class Posted:
    """알림을 보낸 답. message_id가 없으면 올라갔는지 모르거나 거절된 것이다."""

    message_id: int | None = None
    error: str = ""
    never: bool = False  # 다시 보내도 소용없는지


class _NotSent(Exception):
    """연결하지 못해 요청을 보내지 못함. 다시 하면 될 수 있으면 retry_after가 있다."""

    retry_after: float | None = 0.0


class _NoAnswer(Exception):
    """요청을 보냈지만 응답을 끝까지 받지 못함. 응답 코드는 받았으면 status에 있다."""

    status: int | None = None


class _Until(io.RawIOBase):
    """마감 시각(until)까지만 읽는 연결. 소켓의 제한 시간은 읽을 때마다 새로 세서, 답을 조금씩 흘리는 서버를 만나면 끝나지 않는다."""

    def __init__(self, sock: socket.socket, until: float):
        self._sock, self._until = sock, until

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: memoryview) -> int:
        _limit(self._sock, self._until)
        return self._sock.recv_into(buffer)

    def makefile(self, _mode: str) -> io.BufferedReader:  # HTTPResponse가 소켓에서 부르는 하나
        return io.BufferedReader(self)


def _limit(sock: socket.socket, until: float) -> None:
    """남은 시간만큼만 기다리게 한다. 이미 지났으면 TimeoutError."""
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError
    sock.settimeout(left)


def _connect(host: str, port: int, until: float) -> socket.socket:
    """마감 시각까지 TCP로 연결한다. 이름에 주소가 여럿이면 남은 시간을 나눠, 앞의 주소가 답하지 않아도 뒤의 주소를 써 본다."""
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    failed: OSError = TimeoutError()
    for i, (family, kind, proto, _, address) in enumerate(found):
        sock = None
        try:
            sock = socket.socket(family, kind, proto)  # 서버가 IPv6를 껐으면 여기서 실패한다
            now = time.monotonic()
            _limit(sock, now + (until - now) / (len(found) - i))
            sock.connect(address)
            _limit(sock, until)  # 이어서 TLS를 맞출 때 쓸 시간
            return sock
        except OSError as e:
            if sock:
                sock.close()
            failed = e
    raise failed


def _again(status: int | None, name: object = None, wait: float = 0.0) -> float | None:
    """이 응답을 받았을 때 다시 하기까지 적어도 기다릴 초. 다시 해도 같으면 None. status가 없으면 응답을 못 받은 것이다."""
    return wait if status is None or status in AGAIN or status >= 500 and name != NOT_AGAIN_503 else None


def _one_of(value: object, known: set[str]) -> bool:
    return isinstance(value, str) and value in known


class MessengerAccounts:
    def __init__(self, host: str, port: int, ca_file: Path, token: str, timeout_s: float):
        if not TOKEN.fullmatch(token):
            raise ValueError("토큰이 비었거나 쓸 수 없는 글자가 있음")
        self._address, self._timeout = (host, port), timeout_s
        self._auth = {"Authorization": f"Bearer {token}"}
        self._tls = ssl.create_default_context(cafile=str(ca_file))
        # 알림은 다른 스레드에서 보낸다. 메신저는 한 번에 2건만 받고 넘으면 거절하므로, noibatctl의 몫을 남기려고 하나씩 보낸다
        self._one = threading.Lock()

    def lookup(self, target: str) -> Result:
        user = self._read(target)
        if isinstance(user, Result):
            return user
        if user["role"] == "owner":
            return Result("protected", error="owner")
        if user["status"] == "disabled":
            return Result("blocked")
        if user["status"] == "active":
            return Result("not_blocked")
        return Result("no_account", error=str(user["status"])[:40])

    def block(self, target: str, rule_number: int | None = None) -> Result:
        return self._change(target, "disabled")

    def check(self, target: str, rule_number: int | None = None) -> Result:
        user = self._read(target)
        if isinstance(user, Result):
            return Result("unreadable", error=user.error)
        if user["status"] == "disabled":
            return Result("present", cleared=user["session_count"] == 0)
        if user["status"] == "active":
            return Result("absent")
        return Result("unreadable", error=str(user["status"])[:40])

    def release(self, target: str, rule_number: int | None = None) -> Result:
        return self._change(target, "active")

    def post(self, alert_id: str, text: str) -> Posted:
        """관제 방에 알림 하나를 올린다. 같은 alert_id와 글을 다시 보내면 메신저는 올리지 않고 앞의 번호를 준다."""
        try:
            status, body, error, _ = self._send("POST", "/engine/alert", {"alert_id": alert_id, "body": text})
        except _NotSent as e:
            return Posted(error=str(e))
        except _NoAnswer as e:  # 거절한다는 코드를 받았으면 본문이 오지 않아도 거절이다
            return Posted(error=str(e), never=e.status in NEVER)
        if status == 200:
            number = body.get("message_id")
            known = type(number) is int and 0 < number < 2**63  # DB에 넣을 수 있는 수
            return Posted(message_id=number) if known else Posted(error="모르는 응답")
        return Posted(error=error, never=status in NEVER)

    def _read(self, name: str) -> dict | Result:
        """계정의 상태, 역할, 로그인 수. 읽지 못하면 Result."""
        if not NAME.fullmatch(name):
            return Result("no_account", error="bad_name")
        try:
            status, body, error, wait = self._send("GET", f"/engine/users/{name}")
        except _NotSent as e:
            return Result("unreadable", error=str(e), retry_after=e.retry_after)
        except _NoAnswer as e:
            # 200을 받고 본문이 오다가 끊긴 것도 다시 하면 된다. 읽기만 해서 바뀐 것이 없다
            return Result("unreadable", error=str(e), retry_after=_again(None if e.status == 200 else e.status))
        if status == 200:
            count = body.get("session_count")
            # 역할을 모르면 owner인지 알 수 없으므로 읽지 못한 것으로 본다. True도 int라서 type으로 견준다
            known = _one_of(body.get("status"), STATUSES) and _one_of(body.get("role"), ROLES)
            return body if known and type(count) is int and count >= 0 else Result("unreadable", error="모르는 응답")
        if error == "404 user_not_found":
            return Result("no_account", error=error)
        return Result("unreadable", error=error, retry_after=_again(status, body.get("error"), wait))

    def _change(self, name: str, to: str) -> Result:
        if not NAME.fullmatch(name):
            return Result("refused", error="bad_name")
        try:
            status, body, error, wait = self._send("POST", f"/engine/users/{name}/status", {"status": to})
        except _NotSent as e:
            return Result("refused", error=str(e), retry_after=e.retry_after)
        except _NoAnswer as e:  # 503은 바꾸기 전에 거절한 것인지 본문을 봐야 안다
            if e.status in REFUSED:
                return Result("refused", error=str(e), retry_after=_again(e.status))
            return Result("no_answer", error=str(e))
        if status == 200:
            if body.get("status") != to or type(body.get("changed")) is not bool:
                return Result("no_answer", error="모르는 응답")
            same = "already_absent" if to == "active" else "already_present"
            return Result("accepted" if body["changed"] else same)
        refused = status in REFUSED or (status == 503 and _one_of(body.get("error"), REFUSED_503))
        if refused:
            return Result("refused", error=error, retry_after=_again(status, body.get("error"), wait))
        return Result("no_answer", error=error)

    def _send(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict, str, float]:
        with self._one:
            return self._send_one(method, path, body)

    def _send_one(self, method: str, path: str, body: dict | None) -> tuple[int, dict, str, float]:
        """요청 하나. (응답 코드, 본문, 오류 이름, 메신저가 기다리라고 한 초)를 돌려준다.

        이름 찾기부터 답을 다 읽을 때까지 제한 시간 하나로 센다. 엔진은 한 번에 하나씩 하기 때문에 그동안 다른 조치도 멈춘다.
        이름 찾기만은 도중에 끊지 못한다. 그러다 제한 시간이 지났으면 요청을 보내지 않는다.
        """
        until = time.monotonic() + self._timeout
        data = None if body is None else json.dumps(body)
        headers = self._auth | ({"Content-Type": "application/json"} if data else {})
        conn = http.client.HTTPSConnection(*self._address, timeout=self._timeout, context=self._tls)
        conn._create_connection = lambda address, *_: _connect(*address, until)
        response = None
        try:
            try:
                conn.connect()
                _limit(conn.sock, until)
            except OSError as e:  # 인증서가 맞지 않는 것과 시간 초과도 OSError다
                failed = _NotSent(f"연결하지 못함: {type(e).__name__}")
                if isinstance(e, ssl.SSLCertVerificationError):  # 인증서는 사람이 고쳐야 한다
                    failed.retry_after = None
                raise failed from e
            try:
                conn.request(method, path, data, headers)
                response = http.client.HTTPResponse(_Until(conn.sock, until), method=method)
                response.begin()
                raw = response.read(MAX_BODY)
            except (OSError, http.client.HTTPException) as e:
                status = response.status if response and isinstance(response.status, int) else None
                lost = _NoAnswer(f"{status or ''} 응답 없음: {type(e).__name__}".strip())
                lost.status = status
                raise lost from e
        finally:
            if response:
                response.close()
            conn.close()
        status = response.status
        try:
            answer = json.loads(raw)
        except (ValueError, RecursionError):
            answer = None
        answer = answer if isinstance(answer, dict) else {}
        error = f"{status} {str(answer.get('error', ''))[:60]}".strip()
        wait = response.getheader("Retry-After", "")[:6]
        wait = int(wait) if wait.isascii() and wait.isdecimal() else 0
        if status == 429 and wait:
            error += f", {wait}초 뒤에 다시 받음"
        return status, answer, error, float(wait)
