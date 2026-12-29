"""메신저 계정의 조회, 정지, 확인, 해제와 관제 방 알림. 메신저 서버의 엔진 전용 API(HTTPS)를 부른다.

요청 하나에 연결 하나를 쓰고 다시 보내지 않는다. 다시 보내는 일은 엔진이 정한다.
모듈의 약속(blocker.BlockModule)과 같은 모양이고, 계정에는 규칙 번호가 없어 rule_number는 쓰지 않는다.
"""

import contextlib
import http.client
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
    """연결하지 못해 요청을 보내지 못함."""


class _NoAnswer(Exception):
    """요청을 보냈지만 응답을 끝까지 받지 못함. 응답 코드는 받았으면 status에 있다."""

    status: int | None = None


def _one_of(value: object, known: set[str]) -> bool:
    return isinstance(value, str) and value in known


class MessengerAccounts:
    def __init__(self, host: str, port: int, ca_file: Path, token: str, timeout_s: float):
        if not TOKEN.fullmatch(token):
            raise ValueError("토큰이 비었거나 쓸 수 없는 글자가 있음")
        self._address, self._timeout = (host, port), timeout_s
        self._auth = {"Authorization": f"Bearer {token}"}
        self._tls = ssl.create_default_context(cafile=str(ca_file))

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
            status, body, error = self._send("POST", "/engine/alert", {"alert_id": alert_id, "body": text})
        except _NotSent as e:
            return Posted(error=str(e))
        except _NoAnswer as e:  # 거절한다는 코드를 받았으면 본문이 오지 않아도 거절이다
            return Posted(error=f"{e.status or ''} {e}".strip(), never=e.status in NEVER)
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
            status, body, error = self._send("GET", f"/engine/users/{name}")
        except (_NotSent, _NoAnswer) as e:
            return Result("unreadable", error=str(e))
        if status == 200:
            count = body.get("session_count")
            # 역할을 모르면 owner인지 알 수 없으므로 읽지 못한 것으로 본다. True도 int라서 type으로 견준다
            known = _one_of(body.get("status"), STATUSES) and _one_of(body.get("role"), ROLES)
            return body if known and type(count) is int and count >= 0 else Result("unreadable", error="모르는 응답")
        return Result("no_account" if error == "404 user_not_found" else "unreadable", error=error)

    def _change(self, name: str, to: str) -> Result:
        if not NAME.fullmatch(name):
            return Result("refused", error="bad_name")
        try:
            status, body, error = self._send("POST", f"/engine/users/{name}/status", {"status": to})
        except _NotSent as e:
            return Result("refused", error=str(e))
        except _NoAnswer as e:
            return Result("no_answer", error=str(e))
        if status == 200:
            if body.get("status") != to or type(body.get("changed")) is not bool:
                return Result("no_answer", error="모르는 응답")
            same = "already_absent" if to == "active" else "already_present"
            return Result("accepted" if body["changed"] else same)
        refused = status in REFUSED or (status == 503 and _one_of(body.get("error"), REFUSED_503))
        return Result("refused" if refused else "no_answer", error=error)

    def _send(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict, str]:
        """요청 하나. (응답 코드, 본문, 오류 이름)을 돌려준다.

        제한 시간이 지나면 연결을 끊는다. 소켓의 제한 시간은 읽을 때마다 새로 세므로, 답을 조금씩 흘려 보내는 서버를
        만나면 끝나지 않는다. 엔진은 한 번에 하나씩 하기 때문에 그동안 다른 조치도 멈춘다.
        """
        until = time.monotonic() + self._timeout
        data = None if body is None else json.dumps(body)
        headers = self._auth | ({"Content-Type": "application/json"} if data else {})
        conn = http.client.HTTPSConnection(*self._address, timeout=self._timeout, context=self._tls)
        open_socket, line, response = conn._create_connection, [], None

        def keep(*args: object, **more: object) -> socket.socket:
            made = open_socket(*args, **more)
            line.append(made.dup())  # TLS로 감싸면 처음 소켓은 쓸 수 없게 된다. 암호를 맞추는 동안에도 끊으려고 하나 더 둔다
            return made

        def cut() -> None:
            for s in line:
                with contextlib.suppress(OSError):  # 이미 끊겼다
                    s.shutdown(socket.SHUT_RDWR)

        conn._create_connection = keep
        timer = threading.Timer(self._timeout, cut)
        timer.daemon = True
        timer.start()
        try:
            try:
                conn.connect()
            except OSError as e:  # 인증서가 맞지 않는 것과 시간 초과도 OSError다
                raise _NotSent(f"연결하지 못함: {type(e).__name__}") from e
            try:
                sock = conn.sock  # 응답의 머리를 읽고 나면 conn.sock은 비어 있을 수 있다
                sock.settimeout(max(0.1, until - time.monotonic()))
                conn.request(method, path, data, headers)
                response = conn.getresponse()
                sock.settimeout(max(0.1, until - time.monotonic()))
                status, raw = response.status, response.read(MAX_BODY)
                if response.length and time.monotonic() >= until:
                    raise TimeoutError
            except (OSError, http.client.HTTPException) as e:
                lost = _NoAnswer(f"응답 없음: {type(e).__name__}")
                lost.status = response and response.status
                raise lost from e
        finally:
            timer.cancel()
            if response:
                response.close()
            conn.close()
            for s in line:
                s.close()
        try:
            answer = json.loads(raw)
        except (ValueError, RecursionError):
            answer = None
        answer = answer if isinstance(answer, dict) else {}
        error = f"{status} {str(answer.get('error', ''))[:60]}".strip()
        if status == 429 and (wait := response.getheader("Retry-After", "")).isdecimal():
            error += f", {wait[:6]}초 뒤에 다시 받음"
        return status, answer, error
