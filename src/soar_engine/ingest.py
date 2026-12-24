"""inbox의 경보 파일을 읽어 저장하고, 판단에 쓸 값을 뽑는다. 판단과 조치는 하지 않는다.

경보 1건이 파일 1개다. 쓰는 쪽이 다 쓴 뒤에 이름을 .json으로 바꾸므로, 보이는 .json은 완성된 파일이다.
원문을 DB에 넣은 다음에 파일을 지운다. 그 사이에 꺼지면 파일이 inbox에 남아 다시 읽고,
같은 경보 id는 한 줄만 남는다. 그래서 경보가 빠지거나 두 번 저장되지 않는다.
"""

import ipaddress
import json
import logging
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path

from soar_engine.store import COLUMNS, Store

log = logging.getLogger("soar_engine.ingest")

MAX_BYTES = 1024 * 1024  # Wazuh 경보는 보통 몇 KB다. 이보다 큰 파일은 읽지 않고 error로 옮긴다

KST = timezone(timedelta(hours=9))  # DB의 시각은 모두 한국 시간. 서버와 Wazuh 경보도 한국 시간이라 그대로 견줄 수 있다

CLOCK_GAP = timedelta(minutes=5)  # 로그와 경보의 시각이 이보다 다르면 서버의 시계나 시간대를 의심한다

# Wazuh 룰 번호 → 갈래. 여기 없는 번호도 저장하고 갈래를 unknown으로 둔다
KINDS = {
    "100001": "waf",  # 웹 방화벽이 공격으로 판단, 막지 않음
    "100002": "waf",  # 웹 방화벽이 공격으로 판단하고 막음
    "100150": "admin_login",  # 관리자 로그인 거절 반복
    "102001": "messenger",  # 로그인하지 않은 접속
    "102002": "messenger",  # 구성원이 아닌 방의 기록 요청
    "102003": "messenger",  # 보낸 사람 이름 위조
    "102050": "messenger",  # 방 번호 대입
    "102005": "screen_release",  # 관리자 화면에서 정지 해제
}

# ModSecurity가 줄 끝에 붙이는 요청 식별자. 뒤에는 아무것도 없거나 referer만 온다.
# 처음 맞는 것만 쓴다. 요청에 넣은 가짜 식별자는 이 자리에 올 수 없거나 진짜보다 뒤에 온다
REQUEST_ID = re.compile(r'\[unique_id "([A-Za-z0-9@_-]+)"\](?:, referer: .*)?$', re.M)

ERROR_LOG_TIME = re.compile(r"\[\w{3} (\w{3} +\d{1,2} \d\d:\d\d:\d\d)(\.\d{1,6})? (\d{4})\]")
# 뒤의 '] "'까지 본다. 접속 로그는 요청에 든 따옴표를 \"로 바꿔 적으므로 사용자 이름에 넣은 가짜 시각은 맞지 않는다
ACCESS_LOG_TIME = re.compile(r'\[(\d{1,2}/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "')


class BadAlert(ValueError):
    """경보로 읽을 수 없는 파일."""


@dataclass
class Counts:
    saved: int = 0
    duplicate: int = 0
    bad: int = 0
    skipped: int = 0  # 이번에 읽거나 치우지 못해 inbox에 남긴 파일


def parse(raw: bytes) -> dict:
    """파일의 바이트를 경보로 읽는다. 저장에 꼭 필요한 id와 룰 번호가 없으면 BadAlert."""
    try:
        alert = json.loads(raw.decode("utf-8"))
        alert_id, rule_id = alert["id"], alert["rule"]["id"]
    except (ValueError, KeyError, TypeError, RecursionError) as e:
        raise BadAlert(f"{type(e).__name__}: {e}") from e
    if not isinstance(alert_id, str) or not re.fullmatch(r"[0-9]+\.[0-9]+", alert_id):
        raise BadAlert("경보 id의 모양이 다름")
    if not re.fullmatch(r"[0-9]+", str(rule_id)):
        raise BadAlert("룰 번호의 모양이 다름")
    return alert


def extract(alert: dict) -> dict:
    """경보에서 판단에 쓸 값을 뽑는다. 못 뽑은 값은 None으로 두고, 그 이유나 믿기 어려운 점을 problem에 적는다."""
    rule_id = str(alert["rule"]["id"])
    kind = KINDS.get(rule_id, "unknown")
    data = alert.get("data")
    data = data if isinstance(data, dict) else {}
    full_log = alert.get("full_log")
    full_log = full_log if isinstance(full_log, str) else ""
    problems = []

    alerted = _iso_time(alert.get("timestamp"))
    occurred = _log_time(kind, data, full_log, alerted.tzinfo if alerted else None)
    occurred_at, alerted_at = _kst(occurred), _kst(alerted)
    if not alerted_at:
        problems.append("경보 시각 없음")
    if not occurred_at:
        problems.append("로그 시각 없음")
    if occurred_at and alerted_at and abs(alerted - occurred) > CLOCK_GAP:
        problems.append("로그와 경보의 시각이 5분 넘게 다름")

    out = {
        "alert_id": alert["id"],
        "rule_id": rule_id,
        "kind": kind,
        "target_type": None,
        "target_value": None,
        "actor": None,
        "src_ip": _text(data.get("srcip")) or _text(data.get("src_ip")),
        "room": None,
        "allowed": None,
        "returned": None,
        "request_id": None,
        "occurred_at": occurred_at,
        "alerted_at": alerted_at,
    }
    if kind in ("waf", "admin_login"):
        out["target_type"] = "ip"
        out["target_value"] = _ip(data.get("srcip"))
        if not out["target_value"]:
            problems.append("출발지 주소 없음")
    if kind == "waf":
        found = REQUEST_ID.search(full_log)
        out["request_id"] = found[1] if found else None
        if not found:
            problems.append("요청 식별자 없음")
    if kind == "messenger":
        # 로그인하지 않은 연결은 계정이 없는 것이 정상이라 problem에 적지 않는다
        out["target_type"] = "account"
        out["target_value"] = _name(data.get("dstuser"), full_log, "user")
        out["room"] = _name(data.get("room"), full_log, "room")
        # 정지할지 정하는 데는 쓰지 않는다. 대화가 실제로 나갔는지 볼 때 쓴다
        out["allowed"] = {"true": 1, "false": 0}.get(_text(data.get("allowed")))
        out["returned"] = _count(data.get("returned"))
        if "dstuser" not in data:  # 로그인하지 않은 접속에도 이 칸은 있다. 값이 null일 뿐이다
            problems.append("계정 칸 없음")
        if rule_id != "102001" and "room" not in data:  # 102001 로그에는 원래 방 칸이 없다
            problems.append("방 칸 없음")
    if kind == "screen_release":
        # 이 룰만 칸의 뜻이 다르다. target이 풀린 계정이고 dstuser는 푼 사람이다
        out["target_type"] = "account"
        out["target_value"] = _name(data.get("target"), full_log, "target")
        out["actor"] = _name(data.get("dstuser"), full_log, "user")
        if not out["target_value"]:
            problems.append("풀린 계정 없음")
        if not out["actor"]:
            problems.append("푼 사람 없음")
    out["problem"] = ", ".join(problems) or None
    return out


def blank(alert: dict, problem: str) -> dict:
    """값을 뽑지 못한 경보. 경보 id와 룰 번호만 남기고 나머지는 비운다."""
    rule_id = str(alert["rule"]["id"])
    known = {"alert_id": alert["id"], "rule_id": rule_id, "kind": KINDS.get(rule_id, "unknown"), "problem": problem}
    return dict.fromkeys(COLUMNS) | known


class Ingestor:
    def __init__(self, inbox: Path, store: Store):
        self.inbox, self.store = inbox, store
        self.error = inbox / "error"
        self.error.mkdir(exist_ok=True)
        self._warned: set[str] = set()

    def poll(self, stopping: Callable[[], bool] = lambda: False) -> Counts:
        """inbox를 한 번 훑는다. DB 오류는 그대로 올린다. 그때 파일은 inbox에 남아 있다."""
        counts = Counts()
        # 이름순이 곧 경보가 난 순서다
        names = sorted(n for n in os.listdir(self.inbox) if n.endswith(".json") and not n.startswith("."))
        self._warned.intersection_update(names)
        for name in names:
            if stopping():
                break
            try:
                self._take(self.inbox / name, counts)
            except OSError as e:
                counts.skipped += 1
                if name not in self._warned:  # 0.5초마다 같은 줄을 남기지 않는다
                    self._warned.add(name)
                    log.warning("파일을 읽거나 치우지 못해 inbox에 둠: %s (%s)", name, e)
        return counts

    def _take(self, path: Path, counts: Counts) -> None:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("보통 파일이 아님")
        if info.st_uid != os.stat(self.inbox).st_uid:
            # 폴더의 주인(Wazuh)이 놓은 파일이 아니다. 저장하면 같은 id의 진짜 경보가 밀려난다
            raise OSError("경보를 놓는 계정의 파일이 아님")
        try:
            if info.st_size > MAX_BYTES:
                raise BadAlert(f"너무 큼: {info.st_size}바이트")
            raw = path.read_bytes()
            alert = parse(raw)
            try:
                event = extract(alert)
            except Exception as e:
                # 예상하지 못한 오류. 여기서 꺼지면 뒤의 경보가 모두 막히고 알림도 보낼 수 없다
                log.exception("값을 뽑다가 오류: %s", path.name)
                event = blank(alert, f"값을 뽑다가 오류: {type(e).__name__}")
            event.update(raw=raw, file_name=path.name, received_at=_kst(datetime.now(KST)))
            new = self.store.add_event(event)
        except ValueError as e:
            # BadAlert와 DB에 넣을 수 없는 글자. 파일 하나 때문에 뒤의 경보가 막히지 않게 치우고 계속한다
            self._set_aside(path, f"저장할 수 없음: {str(e)[:200]}", counts)
            return
        if new:
            counts.saved += 1
            log.info("저장: 경보 %s, 룰 %s, %s", event["alert_id"], event["rule_id"], event["kind"])
            if event["problem"]:
                log.warning("값을 확인할 경보: %s (%s)", event["alert_id"], event["problem"])
            path.unlink()
        elif self.store.raw_of(event["alert_id"]).rstrip() == raw.rstrip():
            path.unlink()
            counts.duplicate += 1
            log.info("이미 있는 경보: %s", event["alert_id"])
        else:
            self._set_aside(path, "같은 경보 id인데 내용이 다름", counts)

    def _set_aside(self, path: Path, why: str, counts: Counts) -> None:
        """DB에 없는 경보가 되므로 사람이 볼 수 있게 알림도 남긴다. 옮긴 뒤에 적으면 그 사이에 꺼졌을 때 알림이 빠진다."""
        put = _kst(datetime.fromtimestamp(path.stat().st_mtime, KST))  # 이름이 같은 다른 파일과 가른다
        body = f"[알림] 저장할 수 없는 경보 파일이 있음(error 폴더로 옮기며, 못 옮기면 inbox에 남음): {path.name[:80]}, {put} ({why})"
        self.store.add_notice({
            "created_at": _kst(datetime.now(KST)), "reason": "bad_file", "bundle": 1,
            "body": "".join(c if c.isprintable() else "?" for c in body),
        }, once=True)  # fmt: skip
        _move(path, self.error)
        counts.bad += 1
        log.warning("파일을 error로 옮김: %s (%s)", path.name, why)


def _move(path: Path, folder: Path) -> None:
    """파일을 옮긴다. 같은 이름이 있는데 내용이 다르면 덮어쓰지 않고 번호를 붙인다."""
    dest, n = folder / path.name, 0
    while dest.exists() and dest.read_bytes() != path.read_bytes():
        n += 1
        dest = folder / f"{path.name}.{n}"
    os.replace(path, dest)


def _text(value: object) -> str | None:
    """Wazuh는 null, 숫자, 참거짓을 모두 글자로 넘긴다. 글자 'null'은 없는 값으로 본다."""
    if not isinstance(value, str) or value in ("", "null"):
        return None
    # 짝이 없는 유니코드 조각은 SQLite에 넣을 수 없어 \udXXX 글자로 바꾼다. 원문은 raw에 그대로 있다
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def _name(value: object, full_log: str, key: str) -> str | None:
    """메신저의 계정이나 방 이름. 이름이 정말 null이면 원래 로그의 key 칸에 따옴표가 있는지로 가린다."""
    if value == "null":
        try:
            return "null" if json.loads(full_log)[key] == "null" else None
        except (ValueError, KeyError, TypeError, RecursionError):
            return None
    return _text(value)


def _count(value: object) -> int | None:
    # 아홉 자리까지만 받는다. 너무 큰 수는 SQLite에 넣을 수 없어 경보가 통째로 저장되지 않는다
    return int(value) if isinstance(value, str) and re.fullmatch(r"[0-9]{1,9}", value) else None


def _ip(value: object) -> str | None:
    # '%' 뒤에는 아무 글자나 올 수 있어(fe80::1%eth0) 받지 않는다. 차단할 수 있는 주소에는 없다
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) and "%" not in value else None
    except ValueError:
        return None


def _iso_time(value: object) -> datetime | None:
    try:
        t = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return t if t and t.tzinfo else None


def _log_time(kind: str, data: dict, full_log: str, local: tzinfo | None) -> datetime | None:
    """로그에 찍힌 시각. 갈래마다 정해진 자리에서만 읽는다. 다른 자리의 시각은 공격자가 적은 것일 수 있다."""
    if kind not in ("waf", "admin_login"):
        return _iso_time(data.get("ts"))
    try:
        if kind == "waf" and (m := ERROR_LOG_TIME.match(full_log)):
            # Apache 오류 로그에는 시간대가 없다. 웹 서버와 관리 서버의 시간대가 같다고 보고 경보의 것을 쓴다
            t = datetime.strptime(f"{m[3]} {m[1]}{m[2] or '.0'}", "%Y %b %d %H:%M:%S.%f")
            return t.replace(tzinfo=local) if local else None
        if kind == "admin_login" and (m := ACCESS_LOG_TIME.search(full_log)):
            return datetime.strptime(m[1], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        pass
    return None


def _kst(t: datetime | None) -> str | None:
    """길이가 늘 같은 한국 시간 글자. 끝이 모두 +09:00이라 글자로 비교해도 시각 순서가 된다."""
    if t is None:
        return None
    try:
        return t.astimezone(KST).isoformat(timespec="milliseconds")
    except OverflowError:
        return None
