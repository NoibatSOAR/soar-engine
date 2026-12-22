"""경보에서 판단에 쓸 값을 뽑는다. 판단과 조치는 하지 않는다."""

import ipaddress
import json
import re
from datetime import UTC, datetime, tzinfo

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
    """경보에서 판단에 쓸 값을 뽑는다. 못 뽑은 값은 None으로 두고 이유를 problem에 적는다."""
    rule_id = str(alert["rule"]["id"])
    kind = KINDS.get(rule_id, "unknown")
    data = alert.get("data")
    data = data if isinstance(data, dict) else {}
    full_log = alert.get("full_log")
    full_log = full_log if isinstance(full_log, str) else ""
    problems = []

    alerted = _iso_time(alert.get("timestamp"))
    occurred_at = _utc(_log_time(kind, data, full_log, alerted.tzinfo if alerted else None))
    alerted_at = _utc(alerted)
    if not alerted_at:
        problems.append("경보 시각 없음")
    if not occurred_at:
        problems.append("로그 시각 없음")

    out = {
        "alert_id": alert["id"],
        "rule_id": rule_id,
        "kind": kind,
        "target_type": None,
        "target_value": None,
        "actor": None,
        "src_ip": _text(data.get("srcip")) or _text(data.get("src_ip")),
        "room": None,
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
    if kind == "screen_release":
        # 이 룰만 칸의 뜻이 다르다. target이 풀린 계정이고 dstuser는 푼 사람이다
        out["target_type"] = "account"
        out["target_value"] = _name(data.get("target"), full_log, "target")
        out["actor"] = _name(data.get("dstuser"), full_log, "user")
        if not out["target_value"]:
            problems.append("풀린 계정 없음")
    out["problem"] = ", ".join(problems) or None
    return out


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


def _utc(t: datetime | None) -> str | None:
    """길이가 늘 같은 UTC 글자. 글자로 비교해도 시각 순서가 된다."""
    if t is None:
        return None
    try:
        return t.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except OverflowError:
        return None
