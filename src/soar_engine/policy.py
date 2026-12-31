"""policy.toml을 읽고 코드의 룰 목록(ingest.KINDS)과 맞는지 대조한다. 하나라도 어긋나면 엔진은 시작하지 않는다."""

import hashlib
import ipaddress
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from soar_engine.ingest import KINDS
from soar_engine.msgacct import NAME

MODES = ("observe", "respond")  # 관찰은 "미실행"으로 적기만 하고, 대응은 실제로 조치한다
NO_ACCOUNT_RULE = "102001"  # 로그인하지 않은 접속. 정지할 계정이 없어 알림만 할 수 있다

# 문서에 쓰라고 정해 둔 주소. 대응 모드의 예외 주소에 있으면 예시 파일을 그대로 쓴 것이다
EXAMPLE_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


class PolicyError(ValueError):
    """정책 파일이 틀림. problems에 고칠 것이 모두 들어 있다."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Policy:
    name: str
    version: str
    digest: str  # 파일 내용의 SHA-256 앞 12자리. 어떤 값으로 판단했는지 기록에 남긴다
    mode: str
    stale_after: timedelta
    notice_window: timedelta
    verify_attempts: int
    verify_interval_s: float
    ip_max_active: int
    ip_release_after: timedelta
    exempt_nets: tuple
    acl_id: str
    region: str
    repeat_count: int
    repeat_window: timedelta
    waf_action: str
    admin_login_action: str
    notify_only_rules: frozenset[str]
    max_suspend: int
    suspend_window: timedelta
    exempt_users: frozenset[str]
    api_host: str
    api_port: int
    api_ca_file: Path
    api_timeout_s: float
    warn_after: timedelta
    release_reasons: tuple[str, ...]

    @property
    def blocks_ip(self) -> bool:
        """IP를 막는 룰이 하나라도 있는지. 없으면 IP 차단 모듈이 필요 없다."""
        return "block" in (self.waf_action, self.admin_login_action)

    def covers(self, action: dict) -> bool:
        """이 조치가 지금 설정으로 읽고 풀 수 있는 곳에 있는지. IP는 네트워크 ACL과 리전이 같아야 한다.

        다른 ACL에 막은 것을 지금 ACL에서 찾으면 "없음"이 나와, 막혀 있는 것을 풀린 것으로 적게 된다.
        어느 ACL인지 적지 않던 때의 기록도 알 수 없으므로 False다.
        """
        return action["target_type"] != "ip" or (action["acl_id"], action["region"]) == (self.acl_id, self.region)


def _int(low: int, high: int) -> Callable[[object], str | None]:
    # True도 int라서 따로 거른다
    return lambda v: None if type(v) is int and low <= v <= high else f"{low}~{high}의 정수여야 함"


def _seconds(high: int) -> Callable[[object], str | None]:
    return lambda v: None if type(v) in (int, float) and 0 < v <= high else f"0보다 크고 {high} 이하인 수여야 함"


def _text(v: object) -> str | None:
    return None if isinstance(v, str) and v.strip() else "빈 글자가 아니어야 함"


def _maybe_text(v: object) -> str | None:
    return None if isinstance(v, str) else "글자여야 함"


def _host(v: object) -> str | None:
    # 끝에 붙은 공백처럼 눈에 띄지 않는 글자는 켜진 뒤 첫 조회에서야 오류가 된다
    part = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    good = isinstance(v, str) and (not v or re.fullmatch(rf"{part}(\.{part})*", v))
    if good and v and re.fullmatch(r"[0-9.]+", v):
        try:
            ipaddress.IPv4Address(v)
        except ValueError:
            good = False
    return None if good else "서버 이름이나 IPv4 주소여야 함"


def _like(pattern: str, example: str) -> Callable[[object], str | None]:
    # 비어 있어도 되는지는 모드에 따라 달라 _check_respond가 본다
    return lambda v: None if v == "" or isinstance(v, str) and re.fullmatch(pattern, v) else f"{example} 같은 모양이어야 함"


def _one_of(*allowed: str) -> Callable[[object], str | None]:
    return lambda v: None if v in allowed else f"{', '.join(allowed)} 가운데 하나여야 함"


def _list_of(kind: type) -> Callable[[object], str | None]:
    name = {int: "룰 번호", str: "글자"}[kind]
    return lambda v: None if isinstance(v, list) and all(type(i) is kind for i in v) else f"{name}의 목록이어야 함"


def _names(v: object) -> str | None:
    # 공백이나 대문자가 섞인 이름은 어느 계정과도 맞지 않아, 예외로 둔 줄 알고 정지된다
    if bad := _list_of(str)(v):
        return bad
    wrong = [n for n in v if not NAME.fullmatch(n)]
    return f"계정 이름이 될 수 없음: {', '.join(map(repr, wrong))}" if wrong else None


def _reasons(v: object) -> str | None:
    ok = isinstance(v, list) and v and all(isinstance(i, str) and i.strip() for i in v)
    return None if ok else "빈 글자가 없는 목록이어야 함"


# 파일에 있어야 하는 칸 전부. 빠지거나 더 있으면 시작하지 않는다. 칸 이름을 잘못 적은 것을 여기서 잡는다
FIELDS = {
    "name": _text,
    "version": _text,
    "mode": _one_of(*MODES),
    "alerts.stale_after_s": _int(1, 86400),
    "alerts.notice_window_s": _int(1, 86400),
    # 확인하는 동안에는 새 경보를 판단하지 못한다. 가장 길게 잡아도 경보가 오래된 것이 되는 5분(기본값)보다 짧아야 한다
    "verify.attempts": _int(1, 10),
    "verify.interval_s": _seconds(5),
    "ip.max_active": _int(1, 18),  # 네트워크 ACL의 규칙은 기본 20개까지고, 허용 규칙과 기본 거부 규칙이 둘을 쓴다
    "ip.release_after_min": _int(1, 10080),
    "ip.exempt_cidrs": _list_of(str),
    "ip.nacl.acl_id": _like(r"acl-([0-9a-f]{8}|[0-9a-f]{17})", "acl-0123456789abcdef0"),
    "ip.nacl.region": _like(r"[a-z]{2,4}(-[a-z]+)+-[0-9]{1,2}", "ap-northeast-2"),
    "ip.waf.rule_ids": _list_of(int),
    "ip.waf.repeat_count": _int(1, 1000),
    "ip.waf.repeat_window_s": _int(1, 86400),
    "ip.waf.action": _one_of("block", "notify"),
    "ip.admin_login.rule_id": _int(1, 999999),
    "ip.admin_login.action": _one_of("block", "notify"),
    "messenger.auto_suspend_rules": _list_of(int),
    "messenger.notify_only_rules": _list_of(int),
    "messenger.max_suspend": _int(1, 100),
    "messenger.suspend_window_s": _int(1, 86400),
    "messenger.exempt_users": _names,
    "messenger.api.host": _host,
    "messenger.api.port": _int(1, 65535),
    "messenger.api.ca_file": _maybe_text,
    "messenger.api.timeout_s": _seconds(10),
    "messenger.screen_release.rule_id": _int(1, 999999),
    "release.warn_after_min": _int(1, 10080),
    "release.reasons": _reasons,
}
TABLES = {path.rpartition(".")[0] for path in FIELDS} | {"ip", "messenger"}


def load(path: Path, mode: str | None = None) -> Policy:
    """파일을 읽어 확인한다. mode를 주면 파일에 적힌 모드 대신 쓴다. 틀리면 PolicyError."""
    try:
        raw = path.read_bytes()
        data = tomllib.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as e:  # TOMLDecodeError와 UnicodeDecodeError는 ValueError다
        raise PolicyError([f"파일을 읽지 못함: {e}"]) from e

    values = _flatten(data)
    if mode is not None:
        values["mode"] = mode
    problems = [f"{k}: 칸이 없음" for k in FIELDS if k not in values]
    for k, v in values.items():
        if k not in FIELDS:
            problems.append(f"{k}: 모르는 칸")
        elif bad := FIELDS[k](v):
            problems.append(f"{k}: {bad}")
    if problems:
        raise PolicyError(problems)

    problems += _check_rules(values)
    nets = []
    for cidr in values["ip.exempt_cidrs"]:
        try:
            nets.append(ipaddress.ip_network(cidr))
        except ValueError as e:
            problems.append(f"ip.exempt_cidrs: {e}")
    if values["mode"] == "respond":
        problems += _check_respond(values, nets)
    if problems:
        raise PolicyError(problems)

    return Policy(
        name=values["name"],
        version=values["version"],
        digest=hashlib.sha256(raw).hexdigest()[:12],
        mode=values["mode"],
        stale_after=timedelta(seconds=values["alerts.stale_after_s"]),
        notice_window=timedelta(seconds=values["alerts.notice_window_s"]),
        verify_attempts=values["verify.attempts"],
        verify_interval_s=values["verify.interval_s"],
        ip_max_active=values["ip.max_active"],
        ip_release_after=timedelta(minutes=values["ip.release_after_min"]),
        exempt_nets=tuple(nets),
        acl_id=values["ip.nacl.acl_id"],
        region=values["ip.nacl.region"],
        repeat_count=values["ip.waf.repeat_count"],
        repeat_window=timedelta(seconds=values["ip.waf.repeat_window_s"]),
        waf_action=values["ip.waf.action"],
        admin_login_action=values["ip.admin_login.action"],
        notify_only_rules=frozenset(map(str, values["messenger.notify_only_rules"])),
        max_suspend=values["messenger.max_suspend"],
        suspend_window=timedelta(seconds=values["messenger.suspend_window_s"]),
        exempt_users=frozenset(values["messenger.exempt_users"]),
        api_host=values["messenger.api.host"],
        api_port=values["messenger.api.port"],
        api_ca_file=path.parent / values["messenger.api.ca_file"],
        api_timeout_s=values["messenger.api.timeout_s"],
        warn_after=timedelta(minutes=values["release.warn_after_min"]),
        release_reasons=tuple(values["release.reasons"]),
    )


def _flatten(table: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in table.items():
        if "." in k:  # ["ip.waf"]처럼 점이 든 이름은 표 안의 칸과 같은 이름이 되어 그 값을 조용히 덮는다
            out[f'{prefix}"{k}"'] = v
            continue
        path = prefix + k
        # 표가 올 자리에 온 표만 펼친다. 값이 올 자리에 온 표는 그대로 두어 틀린 값으로 잡힌다
        if isinstance(v, dict) and path not in FIELDS:
            out.update(_flatten(v, path + ".") if path in TABLES else {path: v})
        else:
            out[path] = v
    return out


def _check_rules(values: dict) -> list[str]:
    """코드가 아는 룰이 정확히 한 자리에 한 번씩 있는지. 룰마다 값을 꺼내는 방법이 달라 자리도 정해져 있다."""
    places = {
        "ip.waf.rule_ids": ("waf", values["ip.waf.rule_ids"]),
        "ip.admin_login.rule_id": ("admin_login", [values["ip.admin_login.rule_id"]]),
        "messenger.auto_suspend_rules": ("messenger", values["messenger.auto_suspend_rules"]),
        "messenger.notify_only_rules": ("messenger", values["messenger.notify_only_rules"]),
        "messenger.screen_release.rule_id": ("screen_release", [values["messenger.screen_release.rule_id"]]),
    }
    problems, seen = [], {}
    for place, (kind, rules) in places.items():
        for rule in map(str, rules):
            if rule not in KINDS:
                problems.append(f"{place}: 코드가 모르는 룰 {rule}")
            elif KINDS[rule] != kind:
                problems.append(f"{place}: 룰 {rule}은 이 자리에 올 수 없음({KINDS[rule]})")
            elif rule in seen:
                problems.append(f"{place}: 룰 {rule}이 {seen[rule]}에도 있음")
            elif rule == NO_ACCOUNT_RULE and place != "messenger.notify_only_rules":
                problems.append(f"{place}: 룰 {rule}은 정지할 계정이 없어 notify_only_rules에만 올 수 있음")
            seen.setdefault(rule, place)
    return problems + [f"룰 {rule}({kind})이 어디에도 없음" for rule, kind in KINDS.items() if rule not in seen]


def _check_respond(values: dict, nets: list) -> list[str]:
    """대응 모드에서만 보는 것. 실제로 막기 전에 빈 값과 예시 값을 거른다."""
    problems = [
        f"ip.exempt_cidrs: 예시 주소 {n}이 남아 있음. 실제 예외 주소로 바꿔야 함"
        for n in nets
        if n.version == 4 and any(n.overlaps(x) for x in EXAMPLE_NETS) and n.prefixlen >= 24
    ]
    need = ["messenger.api.host", "messenger.api.ca_file"]
    if "block" in (values["ip.waf.action"], values["ip.admin_login.action"]):
        need += ["ip.nacl.acl_id", "ip.nacl.region"]
    return problems + [f"{k}: 대응 모드에서는 비울 수 없음" for k in need if not values[k].strip()]
