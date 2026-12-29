"""외부 IP의 조회, 차단, 확인, 해제. AWS 네트워크 ACL에 인바운드 거부 규칙을 넣고 뺀다.

모듈의 약속(blocker.BlockModule)과 같은 모양이다. 요청을 다시 보내지 않는다. 다시 보내는 일은 엔진이 정한다.
boto3가 알아서 다시 보내면, 막힌 뒤에 간 두 번째 요청이 "번호가 이미 있음"으로 거절되어 막은 것을 실패로 적게 된다.
오류는 코드나 종류만 남긴다. AWS의 오류 문장에는 계정 번호가 든 ARN이 들어 있다.
"""

import ipaddress

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionError,
    ConnectTimeoutError,
    EndpointConnectionError,
    HTTPClientError,
    NoCredentialsError,
    SSLError,
)
from botocore.parsers import ResponseParserError

from soar_engine.blocker import Result

NUMBERS = range(10, 51)  # 엔진만 쓰는 규칙 번호. 사람은 이 번호를 쓰지 않는다
RULE_LIMIT = 20  # 한 방향의 규칙 수 상한(AWS 기본값). 맨 끝의 기본 거부 규칙도 센다
CONNECT_TIMEOUT_S, READ_TIMEOUT_S = 2, 5

TAKEN, GONE = "NetworkAclEntryAlreadyExists", "InvalidNetworkAclEntry.NotFound"
# AWS가 규칙을 바꾸기 전에 거절하는 오류. 이 밖의 실패는 바뀌었는지 알 수 없다
REFUSED = {
    TAKEN, GONE, "NetworkAclEntryLimitExceeded", "InvalidNetworkAclID.NotFound", "InvalidNetworkAclId.Malformed",
    "UnauthorizedOperation", "AuthFailure", "InvalidClientTokenId", "SignatureDoesNotMatch", "RequestExpired",
    "OptInRequired", "RequestLimitExceeded",
}  # fmt: skip
# 기다렸다 다시 하면 될 수 있는 오류. AWS 안의 오류(5xx)와 연결 실패도 그렇다.
# 번호가 이미 있다는 것은 방금 막은 다른 IP가 조회에 아직 안 보인 것이라, 다시 조회하면 다음 번호를 받는다
AGAIN = {TAKEN, "RequestLimitExceeded"}
NOT_SENT = (EndpointConnectionError, ConnectTimeoutError, NoCredentialsError)


class _Failed(Exception):
    """요청이 실패함. unchanged는 바뀐 것이 없다고 확실한지, again은 다시 하면 될 수 있는지다."""

    def __init__(self, error: str, unchanged: bool, again: bool = False):
        super().__init__(error)
        self.error, self.unchanged = error, unchanged
        self.retry_after = 0.0 if again else None  # AWS는 기다릴 시간을 알려 주지 않는다. 엔진이 정한 간격을 쓴다


def connect(acl_id: str, region: str) -> "NetworkAcl":
    """AWS에 요청을 보내지 않는다. 자격증명이 없으면 공격이 온 뒤가 아니라 지금 알 수 있게 ValueError."""
    session = boto3.Session(region_name=region)
    if session.get_credentials() is None:
        raise ValueError("AWS 자격증명을 찾지 못함")
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_S, read_timeout=READ_TIMEOUT_S, retries={"total_max_attempts": 1}
    )  # fmt: skip
    return NetworkAcl(session.client("ec2", config=config), acl_id)


class NetworkAcl:
    def __init__(self, ec2, acl_id: str):
        self._ec2, self._acl_id = ec2, acl_id

    def lookup(self, target: str) -> Result:
        if not _is_public(target):
            return Result("unreadable", error="공인 IPv4 주소가 아님")
        try:
            rules = self._rules()
        except _Failed as e:
            return Result("unreadable", error=e.error, retry_after=e.retry_after)
        # 번호가 작은 규칙부터 맞춰 보므로, 이 주소를 허용하는 규칙보다 뒤에 있는 거부는 막지 못한다
        allowed_at = next((n for n, r in rules.items() if _allows(r, target)), max(rules))
        for n, rule in rules.items():
            if n < allowed_at and _denies(rule, target):
                return Result("blocked", rule_number=n)
        if len(rules) >= RULE_LIMIT:
            return Result("no_free_number", error=f"규칙이 {len(rules)}개라 더 넣을 수 없음")
        free = next((n for n in NUMBERS if n not in rules and n < allowed_at), None)
        if free is None:
            return Result("no_free_number", error=f"{NUMBERS[0]}~{NUMBERS[-1]}번에 막을 수 있는 빈 번호가 없음")
        return Result("not_blocked", free_number=free)

    def block(self, target: str, rule_number: int | None) -> Result:
        if wrong := _wrong(target, rule_number):
            return Result("refused", error=wrong)
        try:
            self._ask(
                "create_network_acl_entry",
                RuleNumber=rule_number, Egress=False, RuleAction="deny", Protocol="-1", CidrBlock=f"{target}/32",
            )  # fmt: skip
        except _Failed as e:
            if e.error == TAKEN and self.lookup(target).status == "blocked":
                return Result("already_present")
            return Result("refused", error=e.error, retry_after=e.retry_after) if e.unchanged else Result("no_answer", error=e.error)
        return Result("accepted")

    def check(self, target: str, rule_number: int | None) -> Result:
        """공격이 멈췄는지는 관제 서버에서 볼 수 없으므로 cleared는 비워 둔다."""
        if wrong := _wrong(target, rule_number):
            return Result("unreadable", error=wrong)
        try:
            rule = self._rules().get(rule_number)
        except _Failed as e:
            return Result("unreadable", error=e.error)
        return Result("present" if rule and _denies(rule, target) else "absent")

    def release(self, target: str, rule_number: int | None) -> Result:
        """그 번호가 이 주소의 거부 규칙일 때만 지운다. AWS는 번호만 받고 지우므로 먼저 읽어 견준다."""
        if wrong := _wrong(target, rule_number):
            return Result("refused", error=wrong)
        try:
            rule = self._rules().get(rule_number)
        except _Failed as e:
            return Result("refused", error=e.error)  # 읽기만 했으니 바뀐 것이 없다
        if rule is None:
            return Result("already_absent")
        if not _denies(rule, target):
            return Result("mismatch", error=f"{rule_number}번이 다른 규칙임")
        try:
            self._ask("delete_network_acl_entry", RuleNumber=rule_number, Egress=False)
        except _Failed as e:
            if e.error == GONE:  # 읽은 뒤에 남이 먼저 지웠다
                return Result("already_absent")
            return Result("refused" if e.unchanged else "no_answer", error=e.error)
        return Result("accepted")

    def _rules(self) -> dict[int, dict]:
        """인바운드 규칙 전부. 번호순이고 번호로 찾는다."""
        answer = self._ask("describe_network_acls", NetworkAclIds=[self._acl_id])
        try:
            (acl,) = answer["NetworkAcls"]
            inbound = {r["RuleNumber"]: r for r in acl["Entries"] if not r["Egress"]}
        except (KeyError, ValueError):
            inbound = {}
        if not inbound:  # 기본 거부 규칙은 지울 수 없어 늘 하나는 있다. 비었으면 풀린 것이 아니라 못 읽은 것이다
            raise _Failed("모르는 응답", unchanged=False)
        return dict(sorted(inbound.items()))

    def _ask(self, name: str, **params: object) -> dict:
        """요청 하나. 실패하면 _Failed. 원래 오류의 문장이 로그에 따라 나오지 않게 끊는다."""
        key = {} if "NetworkAclIds" in params else {"NetworkAclId": self._acl_id}
        try:
            return getattr(self._ec2, name)(**key, **params)
        except ClientError as e:
            code = str(e.response.get("Error", {}).get("Code") or "모르는 오류")[:80]
            http = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            again = code in AGAIN or type(http) is int and http >= 500
            raise _Failed(code, unchanged=code in REFUSED, again=again) from None
        except (BotoCoreError, ResponseParserError) as e:
            again = isinstance(e, (ConnectionError, HTTPClientError)) and not isinstance(e, SSLError)
            raise _Failed(type(e).__name__, unchanged=isinstance(e, NOT_SENT), again=again) from None


def _is_public(target: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(target)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast  # is_global은 멀티캐스트에도 참이다


def _wrong(target: str, rule_number: int | None) -> str:
    """보내기 전에 거를 이유. 문제가 없으면 빈 글자."""
    if rule_number not in NUMBERS:
        return f"규칙 번호가 {NUMBERS[0]}~{NUMBERS[-1]}번이 아님"
    return "" if _is_public(target) else "공인 IPv4 주소가 아님"


def _denies(rule: dict, target: str) -> bool:
    """이 주소 하나를 모든 프로토콜에서 막는 규칙인지. 엔진이 넣는 규칙과 같은 모양이다."""
    return (rule.get("RuleAction"), rule.get("Protocol"), rule.get("CidrBlock")) == ("deny", "-1", f"{target}/32")


def _allows(rule: dict, target: str) -> bool:
    cidr = rule.get("CidrBlock")  # IPv6 규칙에는 없다
    return rule.get("RuleAction") == "allow" and bool(cidr) and ipaddress.ip_address(target) in ipaddress.ip_network(cidr)
