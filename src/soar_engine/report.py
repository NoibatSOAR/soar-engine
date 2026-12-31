"""대응 기록 HTML 보고서 생성.

내보낸 엔진 DB 사본(읽기 전용)과 수동으로 모은 증거 파일·해시 목록을 읽어
한 페이지로 이어지는 단일 HTML 보고서로 만든다. 원본 DB와 증거 파일은 바꾸지 않는다.
화면은 templates/report.html.j2와 report.css에 있다.
"""

import hashlib
import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from soar_engine.store import KST, is_ours, stamp

if TYPE_CHECKING:
    from jinja2 import Environment

RULE_NAMES = {
    "100001": "웹 방화벽 공격 탐지 (막지 않음)",
    "100002": "웹 방화벽 공격 탐지 및 차단",
    "100150": "관리자 로그인 반복 실패",
    "102001": "메신저 로그인 없는 접속",
    "102002": "메신저 구성원 외 방 기록 요청",
    "102003": "메신저 보낸 사람 이름 위조",
    "102050": "메신저 방 번호 대입",
    "102005": "메신저 관리자 화면 정지 해제",
}

KIND_NAMES = {
    "waf": "웹 방화벽",
    "admin_login": "관리자 로그인",
    "messenger": "메신저",
    "screen_release": "화면 해제",
    "unknown": "미분류",
}

OUTCOME_NAMES = {
    "act": "자동 조치",
    "would_act": "미실행(관찰)",
    "notify": "알림",
    "record": "기록",
}

STATE_NAMES = {
    "would_act": "미실행",
    "planned": "예정",
    "requested": "요청함",
    "active": "조치됨",
    "failed": "실패",
    "unknown": "결과 불명",
    "releasing": "해제 요청함",
    "released": "풀림",
}

TARGET_NAMES = {
    "ip": "IP 차단",
    "account": "계정 정지",
}

TARGET_TYPE_NAMES = {
    "ip": "IP 주소",
    "account": "메신저 계정",
}

RELEASE_PATH_NAMES = {
    "command": "명령(noibatctl)",
    "screen": "관리자 화면",
    "outside": "엔진 밖 해제",
    "expired": "시간 만료(자동)",
}

MANUAL_PATH_NAMES = {
    "command": "수동 해제 (noibatctl)",
    "screen": "관리자 화면 해제",
    "outside": "엔진 밖 해제",
}

REASON_NAMES = {
    "repeat": "반복 조건 충족",
    "rule": "단건 조치 규칙",
    "below_repeat": "반복 횟수 미달",
    "stale": "오래됐거나 실행 전 경보",
    "exempt": "예외 대상",
    "limit": "조치 상한 도달",
    "already": "이미 조치함",
    "still_after": "조치 뒤 재탐지",
    "released_outside": "엔진 밖 해제 확인",
    "screen_release": "화면 정지 해제",
    "before_release": "풀기 전 경보",
    "no_login": "로그인 없는 접속",
    "by_policy": "정책에서 알림만 지정",
    "bad_target": "잘못된 대상",
    "no_target": "대상 없음",
    "no_request_id": "요청 식별자 없음",
    "no_time": "시각 없음",
    "unknown_rule": "모르는 룰",
    "state_unreadable": "상태 확인 못 함",
    "error": "처리 오류",
}

TIMELINE_NAMES = {
    "engine_start": "엔진 시작",
    "run_start": "실행 시작",
    "replay": "다시 판단",
    **STATE_NAMES,
}

SHA256_LINE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")


class ReportError(ValueError):
    """보고서를 만들 수 없는 입력 오류."""


@dataclass(frozen=True)
class EvidenceItem:
    category: str
    name: str
    size: int | None
    modified_at: str | None
    sha256: str | None
    expected_sha256: str | None
    status: str  # verified, mismatch, computed, missing, hash_only
    note: str = ""


@dataclass(frozen=True)
class ReportData:
    source: Path
    run: dict
    generated_at: str
    policies: list[str]
    decisions: list[dict]
    actions: list[dict]
    timeline: list[dict]
    notices: list[dict]
    evidence: list[EvidenceItem]
    undecided_count: int


def load_data(
    source: Path,
    run_id: int | None = None,
    evidence_paths: list[Path] | None = None,
) -> ReportData:
    """내보낸 DB 사본(읽기 전용)과 증거 경로를 읽어 보고서용 데이터를 구성한다."""
    if not source.is_file():
        raise ReportError(f"원본 DB가 없음: {source}")
    with_wal = source.with_name(source.name + "-wal")
    if with_wal.exists() and with_wal.stat().st_size:
        raise ReportError(f"엔진이 쓰고 있는 DB로 보임({with_wal.name}이 있음). 내보낸 사본을 써야 함")
    if not is_ours(source):
        raise ReportError(f"엔진의 DB가 아님: {source}")

    # immutable=1로 열면 원본 DB 옆에 -wal/-shm 파일을 만들지 않아 해시가 유지된다
    con = sqlite3.connect(source.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        runs = _rows(con, "SELECT * FROM runs ORDER BY run_id")
        if not runs:
            raise ReportError("DB에 테스트 실행(runs) 기록이 없음")
        if run_id is None:
            run = runs[-1]
        else:
            run = next((r for r in runs if r["run_id"] == run_id), None)
            if not run:
                available = ", ".join(str(r["run_id"]) for r in runs)
                raise ReportError(f"실행 번호 {run_id}이(가) 없음 (가능한 번호: {available})")

        next_run = next((r for r in runs if r["run_id"] > run["run_id"]), None)
        decisions = _rows(
            con,
            "SELECT d.*, e.seq AS event_seq, e.rule_id, e.kind, e.target_type, e.target_value,"
            " e.actor, e.src_ip, e.room, e.allowed, e.returned, e.request_id,"
            " e.occurred_at, e.alerted_at, e.received_at, e.problem"
            " FROM decisions d JOIN events e ON e.alert_id = d.alert_id"
            " WHERE d.run_id = ? ORDER BY e.seq",
            (run["run_id"],),
        )
        actions = _rows(con, "SELECT * FROM actions WHERE run_id = ? ORDER BY action_id", (run["run_id"],))
        action_ids = {a["action_id"] for a in actions}
        alert_ids = {d["alert_id"] for d in decisions}

        timeline = _load_timeline(con, run, next_run, action_ids)
        notices = _load_notices(con, run, next_run, action_ids, alert_ids)
        undecided = con.execute(
            "SELECT count(*) FROM events e WHERE NOT EXISTS (SELECT 1 FROM decisions d WHERE d.alert_id = e.alert_id)"
        ).fetchone()[0]
    finally:
        con.close()

    policies = sorted({d["policy"] for d in decisions if d.get("policy")})
    evidence = collect_evidence(source, evidence_paths or [])
    return ReportData(
        source=source,
        run=run,
        generated_at=stamp(),
        policies=policies,
        decisions=decisions,
        actions=actions,
        timeline=timeline,
        notices=notices,
        evidence=evidence,
        undecided_count=undecided,
    )


def _rows(con: sqlite3.Connection, sql: str, args: tuple = ()) -> list[dict]:
    cur = con.execute(sql, args)
    names = [d[0] for d in cur.description]
    return [dict(zip(names, row, strict=True)) for row in cur]


def _load_timeline(
    con: sqlite3.Connection, run: dict, next_run: dict | None, action_ids: set[int]
) -> list[dict]:
    """선택한 실행에 속하는 타임라인만 추린다."""
    all_rows = _rows(con, "SELECT * FROM timeline ORDER BY seq")
    start_prefix = f"{run['run_id']}. "
    next_prefix = f"{next_run['run_id']}. " if next_run else None
    start_seq = next(
        (r["seq"] for r in all_rows if r["what"] == "run_start" and (r["detail"] or "").startswith(start_prefix)),
        None,
    )
    end_seq = (
        next(
            (r["seq"] for r in all_rows if r["what"] == "run_start" and (r["detail"] or "").startswith(next_prefix)),
            None,
        )
        if next_prefix
        else None
    )

    out = []
    for row in all_rows:
        aid = row["action_id"]
        if aid is not None:
            if aid in action_ids:
                out.append(row)
            continue
        if start_seq is not None:
            if row["seq"] >= start_seq and (end_seq is None or row["seq"] < end_seq):
                out.append(row)
        else:
            if row["at"] >= run["started_at"] and (next_run is None or row["at"] < next_run["started_at"]):
                out.append(row)
    return out


def _load_notices(
    con: sqlite3.Connection,
    run: dict,
    next_run: dict | None,
    action_ids: set[int],
    alert_ids: set[str],
) -> list[dict]:
    """선택한 실행의 알림을 읽는다. 알림 보내기 기능 전의 옛 DB도 읽을 수 있다."""
    cols = {r[1] for r in con.execute("PRAGMA table_info(notices)")}
    all_rows = _rows(con, "SELECT * FROM notices ORDER BY notice_id")
    out = []
    for row in all_rows:
        for extra in ("sent_as", "message_id", "skipped"):
            if extra not in cols:
                row[extra] = None
        if row["action_id"] is not None:
            if row["action_id"] in action_ids:
                out.append(row)
        elif row["alert_id"] is not None:
            if row["alert_id"] in alert_ids:
                out.append(row)
        elif row["created_at"] >= run["started_at"] and (
            next_run is None or row["created_at"] < next_run["started_at"]
        ):
            out.append(row)
    return out


def collect_evidence(source: Path, evidence_paths: list[Path]) -> list[EvidenceItem]:
    """엔진 DB 사본과 수동 수집 증거 경로를 점검해 무결성 목록을 만든다."""
    source_resolved = source.resolve()
    db_item = _inspect_file(source, "엔진 DB", source.name)
    extras: list[EvidenceItem] = []
    seen_files: set[Path] = {source_resolved}

    for path in evidence_paths:
        if not path.exists():
            raise ReportError(f"증거 경로가 없음: {path}")
        if path.is_dir():
            db_item, found = _inspect_dir(path, source_resolved, db_item, seen_files)
            extras.extend(found)
        elif path.is_file():
            if path.suffix.lower() == ".sha256":
                db_item, found = _inspect_manifest(path, source_resolved, db_item, seen_files)
                extras.extend(found)
            else:
                resolved = path.resolve()
                if resolved not in seen_files:
                    seen_files.add(resolved)
                    extras.append(_inspect_file(path, "수동 증거", path.name))
        else:
            raise ReportError(f"일반 파일이나 폴더가 아님: {path}")
    return [db_item, *extras]


def _sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _mtime_kst(path: Path) -> str:
    return stamp(datetime.fromtimestamp(path.stat().st_mtime, KST))


def _parse_manifest(path: Path) -> list[tuple[str, str]]:
    """sha256sum 형식의 해시 목록 파일을 읽는다."""
    entries: list[tuple[str, str]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = SHA256_LINE.match(line)
        if not m:
            raise ReportError(f"해시 파일 형식이 맞지 않음: {path.name}:{lineno}")
        entries.append((m[1].lower(), m[2].strip()))
    return entries


def _safe_child(base: Path, rel: str) -> Path:
    """해시 파일에 적힌 상대 경로가 기준 폴더 밖을 벗어나지 않는지 확인한다."""
    root = base.resolve()
    target = (root / Path(rel.replace("\\", "/"))).resolve()
    if not target.is_relative_to(root):
        raise ReportError(f"해시 파일 경로가 기준 폴더 밖을 가리킴: {rel}")
    return target


def _inspect_file(path: Path, category: str, label: str) -> EvidenceItem:
    actual = _sha256_file(path)
    size = path.stat().st_size
    mtime = _mtime_kst(path)
    sidecar = path.with_name(path.name + ".sha256")
    if sidecar.is_file():
        entries = _parse_manifest(sidecar)
        expected = next((h for h, name in entries if Path(name).name == path.name), None)
        if expected is not None:
            status = "verified" if actual == expected else "mismatch"
            note = f"{sidecar.name} 대조"
            return EvidenceItem(category, label, size, mtime, actual, expected, status, note)
    return EvidenceItem(category, label, size, mtime, actual, None, "computed", "직접 계산")


def _verify_db_item(db_item: EvidenceItem, expected: str, mf_name: str) -> EvidenceItem:
    if db_item.status != "computed":
        return db_item
    status = "verified" if db_item.sha256 == expected else "mismatch"
    return EvidenceItem(
        db_item.category,
        db_item.name,
        db_item.size,
        db_item.modified_at,
        db_item.sha256,
        expected,
        status,
        f"{mf_name} 대조",
    )


def _inspect_manifest(
    manifest: Path, source_resolved: Path, db_item: EvidenceItem, seen_files: set[Path]
) -> tuple[EvidenceItem, list[EvidenceItem]]:
    entries = _parse_manifest(manifest)
    if not entries:
        raise ReportError(f"해시 파일에 항목이 없음: {manifest}")
    out: list[EvidenceItem] = []
    for expected, rel in entries:
        target = _safe_child(manifest.parent, rel)
        if target == source_resolved:
            db_item = _verify_db_item(db_item, expected, manifest.name)
            continue
        if target.is_file():
            if target in seen_files:
                continue
            seen_files.add(target)
            actual = _sha256_file(target)
            status = "verified" if actual == expected else "mismatch"
            note = f"{manifest.name} 대조"
            out.append(EvidenceItem("수동 증거", rel, target.stat().st_size, _mtime_kst(target), actual, expected, status, note))
        else:
            out.append(EvidenceItem("수동 증거", rel, None, None, None, expected, "hash_only", f"{manifest.name} 기록(파일 미동봉)"))
    return db_item, out


def _inspect_dir(
    folder: Path, source_resolved: Path, db_item: EvidenceItem, seen_files: set[Path]
) -> tuple[EvidenceItem, list[EvidenceItem]]:
    root = folder.resolve()
    manifests = sorted(p for p in root.rglob("*.sha256") if p.is_file())
    expected_map: dict[str, tuple[str, str]] = {}
    for mf in manifests:
        mf_rel = mf.relative_to(root).as_posix()
        for digest, rel in _parse_manifest(mf):
            target = _safe_child(mf.parent, rel)
            if not target.is_relative_to(root):
                raise ReportError(f"해시 파일 경로가 기준 폴더 밖을 가리킴: {rel}")
            key = target.relative_to(root).as_posix()
            expected_map[key] = (digest, mf_rel)

    manifest_set = set(manifests)
    files = sorted(p for p in root.rglob("*") if p.is_file() and p not in manifest_set)
    seen_rel: set[str] = set()
    out: list[EvidenceItem] = []
    for f in files:
        resolved = f.resolve()
        rel = f.relative_to(root).as_posix()
        seen_rel.add(rel)
        if resolved == source_resolved:
            if rel in expected_map:
                expected, mf_name = expected_map[rel]
                db_item = _verify_db_item(db_item, expected, mf_name)
            continue
        if resolved in seen_files:
            continue
        seen_files.add(resolved)
        actual = _sha256_file(f)
        size = f.stat().st_size
        mtime = _mtime_kst(f)
        if rel in expected_map:
            expected, mf_name = expected_map[rel]
            status = "verified" if actual == expected else "mismatch"
            out.append(EvidenceItem("수동 증거", rel, size, mtime, actual, expected, status, f"{mf_name} 대조"))
        else:
            out.append(EvidenceItem("수동 증거", rel, size, mtime, actual, None, "computed", f"{folder.name}/ 직접 계산"))

    for rel, (expected, mf_name) in sorted(expected_map.items()):
        if rel not in seen_rel:
            out.append(EvidenceItem("수동 증거", rel, None, None, None, expected, "missing", f"{mf_name}에 있으나 파일 없음"))
    return db_item, out


def _fmt_bytes(size: int | None) -> str:
    if size is None:
        return "-"
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"


def _seconds_between(start: str | None, end: str | None) -> float | None:
    if not start or not end:
        return None
    try:
        delta = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
    except ValueError:
        return None
    return delta if delta >= 0 else None


def _fmt_seconds(delta: float | None) -> str:
    if delta is None:
        return "-"
    if delta < 60:
        return f"{delta:.1f}초"
    minutes, seconds = divmod(delta, 60)
    return f"{int(minutes)}분 {seconds:.1f}초"


def _fmt_duration(start: str | None, end: str | None) -> str:
    return _fmt_seconds(_seconds_between(start, end))


def _fmt_time(ts: str | None) -> str:
    if not ts:
        return "-"
    return ts.replace("T", " ").replace("+09:00", "")


def _extract_iocs(decisions: list[dict], actions: list[dict]) -> list[dict]:
    """탐지 판단과 조치에서 대상(IP·계정)별 추출 지표 요약을 만든다."""
    by_target: dict[tuple[str, str], dict] = {}
    for d in decisions:
        tt, tv = d.get("target_type"), d.get("target_value")
        if not tt or not tv:
            continue
        key = (tt, tv)
        at = d.get("alerted_at") or d.get("received_at") or ""
        entry = by_target.setdefault(
            key,
            {
                "target_type": tt,
                "target_value": tv,
                "count": 0,
                "rules": set(),
                "first_at": at,
                "last_at": at,
                "last_outcome": d["outcome"],
                "last_reason": d["reason"],
                "actions": [],
            },
        )
        entry["count"] += 1
        entry["rules"].add(d["rule_id"])
        if at and (not entry["first_at"] or at < entry["first_at"]):
            entry["first_at"] = at
        if at and at >= entry["last_at"]:
            entry["last_at"] = at
            entry["last_outcome"] = d["outcome"]
            entry["last_reason"] = d["reason"]

    for a in actions:
        key = (a["target_type"], a["target_value"])
        entry = by_target.setdefault(
            key,
            {
                "target_type": a["target_type"],
                "target_value": a["target_value"],
                "count": 0,
                "rules": set(),
                "first_at": a.get("first_alert_at") or "",
                "last_at": a.get("confirmed_at") or a.get("planned_at") or "",
                "last_outcome": "act",
                "last_reason": "",
                "actions": [],
            },
        )
        entry["actions"].append(a)

    return sorted(
        by_target.values(),
        key=lambda item: (0 if item["actions"] else 1, -item["count"], item["target_type"], item["target_value"]),
    )


def _extract_manual_events(decisions: list[dict], actions: list[dict]) -> list[dict]:
    """분석가 수동 해제·화면 해제·엔진 밖 해제 이력을 시간순으로 모은다."""
    items: list[dict] = []
    covered_action_ids: set[int] = set()

    for a in actions:
        path = a.get("release_path")
        if path in MANUAL_PATH_NAMES and a.get("released_at"):
            covered_action_ids.add(a["action_id"])
            extra = f"규칙 {a['rule_number']}번" if a.get("rule_number") is not None else TARGET_NAMES.get(a["target_type"], a["target_type"])
            items.append(
                {
                    "at": a["released_at"],
                    "kind": MANUAL_PATH_NAMES[path],
                    "tone": "info" if path == "command" else ("warn" if path == "outside" else "ok"),
                    "ref": f"A-{a['action_id']}",
                    "target": a["target_value"],
                    "actor": a.get("released_by") or "-",
                    "reason": a.get("release_reason") or "-",
                    "note": extra,
                }
            )

    for d in decisions:
        if d.get("kind") != "screen_release":
            continue
        if d.get("action_id") in covered_action_ids:
            continue
        items.append(
            {
                "at": d.get("alerted_at") or d.get("decided_at") or "",
                "kind": "관리자 화면 해제 (엔진 외)",
                "tone": "muted",
                "ref": f"A-{d['action_id']}" if d.get("action_id") else "-",
                "target": d.get("target_value") or "-",
                "actor": d.get("actor") or "-",
                "reason": d.get("detail") or REASON_NAMES.get(d["reason"], d["reason"]),
                "note": f"경보 {d['alert_id']}",
            }
        )

    return sorted(items, key=lambda item: item["at"])


def _action_notes(action: dict) -> list[str]:
    """조치 표의 비고 칸에 적을 말들."""
    try:
        alert_ids = json.loads(action["alert_ids"])
    except ValueError:
        alert_ids = []
    if not isinstance(alert_ids, list):
        alert_ids = []
    notes = [f"근거 경보 {len(alert_ids)}건"]
    if alert_ids:
        shown = ", ".join(str(x) for x in alert_ids[:5])
        more = f" 외 {len(alert_ids) - 5}건" if len(alert_ids) > 5 else ""
        notes[0] += f" ({shown}{more})"
    if action.get("acl_id"):  # 이 칸이 생기기 전의 옛 DB도 읽는다
        notes.append(f"ACL: {action['acl_id']}" + (f" ({action['region']})" if action.get("region") else ""))
    if action["before_state"]:
        notes.append(f"조치 전: {action['before_state']}")
    if action["error"]:
        notes.append(f"오류: {action['error']}")
    return notes


def _mode(data: ReportData) -> str:
    """이 실행이 관찰(observe)인지 대응(respond)인지. 기록만으로 알 수 없으면 unknown."""
    states = {a["state"] for a in data.actions}
    if states - {"would_act"}:
        return "respond"
    modes = {
        t["detail"].split(",")[0].strip() for t in data.timeline if t["what"] == "engine_start" and t["detail"]
    }
    replayed = any(t["what"] == "replay" for t in data.timeline)
    if states or replayed or modes == {"모드 observe"}:
        return "observe"
    return "respond" if "모드 respond" in modes else "unknown"


def _timing(actions: list[dict]) -> dict | None:
    """대응에 걸린 시간(초). 확인까지 끝난 조치가 없으면 None."""
    detect = [s for a in actions if (s := _seconds_between(a["first_alert_at"], a["confirmed_at"])) is not None]
    plan = [s for a in actions if (s := _seconds_between(a["planned_at"], a["confirmed_at"])) is not None]
    if not detect:
        return None
    return {
        "detect_avg": sum(detect) / len(detect),
        "detect_min": min(detect),
        "detect_max": max(detect),
        "plan_avg": sum(plan) / len(plan) if plan else None,
    }


def _view(data: ReportData, title: str | None) -> dict:
    """템플릿에 넘길 값을 만든다. 세고 평균 내는 일은 여기서 하고, 어떻게 보일지는 템플릿이 정한다."""
    real = [a for a in data.actions if a["state"] != "would_act"]
    real_types = Counter(a["target_type"] for a in real)
    would_types = Counter(a["target_type"] for a in data.actions if a["state"] == "would_act")

    by_rule: dict[tuple[str, str], Counter] = {}
    for d in data.decisions:
        by_rule.setdefault((d["rule_id"], d["kind"]), Counter())[d["outcome"]] += 1
    by_reason = Counter((d["outcome"], d["reason"]) for d in data.decisions)

    sent = sum(1 for n in data.notices if n["sent_at"])
    skipped = sum(1 for n in data.notices if not n["sent_at"] and n["skipped"])
    evidence_counts = Counter(e.status for e in data.evidence)

    return {
        "title": title or f"Noibat 대응 기록 보고서 — {data.run['name']}",
        "data": data,
        "run": data.run,
        "mode": _mode(data),
        "outcomes": Counter(d["outcome"] for d in data.decisions),
        "rules": [
            {"rule_id": rule_id, "kind": kind, "total": counts.total(), "outcomes": counts}
            for (rule_id, kind), counts in sorted(by_rule.items())
        ],
        "reasons": [
            {"outcome": outcome, "reason": reason, "total": total}
            for (outcome, reason), total in by_reason.most_common()
        ],
        "iocs": _extract_iocs(data.decisions, data.actions),
        "states": Counter(a["state"] for a in data.actions),
        "real_total": len(real),
        "real_ip": real_types["ip"],
        "real_account": real_types["account"],
        "would_total": would_types.total(),
        "would_ip": would_types["ip"],
        "would_account": would_types["account"],
        "timing": _timing(real),
        "manual_items": _extract_manual_events(data.decisions, data.actions),
        "notices_sent": sent,
        "notices_skipped": skipped,
        "notices_unsent": len(data.notices) - sent - skipped,
        "evidence_counts": evidence_counts,
        "evidence_bad": evidence_counts["mismatch"] + evidence_counts["missing"],
    }


def _environment() -> "Environment":
    """템플릿을 읽는 Jinja2 환경. 보고서를 만들 때만 불러와, Jinja2가 없는 곳에서도 다른 명령은 쓸 수 있다."""
    try:
        from jinja2 import Environment, PackageLoader, StrictUndefined
    except ImportError as e:
        raise ReportError(f"보고서를 만들려면 Jinja2가 있어야 함(pip install jinja2): {e}") from e

    env = Environment(
        loader=PackageLoader("soar_engine"),
        autoescape=True,  # 경보에서 온 값이 HTML 태그로 읽히지 않는다
        undefined=StrictUndefined,  # 템플릿에 없는 이름을 쓰면 빈칸으로 넘어가지 않고 멈춘다
        finalize=lambda value: "-" if value is None else value,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters.update(bytes=_fmt_bytes, seconds=_fmt_seconds, when=_fmt_time)
    env.globals.update(
        RULE_NAMES=RULE_NAMES,
        KIND_NAMES=KIND_NAMES,
        OUTCOME_NAMES=OUTCOME_NAMES,
        STATE_NAMES=STATE_NAMES,
        TARGET_NAMES=TARGET_NAMES,
        TARGET_TYPE_NAMES=TARGET_TYPE_NAMES,
        RELEASE_PATH_NAMES=RELEASE_PATH_NAMES,
        REASON_NAMES=REASON_NAMES,
        TIMELINE_NAMES=TIMELINE_NAMES,
        action_notes=_action_notes,
        duration=_fmt_duration,
    )
    return env


def render_html(data: ReportData, title: str | None = None) -> str:
    """ReportData를 한 페이지로 이어지는 단일 HTML 문자열로 렌더링한다."""
    return _environment().get_template("report.html.j2").render(_view(data, title))


def generate(
    source: Path,
    out: Path,
    run_id: int | None = None,
    evidence_paths: list[Path] | None = None,
    title: str | None = None,
) -> ReportData:
    """DB 사본과 증거 목록으로 HTML 보고서 파일을 생성한다. 이미 있는 파일은 덮어쓰지 않는다."""
    if not out.parent.is_dir():
        raise ReportError(f"저장할 폴더가 없음: {out.parent}")
    if out.exists():
        raise ReportError(f"이미 있는 파일에는 쓰지 않음: {out}")
    data = load_data(source, run_id=run_id, evidence_paths=evidence_paths)
    document = render_html(data, title=title)
    try:
        fh = out.open("x", encoding="utf-8", newline="\n")
    except FileExistsError:
        raise ReportError(f"이미 있는 파일에는 쓰지 않음: {out}") from None
    try:
        with fh:
            fh.write(document)
    except BaseException:
        out.unlink(missing_ok=True)
        raise
    return data
