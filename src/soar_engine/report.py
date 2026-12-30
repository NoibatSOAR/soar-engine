"""대응 기록 HTML 보고서 생성.

내보낸 엔진 DB 사본(읽기 전용)과 수동으로 모은 증거 파일·해시 목록을 읽어
상단 고정 탭 바가 있는 단일 HTML 보고서로 만든다. 원본 DB와 증거 파일은 바꾸지 않는다.
"""

import hashlib
import html
import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from soar_engine.store import KST, is_ours, stamp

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
    "would_act": "했을 것(관찰)",
    "notify": "알림",
    "record": "기록",
}

STATE_NAMES = {
    "would_act": "했을 것",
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


def _e(value: object) -> str:
    return html.escape("-" if value is None else str(value), quote=True)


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


def _badge(text: str, tone: str) -> str:
    return f'<span class="badge {tone}">{_e(text)}</span>'


def _state_badge(state: str) -> str:
    tones = {
        "active": "danger",
        "released": "ok",
        "failed": "fail",
        "unknown": "warn",
        "releasing": "warn",
        "planned": "info",
        "requested": "info",
        "would_act": "muted",
    }
    return _badge(STATE_NAMES.get(state, state), tones.get(state, "muted"))


def _evidence_badge(status: str) -> str:
    labels = {
        "verified": ("일치", "ok"),
        "mismatch": ("불일치", "danger"),
        "missing": ("파일 없음", "danger"),
        "hash_only": ("해시만 기재", "info"),
        "computed": ("직접 계산", "muted"),
    }
    text, tone = labels.get(status, (status, "muted"))
    return _badge(text, tone)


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


def render_html(data: ReportData, title: str | None = None) -> str:
    """ReportData를 상단 고정 탭 바가 포함된 단일 HTML 문자열로 렌더링한다."""
    run = data.run
    report_title = title or f"Noibat 대응 기록 보고서 — {run['name']}"

    outcome_counts = Counter(d["outcome"] for d in data.decisions)
    state_counts = Counter(a["state"] for a in data.actions)
    real_actions = [a for a in data.actions if a["state"] != "would_act"]
    would_actions = [a for a in data.actions if a["state"] == "would_act"]
    real_ip = [a for a in real_actions if a["target_type"] == "ip"]
    real_acct = [a for a in real_actions if a["target_type"] == "account"]
    would_ip = [a for a in would_actions if a["target_type"] == "ip"]
    would_acct = [a for a in would_actions if a["target_type"] == "account"]

    has_would = bool(would_actions)
    has_real = bool(real_actions)
    engine_modes = [
        t["detail"].split(",")[0].strip()
        for t in data.timeline
        if t["what"] == "engine_start" and t.get("detail")
    ]
    is_replay = any(t["what"] == "replay" for t in data.timeline)
    observe_only = (has_would and not has_real) or (
        not data.actions and (is_replay or (bool(engine_modes) and all(m == "모드 observe" for m in engine_modes)))
    )

    detect_durations = [
        sec for a in real_actions if (sec := _seconds_between(a["first_alert_at"], a["confirmed_at"])) is not None
    ]
    plan_durations = [
        sec for a in real_actions if (sec := _seconds_between(a["planned_at"], a["confirmed_at"])) is not None
    ]
    avg_detect = sum(detect_durations) / len(detect_durations) if detect_durations else None
    max_detect = max(detect_durations) if detect_durations else None
    avg_plan = sum(plan_durations) / len(plan_durations) if plan_durations else None

    sent_notices = sum(1 for n in data.notices if n["sent_at"])
    skipped_notices = sum(1 for n in data.notices if not n["sent_at"] and n["skipped"])
    unsent_notices = len(data.notices) - sent_notices - skipped_notices

    ev_verified = sum(1 for e in data.evidence if e.status == "verified")
    ev_computed = sum(1 for e in data.evidence if e.status == "computed")
    ev_hash_only = sum(1 for e in data.evidence if e.status == "hash_only")
    ev_bad = sum(1 for e in data.evidence if e.status in ("mismatch", "missing"))

    iocs = _extract_iocs(data.decisions, data.actions)
    manual_items = _extract_manual_events(data.decisions, data.actions)

    if observe_only:
        mode_badge = _badge("관찰 모드 기록", "warn")
    elif has_real or any(m == "모드 respond" for m in engine_modes):
        mode_badge = _badge("대응 모드 보고서", "ok")
    else:
        mode_badge = _badge("대응 기록 보고서", "info")

    banners = []
    if observe_only:
        banners.append(
            '<div class="banner warn">이 실행에는 관찰 모드(<code>would_act</code>) 기록만 있습니다. '
            "2차 대응 결과를 출력하려면 <code>--run</code>으로 대응 모드 실행 번호를 지정하세요.</div>"
        )
    if ev_bad:
        banners.append(
            f'<div class="banner danger">증거 해시 확인에서 불일치 또는 파일 누락이 {ev_bad}건 발견되었습니다. '
            "증거 확인 탭에서 확인하세요.</div>"
        )
    if data.undecided_count:
        banners.append(
            f'<div class="banner warn">내보낸 DB에 아직 판단하지 않은 경보가 {data.undecided_count}건 남아 있습니다.</div>'
        )

    # 1. 개요: 룰별 탐지 & 판단 사유 분포
    by_rule: dict[tuple[str, str], Counter] = {}
    for d in data.decisions:
        key = (d["rule_id"], d["kind"])
        by_rule.setdefault(key, Counter())[d["outcome"]] += 1

    show_would_col = bool(outcome_counts["would_act"])
    rule_rows = []
    for (rule_id, kind), counts in sorted(by_rule.items()):
        total = counts.total()
        would_td = f"<td class='num'>{counts['would_act']}</td>" if show_would_col else ""
        rule_rows.append(
            "<tr>"
            f"<td><code>{_e(rule_id)}</code></td>"
            f"<td>{_e(RULE_NAMES.get(rule_id, '-'))}</td>"
            f"<td>{_e(KIND_NAMES.get(kind, kind))}</td>"
            f"<td class='num'>{total}</td>"
            f"<td class='num'>{counts['act']}</td>"
            f"{would_td}"
            f"<td class='num'>{counts['notify']}</td>"
            f"<td class='num'>{counts['record']}</td>"
            "</tr>"
        )
    rule_colspan = 8 if show_would_col else 7
    if not rule_rows:
        rule_rows.append(f"<tr><td colspan='{rule_colspan}' class='empty'>이 실행에 기록된 탐지 경보가 없습니다.</td></tr>")
    would_th = '<th class="num">했을 것</th>' if show_would_col else ""

    reason_counts = Counter((d["outcome"], d["reason"]) for d in data.decisions)
    reason_rows = []
    for (outcome, reason), count in reason_counts.most_common():
        reason_rows.append(
            "<tr>"
            f"<td>{_e(OUTCOME_NAMES.get(outcome, outcome))}</td>"
            f"<td><code>{_e(reason)}</code></td>"
            f"<td>{_e(REASON_NAMES.get(reason, '-'))}</td>"
            f"<td class='num'>{count}</td>"
            "</tr>"
        )
    if not reason_rows:
        reason_rows.append("<tr><td colspan='4' class='empty'>판단 기록이 없습니다.</td></tr>")

    # 2. 탐지 대상 + 값 추출 문제 경보
    ioc_rows = []
    for item in iocs:
        rules_html = " ".join(f"<code>{_e(r)}</code>" for r in sorted(item["rules"])) or "-"
        if item["actions"]:
            status_parts = [f"<code>A-{a['action_id']}</code> {_state_badge(a['state'])}" for a in item["actions"]]
            status_cell = "<div class='stack'>" + "".join(f"<div>{p}</div>" for p in status_parts) + "</div>"
        else:
            outcome_label = OUTCOME_NAMES.get(item["last_outcome"], item["last_outcome"])
            reason_label = REASON_NAMES.get(item["last_reason"], item["last_reason"])
            status_cell = f"{_badge(outcome_label, 'muted')}<div class='sub'>{_e(reason_label)}</div>"
        ioc_rows.append(
            "<tr>"
            f"<td>{_e(TARGET_TYPE_NAMES.get(item['target_type'], item['target_type']))}</td>"
            f"<td><code>{_e(item['target_value'])}</code></td>"
            f"<td class='num'>{item['count']}</td>"
            f"<td>{rules_html}</td>"
            f"<td class='mono'>{_e(_fmt_time(item['first_at']))}<div class='sub'>마지막: {_e(_fmt_time(item['last_at']))}</div></td>"
            f"<td>{status_cell}</td>"
            "</tr>"
        )
    if not ioc_rows:
        ioc_rows.append("<tr><td colspan='6' class='empty'>기록된 탐지 대상(IP·계정)이 없습니다.</td></tr>")

    problem_decisions = [d for d in data.decisions if d.get("problem")]
    if problem_decisions:
        p_rows = "".join(
            "<tr>"
            f"<td><code>{_e(d['alert_id'])}</code></td>"
            f"<td><code>{_e(d['rule_id'])}</code></td>"
            f"<td class='mono'>{_e(_fmt_time(d['alerted_at'] or d['received_at']))}</td>"
            f"<td>{_e(d['problem'])}</td>"
            "</tr>"
            for d in problem_decisions
        )
    else:
        p_rows = "<tr><td colspan='4' class='empty'>값 추출에 문제가 난 경보가 없습니다.</td></tr>"

    # 3. 차단·정지 조치 내역
    action_rows = []
    for a in data.actions:
        try:
            aids = json.loads(a["alert_ids"])
            aid_list = aids if isinstance(aids, list) else []
        except ValueError:
            aid_list = []
        detect_to_confirm = _fmt_duration(a["first_alert_at"], a["confirmed_at"])
        plan_to_confirm = _fmt_duration(a["planned_at"], a["confirmed_at"])
        if a["target_type"] == "account" and a["effect_at"]:
            timing_sub = f"세션 종료: {_e(_fmt_time(a['effect_at']))}"
        else:
            timing_sub = f"판단→확인: {_e(plan_to_confirm)}"

        if a["released_at"]:
            path_label = RELEASE_PATH_NAMES.get(a["release_path"] or "", a["release_path"] or "-")
            who = f" · {_e(a['released_by'])}" if a["released_by"] else ""
            why = f"<div class='sub'>이유: {_e(a['release_reason'])}</div>" if a["release_reason"] else ""
            release_cell = f"<span class='mono'>{_e(_fmt_time(a['released_at']))}</span><div class='sub'>{_e(path_label)}{who}</div>{why}"
        else:
            release_cell = "-"

        if aid_list:
            shown_ids = ", ".join(str(x) for x in aid_list[:5])
            more = f" 외 {len(aid_list) - 5}건" if len(aid_list) > 5 else ""
            notes = [f"근거 경보 {len(aid_list)}건 ({shown_ids}{more})"]
        else:
            notes = ["근거 경보 0건"]
        if a.get("acl_id"):
            acl_label = f"{a['acl_id']} ({a['region']})" if a.get("region") else a["acl_id"]
            notes.append(f"ACL: {acl_label}")
        if a["before_state"]:
            notes.append(f"조치 전: {a['before_state']}")
        if a["error"]:
            notes.append(f"오류: {a['error']}")

        if a["confirmed_at"]:
            time_sub = f"확인: {_e(_fmt_time(a['confirmed_at']))}"
        elif a["requested_at"]:
            time_sub = f"요청: {_e(_fmt_time(a['requested_at']))}"
        else:
            time_sub = f"판단: {_e(_fmt_time(a['planned_at']))}"

        action_rows.append(
            "<tr>"
            f"<td><code>A-{a['action_id']}</code></td>"
            f"<td>{_e(TARGET_NAMES.get(a['target_type'], a['target_type']))}</td>"
            f"<td><code>{_e(a['target_value'])}</code></td>"
            f"<td>{_state_badge(a['state'])}</td>"
            f"<td class='num'>{_e(a['rule_number'])}</td>"
            f"<td class='mono'>{_e(_fmt_time(a['first_alert_at']))}<div class='sub'>{time_sub}</div></td>"
            f"<td><strong>{_e(detect_to_confirm)}</strong><div class='sub'>{timing_sub}</div></td>"
            f"<td>{release_cell}</td>"
            f"<td>{_e(' / '.join(notes))}</td>"
            "</tr>"
        )
    if not action_rows:
        empty_actions = (
            "이 실행에 기록된 했을 것(조치 예정) 내역이 없습니다."
            if observe_only
            else "이 실행에 기록된 차단·정지 조치가 없습니다."
        )
        action_rows.append(f"<tr><td colspan='9' class='empty'>{empty_actions}</td></tr>")

    action_strip_parts: list[str] = []
    if would_actions:
        action_strip_parts.append(f"<span>실제 조치 <strong>{len(real_actions)}건</strong></span>")
        action_strip_parts.append(
            f"<span>했을 것 <strong>{len(would_actions)}건</strong> (IP {len(would_ip)} · 계정 {len(would_acct)})</span>"
        )
    if detect_durations:
        action_strip_parts.extend(
            [
                f"<span>탐지→확인 평균 <strong>{_e(_fmt_seconds(avg_detect))}</strong></span>",
                f"<span>최소 <strong>{_e(_fmt_seconds(min(detect_durations)))}</strong></span>",
                f"<span>최대 <strong>{_e(_fmt_seconds(max_detect))}</strong></span>",
                f"<span>판단→확인 평균 <strong>{_e(_fmt_seconds(avg_plan))}</strong></span>",
            ]
        )
    action_strip = f"<div class='summary-strip'>{''.join(action_strip_parts)}</div>" if action_strip_parts else ""

    # 4. 감사 타임라인 + 관제 방 알림 이력
    tl_rows = []
    for t in data.timeline:
        aid_text = f"<code>A-{t['action_id']}</code>" if t["action_id"] is not None else "-"
        if t["from_state"]:
            transition = f"{_e(STATE_NAMES.get(t['from_state'], t['from_state']))} → {_e(TIMELINE_NAMES.get(t['what'], t['what']))}"
        else:
            transition = _e(TIMELINE_NAMES.get(t["what"], t["what"]))
        tl_rows.append(
            "<tr>"
            f"<td class='mono'>{_e(_fmt_time(t['at']))}</td>"
            f"<td>{transition}</td>"
            f"<td>{aid_text}</td>"
            f"<td>{_e(t['detail'])}</td>"
            "</tr>"
        )
    if not tl_rows:
        tl_rows.append("<tr><td colspan='4' class='empty'>타임라인 기록이 없습니다.</td></tr>")

    notice_rows = []
    for n in data.notices:
        if n["sent_at"]:
            msg_note = f" (#{n['message_id']})" if n["message_id"] is not None else ""
            delivery = f"{_badge('전송 완료', 'ok')}<div class='sub'>{_e(_fmt_time(n['sent_at']))}{_e(msg_note)}</div>"
        elif n["skipped"]:
            delivery = f"{_badge('생략', 'muted')}<div class='sub'>{_e(n['skipped'])}</div>"
        else:
            delivery = _badge("미전송", "warn")
        target_text = f"<code>{_e(n['target_value'])}</code>" if n["target_value"] else "-"
        notice_rows.append(
            "<tr>"
            f"<td class='mono'>{_e(_fmt_time(n['created_at']))}</td>"
            f"<td><code>{_e(n['reason'])}</code></td>"
            f"<td>{target_text}</td>"
            f"<td>{_e(n['body'])}</td>"
            f"<td>{delivery}</td>"
            "</tr>"
        )
    if not notice_rows:
        notice_rows.append("<tr><td colspan='5' class='empty'>기록된 알림이 없습니다.</td></tr>")

    # 5. 분석가 수동 개입 이력
    manual_rows = []
    for m in manual_items:
        ref_cell = f"<code>{_e(m['ref'])}</code>" if m["ref"] != "-" else "-"
        manual_rows.append(
            "<tr>"
            f"<td class='mono'>{_e(_fmt_time(m['at']))}</td>"
            f"<td>{_badge(m['kind'], m['tone'])}</td>"
            f"<td>{ref_cell}</td>"
            f"<td><code>{_e(m['target'])}</code></td>"
            f"<td>{_e(m['actor'])}</td>"
            f"<td>{_e(m['reason'])}</td>"
            f"<td>{_e(m['note'])}</td>"
            "</tr>"
        )
    if not manual_rows:
        manual_rows.append("<tr><td colspan='7' class='empty'>이 실행에 기록된 수동 해제 이력이 없습니다.</td></tr>")

    # 6. 증거 수집 및 무결성 확인
    ev_rows = []
    for item in data.evidence:
        if item.status == "mismatch" and item.expected_sha256:
            hash_cell = (
                f"<div class='hash'>실제: <code>{_e(item.sha256)}</code></div>"
                f"<div class='hash bad'>기재: <code>{_e(item.expected_sha256)}</code></div>"
            )
        else:
            shown = item.sha256 or item.expected_sha256
            hash_cell = f"<code class='hash'>{_e(shown)}</code>"
        ev_rows.append(
            "<tr>"
            f"<td>{_e(item.category)}</td>"
            f"<td><code>{_e(item.name)}</code></td>"
            f"<td class='num'>{_e(_fmt_bytes(item.size))}</td>"
            f"<td class='mono'>{_e(_fmt_time(item.modified_at))}</td>"
            f"<td>{_evidence_badge(item.status)}<div class='sub'>{_e(item.note)}</div></td>"
            f"<td>{hash_cell}</td>"
            "</tr>"
        )

    policy_text = ", ".join(data.policies) if data.policies else "-"
    if avg_detect is not None:
        if avg_detect < 60:
            mttr_val_html = f"{avg_detect:.1f}<span class='unit'>초</span>"
        else:
            m, s = divmod(avg_detect, 60)
            mttr_val_html = f"{int(m)}<span class='unit'>분</span> {s:.1f}<span class='unit'>초</span>"
    else:
        mttr_val_html = "-"

    mttr_sub_items = (
        f"<span>판단→확인 평균 {_e(_fmt_seconds(avg_plan))}</span><span>최대 {_e(_fmt_seconds(max_detect))}</span>"
        if detect_durations
        else "<span>확인 완료된 조치 없음</span>"
    )
    decision_sub_parts = [f"<span>조치 {outcome_counts['act']}</span>"]
    if outcome_counts["would_act"]:
        decision_sub_parts.append(f"<span class='txt-warn'>했을 것 {outcome_counts['would_act']}</span>")
    decision_sub_parts.append(f"<span>알림 {outcome_counts['notify']}</span>")
    decision_sub_parts.append(f"<span>기록 {outcome_counts['record']}</span>")

    action_sub_parts: list[str] = []
    if real_actions or not would_actions:
        action_sub_parts.extend([f"<span>IP 차단 {len(real_ip)}</span>", f"<span>계정 정지 {len(real_acct)}</span>"])
    if state_counts["active"]:
        action_sub_parts.append(f"<span class='txt-danger'><i class='dot danger'></i>유지 {state_counts['active']}</span>")
    if state_counts["released"]:
        action_sub_parts.append(f"<span class='txt-ok'><i class='dot ok'></i>풀림 {state_counts['released']}</span>")
    if state_counts["failed"]:
        action_sub_parts.append(f"<span class='txt-danger'><i class='dot danger'></i>실패 {state_counts['failed']}</span>")
    if state_counts["unknown"]:
        action_sub_parts.append(f"<span class='txt-warn'><i class='dot warn'></i>불명 {state_counts['unknown']}</span>")
    if would_actions:
        action_sub_parts.append(f"<span class='txt-warn'><i class='dot warn'></i>했을 것 {len(would_actions)}</span>")
        if not real_actions:
            action_sub_parts.extend([f"<span>IP {len(would_ip)}</span>", f"<span>계정 {len(would_acct)}</span>"])

    if observe_only:
        actions_tab_html = f'했을 것 <span class="cnt">{len(would_actions)}</span>'
        actions_heading = "3. 했을 것 내역 (관찰 모드)"
    elif would_actions:
        actions_tab_html = (
            f'차단·정지 조치 <span class="cnt">{len(real_actions)}</span>'
            f'<span class="cnt warn">+{len(would_actions)}</span>'
        )
        actions_heading = "3. 차단 · 정지 조치 및 해제 내역"
    else:
        actions_tab_html = f'차단·정지 조치 <span class="cnt">{len(real_actions)}</span>'
        actions_heading = "3. 차단 · 정지 조치 및 해제 내역"

    notice_status_note = []
    if skipped_notices:
        notice_status_note.append(f"생략 {skipped_notices}")
    if unsent_notices:
        notice_status_note.append(f"미전송 {unsent_notices}")
    notice_sub = f" ({', '.join(notice_status_note)})" if notice_status_note else ""

    if ev_bad:
        ev_status_html = f"<span class='txt-danger'><i class='dot danger'></i>{ev_bad}건 이상</span>"
    elif ev_verified == len(data.evidence) and data.evidence:
        ev_status_html = f"<span class='txt-ok'><i class='dot ok'></i>{ev_verified}/{len(data.evidence)} 일치</span>"
    else:
        ev_status_html = f"<span>{len(data.evidence)}건 (일치 {ev_verified})</span>"

    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(report_title)}</title>
<style>
  :root {{
    --bg: #f6f8fa;
    --card: #ffffff;
    --line: #d0d7de;
    --line-soft: #eaeef2;
    --text: #1f2328;
    --muted: #59636e;
    --accent: #0969da;
    --accent-soft: #eef6ff;
    --ok-bg: #dafbe1; --ok-fg: #116329;
    --warn-bg: #fff8c5; --warn-fg: #7d4e00;
    --danger-bg: #ffebe9; --danger-fg: #cf222e;
    --info-bg: #ddf4ff; --info-fg: #0969da;
    --muted-bg: #eff1f3; --muted-fg: #57606a;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: "Pretendard Variable", "Pretendard", "SUIT", -apple-system, BlinkMacSystemFont, "Apple SD Gothic Neo", "Segoe UI", "Malgun Gothic", sans-serif;
    font-size: 13.5px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}
  .tab-input {{ position: absolute; opacity: 0; pointer-events: none; }}
  .topbar {{
    position: sticky;
    top: 0;
    z-index: 20;
    background: rgba(255, 255, 255, 0.96);
    border-bottom: 1px solid var(--line);
    backdrop-filter: blur(8px);
  }}
  .topbar-inner {{
    max-width: 1200px;
    margin: 0 auto;
    padding: 10px 20px 0;
  }}
  .topbar-head {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 14px;
    padding-bottom: 10px;
  }}
  .brand {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
  .brand-title {{ font-size: 16px; font-weight: 700; color: var(--text); }}
  .brand-sub {{ font-size: 13px; color: var(--muted); }}
  .tabs {{
    display: flex;
    flex-wrap: nowrap;
    gap: 4px;
    overflow-x: auto;
    padding-bottom: 0;
    scrollbar-width: thin;
  }}
  .tab-btn {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 8px 11px;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    font-size: 13px;
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    user-select: none;
    transition: color 0.15s, border-color 0.15s, background 0.15s;
    border-radius: 6px 6px 0 0;
  }}
  @media (max-width: 820px) {{
    .topbar-inner {{ padding: 10px 14px 0; }}
    .tab-btn {{ padding: 7px 8px; font-size: 12px; gap: 4px; }}
  }}
  .tab-btn:hover {{ color: var(--text); background: var(--bg); }}
  .tab-btn .cnt {{
    display: inline-block;
    padding: 1px 6px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    background: var(--muted-bg);
    color: var(--muted-fg);
  }}
  .tab-all-btn {{ margin-left: auto; }}
  .panel {{ display: none; }}
  #tab-overview:checked ~ .wrap .panel-overview,
  #tab-ioc:checked ~ .wrap .panel-ioc,
  #tab-actions:checked ~ .wrap .panel-actions,
  #tab-timeline:checked ~ .wrap .panel-timeline,
  #tab-manual:checked ~ .wrap .panel-manual,
  #tab-evidence:checked ~ .wrap .panel-evidence,
  #tab-all:checked ~ .wrap .panel {{ display: block; }}

  #tab-overview:checked ~ .topbar label[for="tab-overview"],
  #tab-ioc:checked ~ .topbar label[for="tab-ioc"],
  #tab-actions:checked ~ .topbar label[for="tab-actions"],
  #tab-timeline:checked ~ .topbar label[for="tab-timeline"],
  #tab-manual:checked ~ .topbar label[for="tab-manual"],
  #tab-evidence:checked ~ .topbar label[for="tab-evidence"],
  #tab-all:checked ~ .topbar label[for="tab-all"] {{
    color: var(--accent);
    border-bottom-color: var(--accent);
    background: var(--accent-soft);
  }}
  #tab-overview:checked ~ .topbar label[for="tab-overview"] .cnt:not(.warn),
  #tab-ioc:checked ~ .topbar label[for="tab-ioc"] .cnt:not(.warn),
  #tab-actions:checked ~ .topbar label[for="tab-actions"] .cnt:not(.warn),
  #tab-timeline:checked ~ .topbar label[for="tab-timeline"] .cnt:not(.warn),
  #tab-manual:checked ~ .topbar label[for="tab-manual"] .cnt:not(.warn),
  #tab-evidence:checked ~ .topbar label[for="tab-evidence"] .cnt:not(.warn) {{
    background: var(--accent);
    color: #ffffff;
  }}
  .tab-btn .cnt.warn {{
    background: var(--warn-bg);
    color: var(--warn-fg);
  }}

  .wrap {{ max-width: 1200px; margin: 0 auto; padding: 18px 20px 28px; }}
  .overview-hero {{
    display: grid;
    grid-template-columns: 1.05fr 1.35fr;
    gap: 12px;
    margin-bottom: 16px;
  }}
  @media (max-width: 680px) {{ .overview-hero {{ grid-template-columns: 1fr; }} }}
  header.doc-meta {{
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 16px 18px;
    display: flex;
    flex-direction: column;
    justify-content: center;
  }}
  h1 {{ margin: 0 0 12px; font-size: 16px; font-weight: 700; letter-spacing: -0.01em; line-height: 1.35; }}
  h2 {{ margin: 0 0 12px; font-size: 15px; font-weight: 700; border-bottom: 1px solid var(--line-soft); padding-bottom: 8px; }}
  h3 {{ margin: 14px 0 8px; font-size: 13.5px; color: var(--text); }}
  .meta-dl {{
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 7px 14px;
    margin: 0;
    padding-top: 10px;
    border-top: 1px solid var(--line-soft);
    font-size: 12.5px;
    align-items: baseline;
  }}
  .meta-dl dt {{ color: var(--text); white-space: nowrap; font-weight: 700; }}
  .meta-dl dd {{ margin: 0; color: #3d444d; font-weight: 400; min-width: 0; word-break: keep-all; overflow-wrap: anywhere; }}
  .banner {{
    padding: 10px 14px;
    border-radius: 6px;
    margin-bottom: 14px;
    font-size: 13px;
    border: 1px solid transparent;
  }}
  .banner.warn {{ background: var(--warn-bg); color: var(--warn-fg); border-color: #d4a72c; }}
  .banner.danger {{ background: var(--danger-bg); color: var(--danger-fg); border-color: #ff8182; }}
  .kpi-panel {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    background: var(--line-soft);
    gap: 1px;
    border: 1px solid var(--line);
    border-radius: 6px;
    overflow: hidden;
  }}
  @media (max-width: 460px) {{ .kpi-panel {{ grid-template-columns: 1fr; }} }}
  .kpi-cell {{
    background: var(--card);
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}
  .kpi-cell .label {{
    font-size: 12.5px;
    color: var(--text);
    font-weight: 700;
    margin-bottom: 8px;
    padding-bottom: 6px;
    border-bottom: 1px solid var(--line-soft);
    word-break: keep-all;
  }}
  .kpi-cell .value {{
    font-size: 25px;
    font-weight: 700;
    line-height: 1.15;
    letter-spacing: -0.02em;
    font-variant-numeric: tabular-nums;
    color: #0969da;
  }}
  .kpi-cell .value.neutral {{ color: var(--text); }}
  .kpi-cell .value.danger {{ color: var(--danger-fg); }}
  .kpi-cell .unit {{ font-size: 13px; font-weight: 500; color: #6e7781; margin-left: 2px; }}
  .kpi-cell .detail {{
    font-size: 12px;
    color: #6e7781;
    margin-top: 8px;
    display: flex;
    flex-wrap: wrap;
    gap: 2px 10px;
    font-variant-numeric: tabular-nums;
  }}
  .kpi-cell .detail span {{ white-space: nowrap; }}
  .status-list {{ display: flex; flex-direction: column; gap: 8px; margin-top: 2px; }}
  .status-row {{
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
    font-size: 12.5px;
    padding-bottom: 6px;
    border-bottom: 1px solid var(--line-soft);
  }}
  .status-row:last-child {{ padding-bottom: 0; border-bottom: none; }}
  .status-row .sk {{ color: #6e7781; white-space: nowrap; font-weight: 500; }}
  .status-row .sv {{ color: var(--text); font-weight: 600; font-variant-numeric: tabular-nums; text-align: right; white-space: nowrap; }}
  .status-row .sn {{ font-weight: 400; font-size: 11.5px; color: #6e7781; }}
  .dot {{
    display: inline-block;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    margin-right: 5px;
    vertical-align: middle;
  }}
  .dot.ok {{ background: #1a7f37; }}
  .dot.warn {{ background: #bf8700; }}
  .dot.danger {{ background: #cf222e; }}
  .txt-ok {{ color: var(--ok-fg); }}
  .txt-danger {{ color: var(--danger-fg); font-weight: 600; }}
  .txt-warn {{ color: var(--warn-fg); font-weight: 600; }}
  .summary-strip {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px 18px;
    padding: 9px 14px;
    margin-bottom: 12px;
    background: var(--bg);
    border: 1px solid var(--line-soft);
    border-radius: 6px;
    font-size: 12.5px;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }}
  .summary-strip strong {{ color: var(--text); }}
  section {{
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 16px 18px;
    margin-bottom: 16px;
  }}
  .grid-2 {{ display: grid; grid-template-columns: 1.35fr 1fr; gap: 16px; }}
  @media (max-width: 900px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; word-break: keep-all; }}
  th {{ background: #f6f8fa; color: var(--muted); font-weight: 600; white-space: nowrap; }}
  td.num, th.num {{ text-align: right; white-space: nowrap; }}
  td.mono, .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; white-space: nowrap; }}
  td.empty {{ text-align: center; color: var(--muted); padding: 18px; }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    background: #f0f3f6;
    padding: 1px 5px;
    border-radius: 4px;
    word-break: break-all;
  }}
  .hash {{ word-break: break-all; font-size: 11px; }}
  .hash.bad {{ color: var(--danger-fg); margin-top: 4px; }}
  .sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .stack {{ display: flex; flex-direction: column; gap: 4px; }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .badge.ok {{ background: var(--ok-bg); color: var(--ok-fg); }}
  .badge.warn {{ background: var(--warn-bg); color: var(--warn-fg); }}
  .badge.danger {{ background: var(--danger-bg); color: var(--danger-fg); }}
  .badge.fail {{ background: #cf222e; color: #ffffff; }}
  .badge.info {{ background: var(--info-bg); color: var(--info-fg); }}
  .badge.muted {{ background: var(--muted-bg); color: var(--muted-fg); }}
  footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 8px; }}
  @page {{ size: A4; margin: 12mm; }}
  @media print {{
    body {{ background: #ffffff; font-size: 11px; }}
    .topbar {{ position: static; border-bottom: 2px solid var(--text); backdrop-filter: none; }}
    .topbar-inner {{ max-width: none; padding: 6px 0 0; }}
    .tabs {{ display: none; }}
    .wrap {{ max-width: none; padding: 10px 0 0; }}
    .panel {{ display: block !important; }}
    .grid-2 {{ grid-template-columns: 1fr; }}
    section {{ padding: 10px 12px; margin-bottom: 12px; box-shadow: none; }}
    header.doc-meta, .kpi-panel, tr {{ break-inside: avoid; box-shadow: none; }}
    h2, h3, .summary-strip {{ break-after: avoid; }}
    .table-wrap {{ overflow: visible; }}
    table {{ font-size: 10px; line-height: 1.35; }}
    th, td {{ padding: 4px 5px; overflow-wrap: anywhere; }}
    th {{ white-space: normal; }}
    td.mono, .mono {{ font-size: 9.5px; white-space: normal; overflow-wrap: break-word; }}
    code {{ font-size: 9.5px; padding: 0 3px; word-break: normal; overflow-wrap: break-word; }}
    .hash, code.hash {{ font-size: 9px; word-break: break-all; }}
    .sub {{ font-size: 9.5px; }}
    .badge {{ font-size: 9.5px; padding: 1px 6px; }}
  }}
</style>
</head>
<body>
<div class="app">
  <input class="tab-input" type="radio" name="report-tab" id="tab-overview" checked>
  <input class="tab-input" type="radio" name="report-tab" id="tab-ioc">
  <input class="tab-input" type="radio" name="report-tab" id="tab-actions">
  <input class="tab-input" type="radio" name="report-tab" id="tab-timeline">
  <input class="tab-input" type="radio" name="report-tab" id="tab-manual">
  <input class="tab-input" type="radio" name="report-tab" id="tab-evidence">
  <input class="tab-input" type="radio" name="report-tab" id="tab-all">

  <nav class="topbar" aria-label="보고서 섹션 탐색">
    <div class="topbar-inner">
      <div class="topbar-head">
        <div class="brand">
          <span class="brand-title">Noibat SOAR 대응 기록</span>
          <span class="brand-sub">실행 #{run['run_id']} · {_e(run['name'])}</span>
        </div>
        {mode_badge}
      </div>
      <div class="tabs" role="tablist">
        <label class="tab-btn" for="tab-overview">개요</label>
        <label class="tab-btn" for="tab-ioc">탐지 대상 <span class="cnt">{len(iocs)}</span></label>
        <label class="tab-btn" for="tab-actions">{actions_tab_html}</label>
        <label class="tab-btn" for="tab-timeline">타임라인 <span class="cnt">{len(data.timeline)}</span></label>
        <label class="tab-btn" for="tab-manual">수동 해제 <span class="cnt">{len(manual_items)}</span></label>
        <label class="tab-btn" for="tab-evidence">증거 확인 <span class="cnt">{len(data.evidence)}</span></label>
        <label class="tab-btn tab-all-btn" for="tab-all">전체 보기</label>
      </div>
    </div>
  </nav>

  <main class="wrap">
    {''.join(banners)}

    <div class="panel panel-overview">
      <div class="overview-hero">
        <header class="doc-meta">
          <h1>{_e(report_title)}</h1>
          <dl class="meta-dl">
            <dt>테스트 실행</dt><dd>#{run['run_id']} {_e(run['name'])}</dd>
            <dt>실행 시작</dt><dd class="mono">{_e(_fmt_time(run['started_at']))}</dd>
            <dt>보고서 생성</dt><dd class="mono">{_e(_fmt_time(data.generated_at))}</dd>
            <dt>적용 정책</dt><dd><code>{_e(policy_text)}</code></dd>
            <dt>원본 DB</dt><dd><code>{_e(data.source.name)}</code></dd>
          </dl>
        </header>

        <div class="kpi-panel">
          <div class="kpi-cell">
            <div class="label">탐지 · 판단 경보</div>
            <div class="value">{len(data.decisions)}<span class="unit">건</span></div>
            <div class="detail">{''.join(decision_sub_parts)}</div>
          </div>
          <div class="kpi-cell">
            <div class="label">차단 · 정지 조치</div>
            <div class="value {'danger' if real_actions else 'neutral'}">{len(real_actions)}<span class="unit">건</span></div>
            <div class="detail">{''.join(action_sub_parts)}</div>
          </div>
          <div class="kpi-cell">
            <div class="label">평균 대응 시간 (탐지→확인)</div>
            <div class="value neutral">{mttr_val_html}</div>
            <div class="detail">{mttr_sub_items}</div>
          </div>
          <div class="kpi-cell">
            <div class="label">알림 · 증거 상태</div>
            <div class="status-list">
              <div class="status-row">
                <span class="sk">관제 방 알림</span>
                <span class="sv">{sent_notices} / {len(data.notices)}<span class="sn">{_e(notice_sub)}</span></span>
              </div>
              <div class="status-row">
                <span class="sk">증거 해시</span>
                <span class="sv">{ev_status_html}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <section>
        <h2>1. 탐지 및 판단 요약</h2>
        <div class="grid-2">
          <div class="table-wrap">
            <h3>룰별 탐지 현황</h3>
            <table>
              <thead>
                <tr><th>룰 ID</th><th>설명</th><th>갈래</th><th class="num">합계</th><th class="num">조치</th>{would_th}<th class="num">알림</th><th class="num">기록</th></tr>
              </thead>
              <tbody>{''.join(rule_rows)}</tbody>
            </table>
          </div>
          <div class="table-wrap">
            <h3>판단 이유 분포</h3>
            <table>
              <thead>
                <tr><th>처리</th><th>이유 코드</th><th>설명</th><th class="num">건수</th></tr>
              </thead>
              <tbody>{''.join(reason_rows)}</tbody>
            </table>
          </div>
        </div>
      </section>
    </div>

    <div class="panel panel-ioc">
      <section>
        <h2>2. 탐지 대상 요약</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>구분</th><th>대상</th><th class="num">탐지 건수</th><th>관련 룰</th><th>첫 탐지 / 마지막 탐지 (KST)</th><th>처리 · 조치 상태</th></tr>
            </thead>
            <tbody>{''.join(ioc_rows)}</tbody>
          </table>
        </div>
        <h3>값 추출 문제 경보</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>경보 ID</th><th>룰</th><th>시각 (KST)</th><th>문제 내용</th></tr></thead>
            <tbody>{p_rows}</tbody>
          </table>
        </div>
      </section>
    </div>

    <div class="panel panel-actions">
      <section>
        <h2>{actions_heading}</h2>
        {action_strip}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>조치 ID</th><th>구분</th><th>대상</th><th>상태</th><th class="num">규칙</th>
                <th>첫 경보 / 확인 시각</th><th>소요 시간</th><th>해제 내역</th><th>비고</th>
              </tr>
            </thead>
            <tbody>{''.join(action_rows)}</tbody>
          </table>
        </div>
      </section>
    </div>

    <div class="panel panel-timeline">
      <section>
        <h2>4. 실행 타임라인</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>시각 (KST)</th><th>내용</th><th>조치 ID</th><th>상세</th></tr>
            </thead>
            <tbody>{''.join(tl_rows)}</tbody>
          </table>
        </div>
      </section>

      <section>
        <h2>관제 방 알림 이력</h2>
        <div class="summary-strip">
          <span>전체 <strong>{len(data.notices)}건</strong></span>
          <span>전송 완료 <strong>{sent_notices}건</strong></span>
          <span>생략 <strong>{skipped_notices}건</strong></span>
          <span>미전송 <strong>{unsent_notices}건</strong></span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>생성 시각 (KST)</th><th>이유</th><th>대상</th><th>알림 내용</th><th>전송 상태</th></tr>
            </thead>
            <tbody>{''.join(notice_rows)}</tbody>
          </table>
        </div>
      </section>
    </div>

    <div class="panel panel-manual">
      <section>
        <h2>5. 수동 해제 · 외부 변경 이력</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>시각 (KST)</th><th>경로</th><th>조치 ID</th><th>대상</th><th>푼 사람</th><th>이유</th><th>비고</th></tr>
            </thead>
            <tbody>{''.join(manual_rows)}</tbody>
          </table>
        </div>
      </section>
    </div>

    <div class="panel panel-evidence">
      <section>
        <h2>6. 증거 수집 및 해시 확인</h2>
        <div class="summary-strip">
          <span>전체 <strong>{len(data.evidence)}건</strong></span>
          <span>해시 일치 <strong>{ev_verified}건</strong></span>
          <span>직접 계산 <strong>{ev_computed}건</strong></span>
          <span>해시만 기재 <strong>{ev_hash_only}건</strong></span>
          <span>불일치·누락 <strong>{ev_bad}건</strong></span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>구분</th><th>파일명 / 경로</th><th class="num">크기</th><th>수정 시각 (KST)</th><th>해시 확인</th><th>SHA-256</th></tr>
            </thead>
            <tbody>{''.join(ev_rows)}</tbody>
          </table>
        </div>
      </section>
    </div>

    <footer>Noibat SOAR 대응 기록 보고서 · 모든 시각은 한국 표준시(KST, +09:00) 기준입니다.</footer>
  </main>
</div>
</body>
</html>
"""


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
