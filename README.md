# soar-engine

보안 경보를 받아, 정해 둔 절차(플레이북)에 따라 차단이나 알림 같은 조치를 실행하는 대응 엔진입니다. Python으로 만듭니다.

## 상태

개발 중입니다. Wazuh 경보를 받아 저장하고, 정책에 따라 기록·알림·자동 조치 가운데 무엇을 할지 판단합니다. 관찰 모드에서는 "했을 것"을 적기만 하고, 대응 모드에서는 메신저 계정을 실제로 정지합니다. IP 차단 모듈과 알림 보내기는 아직 없습니다.

## 실행

Python 3.12 이상이 필요하고 외부 라이브러리는 쓰지 않습니다.

```
pip install .
soar-engine --inbox <경보 폴더> --db <DB 파일> --policy <정책 파일>
```

- 0.5초마다 경보 폴더를 확인합니다. `Ctrl+C`나 SIGTERM으로 끝냅니다.
- `--policy`를 빼면 경보를 받아 저장만 합니다. 저장된 경보는 나중에 판단할 수 있습니다.
- `--policy <정책 파일> --check`는 정책 파일만 확인하고 끝냅니다. 틀리면 이유를 적고 종료 코드 2로 끝납니다.
- `--once`를 붙이면 지금 있는 파일만 처리하고 끝냅니다.
- 설치하지 않고 돌리려면 `PYTHONPATH=src python -m soar_engine --inbox <경보 폴더> --db <DB 파일>`을 씁니다.

## 경보를 받는 방법

Wazuh Integrator가 경보 1건을 파일 1개(`.json`)로 폴더에 놓으면 엔진이 이름순으로 읽습니다. 쓰는 쪽은 다른 이름으로 다 쓴 뒤에 `.json`으로 바꿔야 합니다. 점(`.`)으로 시작하는 파일은 읽지 않습니다.

| 파일 | 하는 일 |
|---|---|
| 처음 온 경보 | DB의 `events` 테이블에 원문과 뽑은 값을 넣고 파일을 지웁니다 |
| 이미 있는 경보 id | 줄을 늘리지 않고 파일을 지웁니다 |
| 경보로 읽거나 저장할 수 없는 내용, 1MB가 넘는 파일, id는 같은데 내용이 다른 파일 | `error/`로 옮기고 알림을 남깁니다 |
| 권한 문제 등으로 열거나 치우지 못한 파일 | 폴더에 두고 다음에 다시 합니다 |
| 주인이 경보 폴더의 주인과 다른 파일 | 가짜 경보일 수 있어 읽지 않고 폴더에 둡니다 |
| 값을 뽑다가 오류가 난 경보 | 값은 비우고 원문과 이유를 저장합니다 |
| 모르는 룰 번호 | 갈래를 `unknown`으로 두고 저장합니다 |

DB에 넣은 다음에 파일을 지웁니다. 도중에 꺼졌다 켜져도 경보가 빠지거나 두 번 저장되지 않습니다. 원문은 받은 그대로 DB에 남습니다. `error/`의 파일은 DB에 없으므로 엔진이 지우지 않습니다.

룰 번호와 뽑는 값은 `src/soar_engine/ingest.py`에 있습니다. 값을 못 뽑았거나 믿기 어려우면 `events` 테이블의 `problem` 칸에 이유를 적습니다. DB의 시각은 모두 한국 시간이고 끝에 `+09:00`이 붙습니다.

서버에 올릴 때 지킬 것입니다.

- 경보 폴더의 주인은 경보를 놓는 계정(Wazuh)으로 하고, 그 밖에는 엔진 계정만 쓸 수 있게 합니다. 주인이 다른 파일은 저장하지 않지만, 다른 계정도 쓸 수 있으면 아직 읽지 않은 경보를 지울 수 있습니다.
- 웹 서버와 Wazuh 서버의 시간대를 같게 합니다. Apache 오류 로그에는 시간대가 없어 Wazuh 서버의 시간대로 읽습니다.
- systemd로 돌리면 유닛에 `RestartPreventExitStatus=2`를 넣습니다. 종료 코드 2는 설정이 틀렸다는 뜻이라 다시 켜도 같고, 넣지 않으면 계속 다시 시작합니다.
- 예외 계정은 정책의 `messenger.exempt_users`와 메신저 서버의 `MSG_ENGINE_EXEMPT_USERS`에 같게 적습니다. 정책에만 없으면 엔진이 정지를 요청하고 메신저가 거절해(`403 protected_account`) 실패 알림이 납니다.
- 네트워크 ACL의 규칙 번호 10~50은 엔진만 씁니다. 사람이 이 번호에 규칙을 넣거나 지우지 않습니다. 해제는 규칙을 조회한 다음에 지우므로, 그 사이에 바뀌면 다른 규칙을 지울 수 있습니다.

## 판단

`policy.example.toml`을 `policy.toml`로 복사해 실제 값으로 바꿔 씁니다. 실제 파일에는 예외 주소가 들어 있으므로 저장소에 올리지 않습니다.

경보마다 `decisions` 테이블에 한 줄이 남습니다. 위에서부터 보고 처음 맞는 데서 끝납니다.

| 조건 | 처리 | 이유 |
|---|---|---|
| 코드가 모르는 룰 | 알림 | `unknown_rule` |
| 관리자 화면에서 정지 해제 | 엔진이 정지한 계정이면 실제 상태를 읽어 풀려 있으면 조치 기록을 닫고 알림, 아직 걸려 있거나 읽지 못하면 닫지 않고 알림. 엔진이 정지한 계정이 아니면 기록 | `screen_release` |
| 난 시각을 알 수 없음 | 알림 | `no_time` |
| 5분이 지났거나 이번 테스트 실행 전에 난 경보 | 기록 | `stale` |
| 로그인하지 않은 접속, `messenger.notify_only_rules`에 넣은 메신저 룰 | 알림 | `no_login`, `by_policy` |
| 대상이나 요청 식별자가 없음 | 알림 | `no_target`, `no_request_id` |
| 그 대상을 마지막으로 풀기 전에 난 경보 | 기록 | `before_release` |
| 웹 공격인데 5분 안에 서로 다른 요청이 3건이 안 됨 | 기록 | `below_repeat` |
| `ip.waf.action`이나 `ip.admin_login.action`이 `"notify"`인 룰 | 알림 | `by_policy` |
| 공인 IPv4 주소나 계정 이름이 아님 | 알림 | `bad_target` |
| 예외 주소나 예외 계정 | 알림 | `exempt` |
| 이미 조치한 대상 | 조치를 확인하기 전의 경보면 기록. 뒤의 경보면 실제 상태를 읽어 아직 걸려 있으면 알림, 풀려 있으면 조치 기록을 닫고 알림 | `already`, `still_after`, `released_outside`, `state_unreadable` |
| 조치 수의 상한에 닿음(동시에 막은 IP 5개, 최근 15분에 정지한 계정 3개) | 알림 | `limit` |
| 여기까지 통과 | 관찰 모드에서는 "했을 것"을 `actions`에 기록, 대응 모드에서는 조치 | `repeat`, `rule` |

값을 못 뽑은 이유(`problem`)가 적힌 경보는 어디서 끝나든 알림을 남깁니다. 보낼 알림은 `notices` 테이블에 쌓입니다.

### 저장된 경보를 다시 판단하기

```
noibatctl replay --from <DB 사본> --out <새 DB> --policy policy.toml --since "2026-01-05 10:00"
```

"지금"을 경보가 난 시각으로 두고 관찰 모드로 처음부터 판단합니다. 원본은 읽기만 하고, 결과는 새 파일에 씁니다. 정책 값을 바꿔 여러 번 돌려 볼 수 있습니다. 엔진이 쓰고 있는 DB는 받지 않으므로 `noibatctl export`로 만든 사본을 씁니다.

## 조치

대응 모드(`mode = "respond"`)에서만 합니다. 관찰 모드의 엔진은 조회를 포함해 밖으로 아무 요청도 보내지 않습니다.

```
조회 → 판단과 "예정" 저장 → "요청함" 저장 → 요청 → 1초 간격으로 5회까지 확인 → "조치됨"
```

- 저장을 끝낸 뒤에 요청을 보냅니다. 도중에 꺼졌다 켜지면 읽어서 확정하고, 같은 요청을 다시 보내지 않습니다.
- 끝까지 확인하지 못하면 "결과 불명"(`unknown`)으로 두고 알립니다. 1분마다 다시 읽고, 그 대상에 새 경보가 오면 바로 읽습니다. 읽기만 하고 같은 요청을 다시 보내지 않습니다.
- 계정 상한은 최근 15분에 정지한 서로 다른 계정을 셉니다. 계정마다 정지한 때부터 15분이 지나면 자리가 나고, 그 전에 풀어도 자리는 나지 않습니다. 정지 자체는 사람이 풀 때까지 이어집니다. 상한을 넘은 계정은 알림을 보고 사람이 관리자 화면에서 정지합니다. 새 테스트 실행을 시작해도 이어서 셉니다.
- 메신저 API의 토큰은 환경 변수 `MSG_ENGINE_TOKEN`으로 받습니다. 정책 파일, 명령줄, 로그, DB에 적지 않습니다.
- IP를 막는 룰이 `action = "block"`이면 `soar_engine/nacl.py`의 `connect(acl_id, region)`을 부릅니다. 이 모듈이 없으면 대응 모드로 켜지지 않습니다. 두 룰을 모두 `"notify"`로 두면 계정 정지만으로 켤 수 있습니다.

### 차단 모듈과 해제

IP와 계정 모듈은 `src/soar_engine/blocker.py`의 `BlockModule`과 같은 모양입니다. 해제 명령은 이 순서로 부릅니다.

```python
from soar_engine.blocker import verify
from soar_engine.engine import connect

a = store.get_action("A-12")                       # 없으면 None
module = connect(rules, {a["target_type"]})[a["target_type"]]
a = store.begin_release("A-12", 푼_사람, 이유)      # 걸려 있는 조치가 아니거나 이미 푼 조치면 None. 그러면 여기서 끝낸다
sent, found = module.release(a["target_value"], a["rule_number"]), None
a = store.release_answered(a, sent)                # 풀었다는 답이면 확인하기 전에 적어 둔다
if sent.status in ("accepted", "no_answer"):
    found = verify(module, a["target_value"], a["rule_number"], "absent", rules.verify_attempts, rules.verify_interval_s)
store.finish_release(a, sent, found)               # 바뀐 상태를 돌려주고 알림을 남긴다
```

`already_absent`는 요청하기 전에 이미 풀려 있었다는 뜻이라, 명령한 사람이 아니라 엔진 밖에서 푼 것으로 적습니다. 이 답으로 끝이므로 다시 읽지 않고 바로 `finish_release`를 부릅니다. 읽는 사이에 명령이 꺼지면 이 답이 사라지고, 그 뒤에 남이 건 것을 엔진의 조치로 알게 됩니다.

명령이 도중에 꺼지면 1분 뒤에 엔진이 읽어서 확정합니다. 풀었다는 답을 적어 두었으면 그때를 푼 시각으로 씁니다. 그 뒤에 늦게 온 결과는 버립니다.

## noibatctl

엔진을 돌리는 계정으로, `sudo` 없이 씁니다. DB와 정책 파일은 옵션이나 환경 변수 `SOAR_ENGINE_DB`, `SOAR_ENGINE_POLICY`로 알려 줍니다.

| 명령 | 하는 일 |
|---|---|
| `noibatctl status` | 걸려 있는 조치를 보여 줍니다. 결과 불명인 조치는 실제 상태를 한 번 읽어 확정합니다. `--all`은 끝난 조치도 보여 줍니다 |
| `noibatctl status --check` | 조치됨도 모두 실제 상태와 대조합니다. 엔진 밖에서 풀렸으면 기록을 닫고 알림을 남깁니다. 다시 걸지 않습니다 |
| `noibatctl run start "2차 테스트"` | 새 테스트 실행을 시작합니다. 이보다 먼저 난 경보로는 조치하지 않습니다 |
| `noibatctl export --to <폴더>` | 엔진을 끄지 않고 DB를 `engine-날짜-시각.db`로 내보내고 `.sha256`에 해시를 적습니다 |
| `noibatctl replay` | 저장된 경보를 다시 판단합니다(위의 "저장된 경보를 다시 판단하기") |

실제 상태를 읽으면 메신저 서버의 로그에 조회가 한 줄씩 남습니다. 엔진이 결과 불명을 다시 읽을 때도 같습니다. 관찰 모드의 정책이거나 정책 파일을 주지 않으면 읽지 않습니다.

## 테스트

```
PYTHONPATH=src python -m unittest discover -s tests
```

`tests/alerts/`의 경보는 모두 만든 값입니다.

## 기여

브랜치 이름, Pull Request, 승인, 버전 규칙은 [CONTRIBUTING.md](CONTRIBUTING.md)에 있습니다.

버그나 제안은 이슈로 받습니다. 이슈와 PR에는 실제 경보, 로그, 인증정보를 붙이지 말아 주세요.

## 라이선스

아직 정하지 않았습니다. 공개 저장소이므로 GitHub에서 코드를 보고 fork할 수 있습니다.
