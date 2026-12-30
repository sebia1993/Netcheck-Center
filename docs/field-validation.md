# 현장 출력 샘플의 오프라인 호환성 확인

`tools/check_field_samples.py`는 사용자가 명시한 정제된 `.txt` 파일을 현재 명령 목록과 파서로 읽을 수 있는지 확인합니다. SSH 접속, 자격 증명 조회, 운영 설정 불러오기, DB 생성, 기준값 저장을 하지 않습니다. 입력 파일을 수정하지 않으며, 원본 출력·호스트 주소·파일 경로를 결과에 포함하지 않습니다. 결과는 표준 출력으로만 표시합니다.

**이 검사는 실제 장비/펌웨어 검증의 완료를 의미하지 않습니다.** 검사할 장비의 펌웨어에서 얻은 출력은 사용자가 별도로 준비합니다. 정상/주의/장애 판정 대신 **명령 입력 범위와 출력 형식 인식 여부**를 보고합니다. CPU 99%를 읽을 수 있으면 `recognized`일 수 있습니다. 그것은 장비가 정상이라는 뜻이 아닙니다.

## 실행 방법

소스 체크아웃에서 프로젝트의 Python으로 실행합니다. 도구 자체에는 추가 패키지가 필요하지 않습니다. 프로필을 먼저 고르고, 명령 ID와 파일 경로를 `--sample ID=파일.txt`로 하나씩 지정합니다. 폴더를 자동 검색하거나 다른 파일을 자동 수집하지 않습니다. 경로에 공백이 있으면 `ID=경로` 전체를 따옴표로 묶습니다.

현재 소스의 실제 명령과 대체 명령 순서를 확인합니다.

```powershell
python tools/check_field_samples.py --profile comware --list-commands
python tools/check_field_samples.py --profile aos-s --list-commands
python tools/check_field_samples.py --profile mm --list-commands
python tools/check_field_samples.py --profile wlc --cluster --list-commands
```

Comware의 필수 출력 4개를 검사하는 예입니다.

```powershell
python tools/check_field_samples.py --profile comware --sample "version=C:\Field Samples\bb-version.txt" --sample "cpu=C:\Field Samples\bb-cpu.txt" --sample "memory=C:\Field Samples\bb-memory.txt" --sample "interface=C:\Field Samples\bb-interface.txt"
```

ArubaOS-Switch 백본은 `show system`에서 메모리도 읽으므로 별도의 `memory` 입력이 없습니다.

```powershell
python tools/check_field_samples.py --profile aos-s --sample "version=C:\Field Samples\aoss-system.txt" --sample "cpu=C:\Field Samples\aoss-cpu.txt" --sample "interface=C:\Field Samples\aoss-interfaces.txt"
```

MM과 클러스터 대표 WLC는 구분해서 검사합니다. WLC에 `--cluster`를 주면 `membership`, `load` 두 입력도 필수가 됩니다. 이 옵션 없이 클러스터 명령 ID를 주면 사용법 오류가 발생합니다. MM 또는 단독 WLC의 문맥을 임의로 만들어 평가하지 않습니다.

```powershell
python tools/check_field_samples.py --profile mm --sample "version=C:\Field Samples\mm-version.txt" --sample "cpu=C:\Field Samples\mm-cpu.txt" --sample "memory=C:\Field Samples\mm-memory.txt" --sample "switches=C:\Field Samples\mm-switches.txt"
python tools/check_field_samples.py --profile wlc --cluster --sample "version=C:\Field Samples\wlc-version.txt" --sample "cpu=C:\Field Samples\wlc-cpu.txt" --sample "memory=C:\Field Samples\wlc-memory.txt" --sample "membership=C:\Field Samples\wlc-membership.txt" --sample "load=C:\Field Samples\wlc-client-load.txt"
```

선택 출력이 있으면 같은 실행에 추가합니다. 예를 들어 Comware 명령에는 `--sample "ospf=C:\Field Samples\bb-ospf.txt"`를 추가할 수 있습니다. 각 ID에는 실제로 성공한 **한 명령의 출력**만 넣습니다. 여러 장비나 여러 대체 명령의 결과를 한 파일에 합치지 않습니다.

`--json`을 추가하면 같은 요약을 JSON으로 출력합니다. 자동 저장이나 업로드는 없습니다. 사용자가 필요할 때 셸의 출력 리디렉션으로 요약을 저장할 수 있습니다. JSON에도 원본 내용과 입력 경로는 포함되지 않습니다.

## 결과와 종료 코드

| 상태 | 의미 | 다음 조치 |
|---|---|---|
| `recognized` | 현재 파서가 필요한 필드 또는 행을 인식함 | 인식한 행 수와 원본의 장비/슬롯/포트 수를 비교하고 현장 검증 기록에 남김 |
| `recognized-unused` | OSPF·VRRP·LACP의 명시적인 미사용/미구성 문구를 인식함 | 실제 운영 구성에서도 미사용인지 확인 |
| `recognized-empty` | 운영자가 완료를 확인한 선택 필터 명령에 일치하는 줄이 없음 | 아래의 제한된 빈 필터 출력 규칙을 적용 |
| `unrecognized` | 명령 거부, 예상 패턴 없음, 읽을 수 없는 표/필드 | 지원되는 대체 명령과 원본 형식을 확인하고 샘플을 보완 |
| `incomplete` | 필수 입력 누락, 빈 출력, 남은 페이징 표시, 인코딩 문제, 필요한 필드/행 누락 | 완전한 UTF-8 출력을 다시 수집 |
| `not-supplied` | 선택 명령의 파일을 제공하지 않음 | 해당 명령은 검증되지 않은 상태로 기록 |

프로그램 종료 코드는 다음과 같습니다.

| 코드 | 의미 |
|---|---|
| `0` | 필수 입력을 모두 인식했고 제공한 출력에 검사 실패가 없음. 선택 입력이 빠지면 전체 상태는 `partial` |
| `1` | 필수 입력 누락 또는 제공한 파일 중 하나 이상이 `unrecognized`/`incomplete` |
| `2` | 잘못된 프로필/옵션, 알 수 없는 명령 ID, 중복 ID 등 사용법 오류 |

선택 명령은 애플리케이션에서 실패하더라도 장비를 곧바로 `확인 불가`로 만들지 않는 명령이라는 뜻입니다. **이 도구에 제공한 선택 출력이 해석되지 않으면 종료 코드 1입니다.** 선택 출력의 미제공은 모든 경우에 표와 개수에 드러납니다.

OSPF 표의 머리글만 있는 출력은 미사용으로 확정하지 않습니다. 명시적인 `OSPF is not configured` 같은 인식 가능한 문구와, 열을 읽지 못한 행이 있는 표를 구분합니다. 클러스터의 `Total: Active Clients 0`만으로는 분배표를 인식했다고 보지 않습니다. 컨트롤러별 Active/Standby 행이 필요합니다.

### 필터 명령의 빈 출력

현재 목록에서 `ap`, `acl`만 선택 필터 명령입니다. 운영자가 실제 명령의 실행 완료와 프롬프트 복귀를 확인했고, 일치하는 출력이 없었을 때만 해당 빈 `.txt` 파일과 `--empty-ok ap` 또는 `--empty-ok acl`을 함께 지정합니다. 필수 입력은 그대로 필요합니다.

```powershell
python tools/check_field_samples.py --profile wlc --sample "version=C:\Field Samples\wlc-version.txt" --sample "cpu=C:\Field Samples\wlc-cpu.txt" --sample "memory=C:\Field Samples\wlc-memory.txt" --sample "ap=C:\Field Samples\wlc-ap-filter.txt" --empty-ok ap
```

이 결과는 “필터에 일치한 줄 없음”만 뜻합니다. AP 운영 상태나 ACL 정책의 적정성을 보장하지 않습니다. `wlog`의 현재 명령은 필터 없는 `show log all`이므로 빈 출력을 이 옵션으로 통과시킬 수 없습니다. 다른 필수/선택 명령에도 이 옵션을 확대 적용하지 않습니다.

## 안전하게 출력 수집·정제하기

1. 장비의 OS 계열과 역할을 확인해 프로필을 선택합니다. Comware 백본, ArubaOS-Switch 백본, ArubaOS MM, ArubaOS WLC를 서로 바꾸어 쓰지 않습니다. 모델명만 보고 OS 계열을 추정하지 않습니다.
2. 기존에 허가된 접속 방법으로 아래 조회 명령을 직접 실행합니다. 대체 명령이 여러 개인 ID는 앞의 명령이 지원되지 않을 때 다음 명령을 사용하고, 성공한 명령명을 별도 검증 기록에 남깁니다. 이 도구는 장비에 명령을 보내지 않습니다.
3. 각 명령의 시작부터 마지막 데이터 행과 프롬프트 복귀까지 확인합니다. 화면 일부, 터미널의 중간 페이지, OCR로 재구성한 표를 샘플로 사용하지 않습니다. 페이징을 끝까지 진행하고 실제로 전체 출력이 확보됐는지 확인합니다. 남아 있는 More 표시를 단순 삭제해서 완전한 출력처럼 만들지 않습니다.
4. 명령별 파일을 UTF-8 텍스트로 저장합니다. UTF-8 BOM도 허용합니다. 표의 공백, 열 시작 위치, 구분선, 줄바꿈, 영문 헤더, 대소문자, 단위, 숫자 형식을 유지합니다. 파일 확장자는 `.txt`를 사용합니다.
5. 공유할 사본에서 계정, 비밀번호, 토큰, 커뮤니티 문자열, 시리얼 번호, 식별 가능한 호스트명, 내부 주소와 민감한 로그 내용을 정제합니다. 주소는 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`의 유효한 문서용 IPv4 주소 등으로 일관되게 치환합니다. `x.x.x.x`나 `<IP>`로 바꾸면 IP 파싱 검증이 불가능합니다. 고정 폭 열의 너비가 바뀌지 않도록 공백을 맞춥니다.
6. 동일 장비·이웃·서버는 파일 사이에서도 동일한 가명/주소를 사용합니다. 상태값, VRID, VLAN, 우선순위, 포트 식별 형식, 가동시간, CPU·메모리 수치, CRC·RADIUS 카운터, 날짜·시각의 형식을 유지합니다. 장애값을 정상값이나 0으로 고치지 않습니다. 펌웨어 버전은 호환성 확인에 필요하므로 보존합니다.
7. 정제 전후의 행 수·열 정렬·필드 수를 직접 비교합니다. 민감한 내용을 제거하면서 파서에 필요한 구조까지 망가지는 경우, 원본은 현장 PC에서만 검사하고 요약만 공유하거나 안전한 재현 샘플을 별도로 준비합니다. 정제된 파일이라도 업로드 전 최종 검토는 사용자가 수행합니다.

도구는 명령 에코와 단독 프롬프트를 제외할 수 있지만, 샘플이 실제로 끝까지 수집되었음을 증명하지는 못합니다. 페이징 표시·빈 필드·일부 표의 누락 행을 검출하더라도 **표시되지 않은 모든 행의 완전성까지 보장하지는 않습니다.** 원본과 인식 행 수를 비교하는 절차가 필요합니다.

## 현재 명령 매트릭스

아래 목록은 [nc/commands.py](../nc/commands.py)의 기본 명령을 기준으로 합니다. `→`는 같은 ID에서 앞의 명령이 거부되거나 예상 패턴이 없을 때 시도하는 대체 순서입니다. 선택 명령도 해당 기능의 현장 호환성을 확인하려면 출력을 수집해야 합니다. 소스가 변경되면 `--list-commands`의 결과를 우선합니다.

### `comware` — 백본

| ID | 필수 여부 | 조회 명령 / 대체 순서 |
|---|---|---|
| `version` | 필수 | `display version` |
| `cpu` | 필수 | `show cpu summary` → `display cpu-usage summary` → `display cpu-usage` |
| `memory` | 필수 | `show memory summary` → `display memory summary` → `display memory` |
| `device` | 선택 | `display device` |
| `power` | 선택 | `display power` |
| `fan` | 선택 | `display fan` |
| `interface` | 필수 | `display interface brief` |
| `lagg` | 선택 | `display link-aggregation summary` |
| `ospf` | 선택 | `display ospf peer` |
| `vrrp` | 선택 | `display vrrp` → `show vrrp` |
| `log` | 선택 | `show logbuffer reverse` → `display logbuffer reverse` |
| `crc` | 선택 | `display interface` |

### `aos-s` — ArubaOS-Switch 백본

| ID | 필수 여부 | 조회 명령 |
|---|---|---|
| `version` | 필수 | `show system` — 버전·가동시간·메모리 포함 |
| `cpu` | 필수 | `show cpu` |
| `power` | 선택 | `show system power-supply` |
| `fan` | 선택 | `show system fans` |
| `interface` | 필수 | `show interfaces brief` |
| `lagg` | 선택 | `show lacp` |
| `ospf` | 선택 | `show ip ospf neighbor` |
| `vrrp` | 선택 | `show vrrp` |
| `log` | 선택 | `show logging -r` |
| `crc` | 선택 | `show interfaces` — Errors Rx |

### `mm` — ArubaOS Mobility Master

| ID | 필수 여부 | 조회 명령 / 대체 순서 |
|---|---|---|
| `version` | 필수 | `show version` |
| `cpu` | 필수 | `show cpu` → `show cpuload` |
| `memory` | 필수 | `show memory` |
| `clock` | 선택 | `show clock` |
| `switches` | 필수 | `show switches` |

### `wlc` — ArubaOS WLC

| ID | 필수 여부 | 조회 명령 / 대체 순서 |
|---|---|---|
| `version` | 필수 | `show version` |
| `cpu` | 필수 | `show cpu` → `show cpuload` |
| `memory` | 필수 | `show memory` |
| `clock` | 선택 | `show clock` |
| `wlog` | 선택 | `show log all` |
| `vrrp` | 선택 | `show vrrp` |
| `port` | 선택 | `show port link-event` |
| `acl` | 선택 | `show acl acl-table \| include Total` |
| `radius` | 선택 | `show aaa authentication-server radius statistics` |
| `ap` | 선택 | `show ap bss-table \| include AP \| include 5Ghz \| include am` |

### `wlc --cluster` — 위 WLC 명령에 추가

실제 프로그램은 클러스터 대표 WLC에서 클러스터 명령을 수집합니다. 이 옵션은 해당 대표 장비의 출력 샘플을 검사할 때만 사용합니다.

| ID | 필수 여부 | 조회 명령 |
|---|---|---|
| `membership` | 필수 | `show lc-cluster group-membership` |
| `load` | 필수 | `show lc-cluster load distribution client` |
| `ap_load` | 선택 | `show lc-cluster load distribution ap` |

직접 입력한 추가 명령(`extra1` 등)은 이 도구의 범위에 포함하지 않습니다. 기본 파서는 [nc/parsers.py](../nc/parsers.py), ArubaOS-Switch 파서는 [nc/aoss.py](../nc/aoss.py)를 그대로 사용합니다. `clock`, `acl`, `ap`는 현재 프로그램에서도 주로 원본을 보여주는 항목이므로 이 도구의 인식은 시각/Total/필터 행의 형태 확인에 한정됩니다. `wlog`는 시간과 로그 행 형태를 확인하고 기존 로그 그룹 파서를 사용하지만, 이전 회차가 없으므로 새로 발생한 로그 여부를 판정하지 않습니다.

## 현장 검증에 별도로 남는 사항

출력 샘플이 인식되어도 다음 항목의 검증은 완료되지 않습니다.

- 실제 모델·펌웨어별 명령 지원, 대체 명령 선택, 권한과 명령 실행 모드.
- SSH/Telnet 연결, 암호 알고리즘 협상, 프롬프트 감지, 페이징, 지연·타임아웃·연결 해제 복구.
- MM 관리 목록, WLC 클러스터 구성, 대표 WLC 선택과 실제 운영 토폴로지의 일치.
- 연속 점검 사이의 기준값·카운터 증가·복구 판단과 실제 장애 결과의 일치.
- 실제 Windows 계정의 자격 증명 저장, 보고서 경로 권한, 알림, 재시작 후 자동 점검, 작업 스케줄러 실행 및 절전 복귀.

모델·정확한 펌웨어·명령 ID·실제로 성공한 명령·정제된 샘플 인식 결과·미제공 항목을 먼저 기록한 뒤, 위 동작을 별도 현장 절차로 확인합니다. 이 문서는 현장 출력 수집과 검증 준비 도구를 제공하며, 현장 접근이나 실제 펌웨어 검증 결과를 대신하지 않습니다.

### 별도 Windows 작업 스케줄러 확인 도구

이 절차는 폴더형 EXE 묶음의 작업 스케줄러 확인용입니다. [설치형](windows-installed.md)의 단일 배포 파일에는 적용하지 마세요. 소스 루트에서 [작업 확인 도구](../tools/verify_windows_task.ps1)를 실행할 때 `-ExePath`에 실제 폴더형 EXE 경로를 지정합니다.

```powershell
.\tools\verify_windows_task.ps1 -ExePath .\dist\NetcheckCenter\NetcheckCenter.exe -OutputPath .\task-verification.json
```

`-OutputPath`는 아직 존재하지 않는 새 파일 경로여야 합니다. 사전 확인에서는 실행 파일과 같은 배포 묶음의 `_internal/build-info.json`에 유효한 버전, 40자리 16진수 커밋, `capabilities.demo_credentials_memory_only=true`가 있어야 합니다. 이 기능 표기가 없는 이전 EXE/배포 묶음은 프로브 실행 전에 거부됩니다. EXE 한 개만 교체하거나 다른 버전의 메타데이터를 복사해 조건을 맞추지 않습니다.

종료 코드 `0`은 실제 새 작업 실행을 확인한 경우, `2`는 새 시도에서 `0x80041320`(로그온하지 않은 사용자)을 확인해 대화형 로그온 세션에서 다시 확인해야 하는 경우, `1`은 그 밖의 실패입니다. 기존 실행의 오래된 결과 코드로 새 실행을 성공 처리하지 않습니다. 실제 현장 PC에서 이 도구를 실행하고 결과를 검토하기 전까지 해당 PC의 자동 점검 검증은 미완료입니다.
