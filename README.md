# 웹 바이러스 검사기 — 로컬 버전

내 컴퓨터에서 직접 실행하는 악성코드·해킹 코드 검사기입니다.
웹 버전(GitHub Pages)과 같은 탐지 규칙을 쓰면서, 브라우저에서는 할 수 없던 기능을 더했습니다.
**파일은 외부로 전송되지 않습니다.** (평판 조회를 켜면 파일의 SHA-256 해시만 보냅니다)

## 실행

Python 3.9 이상만 있으면 됩니다 (macOS 기본/공식 Python 으로 동작, 추가 설치 불필요).

```bash
cd "Local Virus Detector"
python3 wvd.py
```

브라우저에 검사 화면이 열립니다. 직접 열 때는 터미널에 나온 주소를 `#` 뒤까지 그대로 쓰세요. 끝내려면 터미널에서 `Ctrl+C`.

## 웹 버전과 비교해 추가된 기능

| 기능 | 내용 |
| --- | --- |
| 빠른 대용량 검사 | 여러 CPU 코어로 병렬 검사, 파일 크기 제한 없이 전체 해시 계산 (예: 1.2GB·1.1만 개 파일 약 1분) |
| 더 많은 형식 | DMG(읽기 전용 마운트), ISO, PKG 설치 패키지(설치 스크립트 포함), 7z, RAR, CAB, CPIO, xz·bz2·zstd |
| 코드 서명 검증 | macOS `codesign` 으로 서명 유효성·변조 여부·개발자 확인, `.app` 은 Gatekeeper(공증) 확인 |
| 시스템 점검 | LaunchAgent/Daemon 자동 실행 항목, 실행 중인 프로세스, 브라우저 확장(Chrome·Edge·Brave·Arc·Whale), 셸 시작 파일, cron, hosts 변조, SSH 허용 키 |
| 조치 | 격리(실행 불가 형태로 보관·복원 가능), 휴지통으로 이동, Finder 에서 보기 |
| 실시간 감시 | 다운로드·데스크톱 폴더에 새 파일이 생기면 바로 검사하고 알림 (선택: 자동 격리) |
| 예약 검사 | 매일 정해진 시각에 자동 검사 (macOS LaunchAgent) |
| 외부 엔진 (선택) | ClamAV, YARA(YARA Forge 규칙 자동 다운로드) — 설치되어 있으면 자동 사용 |
| 평판 조회 (선택) | VirusTotal(70여 개 백신 판정), MalwareBazaar — 해시만 전송, 키는 macOS 키체인에 저장 |
| 해시 DB | SQLite 로 수십만 건 이상 저장 가능 (MalwareBazaar 최근/전체 목록) |
| 기록·보고서 | 최근 30회 검사 기록 보관, HTML/JSON 보고서 |

## 명령줄 사용

```bash
python3 wvd.py scan ~/Downloads                 # 폴더 검사 (요약 출력)
python3 wvd.py scan ~/Downloads --html 보고서.html --json 결과.json
python3 wvd.py scan 프로젝트폴더 --skip-deps     # node_modules 등 건너뛰기
python3 wvd.py system                           # 시스템 점검
python3 wvd.py watch ~/Downloads                # 실시간 감시 (Ctrl+C 로 종료)
python3 wvd.py quarantine list                  # 격리함 보기 / restore ID / delete ID
python3 wvd.py schedule install --time 09:00 ~/Downloads   # 매일 예약 검사 (uninstall 로 해제)
python3 wvd.py update                           # 악성 해시 목록 업데이트 (abuse.ch 키 필요)
python3 wvd.py update --yara core               # YARA Forge 규칙 내려받기
python3 wvd.py key set virustotal               # API 키 저장 (abusech 도 동일)
python3 wvd.py lookup 파일또는해시               # 평판 조회
python3 wvd.py info                             # 엔진·DB 상태
```

`scan` 의 종료 코드: 0 = 정상/주의, 1 = 의심, 2 = 위험/악성 → CI 나 스크립트에서 활용할 수 있습니다.

## 선택 기능 설정

- **악성 해시 목록 업데이트**: abuse.ch 는 무료 인증 키가 필요합니다. [auth.abuse.ch](https://auth.abuse.ch/) 에서 발급 → 화면의 *설정·업데이트* 또는 `python3 wvd.py key set abusech`.
- **VirusTotal**: [virustotal.com](https://www.virustotal.com/) 무료 계정의 API 키 (분당 4회 제한 — 자동으로 간격을 둡니다).
- **ClamAV**: `brew install clamav` 후 freshclam 설정 → 자동으로 함께 사용됩니다.
- **YARA**: `python3 -m pip install yara-python` 후 화면에서 *YARA 규칙* 업데이트.
- **웹 버전 규칙 동기화**: 설정에 웹 버전 주소(예: `https://사용자.github.io/저장소/`)를 넣으면 최신 규칙과 해시 목록을 받아옵니다.

## 데이터 위치

`~/.wvd/` — 설정, 해시 DB, 격리함, 검사 기록, YARA 규칙. (환경 변수 `WVD_HOME` 으로 바꿀 수 있습니다)

## 보안 설계

- 화면 서버는 `127.0.0.1` 에만 열리고, 실행할 때마다 새로 만드는 토큰이 있어야 API 를 쓸 수 있습니다 (토큰은 화면 주소의 `#` 뒤에만 있습니다) (다른 웹사이트의 위조 요청 차단). 다른 Host 헤더로 오는 요청은 거부합니다 (DNS 리바인딩 방어).
- 압축 파일은 대부분 메모리에서 읽고, 디스크에 풀어야 하는 형식은 임시 폴더에 크기·개수 제한을 확인한 뒤 풉니다 (경로 탈출·압축 폭탄 방어). 검사가 끝나면 지웁니다.
- 검사 대상 파일을 **실행하지 않습니다** (정적 분석).

## 테스트

```bash
python3 -m unittest discover -s tests -v
```

테스트용 가짜 위협 파일(`tests/fixtures.py`)은 실행 시 임시 폴더에 만들고 지웁니다 — 동작하는 악성 코드는 없습니다.

## 구조

```
wvd.py                 실행 파일
wvd/cli.py             명령줄
wvd/server.py          로컬 화면 서버 + API
wvd/web/               화면 (HTML/CSS/JS)
wvd/scanner.py         검사 작업 (병렬 처리, ClamAV/YARA/서명/평판 조회 연결)
wvd/engine/            분석 엔진 (웹 버전 JS 엔진을 파이썬으로 옮김 + 외부 형식)
wvd/system.py          시스템 점검
wvd/quarantine.py      격리함·휴지통
wvd/watch.py           실시간 감시
wvd/schedule.py        예약 검사
wvd/external.py        ClamAV · YARA · codesign · Gatekeeper
wvd/intel.py           VirusTotal · MalwareBazaar 조회
wvd/hashdb.py          악성 해시 DB (SQLite)
data/rules.json        탐지 규칙 (웹 버전과 동일, scripts/build_rules.py 로 생성)
```

## 한계

- 정적 분석 도구이므로 상용 백신을 완전히 대체하지 않습니다. 실행해서 행동을 관찰하는 샌드박스 분석은 하지 않습니다.
- 시스템 점검은 관리자 권한 없이 읽을 수 있는 범위만 확인합니다 (로그인 항목 DB, 시스템 전체 cron 등 제외).
- Windows·Linux 에서도 파일 검사는 동작하지만, 시스템 점검·서명 검증·DMG 는 macOS 중심으로 만들고 macOS 에서만 시험했습니다.

## 라이선스

[MIT](LICENSE)
