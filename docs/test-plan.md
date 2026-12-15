# 테스트 계획과 실제 검증

## E2·E3 · 2026-12-15

[검증 절차](e23-review.md)에 따라 6개 구간의 원본 행과 판정, 거절 없는 대조군을 비교했다. Rust 엔진 111건, Python E0·E1·검토 22건 통과.

## E1 · 출력과 Flow 검증 — 2026-12-13

[실측](e1-logging-flow.md)에서 두 PCAP을 AIPS 5회, Suricata 4회 재생했다. 구간별 프레임 수와 패킷 번호·SID 조합이 일치했다. Flow 생성·종료, 판정과 경고 연결, 기록 누락, 출력 종류별 용량을 검증했다. `python3 -B -m unittest discover -s tests -p test_e1.py` 7건, 기존 E0 4건과 검토 10건이 통과했다.

## E0 · AIPS와 Suricata 비교 — 2026-12-13

[6개 구간 재생 및 실측](e0-comparison.md)에서 상세 출력 18회와 최소 출력 36회를 완료했다. 단일 구간마다 프레임과 경고 수를 대조했다. `python3 -B -m unittest discover -s tests -p test_e0.py` 4건, 기존 D4 테스트 10건이 통과했다. 양방향 주소·시각 검증, 해석이 생략된 프레임, 중복 및 미확인 경고 처리를 포함한다.

## D0~D4 경고 검토 — 2026-12-13

- [Rust 데스크톱 앱](d4-review.md) 검증에서 `cargo test --lib -- --include-ignored` 8건을 통과했다. 예시, 판정 근거, 잘림과 중복, 시간 경계, 검색과 정렬, 리뷰 보존과 충돌, JSONL·PCAP, 실측 6개 구간별 건수를 대조했다. [화면 테스트](../desktop/src/gui_tests.rs) 1건에서 행 선택, 한글 메모 입력·저장·재조회, 검색과 원본 열기를 확인했다. Windows와 WSL 빌드, 양쪽 Clippy를 확인했다. `AIPS.cmd`로 시작한 WSLg 앱은 Windows 사용자 폴더에 연결됐고 실행 중 TCP·UDP 수신 포트가 없었다. Windows 앱 제어가 서명 없는 실행을 차단해 Windows 네이티브 창은 미검증이다.

- [기준 룰 6개 구간 조사](d0-inventory-2026-12-13.json)와 [관찰 룰 재생·정답 대조](d1-d4-review-2026-12-13.json)를 수행했다. 원본 수, 연결 집합과 우선순위별 상위 20개를 확인했다. [실행 명령과 결과](d4-review.md)
- `python -m unittest discover -s tests -p test_review.py` 10건 통과. 다중 적중과 중복, 판정 전송 근거, 오류·잘림, 묶음 경계, 분리 후 검토 상태, 재시작·재입력과 정답 집계를 검사했다.
- 교체 전 웹 버전은 로컬 Edge에서 데스크톱과 모바일 폭을 확인했다. 예시 원본 펼치기와 분리, 메모 저장·새로고침, 검색·페이지 이동, 실제 JSONL 및 PCAP 열기, 수·목·금 실측 자료 전환과 누락 표시, 인증 없는 요청 거부를 확인했다. 해당 검사는 임시 보관 폴더를 사용했다. 라이브·인라인 실행과 AI 학습은 이번 범위에 포함하지 않았다.

## C4 이후 1단계 성능 측정 — 2026-12-13

- [벤치마크와 재현 명령](rust-ai-benchmark.md) · [측정 원자료](rust-ai-benchmark-2026-12-13.json). 중단된 실행은 제외했다. WSL에서 금요일 두 구간을 다섯 조건으로 예열 10회, 본 측정 30회 재생했다. 매회 프레임 수, 연결 생성·거절 수와 룰 탐지 수를 C4 기록과 대조했다. AI 모드에서는 평가 기회와 완료·생략·오류 집계도 대조했다.
- `cargo fmt --all -- --check`, `cargo test --locked` 기본 107건, `cargo test --locked --features bench-timing --lib` 7건, `cargo clippy --locked --all-targets --all-features -- -D warnings` 통과. Rust 명령에는 `--manifest-path rust/Cargo.toml`을 사용했다. 기본 빌드의 AI 로그에는 `client_us`가 없고 측정 빌드에서만 생성되는지 검사했다.
- Python unittest의 `test_benchmark_rust.py` 4건, `test_c4*.py` 4건, `test_ai*.py` 12건과 측정용 릴리스의 `tests/check_ai_process.py`가 통과했다. 패킷 판정은 유지됐다. 이번 성능 측정에서는 라이브 인터페이스와 NFQUEUE를 사용하지 않았다.

## C2~C4 Rust 연동과 비교 — 2026-12-12

- WSL Ubuntu 24.04에서 `bash tools/verify-rust-release.sh --offline-only` 통과. Rust 107건, 포맷·Clippy·릴리스 빌드, JSONL 7건과 격리 보호 검사 12건을 확인했다. `python3 -m unittest discover -s tests` 168건 통과.
- [프로세스 시험](../tests/check_ai_process.py)에서 한 PCAP의 룰·AI 동시 적중, AI 단독, 정상, 추론 오류와 룰 판정 보존을 확인했다. 추가로 응답 분할, 연결 종료, ID 불일치, 재접속, 시간 초과와 큐 포화 76건을 확인했다.
- 기존 A7 로컬 nft 도구를 사용해 임시 네트워크 네임스페이스 두 곳에서 `check_live_process.py` 13건과 `check_inline_process.py` 16건을 각각 `--check-ai`로 실행해 모두 통과했다. 서버 부재와 무응답 각각에서 라이브 실제 차단 0건, 인라인 허용 23건·차단 1건을 확인했다. 호스트 방화벽 변경은 없었다.
- [전수 비교와 실제 서버 연결](c2-c4-integration.md)에서 같은 금요일 두 구간을 각각 반복 재생했다. 정확도는 라벨이 연결된 Flow에서, 과부하는 전체 추적 Flow에서 집계한다.

## C1 Python 추론 서버 — 2026-12-12

Ubuntu WSL에서 `python3 -m unittest discover -s tests -p test_ai_server.py -v` 9건과 `python3 -m unittest discover -s tests` 164건을 통과했다. 전용 테스트는 실제 Unix 소켓의 접근 권한과 경계값, 요청 분할과 연속 전송, 오류 후 복구, 단절·재접속, SIGINT·SIGTERM과 파일 정리를 포함한다. 검증된 B5 모델로 경고선에 정확히 일치한 입력이 경고를 내는지도 확인했다.

목요일 기본 주기 입력 20,470개에서 모든 응답 점수와 경고가 B5 기록과 일치했다. 100ms 초과는 없었다. [검증 범위와 시간 측정](c1-ai-server.md#검증) · [소켓 테스트](../tests/test_ai_server.py) · [Rust 클라이언트와 장애 처리](c2-c4-integration.md)

## C0 인터페이스와 모델 보류 — 2026-12-12

공통 예제의 요청을 `parse_request` → `model_input` → 기존 B5 `SnapshotScorer.predict` → `parse_response` 순서로 한 프로세스에서 확인했다. 점수는 `0.0013023741546085827`, 경고는 거짓이었다. 예제 파일의 성공 응답은 경고선 동점 테스트용으로 별도 구성했다.

[다중 패킷 자료](ddos-timing.md) 구간 검사 포함 관련 테스트 5개가 통과했고, 9개 학습 조건의 결과 보고서가 두 번의 실행에서 일치했다. 이후 모델 실험을 보류했다.

[C0 공통 메시지 검증](c0-ai-protocol.md)에서 Rust와 Python이 같은 예제 62개를 모두 통과했다. Rust는 문자열 대신 객체로 표현한 열거형, 배열 형태의 특징과 알 수 없는 요청 필드를 거부하도록 보완했다. WSL에서 `cargo test --locked --manifest-path rust/Cargo.toml` 104건, `cargo fmt` 검사, `cargo clippy --all-targets -- -D warnings`, `python3 -m unittest discover -s tests` 155건 통과. 소켓 통신과 패킷 경로 연동은 미실행이다.

## B5 DDoS 추가 학습 — 2026-12-12

`python3 -m tools.ddos_timing`으로 3개 주기와 4개 학습 조건을 두 번 비교했다. 12개 모델의 해시와 공통 평가 지표가 일치했다. `python3 -m unittest discover -s tests` 150건 통과 후 최초 경고 시점과 동점 검사를 추가하고 `python3 -m unittest discover -s tests -p test_ddos_timing.py` 4건을 통과했다. [실험 결과와 재현 절차](ddos-timing.md)

## B5 특징 추출 시점 비교 — 2026-12-12

`python3 -m unittest discover -s tests` 147건 통과. 짧은 주기, 세 번째 패킷 추가 시 기존 주기 유지, 중복 발행 방지, 마지막 시각과 같은 경고의 제외, 연결별 오탐 집계와 동점 경고선을 검증했다. [실제 패킷 재생과 비교 절차](snapshot-timing.md)

## Rust 릴리스 검증 명령

새 체크아웃의 Ubuntu 또는 WSL에서 `bash tools/verify-rust-release.sh`를 실행한다. Rust 포맷·테스트·Clippy·릴리스 빌드를 확인한 뒤, 저장소의 합성 PCAP으로 JSONL 검사 7건과 네트워크 격리 조건 검사를 실행한다. 라이브 IDS 11건과 인라인 IPS 14건은 별도의 새 네트워크 네임스페이스에서 실행한다. CI는 `--offline-only`로 같은 오프라인 경로를 실행한다. [공통 검증 명령](../tools/verify-rust-release.sh) · [실행 가이드](ips-test-guide.md#1-릴리스-전체-검증)

이 문서에서 `build-rust-work`를 가리키는 링크는 이전 측정과 대조를 수행한 작업 폴더의 기록이다. 공통 검증 명령은 그 폴더에 의존하지 않는다.

## 최신 Rust 릴리스 검증

2026-12-12에 [열거형 문자열](../rust/src/lib.rs), [콘솔 출력](../rust/src/capture_run/text.rs), [재조립 로그](../rust/src/events/fields.rs)를 정리했다. 열거형 10개의 항목 42개에 대해 이름·순서·숫자 지정값·출력 문자열을 대조했다. Rust 테스트 101건, 포맷, Clippy, 릴리스 빌드, 오프라인 검사 7건, 격리 안전장치 12건이 통과했다. 별도 오프라인 31건에서 변경 전후의 표준 출력·표준 오류·JSONL과 종료 코드가 일치했다.

격리 환경에서 두 버전 모두 라이브 IDS 11건과 NFQUEUE 14건을 통과했다. 실행별 시각·간격, 라이브 수집 카운터와 인라인 출발지 포트를 정규화한 뒤 라이브 24행과 인라인 9행이 각각 일치했다. 호스트 방화벽은 변경하지 않았다.

## Rust 룰 로더 검증 — 2026-12-12

2026-12-12에 [룰 로더](../rust/src/rules/load.rs)를 정리한 뒤 Rust 테스트 101건, 포맷, Clippy, 릴리스 빌드, 오프라인 검사 7건과 격리 안전장치 12건을 통과했다. [룰 테스트](../rust/tests/rules.rs)는 정수 경계, 포트 생략과 `null`의 차이, 여러 필드가 잘못됐을 때의 오류 순서를 확인한다. 별도 비교에서 룰 입력 409건(허용 72건, 거부 337건)의 표준 출력·표준 오류·종료 코드가 변경 전후 같았다. 오프라인 31건도 JSONL을 포함해 일치했다.

첫 격리 검사에서 변경 전 실행 파일의 NFQUEUE 허용 패킷 수신이 한 번 시간 초과됐다. 원인은 확인되지 않았다. 두 실행 파일과 룰을 WSL 임시 디렉터리에 복사해 순차 재검사한 결과 양쪽 모두 라이브 IDS 11건과 NFQUEUE 14건을 통과했다. 실행별 시각·간격, 수집 카운터와 출발지 포트를 정규화한 로그는 라이브 24행, 인라인 9행 모두 일치했다.

## Rust 로그와 종료 통계 검증 — 2026-12-12

2026-12-12에 로그와 통계 처리를 정리한 뒤 WSL에서 포맷, Clippy, 릴리스 빌드, Rust 테스트 100건, 오프라인 검사 7건과 격리 안전장치 12건을 통과했다. [콘솔·JSONL 비교 테스트](../rust/tests/offline_cli.rs)는 한글과 이모지의 표기, 경고와 통과 규칙이 함께 맞을 때의 탐지 건수를 확인한다. 별도 오프라인 31개 사례에서 변경 전후 표준 출력·표준 오류·JSONL이 바이트 단위로 일치했고 종료 코드도 같았다.

두 버전 모두 격리된 라이브 IDS 11건과 NFQUEUE 14건을 통과했다. NFQUEUE 기준 사례는 허용 3개와 실제 차단 1개였다. 시각·간격, 라이브 수집 카운터와 인라인 출발지 포트처럼 실행마다 달라지는 값을 정규화한 뒤 라이브 24행과 인라인 9행이 각각 일치했다. [검증 스크립트](../tools/verify-rust-release.sh) · [종료 통계](../rust/src/events.rs)

## Rust 엔진 직접 검증 — 2026-12-11

합성 패킷을 `Engine::inspect`에 직접 넣어 유휴 Flow가 만료된 뒤 같은 통신에 새 ID가 생기는지, 파싱 실패 시에도 만료가 진행되는지, 룰 상태 한도에 도달하면 실행이 중단되는지 확인한다. `Engine::finish`를 두 번 호출해 첫 종료 사유가 유지되고 Flow 종료 기록이 한 번만 반환되는지도 확인한다. 저장소 루트의 `cargo test --manifest-path rust/Cargo.toml --locked --test engine`으로 네 사례를 실행한다. [엔진 직접 테스트](../rust/tests/engine.rs) · [오류별 점검](rust-engine-troubleshooting.md)

WSL에서 `bash tools/verify-rust-release.sh --offline-only`를 실행해 포맷·Clippy·릴리스 빌드, Rust 테스트 99건, 오프라인 검사 7건과 격리 안전장치 검사 12건을 통과했다.

## Rust 종료 진단과 공통 입력 검사 — 2026-12-11

격리 NFQUEUE에서 콘솔 출력을 실패시키자 기준 커밋 `bde88c5`는 `close_errors=0`과 `close_failed`를 함께 기록했다. 수정 후에는 실행 미완료와 큐 닫기 오류 0건이 기록됐고, 허용된 패킷의 판정은 한 번씩만 집계됐다. Rust 단위 테스트는 최종 콘솔 요약 쓰기가 실패해도 JSONL 마무리 결과를 보고하고 최초 오류를 반환하는지 확인한다. [인라인 회귀 검사](../tests/check_inline_process.py) · [종료 처리 테스트](../rust/src/capture_run.rs)

룰 입력 테스트에서 헤더, 페이로드 길이, Flow 불일치의 오류 순서를 비교했다. 포맷·Clippy·릴리스 빌드, Rust 테스트 95건, 오프라인 7건, 격리 안전장치 12건, 라이브 IDS 11건, 인라인 NFQUEUE 14건이 WSL에서 통과했다. 별도 오프라인 31건에서 기준 커밋과 수정본의 표준 출력·표준 오류·JSONL·종료 코드가 일치했다. [룰 입력 테스트](../rust/tests/rules.rs)

## Rust Flow 만료 순서 — 2026-12-11

`hashlink` 0.12.3으로 Flow를 마지막 활동 순서대로 관리한다. 새 Flow와 갱신에 성공한 Flow는 뒤로 이동한다. 유휴 만료는 앞에서부터 확인하고, 콜백 성공 후에만 제거한다. 새 테스트는 역방향 패킷이 먼저 생성된 Flow의 유효 기간을 연장해 다음 Flow가 먼저 만료되는지 확인한다. Rust 테스트 93개와 포맷·Clippy·릴리스 빌드가 통과했다. 오프라인 31건의 출력과 종료 코드가 이전 Rust와 일치했다. 격리 라이브 IDS 11건, 인라인 IPS 14건, TCP 송수신 3건도 통과했다. [Flow 테스트](../rust/tests/flow.rs) · [오프라인 비교](../build-rust-work/rust-maint-02/hashlink.json) · [라이브](../build-rust-work/hashlink-live.json) · [인라인](../build-rust-work/hashlink-inline.json) · [TCP](../build-rust-work/hashlink-tcp.json)

WSL에서 합성 UDP 캡처의 65,536패킷을 두 릴리스로 번갈아 재생했다. 준비 실행을 제외한 각 5회의 중앙값이다. 두 부하 모두 적용 전후 JSONL은 바이트 단위로 일치했다. [측정 원본](../build-rust-work/hashlink-perf.json)

| 활성 Flow 수 | 재생 시간 전 → 후 | 프로세스 최대 메모리 중앙값 전 → 후 |
|---:|---:|---:|
| 32 | 0.330초 → 0.368초 | 4,896 KiB → 4,844 KiB |
| 8,192 | 1.745초 → 0.447초 | 12,660 KiB → 9,580 KiB |

별도로 CIC-IDS2017 금요일 정상 캡처 159,651패킷의 Flow 출력을 보관한 C++ 기준 엔진과 비교해 일치했다. [실제 캡처 비교](../build-rust-work/hashlink-real-pcap.json)

## Rust JSONL Flow·TCP 재조립 필드 — 2026-12-11

기존 `serde`의 `derive` 기능으로 Flow 생성·종료와 TCP 재조립 경고의 필드를 구조체로 정의했다. Flow 생성 이벤트는 `reassembly`를 생략하고, 스트림이 없는 Flow 종료 이벤트에는 빈 배열을 넣는 것을 회귀 테스트로 확인했다. Rust 테스트 92개, 포맷 검사, Clippy와 릴리스 빌드를 통과했다. 오프라인 31개 시나리오의 JSONL을 바이트 단위로 비교했고 표준 출력·오류 출력·종료 코드도 적용 전후 일치했다. [로그 필드 정의](../rust/src/events/fields.rs) · [오프라인 비교](../build-rust-work/rust-maint-02/serde-fields.json)

격리 환경에서 라이브 IDS 11건과 인라인 IPS 14건이 모두 통과했다. 실행 시각처럼 실행마다 달라지는 값을 정규화한 뒤 라이브 로그 24행과 인라인 로그 9행을 비교했으며, 교체 전후 로그가 일치했다. [라이브 비교](../build-rust-work/serde-fields-live-comparison.json) · [인라인 비교](../build-rust-work/serde-fields-inline-comparison.json)

## Rust CLI와 양방향 상태 인덱싱 — 2026-12-11

`clap` 4.6.10으로 옵션의 타입·기본값·값 범위를 선언했다. 기존 도움말과 종료 코드, 인자 문법, 인라인 차단 명시 조건을 보존했다. 교체 전후 릴리스의 CLI 204개 사례에서 표준 출력·표준 오류·종료 코드가 일치했다. 호환 검사와 옵션 선언을 포함한 `cli.rs`는 178줄에서 214줄로 늘었다. 두 변경을 포함한 릴리스 실행 파일은 941,752바이트에서 1,401,480바이트로 늘었다. [CLI 비교](../build-rust-work/clap-enummap-cli.json)

`enum-map` 3.1.0을 재조립의 순방향·역방향 버퍼, 룰에서 마지막 일치 위치를 보관하는 배열, Flow 종료 기록을 만드는 과정에 사용했다. Rust 92개 테스트와 포맷·Clippy·릴리스 빌드가 통과했고 오프라인 31건의 출력·JSONL·종료 코드가 이전과 일치했다. 격리 테스트는 라이브 IDS 11건, 인라인 IPS 14건, TCP 송수신 3건이 통과했다. [오프라인 비교](../build-rust-work/rust-maint-02/clap-enummap.json) · [라이브](../build-rust-work/clap-enummap-live.json) · [인라인](../build-rust-work/clap-enummap-inline.json) · [TCP](../build-rust-work/clap-enummap-tcp.json)

## Rust TCP 재조립 상태와 비트맵 — 2026-12-11

`enumflags2` 0.7.12로 재조립 상태를 모아 관리하고, `bitvec` 1.1.1로 수신한 바이트 위치를 확인한다. 공개 상태의 번호와 이름, 로그 순서를 유지했다. 새 회귀 테스트는 깊이 한도 13바이트에서 비트맵 경계를 가로질러 빈 구간을 채우고, 전체 버퍼 사용량이 기존과 같은 15바이트인지 확인한다. Rust 테스트 92개, 포맷, Clippy, 릴리스 빌드가 통과했고 오프라인 31건에서 기존 출력·JSONL·종료 코드가 일치했다. [재조립 경계 테스트](../rust/tests/reassembly.rs) · [오프라인 비교](../build-rust-work/rust-maint-02/reassembly-crates.json)

격리 네트워크에서 라이브 IDS 11건, 인라인 IPS 14건, TCP 송수신 3건이 통과했다. 분할 TCP에서는 먼저 보낸 부분이 도착했고 룰 문자열을 완성한 후속 패킷은 실제로 차단됐다. [라이브 검증](../build-rust-work/reassembly-crates-live.json) · [인라인 검증](../build-rust-work/reassembly-crates-inline.json) · [TCP 검증](../build-rust-work/reassembly-crates-tcp.json)

C++ 기준과 활성 Flow 및 TCP 재조립 동작을 비교한 24개 오프라인 시나리오도 모두 일치했다. WSL에서 금요일 정상 캡처 159,651패킷을 두 Rust 릴리스 바이너리로 번갈아 재생했다. 준비 실행을 제외한 각 3회의 중앙값은 적용 전 26.16초, 적용 후 28.09초였다. 이 수치는 엔진 전체 재생 시간이며 TCP 재조립 함수만의 비용은 별도로 측정하지 않았다. [Flow·TCP 비교](../build-rust-work/reassembly-crates-flow.json) · [재생 시간 비교](../build-rust-work/reassembly-crates-perf.json)

## Rust JSONL UTC 시각 변환 — 2026-12-11

`time` 0.3.55로 JSONL 시각 변환을 교체했다. 윤년, Unix 시간 0, 9999년 마지막 마이크로초와 표현 범위를 벗어난 시각을 포함해 Rust 테스트 91개가 통과했다. 포맷, Clippy, 릴리스 빌드도 통과했다. 오프라인 31개 시나리오에서 출력·오류 출력·JSONL·종료 코드가 적용 전후 일치했다. [시각 경계 테스트](../rust/tests/events.rs) · [오프라인 비교](../build-rust-work/rust-maint-02/time.json)

격리 네트워크에서 라이브 IDS 11건과 인라인 IPS 14건이 통과했다. 기준 로그의 라이브 24행과 인라인 9행을 검사해, 시각이 있는 경우 UTC 문자열이 해당 행의 `timestamp_us`를 정확히 표현하는지 확인했다. 실행 시각 등 매번 달라지는 값을 정규화한 비교에서도 기존 엔진과 일치했다. [라이브 비교](../build-rust-work/time-live-comparison.json) · [인라인 비교](../build-rust-work/time-inline-comparison.json)

## Rust `nix` 소켓 대기 — 2026-12-11

WSL Ubuntu 24.04에서 `nix` 0.32.0으로 포맷, Clippy, 릴리스 빌드와 Rust 테스트 90개를 통과했다. 새 회귀 테스트는 연결이 조용할 때, 읽을 데이터가 도착했을 때, 상대가 연결을 닫았을 때를 구분한다. 오프라인 31개 시나리오의 표준 출력·오류 출력·JSONL·종료 코드가 적용 전후 일치했다. [대기 회귀 테스트](../rust/src/socket_wait.rs) · [오프라인 비교 결과](../build-rust-work/rust-maint-02/nix.json)

격리 네트워크에서 라이브 IDS 11건과 인라인 IPS 14건을 통과했고 두 테스트의 요약 JSON이 변경 전과 일치했다. 인라인 기준 시나리오에서 패킷 4개 중 3개를 허용하고 1개를 실제 차단했다. [라이브 IDS](../build-rust-work/nix-live.json) · [인라인 IPS](../build-rust-work/nix-inline.json)

## Rust 패킷 수집과 오류 처리 라이브러리 — 2026-12-11

WSL Ubuntu 24.04에서 `pcap` 2.5.0과 `thiserror` 2.0.21을 사용한 엔진으로 Rust 테스트 89개, 포맷 검사, Clippy 경고 검사와 릴리스 빌드를 통과했다. 오프라인 31개 시나리오에서 표준 출력·오류 출력·JSONL 내용과 종료 코드가 기존 기준과 일치했다. 캡처 테스트에는 비 UTF-8 파일명, 빈 레코드, 잘린 레코드, 나노초 타임스탬프의 마이크로초 변환이 포함된다.

격리 네트워크에서 라이브 IDS 11건과 NFQUEUE 14건이 통과했다. 라이브 기준 시나리오는 10패킷에서 2건을 탐지했고, 인라인 기준 시나리오는 4패킷 중 3개를 허용하고 1개를 실제 차단했다. [오프라인 비교](../build-rust-work/rust-maint-02/thiserror-pcap.json) · [라이브 IDS](../build-rust-work/pcap-live.json) · [NFQUEUE](../build-rust-work/pcap-inline.json)

## Rust 헤더 파서와 룰 검색 라이브러리 — 2026-12-05

WSL에서 Rust 테스트 89개와 포맷·Clippy 검사를 통과했다. 새 회귀 테스트는 일치한 두 문자열 사이의 한 바이트만 재전송했을 때 통신이 허용되는지 확인한다. Release 실행 파일의 오프라인 시나리오 31개에서 일반 출력, 오류 출력, JSONL 파일 내용과 종료 코드가 교체 전 Rust와 일치했다. JSONL 실행 테스트 7개도 통과했다. [규칙 테스트](../rust/tests/rules.rs) · [패킷 검사 순서](../rust/tests/packet.rs)

새로 생성한 격리 네트워크에서 라이브 IDS 11개, NFQUEUE 14개, TCP 송수신 3개가 통과했다. NFQUEUE 기준 패킷 4개 가운데 3개가 도착했고 1개가 차단됐다. 분할 TCP 테스트에서는 먼저 보낸 부분이 도착했고, 룰 문자열을 완성한 후속 패킷이 차단됐다.

Flow·TCP 재조립 시나리오 24개에서 보관 중인 C++ 기준 엔진과 출력 및 종료 코드가 일치했다. 여기에는 CIC-IDS2017 금요일 정상 통신 159,651패킷과 IoT-23 캡처 233,865패킷이 포함된다. [로컬 비교 결과](../build-rust-work/rust-maint-02/flow.json)

## Rust 종합 검증과 실행 전환 — 2026-12-05

WSL Ubuntu 24.04.5에서 `CARGO_TARGET_DIR`을 해제하고 Cargo 기본 경로에 Release를 빌드했다. Rust 테스트 **88개**, 포맷·Clippy 검사, `--help`·`--version`을 통과했다. Release ELF의 직접 의존성을 확인했고 패킷 처리 라이브러리는 `libpcap`과 `libnetfilter_queue`였다. Rust 실행 파일과 배포 압축 파일의 `miniips` SHA-256이 일치했으며 압축 파일 내 실행 권한은 `0755`다. [빌드·의존성 로그](../build-rust-work/rust-cutover-build.log) · [배포 압축 파일](../build-rust-work/miniips-linux-x86_64.tar.gz)

| 항목 | 결과 |
| --- | --- |
| CLI 및 PCAP | 명령 195개, PCAP·룰·JSONL 31개 및 Flow·TCP 재조립 24개 일치. 두 실제 캡처 393,516패킷 포함 |
| 라이브 IDS | C++·Rust 각각 11개 통과. 패킷 10개, 탐지 2건, 모의 차단 3건, 실제 차단 0건. 시각·IAT·원시 수집 카운터를 정규화한 JSONL 24행 일치 |
| NFQUEUE | C++·Rust 각각 14개 통과. 기준 패킷 4개 중 3개 전달, 1개 실제 차단. 시각·IAT·임시 포트를 정규화한 JSONL 9행 일치 |
| TCP 통신 | 양쪽에서 정상·예외 허용·경고, 패킷 차단, 분할 스트림 차단의 3개 시나리오 통과. 일부 TCP 재전송·종료 패킷 수는 실제 실행마다 달랐다. |
| CI 동등 로컬 검사 | 새 체크아웃용 합성 PCAP에서 로그 프로세스 검사 7개, 격리 가드 12개, Flow 특징 Python 검사 35개 통과. GitHub 원격 실행은 별도 |

라이브·NFQUEUE와 TCP는 실행 파일마다 새 WSL 네트워크 공간에서만 합성 통신으로 검증했다. 분할 TCP 검사는 앞부분이 수신 측에 먼저 도착하고, 이어진 바이트로 룰이 적중했을 때 이후 전달이 실제로 막혔음을 확인했다. [CLI](../build-rust-work/rust-cutover-cli-parity.json) · [PCAP·룰·JSONL](../build-rust-work/rust-cutover-stage5-parity.json) · [Flow·재조립](../build-rust-work/rust-cutover-flow-parity.json) · [라이브](../build-rust-work/rust-cutover-live-comparison.json) · [인라인](../build-rust-work/rust-cutover-inline-comparison.json) · [로컬 TCP](../build-rust-work/rust-cutover-rust-tcp.json)

동일한 합성 PCAP 50,000패킷과 고정 룰을 조건별로 5회 측정했다. 처리량 중앙값은 룰 없음에서 C++ 61,195 / Rust 149,068패킷/초, 고정 룰에서 C++ 44,605 / Rust 115,253패킷/초였다. 고정 룰 최대 RSS는 C++ 8,396 / Rust 4,712 KiB였다. [성능 비교](rust-engine-performance-2026-12-05.md)

닫힌 일반 출력은 C++이 `SIGPIPE`로 끝났고 Rust는 오류를 출력한 뒤 코드 1로 끝났다. JSONL 표준 출력 장애에서는 모두 10패킷의 검사를 끝내고 코드 1을 반환했다. 장애를 감지할 때까지 출력 버퍼가 받아들인 행 수가 달라 `written`·`dropped`가 달랐다. 크기 제한에서 실제로 기록된 1,024바이트는 일치했다. [출력 오류 대조](../build-rust-work/rust-cutover-output-failures.json)

## Rust NFQUEUE 실제 허용·차단 검증 — 2026-12-04

WSL에서 C++과 Rust Release를 각각 새 네트워크 공간에서 실행해 기존 `check_inline_process.py`의 14개 사례를 모두 통과했다. 기준 4패킷 중 실제 허용 3건, 실제 차단 1건을 확인했다. 유효 ID와 판정 시도는 각각 4건으로 일치했다. 리스너 부재·종료 후 차단, 중복 바인딩에서 기존 리스너 보존, 종료 신호, 로그 실패 이후 판정, 접근 권한, 종료 및 규칙 정리 후 통신 복원도 양쪽에서 확인했다. [Rust 인라인 결과](../build-rust-work/rust-stage7-rust-inline.json) · [C++ 인라인 결과](../build-rust-work/rust-stage7-cpp-inline.json)

기준 실행의 JSONL 9행은 시각, 패킷 간격 합계와 임시 출발지 포트를 정규화한 뒤 이벤트 순서, 실제 판정과 큐 카운터가 일치했다. Rust 전체 테스트 88개, 포맷 검사, Clippy, 오프라인 Release 빌드를 통과했다. 단위 테스트는 전송 실패 뒤 재시도 방지, 출력 오류 뒤의 차단 판정, 예상과 다른 수신 데이터그램 및 `ENOBUFS` 집계를 포함했다. PCAP 비교 31개, JSONL 프로세스 검사 7개, 라이브 검사 11개, CLI 대조 195개와 인라인 격리 가드 4개를 다시 통과했다. [JSONL 대조](../build-rust-work/rust-stage7-inline-trace-comparison.json) · [Rust 테스트 로그](../build-rust-work/rust-stage7-final-tests.log) · [오프라인 재검증](../build-rust-work/rust-stage7-stage5-regression.json) · [라이브 재검증](../build-rust-work/rust-stage7-live-regression.json)

## Rust 라이브 IDS 검증 — 2026-12-04

WSL Ubuntu에서 `cargo test --locked --offline` 79개와 포맷 검사, Clippy, Release 빌드를 통과했다. CLI 대조 195개와 5단계 PCAP·룰·JSONL 대조 31개, 로그 프로세스 검사 7개를 다시 통과했다. `check_live_guard.py`의 4개 사례는 호스트 네트워크 명령 0개로 끝났다. [Rust 검증 로그](../build-rust-work/rust-stage6-tests.log) · [CLI 대조](../build-rust-work/rust-stage6-cli-parity.json) · [오프라인 재검증](../build-rust-work/rust-stage6-stage5-regression.json) · [격리 가드](../build-rust-work/rust-stage6-guard.json)

`unshare --net`으로 각 실행 파일에 새 네트워크 공간을 만들고 `check_live_process.py`를 실행했다. C++·Rust 모두 패킷 개수 제한, 유휴 SIGINT·SIGTERM, 짧은 수집 직후의 SIGINT, 닫힌 표준 출력, 표준 출력과 로그 파일의 크기 제한, 새 로그 권한 `0600`과 기존 파일 보존, 잘못된 장치 및 권한 거절을 포함한 11개 사례를 통과했다. 10패킷 통합 사례는 파싱 9개·건너뜀 1개, 탐지 2건, 시뮬레이션 차단 3건, 실제 차단 0건이었다. 로그 쓰기가 실패한 경우에도 10개를 모두 처리했다. [Rust 라이브 결과](../build-rust-work/rust-stage6-rust-live.json) · [C++ 라이브 결과](../build-rust-work/rust-stage6-cpp-live.json)

정상 종료한 라이브 JSONL 두 파일에서 캡처 시각과 방향별 패킷 간격 합계 및 libpcap 원시 카운터 값을 정규화했다. 24행의 순서와 나머지 모든 필드가 일치했다. [라이브 JSONL 대조](../build-rust-work/rust-stage6-live-trace-comparison.json)

## Rust JSON 룰과 JSONL 로그 검증 — 2026-12-04

WSL에서 `cargo test --locked --offline` 테스트 74개를 통과했다. `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo build --locked --offline --release`를 통과했고 CLI 조합 195개를 재확인했다. 고정 C++ 바이너리와 Rust Release의 일반 출력·오류·JSONL 전체 바이트와 종료 코드를 31개 사례에서 대조했다. 통합 캡처 10패킷에서 탐지 2건, 시뮬레이션 차단 3건, 실제 차단 0건과 JSONL 25행이 일치했다. [Rust 검증 로그](../build-rust-work/rust-stage5-tests.log) · [PCAP·룰·로그 대조](../build-rust-work/rust-stage5-parity.json) · [CLI 대조](../build-rust-work/rust-stage5-cli-parity.json)

두 실행 파일 모두 기존 A5 프로세스 검사 7개를 통과했다. 새 로그 파일 권한 `0600`과 기존 파일 보존, 잘린 캡처 종료, 닫힌 표준 출력과 파일 크기 제한 이후의 10패킷 처리 및 오류 종료를 확인했다. 오류 출력을 쓸 수 없는 상황에서도 별도 로그에 파싱 오류, 엔진 오류, 종료 통계가 같은 순서로 남았다. JSONL 표준 출력이 실패한 상황의 `written`·`dropped` 집계 차이는 표준 출력 버퍼링과 관련된다. [로그 실패 비교](../build-rust-work/rust-stage5-log-failure-comparison.json) · [알려진 한계](known-limitations.md)

같은 Rust Release로 4단계의 Flow·TCP 재조립 24개 사례도 재실행했다. 실제 캡처 2개의 393,516패킷을 포함해 모든 사례에서 C++의 전체 출력·오류 해시와 종료 코드가 일치했다. [Flow·재조립 재검증](../build-rust-work/rust-stage5-flow-regression.json)

## Rust Flow와 TCP 재조립 검증 — 2026-12-04

WSL에서 Rust 테스트 61개와 포맷 검사, Clippy, 오프라인 Release 빌드를 통과했다. 고정 C++ 바이너리와 캡처·경로 오류 사례 24개의 표준 출력·오류 전체 해시와 종료 코드를 대조했다. 양방향 집계, 유휴 만료, 연결 수와 재조립 메모리 한도, 갭·재전송·RST, 정상 EOF와 캡처 잘림 후 중단이 일치했다. 금요일 정상 캡처 159,651패킷과 IoT-23 캡처 233,865패킷에서는 각각 3,139개와 5,300개의 Flow가 만들어졌으며, EOF 이후 두 실행 파일의 재조립 버퍼 사용량은 0바이트였다. [PCAP 대조 기록](../build-rust-work/rust-flow-parity.json) · [검증 로그](../build-rust-work/rust-flow-tests.log)

합성 TCP 입력 17개에서 두 구현 함수가 반환한 방향, 대기 바이트 수, 연속 바이트, 새로 이어진 바이트와 현재 패킷의 범위를 직접 대조했다. 양방향, 분할과 순서 변경, 내용이 같은 재전송과 다른 재전송, FIN 경계, 시퀀스 번호 순환을 포함했다. 명령 조합 195개에서는 도움말·버전, 사용 오류, 유효 옵션의 수락 여부를 재확인했다. [C++ 바이트 결과](../build-rust-work/reassembly-bytes-cpp.txt) · [Rust 바이트 결과](../build-rust-work/reassembly-bytes-rust.txt) · [CLI 대조 기록](../build-rust-work/rust-flow-cli-parity.json)

## Rust 오프라인 PCAP 검증 — 2026-12-04

Rust 테스트 33개와 포맷·Clippy·Release 빌드를 통과했다. 기존 C++ 기준 바이너리와 고정 캡처 12개, 실제 캡처 2개, 경로 오류 2개를 비교했다. 금요일 정상 캡처는 159,651개 중 157,225개를 해석했고, IoT-23 캡처는 233,865개 중 170,980개를 해석했다. 둘 모두 패킷별 메타데이터 순서, 시각, 파싱 오류와 집계, 종료 코드가 일치했다. [PCAP 대조 기록](../build-rust-work/rust-offline-parity.json) · [검증 로그](../build-rust-work/rust-offline-tests.log)

## Rust CLI 호환 검증 — 2026-12-04

WSL Rust·Cargo 1.100.1로 Rust CLI 단위 테스트 8개, 포맷 검사, Clippy와 오프라인 Release 빌드를 통과했다. 기존 C++ 바이너리와 명령 195개를 대조했다. 도움말·버전 2개와 사용 오류 142개의 종료 코드와 출력이 일치했고, 유효한 옵션 51개의 수락 여부가 일치했다. 비교 결과는 재실행 시 바이트 단위로 동일했다. [전환 계획](superpowers/plans/2026-12-04-rust-engine-migration.md) · [CLI 비교 결과](../build-rust-work/rust-cli-parity.json) · [검증 로그](../build-rust-work/rust-cli-verification.log)

## Rust 전환용 C++ 비교 기준 — 2026-12-04

현재 소스를 WSL Ubuntu Release로 새로 빌드해 CTest **271개를 통과**했다. PCAP·PCAPNG 12개와 룰 3개를 고정하고, 15개 사례를 두 번씩 실행했다. 종료 코드와 출력은 각 사례에서 바이트 단위로 일치했다. JSONL 통합 사례는 패킷 10개, 탐지 2건, 시뮬레이션 차단 3건을 재현했다. 실제 수집과 커널 차단의 재검증은 Rust 전환 계획의 후속 단계에서 다룬다. [전환 계획](superpowers/plans/2026-12-04-rust-engine-migration.md) · [비교 기록](../build-rust-work/cpp-reference-evidence/manifest.json)

## 목적지별 DDoS 경고 실측 — 2026-12-04

UNSW의 동일 유형 별도 날짜, CIC-IDS2017에서 IoT-23으로의 교차 유형, TII 정상 기록을 오프라인 평가했다. 최초 경고 시각과 정상 시간당 오경보를 세 방식에서 계산했다. Python 단위 테스트 140개가 통과했고 동일 유형 보정과 시험 보고서를 다시 재현했다. [비교표와 데이터 출처](ddos-destination-trial.md) · [기계 판독용 검증 기록](ddos-destination-validation-2026-12-04.json)

## DDoS 경고선 외부 검증 — 2026-12-02

금요일 3,846개 Flow를 점수화해 두 경고선을 고정했다. IoT-23 PCAP 233,865개 패킷의 공식 해시와 라벨 결합을 확인해, 별도 875개 Flow에서 고정 경고선으로 탐지와 오탐을 측정했다. 새 라벨 결합 테스트 3개를 포함해 Python `unittest` 124개가 통과했다. [실측 결과와 범위](ddos-threshold-transfer.md) · [기계 판독용 검증 기록](ddos-transfer-validation-2026-12-02.json)

## LightGBM 독립 추론 — 2026-12-02

저장소 밖에 복사한 LightGBM 모델 묶음으로 목요일 스냅샷 20,470개의 점수와 경고를 재현했다. 온전한 입력의 반복과 경계 점수, 잘못된 입력, 변경된 모델·검증 파일을 검사했다. Python `unittest` 121개가 통과했다. [검증 수치와 파일 해시](lightgbm-b5-validation-2026-12-02.json)

## B5 독립 모델 추론 — 2026-11-30

Ubuntu WSL에서 모델 폴더를 저장소 밖으로 복사해 목요일 스냅샷 20,470개에 대한 점수와 경고를 재현했다. Python `unittest` 118개를 통과했다. 경고 기준과 동일한 점수, 반복 요청, 비유한 입력, 잘못된 특징 버전·개수, 바뀐 모델 자료나 실행 파일의 오류를 검사했다. [검증 결과](b5-validation-2026-11-30.json)

## B4 모델 선택·독립 평가 — 2026-11-30

Ubuntu WSL CPU에서 Python `unittest` 106개가 통과했다. 금요일 파일을 뺀 폴더에서 목요일 비교를 두 번 실행해 네 후보가 오탐 한도 세 가지에서 같은 경고 기준과 혼동 행렬을 재현하는 것을 확인했다. 금요일에서는 잠근 모델·경고 기준으로 반복 실행한 Flow 3,846개의 점수와 경고가 바이트 단위로 일치했다. PR-AUC, AP, ROC-AUC는 scikit-learn 계산과 대조했다. [검증 명령과 기록](b4-model-selection.md)

금요일 두 캡처의 557,937개 패킷을 C++ 엔진으로 오프라인 분석했다. 자료를 끝까지 읽고 처리·로그 오류가 0건임을 확인했다. 원본 B1 특징을 정확히 재현한 뒤 AI 평가 대상 Flow 3,846개 전체의 C++ 룰 결과를 연결했다. [집계와 검증 해시](b4-validation-2026-11-30.json)

## Packet++ TCP 헤더 길이 검사 — 2026-11-29

Ubuntu WSL Release에서 CTest 271개가 통과했고, ASan·UBSan을 적용한 프로젝트 파서 테스트 30개가 통과했다. 짧은 TCP 헤더와 잘못된 데이터 오프셋을 구분했고, Ethernet 패딩이 있어도 IPv4의 범위를 넘는 TCP 헤더는 오류로 처리했다. 유효한 TCP 옵션을 건너뛴 뒤의 페이로드 위치와 길이도 확인했다. [파서 회귀 테스트](../tests/test_packet_parser.cpp)

C++ 포맷 검사와 수정 파일의 `clang-tidy` 검사도 통과했다. 저장 캡처 세 개의 304,314패킷을 다시 분석해 JSONL과 진단 출력의 SHA-256이 기존 빌드와 일치하는 것을 확인했다. [대조 기준 해시](pcapplusplus-replacement-2026-11-28.json)

## CLI11 옵션 처리와 fmt 출력 — 2026-11-28

Ubuntu WSL에서 CLI11 2.4.1과 fmt 9.1.0을 사용해 Release 빌드와 CTest 271개를 통과했다. 교체 전 실행 파일과 명령 71개의 종료 코드, 표준 출력, 진단 출력을 바이트 단위로 대조했다. 구분자와 16진수 표기, 중복 옵션, 값이 붙은 인라인 확인 플래그를 사용 오류로 처리하고 앞에 0을 붙인 10진수는 기존처럼 받아들이는 것을 확인했다. C++ 포맷 검사도 통과했다.

## PcapPlusPlus 주소·캡처 작성 통합 — 2026-11-28

공식 26.07 전체 패키지로 Ubuntu WSL Release 빌드를 완료했다. CTest 269개, Python `unittest` 82개, C++ 포맷 검사와 수정한 C++ 파일의 `clang-tidy` 검사가 통과했다. PCAPNG 작성기에서 생성한 파일의 바이트, 마이크로초 시각, 원래 길이를 확인하고, 끝을 자른 파일에서 읽기 오류를 확인했다. 새 작성기로 생성한 PCAP 테스트 파일 11개의 패킷 레코드와 정상 PCAP의 CLI·진단 출력이 이전과 일치했다. 별도 확인 프로그램에서 Pcap++가 빈 파일과 잘린 레코드에 모두 `false`를 반환하고, 동일 TCP 재전송에는 새 스트림 콜백을 호출하지 않는 것을 확인했다. [적용 범위와 빌드 방법](pcapplusplus-offline.md)

목요일 PCAPNG 두 개와 통합 PCAP의 총 304,314패킷을 새 실행 파일로 읽었다. JSONL과 진단 출력의 SHA-256이 세 입력 모두 기존 단일 파서 실행 결과와 일치했다. 라이브와 NFQUEUE는 모의 입력과 실행 가드로 확인했다. [대조 기준 해시](pcapplusplus-replacement-2026-11-28.json)

## PcapPlusPlus 단일 파서 — 2026-11-28

Ubuntu WSL Release 빌드에서 CTest 268개가 통과했다. PCAP CLI, 라이브 입력, NFQUEUE 모의 콜백 검사를 포함한다. 프로젝트 파서 코드의 ASan/UBSan 검사 30개, 파서 정적 검사와 C++ 포맷 검사도 통과했다. 공식 26.07 소스에서 새 로컬 경로에 라이브러리를 빌드·설치하고 그 경로로 CMake 설정을 확인했다. 교체 실행 파일은 세 입력의 304,314패킷에서 이전 검증과 같은 JSONL 및 진단 출력을 생성했다. [교체 후 실측 증거](pcapplusplus-replacement-2026-11-28.json)

## PcapPlusPlus 선택형 오프라인 비교 기록 — 2026-11-28

Release에서 선택 기능 비활성 269개, 활성 274개가 통과했다. 프로젝트 파서의 ASan/UBSan 검사 32개와 포맷 검사도 통과했다. 실제 PCAPNG 두 개와 통합 테스트 파일의 304,314패킷에서 선택한 파서에 따른 패킷 텍스트, JSONL 및 오류 출력의 SHA-256을 대조했다. 같은 Release 실행 파일에서 파서별 5회 오프라인 성능을 측정했다. [실측 증거](pcapplusplus-validation-2026-11-28.json)

## B3 네 모델 저장 및 재현 — 2026-11-28

Ubuntu WSL Python에서 `unittest` 82개가 통과했다. 실제 수요일 스냅샷 3,751개로 네 후보를 학습하고, 저장 전후의 목요일 스냅샷 20,470개 점수가 후보마다 일치함을 확인했다. 금요일 입력이 없는 임시 폴더에서 재학습해 점수 파일 4개의 SHA-256을 대조했다. XGBoost의 실제 트리 128개는 최대 깊이 3을 충족했다. [실측 증거](b3-validation-2026-11-28.json)

## B2 실제 분할 및 표준화 — 2026-11-27

Python `unittest` 75개가 통과했다. 목요일 원본의 공식 MD5, 두 구간의 패킷과 라벨, 세 분할의 클래스와 그룹 중복 0개를 확인했다. 수요일 3,751스냅샷의 16열 평균·분산을 독립 계산과 대조했다. 출력 31,268스냅샷의 변환값, 특징 순서, 정답·식별자 보존과 산출물 SHA-256을 검사했다. 같은 입력으로 다시 실행해 파일 5개의 바이트가 모두 일치함을 확인했다. [실측 증거](b2-validation-2026-11-27.json)

## B0 금요일 독립 평가 표본 — 2026-11-27

Python 단위 테스트 64개 통과. 새 3개는 금요일 ZIP 멤버 선택, 시작 포함·끝 제외, 앞선 행의 경계 중첩 보존을 검사한다. 실제 금요일의 정상 구간 1,537/1,537, DDoS 포함 구간 3,167/3,167행이 정확히 연결됐다. 금요일 캡처와 실행을 수요일 개발 쪽에 중복 배정하면 거부되는 것을 확인했다. [재현 명령과 증거](b0-friday-holdout-2026-11-27.md)

## B1 실제 PCAP 특징 추출 — 2026-11-27

Python `unittest` 61건 통과. 고정 실데이터 정상 Flow의 6패킷을 별도 TShark 질의로 읽고 산술 계산한 16값이 일치했다. 정상·공격 포함 구간의 벡터 3,751개에서 자료형·순서·유한성·레코드 키와 발행 시각을 검사했다. B0 원본 표본 해시, CSV SHA-256, JSONL 해시와 행별 제외 사유는 [실행 증거](b1-validation-2026-11-27.json), 실행 방법은 [오프라인 재현 가이드](b1-offline-features.md)에 기록했다.

## B0 실제 PCAP 라벨 대조 — 2026-11-26

- `python -m unittest discover -s tests -p 'test_*.py'` 47건 통과. 신규 9건은 시각 오차, 방향별 수량, 역방향, 겹치는 구간·중복 행, 경계와 Attempted, 빈 분모, 타임스탬프 정밀도를 검사한다.
- 수요일 정상 시간대 1,826/1,826, 공격 시간대 지원 행 1,171/1,173이 주 집계에서 정확히 연결됐다. Attempted 2행은 진단에서 일치했다. 미지원 프로토콜 1행은 별도 계수했다. 수요일 라벨 전체의 CRC와 핵심 구간 앞쪽 중첩 부재를 확인했다.
- 같은 캡처와 공격 실행 그룹을 서로 다른 분할에 넣으면 오류가 발생했다. Release AIPS 오프라인 원본 표본 검사도 EOF와 종료 코드 0을 확인했다. 실행 명령·분모는 [실측 보고서](b0-real-validation-2026-11-26.md), 기계 판독용 수치는 [JSON](b0-real-validation-2026-11-26.json)에 있다.

## B0 등록 접근 확인 — 2026-11-18

11월 18일 등록 브라우저에서 원본 PCAP 5개와 MD5 파일 목록을 확인했다. 별도로 시도한 수요일 PCAP과 MD5 요청 3건은 모두 HTTP 403이었고 사용자는 당시 다운로드를 보류했다. 이후 사용자의 요청으로 수요일 원본을 받아 공식 MD5를 확인하고 라벨을 대조했다. [초기 접근 기록](b0-registered-access-2026-11-18.json) · [실제 결합 결과](b0-real-validation-2026-11-26.md)

## 합성16특징 unittest — 2026-11-18

사용자 unittest 지시에 따른 제한된 선행 준비다. `python3 -m unittest discover -s tests -p 'test_*.py' -v`로 신규20개+기존 B0 18개=38개 전부 통과했다. 최초 모듈 부재 RED(기존18통과+새모듈 import오류1) 후 참조 계산기를 구현했다. [손계산 정답과 범위](b1-unit-preflight.md), [실행 증거](b1-unit-preflight-validation-2026-11-18.json)를 보관한다.

전체16벡터·순서/버전, 최초방향/역방향,UDP,빈 방향,0초/1µs,역행 시각,반복 패킷,복합flags,FIN/RST유지,불변 prefix,혼합tuple/프로토콜,120초 경계/활동 갱신,잘못된 메타데이터를 검사했다. 단위 기대값은 손계산 상수, 정수 exact/소수 abs1e-9 rel1e-12다. 원본 PCAP/라벨/C++ 동등성은 이번 통과 범위에 포함하지 않는다.

## B0 라벨 표본 검사 — 2026-11-18

현재는 **원본 PCAP 없이 가능한 준비 검증**이다. [B0 실행 기록](b0-validation-2026-11-18.json)과 [데이터 카드](ai-data-card.md)에 실제 관측과 미실행을 구분한다.

```bash
python3 -m unittest discover -s tests -p test_b0_dataset_audit.py
python3 tools/b0_dataset_audit.py data/b0/cns2022-wednesday-prefix.csv \
  --capture-id CICIDS2017-Wednesday --output build-b0-work/labels-audit-local.json
```

단위 검사는 정확한 UTCµs, Attempted 두 신호·불일치, 미확인 라벨, 잘못된 주소/숫자/프로토콜, 비유한 참조 값, 중복/충돌, 역방향·재사용 tuple, 분할 간 그룹 누수, 손상/중복/누락 CSV 헤더, 여분 필드, 행 제한, 기존 보고서 보존을 다룬다. 최초 모듈 부재 RED→14 GREEN 후 닫히지 않은 헤더 따옴표의 원시 csv.Error를 재현해 RED→15 GREEN으로 수정했다. 최종 리뷰의 숫자 밑줄 허용 문제는18개 중2개 실패로 재현한 뒤 결합 필드·참조 수치의 숫자 표기를 공통 검증해18개 전부 통과했다. 정상 정수/소수/지수 표기와 NaN/Infinity 분류도 유지했다. CLI는 실제 표본 성공, 기존 보고서 보존, 파일 부재, 손상 헤더의 실패 경로4개를 확인했다.

실제 표본5,000행/91열: TCP904+UDP4,073=4,977행, 미지원 Protocol0의22행+ICMP1행=23행. 전부 BENIGN이며 중복 interval·충돌·Attempted·invalid는0이다. 그룹2,589개 중 tuple 재사용 그룹1,074개다. CSV 표본 검사는 PCAP 결합률이 아니다. PCAP·공격 표본·공격 실행 세션별 분할·개선 데이터 사용 조건은 미확정이며 B0 인수 기준이 남아 있다.

C++ 엔진/룰/A8 증거는 변경하지 않는다. 이번 Python/문서 변경 때문에 기존 C++ 전체 검사를 재실행하지 않으며 기존 소스85개의 A8 해시 보존을 확인한다. 원본 PCAP 확보 후에는 작은 정상+공격 구간에서 결합 분모, 단일/다중/미매칭, 중복/충돌/Attempted/경계 잘림 제외량을 실제 측정한다.

## A8 종합 검증 — 2026-11-09

**A8 및 C++ A단계 개발자 검증 완료.** Debug·Release/strict clang-tidy·ASan/UBSan에서 동일262개 각각 전부 통과, 실패·disabled·skip0, 포맷 통과. 각 빌드의 실제 격리 live11/NFQUEUE14/TCP3·수신 압박1도 모두 통과했다. [설계](superpowers/specs/2026-11-08-a8-design.md), [계획](superpowers/plans/2026-11-08-a8.md), [사용자 자체 테스트 가이드](ips-test-guide.md)를 따른다.

| 필수 기능 | 재현 가능한 검증과 증거 |
| --- | --- |
| F-01 수집·파싱 | PacketParser/PcapSource 테스트, live11시나리오, EngineRobustness의 고정 시드12000 정상/손상 Ethernet/L3 입력 |
| F-02 양방향 Flow | FlowTable의 방향·IP byte/IAT·timeout·capacity 테스트, PCAP flow 시나리오, [관찰 인터페이스](flow-observation.md) |
| F-03 TCP 재조립 | TcpReassembler/lifecycle/ranges의 분할·역순·재전송·겹침·gap·깊이/메모리 상한, 실제 HEL 전달 후 LO 차단 |
| F-04 JSON 룰 | RuleLoader/RuleEngine/CLI의 스키마·KMP packet/stream·우선순위 Pass/Alert/Drop, 실제 TCP/UDP 판정 |
| F-05 실제 차단 | VerdictGuard/NfqueueLifecycle/안전 옵션, 기존 격리 UDP14와 신규 TCP3/수신 압박1, 수신기 관측·중복 없는 receipt·카운터 |
| F-06 JSONL | EventLogger/Publisher/Engine·jsonl.process, 이벤트7종, 파일 보존/0600·닫힌 stdout·파일 제한, 실제 verdict 전송 후 로그 발행 |

일반 CTest는 기존257+robustness1+새 검증기 안전 회귀1+overflow 오류 주입3=262개다. 안전 회귀는 실제 네트워크 명령 없이 최적화 Python/호스트 namespace를 거부한다. 실제 검사는 기본 CTest 밖의 별도 fresh netns에서만 수행한다. TCP 재전송 횟수는 고정하지 않으며 유효 ID=시도=성공 허용+성공 차단+실패와 receipt 중복 부재를 확인한다.

수신 압박에서 A7 경미 사항인 overflow 원인 통계 누락을 실제 재현했다. poll SO_ERROR/recvmsg ENOBUFS 오류 주입은 수정 전2실패·비overflow 대조1통과였고 수정 후3개 모두 통과했다. 실제 압박도 receive_errors1/overflow_errors1·오류 종료1로 기록했다. SO_ERROR 조회 후 종료 중 받은 callback은 기존 guard로 fallback Drop하며 개별 receipt 공백 정책을 유지한다.

성능 기준은 [A8 측정 보고서](a8-performance-2026-11-09.json)로 저장한다. 합성 UDP50000개/양방향128 Flow, Release CLI PCAP→Engine→JSONL /dev/null, 룰 없음/고정 룰 각각 warm-up1+5회다. 처리/Flow/룰/최종 로그 완료를 검사한다. 측정기의 기존 보고서 보존·잘못된 입력·실패 자식 거부3개와 시간 초과 시 전체 자식 그룹 정리를 별도 검증했다. 시간 초과 회귀는 수정 전 하위 프로세스 잔류를 재현한 뒤 수정 후 정리 성공을 확인했다.

| 측정 조건 | 중앙값 packets/s | wall/N 평균 환산 비용 | 개별 자식 최대 RSS |
| --- | ---: | ---: | ---: |
| 룰 없음 | 75147.7 | 13.307 µs/packet | 6496 KiB |
| 고정 합성 룰 | 54566.6 | 18.326 µs/packet | 6784 KiB |

이 수치는 프로세스 시작·로그 직렬화·관측 대기를 포함하며 실제 회선 처리량이나 패킷별 지연이 아니다. 원격 CI/실제 공격 데이터셋·정확도/지속 부하의 wire 성능·모든 커널 실패·실제 OOM은 미실행이다.

독립 최종 리뷰1회는 Critical0/Important0/Minor0, 최종 리뷰 후 수정 pass0/재리뷰0이다. 기존 A5/A6 한계는 유지한다. A7 소스81개 중77개를 해시로 보존하고4개만 계획대로 변경했으며 신규4개를 포함한85개 소스/검증기와 문서·fixture·바이너리·도구·실행 증거를 기록했다. 가이드의 PCAP2개·help/version4시나리오를 실행했고 첫 PCAP은 uid65534 일반 권한에서 성공했다. A단계 완료 조건12개를 증거와 연결했으며 자동 commit/push 없이 사용자 자체 IPS 테스트·결과 확인·명시적 AI 착수 지시를 기다린다.

룰 기준은 [a8-baseline.json](../rules/a8-baseline.json), SHA256 `09df84f8ff0e4781cfd3a5b8af4656bf323b78fe1ab72a9bda0a3b99c20064b8`이다. 일곱 합성 룰은 동작 확인용이며 실제 공격 탐지율을 주장하지 않는다. C4에서 기준으로 사용할 때 해당 룰/해시·동일 PCAP/라벨/집계 조건을 보존하고 평가 결과에 맞춰 몰래 룰을 변경하지 않는다.

아래 A0~A7는 각 단계 당시의 기록이다. A8 최종 상태는 이 절과 [A8 실행 증거](a8-validation-2026-11-09.json)를 따른다.

## A7 최종 판정 — 2026-11-08

**완료.** [설계](superpowers/specs/2026-11-08-a7-design.md)와 [계획](superpowers/plans/2026-11-08-a7.md)에 따라 NFQUEUE source/verdict adapter·L3 파서·실제 receipt 발행을 구현했다. 최종 Debug·Release/clang-tidy·ASan/UBSan 동일257개 각각 전부 통과, 실패·disabled·skip0, 포맷 통과. 각 구성의 실제 격리 NFQUEUE14개와 기존 live11개 시나리오도 모두 통과했다. [A7 실행 증거](a7-validation-2026-11-08.json)에 명령·JUnit·입력/도구/바이너리/문서/실행 증거 해시를 기록했다.

- 기존238개+신규19개=일반 CTest257개: inline core6, 로그5, CLI2, 큐 구성1, 격리 검증기 안전 회귀1(내부4시나리오), 종료 callback 오류 주입4. unit의 valid queue를 실제 호스트에서 열지 않는다. 오류 주입은 실제 source/CLI의 NFQUEUE 외부 호출만 ld --wrap으로 대체한다.
- 초기 새 API/header 부재는 컴파일 RED다. Task1244/244, Task2249/249, Task3252/252를 단계별 확인하고 안전 회귀를 추가했다.
- 실제14시나리오는 별도 익명 netns에서 수행한다: no listener 차단, UDP NORMAL/Pass/Alert 전달·Drop 미도착, 종료 후 차단, idle SIGINT/TERM/플래그 선행, 기존 listener 보존한 중복 바인딩 거부, 미지원 ICMP request/reply ACCEPT, 닫힌 stdout/크기 제한 stdout·파일 뒤 후속 실제판정 유지, 새 파일600/기존 보존, /dev/full After 예외, 권한 거부, own rule 삭제 후 통신 복구.
- /dev/full 시점에 이미 받은 종료 패킷은 fallback Drop이므로 “모두 ACCEPT/Drop0”을 가정하지 않는다. 상세 실험 callbacks10=attempts10=accepted9+dropped1, 실제 수신9를 기록했고 counter/receipt 중복 여부를 검증한다.
- nft 도구는 로컬 추출본이며 서비스/호스트 방화벽을 변경하지 않았다. 패키지·실행 파일 해시와 실제 시험 명령을 보관한다. 실제 TCP 차단·성능/포화·모든 syscall 오류 주입은 미실행이다.

표준 격리 UDP 시험은 callbacks/valid_ids/attempts4, 성공 ACCEPT3/DROP1/실패0이며 수신기는 NORMAL·SAFE·NOTICE만 받았다. 실제 JSONL 표본9줄의 verdict4개만 enforced=true, logical_rule_drop_packets1/simulated_drop_packets0이며 정상 packet_limit 종료다. ICMP request/reply는 파싱 미지원이지만 각각 실제 ACCEPT 제출과 echo 응답을 확인했다.

독립 최종 리뷰1회는 Critical0/Important1/Minor2였다. 정상 run 이후 종료 callback의 실패가 close 성공/CLI 완료로 보고되는 문제를 안전한 오류 주입으로 재현했다(수정 전4개 중3실패). fatal을 반복 close 결과에도 유지해4개 전부 통과했고 전송 재시도는 하지 않는다. 생성자 실패 정리의 callback 상태 수명은 멤버 순서로 보완했으며 이 정적 보완을 런타임 RED로 주장하지 않는다. README의 상태 충돌은 예정된 문서 정리에서 고쳤고 수신 overflow 원인 통계 경미1건은 보류했다. 재리뷰는 하지 않았다.

A6 소스69개 중58개 해시를 보존하고11개만 계획대로 변경했다. 신규12개를 포함한81개 소스/테스트 해시를 저장했다. strict tidy의 빈 catch는 unwind verdict assertion으로 해소했고 ld가 요구하는 __wrap_ 테스트 심볼에만 근거를 붙인 예약 식별자 주석을 적용했다. 자동 commit/push 없이 현재 폴더에 보관한다. A8은 다음 사용자 지시 후 진행하며 IPS 완성 뒤 자체 테스트와 AI 착수 지시 조건을 유지한다. 아래 A0~A6는 각 단계 당시 기록이다.

## A6 최종 판정 — 2026-11-08

**완료.** [A6 설계](superpowers/specs/2026-11-08-a6-design.md)와 [계획](superpowers/plans/2026-11-08-a6.md)에 따라 실제 live source를 기존 Engine에 연결했다. 최종 Debug·Release/clang-tidy·ASan/UBSan은 동일238개 각각 전부 통과했고 실패·disabled·skip0, 포맷 검사도 통과했다. 각 빌드의 별도 격리망 실제11시나리오도 통과했다. [A6 실행 증거](a6-validation-2026-11-08.json)에 JUnit·명령·해시·실제 JSONL과 리뷰 수정 내역을 기록한다.

- 기존225개 + 신규13개 = 일반 CTest238개: source 구성/없는 장치3, live metadata/Stopped/7종모드/원시 통계/null5, CLI 옵션/실패 우선순위4, 검증기 안전 검사1(내부4시나리오).
- 초기 새 API/소스 헤더 부재는 컴파일 RED이며 런타임 성공으로 세지 않는다. 기존 live CLI의 잘못된 사용법 종료2를 기록했다. Stopped가 Publisher에서 aborted로 기록되는 문제는 실제 assertion RED 후 고쳤다.
- 명시적 권한 검사 `check_live_process.py`는 기본 CTest와 별도다. 임시 netns/veth에서 전체10프레임, idle SIGINT/SIGTERM, active SIGINT, 닫힌 stdout, 파일 크기 제한 stdout/파일, 새 파일600/기존 보존, 없는 장치/any 거부, 권한 없는 캡처의11시나리오를 검사한다. 모든 기본값은 외부 통신과 호스트 방화벽 변경을 하지 않는다.
- Debug에서237/237과 실제11/11을 먼저 확인했다. 안전 회귀1개를 더한 최종238개를 세 구성에 실행했다. 관측 처리10/parsed9/skipped1, 신규 탐지2/시뮬레이션 Drop3/실제 Drop0을 확인했고 소유 버퍼·룰 배열을 정리했다. 실제 live JSONL 표본은24줄이며 stop_reason=packet_limit, run_complete=true/capture_complete=false와 capture_stats=available을 확인했다.

최종 독립 리뷰는 Critical0/Important1/Minor3이다. 검증기의 assert 격리 검사와 결과 검사가 Python 최적화에서 사라지는 Important를 안전한 가짜 ip 기록기로 RED 재현했다. 실제 호스트 네트워크 명령은 실행하지 않았다. -O/PYTHONOPTIMIZE를 명시적으로 거부하고 namespace를 if/raise로 확인해4시나리오 GREEN, 기본 CTest live.guard를 추가했다. 선호 리뷰 모델의 사용량 제한으로 최초 리뷰는 미실행됐고, 사용 가능한 새 검토자의 완료 리뷰1회만 결과로 기록한다. 경미3건은 한계 문서에 보류하며 재리뷰는 하지 않는다.

A5 소스61개 중48개는 해시가 같고13개는 계획된 연결 변경이다. 신규8개를 포함한69개 소스/테스트 해시와 문서·fixture·바이너리·실행 증거를 기록했다. strict tidy의 pimpl optional 접근은 불변 지역 복사로 검사할 수 있게 고쳤으며 검사를 끄지 않았다. 실제 지속 부하 중 신호 종료/처리량·지연, 강제 캡처 유실, stats 미지원 장치·장치 제거·메모리 부족·close 장애, 원격 CI, NFQUEUE/실제 차단/AI는 미실행이다. 자동 commit/push 없이 현재 폴더에 보관하며 A7은 다음 지시 이후 진행한다.

## A5 최종 판정 — 2026-11-08

**완료.** [승인 설계](superpowers/specs/2026-11-07-a5-design.md)에 따라 Engine → EventPublisher → EventLogger를 연결했다. 최종 Debug·Release/clang-tidy·ASan/UBSan은 같은225개 각각 전부 통과했고 실패·disabled·skip0, 포맷 검사도 통과했다. 독립 리뷰 중요1건(SIGXFSZ)을 실제 RED→GREEN으로 수정했으며 경미3건은 [한계](known-limitations.md)에 보류했다. [A5 실행 증거](a5-validation-2026-11-08.json)에 JUnit·명령·해시·실제 출력·리뷰를 기록한다. 아래 A4 이하는 당시 결과이며 현재 A5 기능 부재를 뜻하지 않는다.

- 로거12개: 공통 schema/7종 이름/uint64/UTC·null·범위 밖 시각, global locale 독립성, 제어문자·잘못된 UTF-8·절단, reserved key/줄 상한, 부분 쓰기·flush 예외·실패 고정, 독점 생성/600/링크·부모 경로.
- Engine11개: 소유 수명, valid/parse 오류·양방향·만료, 재전송 중복 억제, Flow 용량 후 packet fallback, EOF/abort 반복/후속 inspect 거부, 배열 정리, 역순 시각·설정/처리 예산 오류.
- Publisher5개: 종료 watermark·최초 관측 방향, gap_filled 정보 구별, Flow 거부 후 verdict, 외부 오류 절단, 기록 실패 후 엔진 진행/정리.
- CLI12개: stdout JSONL 재파싱·stats 자기 포함, 파일과 기존 콘솔, 입력/룰/기존/링크 보존, 빈 입력/null·입력 열기 오류/abort, 룰 우선 검증, 옵션 오류, sink 쓰기/최종 flush 오류, Pass/Drop·escape, 처리 예산 오류에 거짓 Allow 없음, 합성 PCAP의 이벤트7종/독립 논리 집계.
- standalone jsonl.process1개(내부7시나리오): 실제 파일/0600·기존 파일 보존·stdout·손상 PCAP·SIGPIPE·SIGXFSZ의 stdout/파일 경로. Python3로 이번 세 구성 모두 등록·실행됐다. 기존184개+신규41개=225개다.

RED 기록은 build-a5-work에 보관한다. 로거/Engine 최초 missing-header는 컴파일 실패이며 실행 성공으로 세지 않는다. 숫자 locale 회귀는 실제 assertion RED 후 classic locale로 GREEN. CLI --log 미구현10개 assertion RED, 실제 닫힌 stdout은 exit -13(SIGPIPE) RED 후 main에서 처리한다. 통합 중 기존 console flush 진단 누락은 기존 회귀가 포착해 복구했다. 합성 입력은 first-seen 상충 재전송까지 포함해 healthy Drop3이며 failed-sink 검사도 이 기준과 비교한다.

리뷰 후 파일 크기 제한1024바이트에서 실제 exit -25를 재현하고 main의 신호 정책을 수정했다. stdout JSONL과 파일 로그 양쪽이 나머지10패킷(9parsed/1skipped), Drop3을 유지한 뒤 exit1/log_complete0으로 종료했다. 최종 root·uid65534 실행에서 각7시나리오를 통과했다. 건강한 합성 출력은25줄, detections2/emitted3/suppressed4/Drop3/actualDrop0이다. 기록에 미래 flush/close 성공을 단정하는 log_complete는 없고 최종 stderr 요약만 이를 확정한다.

A4 소스47개 중40개는 해시가 같고7개만 계획된 연결 변경이다. 신규 소스/룰/프로세스 검사14개를 더한61개 해시와 문서·fixture·실행 증거 해시를 기록했다. strict tidy의 optional 접근과 미사용 parse 반환값 진단도 억제 없이 해소했다. 실제 장치 close 실패/실제 bad_alloc 주입, 방화벽/NFQUEUE/live/Inline/AI 및 처리량·지연·fsync 내구성 검사는 미실행이다. 자동 commit/push 없이 현재 폴더에 남기고 A6는 다음 지시를 기다린다.

## A4 최종 판정 — 2026-11-07

**완료.** [승인 설계](superpowers/specs/2026-11-07-a4-design.md)에 따라 KMP 룰 엔진을 구현했다. 리뷰 중요2건을 수정한 최종 소스로 Debug·Release/clang-tidy·ASan/UBSan 각각184/184, 실패·skip0과 포맷 검사를 통과했다. 정상/악성 예시의 결정적 alert/pass/drop과 모든 룰 테스트를 실제 확인해 A4 인수 조건을 충족했다. 경미3건은 명시적으로 보류한다.

| 검사 | 현재 결과 |
| --- | --- |
| 기존 A3 회귀 | 146개 보존 |
| 새 로더 | 8개, 타입/필드/중복/정수/ASCII/UTF8/파일·깊이·룰 수 경계 subcase 통과 |
| 새 룰 엔진 | 16개, 우선순위·재전송·ACK·겹침·상태 상한·만료·모순된 API 범위 거부 통과 |
| 새 A3 관련 범위 | 4개, 허용/거부/wrap/갭/깊이/종료 범위 통과 |
| 새 CLI | 10개, 선택 룰·오류 선행·fallback·expiry·Unicode 제어문자·출력 오류 통과 |
| Debug | 184/184, 실패·skip0 |
| Release/clang-tidy | 최종 빌드 성공, 184/184, 실패·skip0 |
| ASan/UBSan | 최종 빌드 성공, 184/184, 실패·skip0 |
| format-check | 통과 |
| 최종 독립 리뷰 | Critical0, Important2 수정, Minor3 보류, 판단 보류 없음 |

로더와 엔진 초기 RED는 새 헤더 부재로 컴파일이 실패한 것이며 런타임 실행으로 기록하지 않는다. CLI는 기존 A3 코드에서 실제8개 실패/기존 invalid-option1개 통과를 확인한 뒤 구현했다. 빈 함수나 기대값 변경으로 통과시키지 않았다.

실제 프로세스에서 예시 HELLO stream alert는 events1/drop0, BLOCKME packet 룰은 events1/simulated_drops1, 우선순위 pass 룰은 Allow를 확인했다. HEL+LO 후 HEL 재전송과 순수 ACK는 events1/suppressed1/simulated_drops2였고 ACK는 Allow다. EOF state_bytes0, 예산7바이트는 detection_error/코드1, 잘못된 룰은 PCAP 열기 전 rule_error/코드1이었다. nobody(uid65534)의 packet drop 시뮬레이션도 확인했다.

사용자 자체 테스트는 A0~A8 IPS 완성 뒤 별도로 진행한다. 이번 자동/합성 PCAP 검증을 사용자 자체 테스트의 완료로 기록하지 않는다. B0/AI는 미착수다. 원본 로그/기준선은 ignored build-a4-work/에 보관하며 원격 CI·실제 차단·성능 측정은 미실행이다.

독립 fresh-context 리뷰(gpt-6-astra/high)는 모순된 직접 API 재조립 범위가 ACK를 Drop시키는 문제와 DEL/C1/Unicode 줄 구분자가 콘솔에 출력되는 문제를 재현했다. 회귀2개를 먼저 실행해2개 모두 실제 실패한 뒤 수정했다. 현재 payload 길이·새 연속 구간 첫 바이트와 허용 위치의 관계를 상태 변경 전에 검사하고, message를 DEL까지 포함한 ASCII JSON 표현으로 출력한다. 회귀2/2 GREEN과 전체 Debug184/184을 확인했다. 테스트 helper의 optional은 검사 후 반환하는 getter로 바꿔 정적 분석의 증명 경로를 명확히 했으며 입력/기대값/검사 설정은 유지했다.

경미3건은 stream_evaluated의 window-availability 의미, 일부 오류의 실제 필드명 부재, 시스템 할당 실패 분류/직접 API 재시도 원자성이다. [알려진 한계](known-limitations.md)에 계약과 영향을 기록했다. 할당 실패 주입은 자동 승인 검토 사용량 한도로 미실행이며 해당 경로를 런타임 검증한 것으로 보고하지 않는다. 두 중요 수정은 별도 재리뷰 없이 회귀와 최종 세 구성 전체 검사로 검증한다.

최종 세 구성은 각각184/184로 같은 검사를 실행했다. 기존146개와 새 로더8/엔진16/관련 범위4/CLI10개이며 GoogleTest169개+기존 프로세스/fixture15개다. 소스/로그/예시·임시 룰·PCAP 해시, JUnit, 명령과 직접 실행 출력은 [A4 실행 증거](a4-validation-2026-11-07.json)에 저장했다. A3 소스35개 중29개는 그대로이고6개만 계획된 연결 변경이다.

### A4 변경 파일

- 신규 생산 코드: rule.hpp, rule_loader.hpp, rule_engine.hpp, detection_decision.hpp, src/rule_loader.cpp, src/rule_engine.cpp, rules/example.json.
- 기존 연결: tcp_reassembler.hpp/.cpp의 ByteRange, src/cli.cpp, 루트/테스트 CMakeLists, fixture_writer.cpp.
- 신규 테스트: test_rule_loader.cpp, test_rule_engine.cpp, test_reassembly_ranges.cpp, test_cli_rules.cpp와 fixtures/rule_fixtures.hpp.
- 문서: AGENTS/PROJECT_SPEC/IMPLEMENTATION_PLAN/README의 사용자 자체 테스트 조건, 설계 결정·한계·테스트·fixture 설명, 승인 설계/실행 계획, A4 실행 증거. 현재 폴더에서 자동 commit/push 없이 보관했다. A5와 B0/AI는 시작하지 않았다.

## A3 최종 판정 — 2026-11-07

**완료.** 승인된 [설계](superpowers/specs/2026-11-07-a3-design.md)와 [계획](superpowers/plans/2026-11-07-a3.md)에 따라 구현했다. HEL+LO의 실제 HELLO 복원과 역순·중복·gap, 자원 제한 및 정리를 확인했다. 독립 리뷰 중요 문제를 수정한 최종 소스로 세 구성의 전체 검사를 통과해 A3 인수 조건을 충족했다. 경미 항목 2개는 아래에 보류 기록을 남긴다.

| 구성/검사 | 실제 결과 |
| --- | --- |
| 기존 기준선 | A2 101/101, 2026-11-07 재확인 |
| 재조립 코어 | 최초 28개 + 리뷰 회귀 3개, 최종 31개 통과 |
| Flow 수명 연동 | 5개 새 검사 통과, 코어/Flow 관련 54/54 통과 |
| CLI 통합 | 9개 새 검사 포함 최종 Debug 146/146 통과, 실패·skip 0 |
| Release/clang-tidy | 최종 빌드 성공, 146/146 통과, 실패·skip 0 |
| ASan/UBSan | 최종 빌드 성공, 146/146 통과, 실패·skip 0 |
| format-check | 통과 |
| 독립 최종 리뷰 | Important 2건의 회귀 3개 RED→GREEN, Minor 2건 보류 |

기존 101개에 코어 31개·수명 연동 5개·CLI 9개를 추가했다. 총 131개 GoogleTest와 15개 CTest 프로세스/fixture 작업으로 146개다.

### 인수 조건과 경계

- SYN 99 → HEL at100 → LO at103의 prefix가 실제 HELLO이며, SYN → LO → HEL 순서도 같은 결과다. 중복은 신규 바이트 0, 갭 뒤 바이트는 pending이고 앞의 누락을 채우기 전에는 노출하지 않는다.
- 정·역방향 분리, borrowed 입력 변경 뒤 pending 유지, 여러 갭과 부분/전체 보충, pending/노출된 overlap의 first-seen 및 충돌 이벤트.
- midstream의 과거 데이터 처리, 순수 ACK/FIN, SYN payload, SYN 재전송/재사용, FIN 선도착·과거 FIN 거부·RST 양방향 정리·잘못된 SYN+RST의 부작용 방지.
- 0xffffffff→0 순환에서 갭/재전송, 동일·반 공간 차이의 비교, 깊이 경계/초과, bitmap 반올림, 여러 Flow/양방향 공유 예산, 거부 후 재시작 방지와 정리 후 새 ID의 공간 재사용.
- observe 자동 만료·명시 만료·역순 시계·잘못된 입력의 상태 미변경·만료 콜백 예외의 정확한 집계·EOF sink 실패 정리.
- CLI의 옵션 오류/큰 유효 설정의 지연 할당, UDP/추적 거부의 미할당, 파싱 오류 중 만료, 영구 gap/midstream, 충돌·깊이·예산 한도, 종료 이벤트 출력 실패.

### RED/GREEN와 실제 프로세스

코어 첫 RED는 새 헤더 부재의 컴파일 실패다. 이때 런타임 테스트가 실행된 것으로 기록하지 않는다. Flow 만료 overload 부재도 컴파일 단계에서 확인했다. 추가한 빈 FIN 뒤 RST의 closed 플래그 검사는 실제 assertion 실패 후 수정했다. CLI는 기존 실행 코드에서 새 9개 중 8개가 실제 실패했고, 원래도 잘못된 옵션을 거부하던 1개는 통과했다. 구현 후 전체 Debug 143개가 통과했다.

fixture writer가 생성한 reassembly_hello/gap PCAP을 실제 `build/miniips` 프로세스로 읽었다. hello는 신규 5바이트·FIN 관측·최종 배열 0바이트, gap은 prefix 0/pending 2와 최종 gap/capture_end였다. 깊이 4/예산 5와 예산 1도 각각 제한 이벤트를 확인했다. hello는 uid 65534에서도 같은 정상 결과다. 전체 자동 검사는 root로 수행하며 비특권 확인을 전체 테스트 검증으로 확대하지 않는다.

### 독립 리뷰와 수정

fresh-context read-only 리뷰(gpt-6-astra/high)가 Critical 0, Important 2, Minor 2를 보고했고 판단 보류는 없었다. 중요한 두 문제는 정상 FIN 뒤 RST가 거짓 gap을 만드는 동작과, payload 끝의 FIN 위치가 반 시퀀스 공간에 도달해도 종료 표식을 확정하는 동작이었다.

실제로 실패한 회귀 테스트 3개를 먼저 추가했다. RST 뒤 새 pending을 계산하지 않고 원래 존재한 gap 이력만 보존하며, FIN/세그먼트 끝이 지원하는 비교 범위를 벗어나면 종료 표식 저장 전에 거부하도록 수정했다. 3/3 GREEN과 전체 Debug·Release/clang-tidy·ASan/UBSan 각각 146/146을 확인했다. 별도 재리뷰 대신 같은 수정 소스에 세 빌드 구성을 실행했다. 실제 프로세스로 reassembly_reset.pcap의 거짓 gap 부재와 reassembly_ambiguous_fin.pcap의 모호한 경계 거부 뒤 정상 FIN 수락도 확인했다.

경미 항목은 RST 뒤 ACK의 reset 이벤트 중복과 잘못된 enum 캐스트로 호출한 finish_all의 상태 정리/거부 불일치다. [알려진 한계](known-limitations.md)에 보류 이유와 직접 API 사용 계약을 남긴다. 정상 CLI의 데이터 순서/메모리 제한이나 A3 인수 조건의 미완료 항목으로 분류하지 않는다.

원본 로그·JUnit·시작 기준선은 ignored `build-a3-work/`에 보관한다. [A3 실행 증거](a3-validation-2026-11-07.json)에 명령·JUnit 요약·소스/로그/fixture 해시·직접 실행 결과와 보류 항목을 저장했다. 재개 시 세 구성의 빌드가 모두 `ninja: no work to do.`였고 A2 소스 28개 중 22개는 동일, 6개만 계획된 A3 연결 변경임을 대조했다. 처리량·RSS 측정과 원격 GitHub Actions는 미실행이며 실제 네트워크/방화벽은 변경하지 않았다.

### A3 변경 파일

- 새 생산 코드: `include/miniips/tcp_reassembler.hpp`, `src/tcp_reassembler.cpp`.
- 기존 연결: `include/miniips/flow_table.hpp`, `src/flow_table.cpp`, `src/cli.cpp`, 루트/테스트 `CMakeLists.txt`.
- 새 테스트: `tests/test_tcp_reassembler.cpp`, `tests/test_reassembly_lifecycle.cpp`, `tests/test_cli_reassembly.cpp`, `tests/fixtures/reassembly_fixtures.hpp`; fixture writer와 설명도 갱신했다.
- 문서: README, design-decisions, known-limitations, test-plan, 승인 설계/실행 계획, 신규 A3 실행 증거 JSON. 기존 변경을 보존하고 commit/push 없이 남겼다. 다음 A4는 시작하지 않았다.

## A2 최종 판정 — 2026-11-06

**완료.** 승인된 [A2 설계](superpowers/specs/2026-11-05-a2-design.md)에 따라 양방향 Flow 추적을 구현했다. 요청·응답의 동일 ID와 만료 뒤 삭제·새 ID 생성이라는 인수 조건을 실제 PCAP과 단위 테스트로 확인했다.

| 구성/검사 | 실제 결과 |
| --- | --- |
| 시작 기준선 | 기존 CTest 67/67 통과 |
| Flow 모듈 | 새 단위 테스트 22/22, 전체 회귀 89/89 통과 |
| 최종 Debug | 101/101 통과, 실패·skip 0 |
| Release + clang-tidy | 빌드 성공, 101/101 통과, 실패·skip 0 |
| ASan/UBSan | 빌드 성공, 101/101 통과, 실패·skip 0 |
| format-check | 통과 |
| 독립 코드 리뷰 | fresh context의 read-only 리뷰, Critical/Important/Minor 모두 0 |

기존 67개에 Flow 모듈 22개, Flow CLI 9개, 실제 프로세스 검사 3개를 추가했다. GoogleTest 86개와 CTest 프로세스·fixture 작업 15개의 합계가 101개다. 세 구성에서 같은 101개를 실행했다.

### 기능과 경계 검증

- 정규화 키·반대 방향·모든 주소/포트/프로토콜 필드, 정렬된 키의 높은 endpoint에서 먼저 관측한 방향, 동일 endpoint 처리.
- IPv4 길이 기준 방향별 바이트·패킷·IAT·flag 집계, 역순 IAT의 0 처리, UDP의 TCP 상태 부재.
- SYN/SYN-ACK/ACK 관측에 따른 단순 상태와 FIN/RST 상태, 종료 상태를 후속 ACK/SYN으로 재개하지 않는 동작.
- 기본 120초의 직전/정확한 경계, 양방향 활동 갱신, 역순 시계, 음수 거부와 int64 최대 시각.
- 최대 개수에서 새 키 거부·기존 키 유지·만료 후 공간 재사용, 스냅샷 복사본의 독립성, payload를 보관하지 않는 상태 구조.
- CLI의 설정 순서·중복·누락·0·음수·부호·숫자 범위 초과, 매우 큰 유효 제한에서 선할당하지 않는 동작.
- 손상 패킷의 상태 미생성·처리 지속·만료 시계 진행, 추적 거부의 packet 줄·stderr·요약 표시.

### 직접 실행한 인수 사례

기존 fixture writer가 생성한 합성 PCAP을 `./build/miniips --mode pcap --input <파일>`로 실행했다.

| PCAP | 실제 관측 |
| --- | --- |
| flow_bidirectional.pcap | ID 1 유지, 방향 fwd/bwd/fwd, 패킷 2/1·IP 바이트 90/45, created=1 active=1 |
| flow_expired.pcap | 마지막 활동 2초에서 122초로 이동해 ID 2 생성, created=2 active=1 expired=1 |
| flow_capacity.pcap + --max-flows 1 | UDP 신규 키 1개 untracked, 기존 역 TCP는 ID 1 유지, rejected=1, EOF 종료 코드 0 |
| 비특권 uid 65534 실행 | bidirectional PCAP에서 동일한 정상 결과 |

### 실패를 먼저 확인한 기록과 리뷰

Flow 테스트를 먼저 작성했을 때는 구현 헤더 부재로 빌드가 실패했다. 이 첫 RED에서 런타임 테스트가 실행됐다고 기록하지 않는다. 구현 후 22개가 통과했다. CLI는 기존 A1 실행 파일에서 새 테스트 9개 중 8개가 Flow 출력·옵션 부재로 실제 실패했고, 이미 거부되던 잘못된 옵션의 회귀 검사 1개는 통과했다. 이후 구현해 전체 101개를 통과시켰다.

첫 Release 정적 분석에서 생산 코드는 통과했고 테스트 helper의 숫자 인자 두 개가 혼동될 수 있다는 경고가 발생했다. 두 번째 인자를 기존 TcpMetadata 값으로 바꾸고 같은 flag 값과 assertion을 유지해 해소했다. 의도적으로 미지원 프로토콜 값255를 넣는 테스트에는 해당 enum 범위 경고만 이유와 함께 제외했다. 전역 검사 설정을 완화하지 않았다.

독립 리뷰는 A2 시작 전 파일 복사본과 비교한 전용 diff를 사용했다. 기존 미커밋 A0/A1 작업을 A2 변경으로 오인하지 않도록 분리했다. 검토된 생산·연결 파일 10개의 해시가 최종 파일과 일치함을 확인했고, 테스트 helper 변경도 리뷰어에게 별도로 전달했다. 추가 수정 요구나 경미한 보류는 없었다.

[실행 기록](a2-validation-2026-11-06.json)에 정확한 호출 명령, 직접 실행 출력, 최종 소스 28개·PCAP 3개·로그 18개의 해시와 JUnit 결과를 기록했다. 원본 로그와 작업 기록은 Git 제외인 `build-a2-work/`에 있다. 전체 테스트는 root로 수행했으며 uid 65534 확인은 합성 PCAP 실행 1건이다. 원격 GitHub Actions와 처리량·RSS 측정은 미실행이다.

### A2 변경 파일

- 신규 생산 코드: `include/miniips/flow.hpp`, `include/miniips/flow_table.hpp`, `src/flow_table.cpp`.
- 생산·빌드 연결: `src/cli.cpp`, `CMakeLists.txt`, `tests/CMakeLists.txt`.
- 신규 테스트: `tests/test_flow_table.cpp`, `tests/test_cli_flow.cpp`, `tests/fixtures/flow_fixtures.hpp`, `tests/check_flow_cli.cmake`; fixture writer도 갱신했다.
- 문서·기록: README, design-decisions, known-limitations, test-plan, fixture README, 승인 설계, 구현 계획, 신규 `a2-validation-2026-11-06.json`.

현재 폴더에 기존 변경을 보존하고 커밋·push 없이 남겼다. A3 재조립은 시작하지 않았다.

### 재개 확인 — 2026-11-07

토큰 제한 이후 재개 요청을 받아 작업 기록과 현재 소스를 대조했다. A2는 구현·문서·리뷰까지 완료 상태였으며, 완료 당시의 소스 28개 해시가 모두 일치했다. 빌드는 `ninja: no work to do.`였고 Debug CTest를 다시 실행해 101/101 통과, 실패·skip 0을 확인했다. Release·ASan/UBSan은 동일 소스의 2026-11-06 성공 기록을 참조한다.

미완료 A2 구현은 없었으므로 코드를 다시 작성하지 않고 작업 기록의 현재 상태와 완료 보고를 정리했다. [재개 점검 기록](a2-resume-check-2026-11-07.json)에 이번 명령과 결과를 보관한다.

## A1 최종 판정 — 2026-11-05

**완료.** A0 완료 이후 사용자가 요청한 A1 인수 검토를 수행했다. `IMPLEMENTATION_PLAN.md`의 A1 완료 조건인 고정 PCAP/패킷 바이트의 정상 필드 파싱과 손상 입력의 무해 처리를 코드·테스트·직접 실행 결과에 대조했다. 이번 A1 검토에서는 생산 코드와 테스트 코드를 수정하지 않았다.

| A1 확인 항목 | 근거와 결과 |
| --- | --- |
| libpcap 오프라인 파일 읽기와 EOF 처리 | 정상 2건·혼합 2건·빈 파일 직접 실행, PcapSource 13개 테스트 |
| Ethernet/IPv4/TCP/UDP 정상 필드 | PacketParser 27개 테스트, 문서용 IP·포트·타임스탬프·길이·TCP 필드의 실제 출력 일치 |
| 잘린 헤더·길이 불일치·미지원 입력 | TCP/UDP의 모든 잘린 prefix, IHL·Total Length·Data Offset·UDP Length·caplen·fragment·EtherType 검사 통과 |
| 손상 패킷 이후 처리 지속 | mixed 파일에서 첫 패킷 `truncated_ethernet`, 이후 UDP 처리, `parsed=1 skipped=1` |
| 파일 손상·미지원 링크의 명확한 실패 | 두 경우 모두 종료 코드 1, `capture_error:` 출력, 성공 summary 없음 |
| 메타데이터 출력과 출력 장애 | PcapCli 8개 테스트에서 원시 payload 미출력, 출력·flush 오류 처리 통과 |
| 메모리 오류 검사 | A1 관련 ASan/UBSan 테스트 54/54 통과, 실패·skip 0 |

새로 실행한 Debug 빌드는 `ninja: no work to do.`로 현재 소스와 빌드가 일치함을 확인했고, 전체 CTest는 **67/67 통과**했다. ASan/UBSan에서는 `PacketParser`, `PcapSource`, `PcapCli`, `pcap.*`를 선택해 **54/54 통과**했다(27 + 13 + 8개 GoogleTest와 fixture 준비·프로세스 검사 6개). Release·clang-tidy·포맷의 동일 소스 검증 결과는 아래 A0 기록을 함께 사용한다.

기존 fixture writer로 `build/a1-review-fixtures/`에 고정 PCAP을 새로 생성하고 `./build/miniips --mode pcap --input <파일>`을 직접 실행했다.

| 파일 | 종료 코드 | 관측 결과 |
| --- | --- | --- |
| normal.pcap | 0 | TCP·UDP 각 1개, `packets=2 parsed=2 skipped=0` |
| mixed.pcap | 0 | 잘린 Ethernet 1개를 건너뛰고 UDP 처리, `packets=2 parsed=1 skipped=1` |
| empty.pcap | 0 | `packets=0 parsed=0 skipped=0` |
| truncated.pcap | 1 | 59 bytes 중 58 bytes만 존재한다는 libpcap 오류, 성공 summary 없음 |
| unsupported.pcap | 1 | Ethernet 링크가 필요하다는 오류, 성공 summary 없음 |

normal.pcap은 비특권 Linux 계정 `nobody`(uid 65534)에서도 같은 정상 결과로 종료했다. 전체 테스트는 root로 실행했으므로 이 결과를 일반 개발 계정 전체의 검증으로 확대하지 않는다.

정확한 실행 명령, 출력, 테스트 결과, 소스 21개와 fixture 5개의 SHA-256은 [A1 실행 기록](a1-validation-2026-11-05-linux.json)에 저장했다. JUnit 결과는 `build/a1-results.xml`, `build-sanitize/a1-results.xml`에 있다(Git 제외).

남은 범위 제한은 Ethernet IPv4 TCP/UDP, 체크섬 미검사, IPv6/VLAN/fragment 미지원, PCAPNG·다른 libpcap 버전의 별도 검증 미실행이다. 이는 문서화된 A1 범위이며 live 수집·실제 차단의 완료를 의미하지 않는다. 다음 단계 A2는 시작하지 않았다.

이번 검토의 변경 파일은 `README.md`, `docs/test-plan.md`, `docs/design-decisions.md`, `docs/known-limitations.md`, `docs/superpowers/plans/2026-11-03-a1.md`, `tests/fixtures/README.md`, 신규 `docs/a1-validation-2026-11-05-linux.json`이다.

## A0 최종 판정 — 2026-11-05

**완료.** 사용자 재부팅 이후 WSL 조회에는 응답했으나 설치된 배포판이 없어, `wsl.exe --install -d Ubuntu-24.04 --no-launch`로 Ubuntu를 설치했다. README의 시스템 의존성 설치 후 현재 A1 코드가 포함된 작업 트리로 A0를 검증했다.

환경: WSL2, Ubuntu 24.04.5 LTS, x86_64, GCC 13.3.0, CMake 3.28.3, Ninja 1.11.1, clang 도구 18.1.3, libpcap 1.10.4, libnetfilter_queue 1.0.5, GoogleTest 1.14.0. Linux root 계정을 명시적으로 선택해 실행했으며 일반 사용자 권한과 원격 GitHub Actions는 별도 검증하지 않았다.

| 항목 | 실제 결과 |
| --- | --- |
| CMake Debug configure/build | 종료 코드 0 |
| `./build/miniips --help`, `--version` | 종료 코드 0, 도움말과 `miniips 0.1.0` 출력 |
| Debug CTest | 67/67 통과, 실패·skip 0 |
| `cmake --build build --target format-check` | 최초 실패 후 9개 파일 포맷 정리, 최종 종료 코드 0 |
| Release + `MINIIPS_ENABLE_CLANG_TIDY=ON` | 초기 진단 수정 후 빌드 성공, CTest 67/67 통과 |
| Debug + `MINIIPS_ENABLE_SANITIZERS=ON` | 빌드 성공, ASan/UBSan CTest 67/67 통과 |
| README 빌드·실행 안내 | 실행 환경과 실제 결과 반영 |

현재 67개는 55개 GoogleTest와 12개 CTest 작업이다. 동일한 67개를 세 구성에서 확인했으며 201개의 서로 다른 테스트를 만든 것은 아니다. 최종 소스 변경 후 Debug도 다시 빌드·실행했다.

실행한 핵심 Linux 명령은 아래와 같다. 실제 WSL 호출, 초기 실패와 최종 성공 출력을 [Linux 실행 기록](a0-validation-2026-11-05-linux.json)에 보관한다.

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build build --parallel 2
./build/miniips --help
./build/miniips --version
ctest --test-dir build --output-on-failure --no-tests=error
cmake --build build --target format-check

cmake -S . -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON -DMINIIPS_ENABLE_CLANG_TIDY=ON
cmake --build build-release --parallel 2
ctest --test-dir build-release --output-on-failure --no-tests=error

cmake -S . -B build-sanitize -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_TESTING=ON -DMINIIPS_ENABLE_SANITIZERS=ON
cmake --build build-sanitize --parallel 2
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
ctest --test-dir build-sanitize --output-on-failure --no-tests=error
```

CTest의 JUnit 결과는 각 빌드 디렉터리의 `a0-results.xml`에 저장했다(Git 제외). 최초 정적 분석에서 enum 기저형, 정수 곱셈의 타입, 테스트의 optional 접근과 의도적인 미지원 enum 값이 지적됐다. 타입 명시와 명확한 분기로 수정하고, 값99를 쓰는 거부 테스트는 이유와 해당 줄의 `NOLINTNEXTLINE`으로 의도를 기록했다. 전역 검사 설정, 기대값과 테스트 수는 변경하지 않았다.

A0 완료는 빌드 기반의 인수 판정이다. A1 테스트는 함께 실행됐지만 별도 단계 인수 검토를 자동 완료하지 않으며 A2는 시작하지 않았다.

이번 검증에서 변경한 파일:

- 타입 명시: `include/miniips/packet.hpp`, `include/miniips/packet_parser.hpp`, `src/packet_parser.cpp`.
- 포맷 및 기존 테스트 표현 정리: `src/main.cpp`, `src/pcap_source.cpp`, `tests/test_cli.cpp`, `tests/test_packet_parser.cpp`, `tests/test_pcap_source.cpp`, `tests/test_cli_pcap.cpp`, `tests/pcap_fixture.hpp`, `tests/fixtures/packet_fixtures.hpp`. `src/packet_parser.cpp`에도 포맷을 적용했다.
- 문서: `README.md`, `docs/design-decisions.md`, `docs/known-limitations.md`, `docs/test-plan.md`.
- 실행 기록 신규: `docs/a0-validation-2026-11-05.json`(환경 복구 전), `docs/a0-validation-2026-11-05-linux.json`(복구 후).

## A0 재검증 — 2026-11-05 (환경 복구 전 기록)

**환경 확인에서 중단, A0 미완료 유지.** 현재 A1 코드가 포함된 작업 트리에서 A0 실행 환경을 다시 확인했다. 과거 기록을 통과로 변경하지 않았다.

- `Get-Command`로 CMake, Ninja, GCC/Clang, clang-format, clang-tidy 및 Docker/Podman을 찾지 못했다. 프로젝트는 Linux 빌드만 지원한다.
- 제한된 실행 환경의 `wsl.exe --list --verbose`는 종료 코드 1을 반환했다. 실행 권한을 확장해 같은 명령을 재시도했으나 역시 종료 코드 1과 `Wsl/CallMsi/Install/REGDB_E_CLASSNOTREG` 오류로 실패했다. 한국어 출력은 인코딩 문제로 깨졌지만 오류 코드는 확인했다.
- 제한된 환경의 서비스 조회도 Service Control Manager 접근 오류로 실패했다. 배포판 설치 여부, Linux 내부 패키지와 WSL 설치/등록 오류의 근본 원인은 확정하지 않았다.
- CMake configure/build, `miniips --help`, CTest는 **미실행**이다. 실행한 테스트는 0개이며, 코드의 컴파일 실패나 assertion 실패를 관측한 것은 아니다.
- 시스템 설치·서비스·방화벽 변경 명령은 실행하지 않았다. WSL 조회 명령 자체가 `Install` 경로의 오류를 반환했다.

현재 결과는 [재검증 기록](a0-validation-2026-11-05.json)에 보관한다. WSL 또는 다른 Linux 환경을 복구한 뒤 README의 빌드·도움말·CTest 명령을 실행해야 한다. A1 완료나 A2 진행 허가로 해석하지 않는다.

## A1 판정 — 2026-11-03 (당시 기록)

**구현 작성, 실행 검증 대기(미완료).** 사용자가 A0를 보류하고 A1을 진행하도록 승인했다. A0 기록을 통과로 바꾸지 않았다.

### 구현된 검증 대상

| 대상 | 작성한 검사 |
| --- | --- |
| PacketParser — 27개 | TCP/UDP 필드·payload, 모든 잘린 prefix, caplen/원본 길이, IHL/Total Length/Data Offset/UDP Length, fragment·미지원 입력, 옵션·padding·바이너리·빈 payload |
| PcapSource — 13개 | 정상/빈/없는/손상 파일, 미지원 링크, micro/nano 시각, callback 예외, snapshot 262144/262145 경계, caplen/원본 길이 분리 |
| 기존 Cli — 7개 | 도움말·버전·오류 분기 유지, PCAP 필수 인자 누락 검사로 갱신 |
| PcapCli — 8개 | 파일 읽기→파싱→메타데이터, 옵션 순서, 손상 패킷 후 계속, 파일 오류 1, 중복·미지원 인자 2, 쓰기/flush 실패 |
| CTest 프로세스 — 12개 | 기존 CLI 6개, fixture 준비 1개, 정상·mixed·빈·손상·미지원 링크 PCAP 5개 |

총 55개 GoogleTest + 12개 CTest 작업 = **기대 등록 수 67개**다. 실제 실행·통과 수는 0개이며 도구 부재로 미실행했다. parser용 고정 바이트 배열과 테스트 중 생성하는 classic PCAP을 사용한다.

### 실제 실행 시도

[원본 결과](a1-validation.json)의 7개 명령은 모두 CommandNotFoundException으로 시작하지 못했다.

| 명령 | 결과 |
| --- | --- |
| cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON | cmake 없음, configure 미시작 |
| cmake --build build --parallel 2 | cmake 없음, 빌드 미시작 |
| .\\build\\miniips --help | 실행 파일 없음 |
| .\\build\\miniips --mode pcap --input build/tests/fixtures/normal.pcap | 실행 파일 없음. fixture도 아직 생성되지 않았다. |
| ctest --test-dir build --output-on-failure --no-tests=error | ctest 없음, 테스트 미시작 |
| cmake --build build --target format-check | cmake 없음, 포맷 검사 미시작 |
| clang-tidy -p build src/packet_parser.cpp src/pcap_source.cpp src/cli.cpp | clang-tidy 없음 |

A0 환경 복구는 이번 요청에서 보류했다. 실제 assertion 실패나 컴파일 오류를 관측한 것이 아니며, 실행 환경 때문에 아직 확인하지 못한 상태다.

### 실제 수행한 파일·정적 확인

- Python 표준 라이브러리로 고정 배열이 TCP 59 bytes, UDP 45 bytes인지, IPv4 Total Length와 헤더 체크섬이 일치하는지 확인했다.
- 프로젝트 인용 include의 대상 파일 존재와 GoogleTest 선언 수 55개를 확인했다.
- 독립 코드 리뷰로 파서 경계·callback 수명·RAII·CMake 연결을 검토했다.
- 리뷰의 stdout 버퍼 flush 오류 경로를 수정하고 회귀 테스트를 추가했다. snapshot 경계 테스트도 보완했다.
- 재검토에서 해당 지적의 코드상 해소를 확인했다. 실행 중 메모리 오류·핸들 누수·실제 출력 동작을 증명한 것은 아니다.

### Linux에서 남은 검증

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure --no-tests=error
./build/miniips --help
./build/tests/miniips_fixture_writer ./build/tests/fixtures
./build/miniips --mode pcap --input ./build/tests/fixtures/normal.pcap
cmake --build build --target format-check
```

README의 Release·clang-tidy·ASan/UBSan 구성도 실제 실행해야 한다. libpcap 버전별 oversized record·잘못된 snapshot 보정, 실제 파일 핸들 정리, PCAPNG 지원 범위는 별도 확인 대상으로 남긴다.

A1 합격은 위 실행으로 정상 필드와 손상 입력의 무해 처리를 재현한 뒤에만 판정한다. A2는 이번 요청에서 시작하지 않는다.

### A1 변경 파일

신규 15개:

- `docs/a1-validation.json`
- `docs/superpowers/plans/2026-11-03-a1.md`
- `include/miniips/capture_source.hpp`
- `include/miniips/packet.hpp`
- `include/miniips/packet_parser.hpp`
- `src/packet_parser.cpp`
- `src/pcap_source.cpp`
- `tests/check_pcap_cli.cmake`
- `tests/fixture_writer.cpp`
- `tests/fixtures/README.md`
- `tests/fixtures/packet_fixtures.hpp`
- `tests/pcap_fixture.hpp`
- `tests/test_cli_pcap.cpp`
- `tests/test_packet_parser.cpp`
- `tests/test_pcap_source.cpp`

수정 10개:

- `CMakeLists.txt`
- `README.md`
- `docs/design-decisions.md`
- `docs/known-limitations.md`
- `docs/test-plan.md`
- `include/miniips/cli.hpp`
- `src/cli.cpp`
- `tests/CMakeLists.txt`
- `tests/check_cli.cmake`
- `tests/test_cli.cpp`

---

아래는 A0의 당시 기록이다.


## A0 판정 — 2026-10-26

**미완료.** README와 기반 파일은 작성했으나 configure/build, 도움말 실행, CTest 성공이라는 인수 조건을 확인하지 못했다.

| A0 인수 조건 | 현재 결과 |
| --- | --- |
| CMake configure/build 성공 | 미실행: cmake 명령 없음 |
| miniips --help 실행 | 미실행: 빌드된 실행 파일 없음 |
| ctest --test-dir build --output-on-failure 성공 | 미실행: ctest 명령 없음 |
| README 빌드·실행 안내 | 작성, Linux 명령 자체는 미검증 |

## 작성한 테스트

### GoogleTest 단위 테스트 — 7개

| 테스트 | 검증할 동작 |
| --- | --- |
| Cli.HelpShowsSupportedOptions | 도움말, 지원 옵션, 성공 코드, stderr 비어 있음 |
| Cli.VersionIdentifiesProgram | 프로그램 버전 출력, 성공 코드, stderr 비어 있음 |
| Cli.MissingOptionFails | 인자 누락은 2, stdout 없음, stderr 사용법 |
| Cli.UnknownOptionFails | 알 수 없는 옵션은 2와 오류 출력 |
| Cli.FutureModeIsRejected | 아직 미구현인 --mode pcap 거부, 미구현 안내 |
| Cli.ExtraArgumentsFail | --help 뒤 추가 인자를 무시하지 않고 거부 |
| Cli.EmptyOptionFails | 빈 옵션을 거부 |

### CTest 프로세스 통합 테스트 — 6개

`cli.help`, `cli.version`, `cli.missing`, `cli.unknown`, `cli.future_mode`, `cli.extra_arguments`가 실제 miniips 프로세스를 호출하도록 작성했다. 버전 출력 형식, 사용법, 종료 코드 및 출력 스트림을 검사한다. 파일 부재·프로세스 실행 실패·5초 시간 초과를 통과로 취급하지 않는다.

총 13개는 **작성한 테스트 수**다. 현재 통과 수가 아니다. 이 단계에는 패킷·Flow·TCP·룰·Inline·AI 테스트를 미리 만들지 않는다.

## 실제 실행 시도

호스트: Windows PowerShell. 작업 위치: 사용자가 지정한 프로젝트 루트. 아래 명령을 실제 호출했으나 모두 명령/실행 파일 탐색에서 막혀 검사 본체는 실행되지 않았다. 원본 예외 유형과 메시지는 [a0-validation.json](a0-validation.json)에 보관했다.

| 실행한 명령 | 실제 결과 |
| --- | --- |
| cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON | CommandNotFoundException, configure 미시작 |
| cmake --build build --parallel 2 | CommandNotFoundException, 빌드 미시작 |
| .\\build\\miniips --help | 실행 파일 없음, CLI 미시작 |
| .\\build\\miniips --version | 실행 파일 없음, CLI 미시작 |
| ctest --test-dir build --output-on-failure | CommandNotFoundException, 테스트 미시작 |
| clang-format --dry-run --Werror include/miniips/cli.hpp src/cli.cpp src/main.cpp tests/test_cli.cpp | 명령 없음, 포맷 검사 미시작 |
| clang-tidy -p build src/cli.cpp src/main.cpp | 명령 없음, 정적 분석 미시작 |

추가 환경 확인:

- `git status --short`, `git rev-parse --show-toplevel`, `git log -1 --oneline`: Git 저장소가 아니므로 실패했다.
- `Get-Command` 및 알려진 설치 경로 확인: CMake/Ninja/GCC/Clang/품질 도구를 찾지 못했다.
- `wsl.exe --list --verbose`: 종료 코드 1, “시스템에서 파일에 액세스할 수 없습니다.”
- `curl.exe --head --location --connect-timeout 10 --max-time 15 https://cmake.org`: 종료 코드 6, “Could not resolve host: cmake.org”.
- Python으로 C++ 파일의 100자 초과 행을 확인한 결과 0개였다. 이것은 포맷 검사나 컴파일 결과가 아니다.
- Release, ASan/UBSan 및 GitHub Actions: 미실행. Linux 도구체인 및 원격 CI 실행 환경 미확보.

빌드 오류나 assertion 실패가 발생한 것처럼 분류하지 않는다. 현재 관측된 원인은 **도구·실행 환경 부재/접근 오류**다.

## Linux에서 해소할 검증

[README](../README.md)의 의존성 설치 후 다음을 실행한다.

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build build --parallel 2
./build/miniips --help
./build/miniips --version
ctest --test-dir build --output-on-failure --no-tests=error
cmake --build build --target format-check
```

README의 별도 Release·clang-tidy·sanitizer 구성도 확인하고 실제 출력, 테스트 수, 실패 및 미실행 사유를 갱신한다. A0 인수 조건이 통과하기 전에는 완료라고 선언하지 않는다. A1은 사용자가 승인한 뒤에만 시작한다.

## 파일·문서 확인

로컬 Markdown 링크 대상의 존재, 검증 JSON의 형식과 7개 명령의 미시작 상태를 확인했다. 원본 문서 4개의 크기는 최초 확인 값과 동일하며 후속 단계 디렉터리는 만들지 않았다. 신규 텍스트 파일의 줄바꿈은 LF로 정리했다. 이 확인은 C++ 빌드·테스트를 대체하지 않는다.

## 생성 파일 — 19개

- `.clang-format`
- `.clang-tidy`
- `.github/workflows/ci.yml`
- `.gitignore`
- `CMakeLists.txt`
- `README.md`
- `config/.gitkeep`
- `docs/a0-validation.json`
- `docs/design-decisions.md`
- `docs/known-limitations.md`
- `docs/superpowers/plans/2026-10-26-a0.md`
- `docs/test-plan.md`
- `include/miniips/cli.hpp`
- `rules/.gitkeep`
- `src/cli.cpp`
- `src/main.cpp`
- `tests/CMakeLists.txt`
- `tests/check_cli.cmake`
- `tests/test_cli.cpp`
## WSL 설치·검증 재시도 — 2026-11-03

사용자의 설치·검증 지시에 따라 wsl.exe --version, --list --verbose, --install -d Ubuntu-24.04 --no-launch를 직접 실행했다. 세 명령은 모두 종료 코드 1과 “시스템에서 파일에 액세스할 수 없습니다.”를 반환했다. 현재 실행 토큰은 관리자 권한이 아니다. 파일 접근 오류의 정확한 원인은 확정하지 않았다.

이 실행 환경에서는 관리자 권한으로 전환할 수 없어 설치를 계속하지 못했다. Ubuntu 내부 의존성 설치, Linux 빌드와 CTest는 미실행이다. 설치·실행 성공으로 기록하지 않았다. 원본 요약은 [wsl-setup-validation.json](wsl-setup-validation.json)에 보관한다.
