# 설계 결정

## E2·E3 · 2026-12-15

[검토 전용 출력](e23-review.md)은 번호 부여 전에 선택한다. 신규 GUI 재생에만 동시 2만 개와 단계별 TCP 버퍼 할당을 기본 적용했다.

## E1 · 로그와 연결 추적 — 2026-12-13

[소스 분석과 재생](e1-logging-flow.md) 결과를 근거로 전체 로그와 기존 Flow 경계를 유지한다. 추후 검토용 출력을 실험할 때는 이벤트 번호 부여 전에 출력 대상을 고르고 경고와 판정의 연결을 보존한다. Flow 추적 한도와 TCP 버퍼 예산을 함께 비교한다.

## E0 · 엔진 비교 조건 — 2026-12-13

[Suricata 비교](e0-comparison.md)에서 엔진과 룰의 영향을 구분하기 위해 D1 동등 조건과 ET Open을 따로 측정했다. 출력 비용도 분리했다. 기존 엔진과 배포 경로를 유지하며 외부 엔진은 오프라인 대조군으로만 사용했다.

## D0~D4 오프라인 검토 GUI — 2026-12-13

[Windows 실행기](../AIPS.cmd)는 Rust의 egui와 eframe으로 작성한 단일 사용자 데스크톱 앱을 연다. 앱이 직접 JSONL을 읽고 검토 기록을 저장하며 웹 서버를 열지 않는다. Linux 엔진과 GUI를 독립된 Cargo 패키지로 나눴다. Windows 앱 제어 정책이 서명 없는 실행 파일을 차단한 이 PC에서는 같은 소스에서 빌드한 Linux 앱을 WSLg로 연다. PCAP을 고르면 기존 Rust 엔진을 오프라인 모드로만 실행한다. 완료된 JSONL과 저장된 경고도 열 수 있다. 룰·판정 경로와 기존 A8 파일을 보존하고 [별도 관찰 룰](../rules/d1-review.json)을 적용한다. 실행 원본은 내용 해시로 구분하고 경고와 메모를 별도 파일로 저장한다. [동작과 실측 결과](d4-review.md)

## 룰 경고를 중심으로 관리자 검토 지원 — 2026-12-13

사용자 결정에 따라 후속 목표를 룰 경고의 중복 통합과 검토 우선순위 추천으로 변경했다. [C4](c2-c4-integration.md)와 [성능 측정](rust-ai-benchmark.md)은 기존 방식의 비교 근거로 보존한다. C5와 기존 모델 개선은 보류한다. Rust의 패킷 판정은 그대로 두고 Python은 원본 경고를 보존하며 관리자 목록을 만든다. 룰이 놓친 공격은 이 경로의 검토 대상에 들어오지 않는다.

경고를 묶는 효과와 AI가 순서를 바꾸는 효과를 구분한다. AI가 없는 목록부터 검증하고 새 학습은 자료의 적합성을 확인한 뒤 별도 착수한다. [설계안](alert-triage.md) · [단계별 계획](../IMPLEMENTATION_PLAN.md#d단계)

## 성능 측정에서 로그와 추론 지연 구분 — 2026-12-13

CLI는 JSONL을 생략해도 패킷별 텍스트를 출력한다. [출력 없는 대조군](../rust/examples/bench_engine.rs)은 기존 Rust 엔진을 직접 호출한다. 나머지 세 조건은 같은 CLI가 같은 방식으로 임시 파일에 JSONL을 쓰고, 측정이 끝난 뒤에만 로그를 분석한다. 로그 경로의 비용에는 이벤트 생성, 직렬화, 파일 쓰기가 모두 포함된다.

기본 JSONL을 유지하기 위해 `bench-timing` 빌드에서만 `client_us`를 추가했다. 요청 제출 직전부터 엔진이 응답을 꺼내는 시점까지 측정한다. 같은 요청의 `ipc_us`를 빼면 작업 시작 전 대기와 응답 회수 지연 등이 남는다. [측정 방법과 원자료](rust-ai-benchmark.md)

## C2~C4 비동기 판정과 평가 — 2026-12-12

룰 판정 후 별도 작업 스레드가 [C1 서버](c1-ai-server.md)에 통계를 보낸다. 한 Flow에 미완료 요청 하나, 전체 1,024개로 제한한다. AI는 차단 권한이 없다. 로그 당시의 `ai_only`는 잠정 분류다. C4는 전체 Flow의 룰 적중과 정답을 확인해 추가 탐지를 계산한다.

과부하로 생략된 점수가 모델 평가에 섞이지 않도록 동일한 Rust 특징 계산과 B5 추론을 사용한 전수 평가, 실제 서버와 비동기 실행한 누락 측정을 분리했다. [설계와 결과](c2-c4-integration.md)

## C1 로컬 추론 서버 — 2026-12-12

[Python 서버](c1-ai-server.md)는 C0의 검증기와 B5의 표준화·추론을 재사용한다. 시작 시 기존 B5 묶음의 매니페스트 SHA-256과 특징 순서를 확인하고 모델 하나를 유지한다. 소켓 입출력은 비동기로 처리하며 모델 호출은 순차로 수행한다. 잘못된 요청은 해당 연결만 닫고, 유효한 요청의 추론 실패는 식별자를 포함한 오류로 돌려준다.

## C0 인터페이스와 모델 보류 — 2026-12-12

다중 패킷 자료의 추가 학습 결과는 기존 주기에서 조기 탐지가 0건이었다. 모델 개선은 잠시 보류하고 기존 B5를 [C0 규격](c0-ai-protocol.md)에 고정했다. 통신에서는 이름으로 특징을 전달하고 Python에서 기존 스키마 순서로 정렬한다. Rust는 경고선과 같은 점수를 판별할 때 Python과 같은 정밀도를 유지하도록 serde_json의 `float_roundtrip`을 사용한다.

## B5 DDoS 추가 학습 — 2026-12-12

[추가 학습 비교](ddos-timing.md)는 주기별로 기존 학습 자료, IoT-23 공격만 추가, 정상만 추가, 둘 다 추가의 네 조건을 비교했다. 금요일에 탐지된 연결이 적고 학습 자료 구성에 민감해 기존 B5 모델과 기본 주기를 유지한다.

## B5 특징 추출 시점 비교 — 2026-12-12

[시점 비교 실험](snapshot-timing.md)은 현재 B1의 2초 또는 20패킷 주기를 기본값으로 보존한다. 추가 발행이 기존 주기를 밀어내지 않도록 정기 발행과 중복 방지에 쓰는 패킷 수를 구분했다. 비교용 모델과 특징은 별도 실험 폴더에만 저장한다.

## Rust 종료 진단과 공통 입력 검사 — 2026-12-11

인라인 실행 완료 여부에는 수신·판정 처리와 종료 중 오류가 반영된다. `nfqueue`의 `close_failed` 이벤트는 큐 또는 핸들을 닫는 네이티브 호출이 실패했을 때 기록한다. 콘솔 요약 쓰기가 실패해도 JSONL 기록의 마무리와 결과 확인을 시도한다. [공통 실행 종료](../rust/src/capture_run.rs) · [NFQUEUE 큐 해제](../rust/src/nfqueue.rs)

TCP 재조립과 룰 엔진은 패킷의 헤더·페이로드 길이 검사와 Flow 키·방향 일치 검사를 공유한다. 공통 검사 결과는 각 호출부의 오류로 변환하고, 재조립 결과의 범위 검사처럼 룰에만 필요한 검사는 룰 엔진에서 수행한다. [패킷 검사](../rust/src/packet.rs) · [Flow 검사](../rust/src/flow.rs)

## Rust 소켓 대기와 NFQUEUE 라이브러리 검토 — 2026-12-11

라이브 IDS와 인라인 IPS의 소켓 대기는 `nix::poll::ppoll`을 호출하는 [공통 함수](../rust/src/socket_wait.rs)로 묶었다. 기존 대기 시간을 유지하며, 신호로 대기가 중단되면 호출자가 종료 여부를 다시 확인한다. NFQUEUE에서 소켓 오류가 발생하면 기존 방식대로 `SO_ERROR`를 조회해 수신 오류와 `ENOBUFS`를 집계한다. [`nix` API](https://docs.rs/nix/latest/nix/poll/fn.ppoll.html)

`nfq`의 공개 API와 업스트림 소스를 읽고 교체를 보류했다. 큐 용량과 오류 알림은 설정할 수 있다. 기존 AIPS는 네트링크 발신자가 커널인지 확인하지만 `nfq`의 수신 API는 발신자 주소를 반환하지 않는다. 업스트림 구현은 누락된 패킷 헤더를 0으로, 누락된 페이로드를 빈 값으로 초기화하므로 호출자가 누락을 구분하기 어렵다. 수신한 묶음의 나머지 패킷은 라이브러리에 저장되므로 종료 시 모든 유효 ID의 판정 전송 시도를 같은 단위로 보장하려면 추가 API가 필요하다. 검토 근거는 소스와 API이며 실제 차단 검증에는 기존 `libnetfilter_queue`를 사용했다. [현재 수신 경로](../rust/src/nfqueue.rs) · [`nfq` 해석 코드](https://github.com/nbdd0121/nfq-rs/blob/master/src/lib.rs#L396-L426) · [`nfq` 수신 코드](https://github.com/nbdd0121/nfq-rs/blob/master/src/lib.rs#L649-L721)

## Rust 패킷 해석과 룰 검색 — 2026-12-05

PCAP·라이브·NFQUEUE는 같은 파서에서 `etherparse`의 헤더 뷰로 주소, 포트, TCP 순서 번호를 읽는다. AIPS는 IPv4 길이까지만 검사하고 UDP 길이 일치, IPv4 예약 비트와 조각에 대한 기존 오류 분류를 적용한다. [공통 파서](../rust/src/packet.rs)

룰을 읽을 때 패턴마다 `memchr::memmem::FinderRev`를 한 번 준비한다. TCP 검사 구간 양쪽을 패턴 길이보다 한 바이트 짧게 확장하면 구간 경계에 걸친 문자열까지 찾을 수 있다. 검색 결과는 기존과 같이 스트림 시작 기준의 끝 위치로 환산한다. 이 값으로 재전송의 중복 경고를 걸러낸다. [룰 로더](../rust/src/rules/load.rs) · [검색 및 판정](../rust/src/rules.rs)

## Rust 기본 실행 경로 — 2026-12-05

`cargo build --manifest-path rust/Cargo.toml --locked --release`가 만드는 `rust/target/release/miniips`를 기본 실행 파일로 삼는다. CI는 해당 Release를 실행 권한이 `0755`인 Linux 아티팩트로 묶는다. 기존 C++ 소스, CMake와 비교 기준 바이너리를 보존해 동작과 성능을 다시 대조할 수 있게 한다. 새 체크아웃의 자체 검증은 저장소에 포함한 합성 PCAP을 사용한다. [Rust 빌드](../README.md#빌드와-실행) · [CI](../.github/workflows/ci.yml)

일반 텍스트 출력이 실패하면 Rust는 오류 메시지와 코드 1을 반환한다. JSONL을 받는 쪽이 중단되면 로거가 실패를 집계하고 패킷 검사는 이어간다. 두 동작을 유지하고 출력 버퍼에 따른 집계 차이를 검증 기록에 남긴다. [비교와 검증](test-plan.md#rust-종합-검증과-실행-전환--2026-12-05)

## Rust NFQUEUE 실제 허용·차단 — 2026-12-04

Linux `libnetfilter_queue`로 이미 설정된 IPv4 큐에 연결하고, `--enable-inline`과 큐 번호를 검증한 뒤 수신한다. 커널에서 온 데이터그램과 패킷 ID를 확인한다. 유효 ID마다 판정 전송을 한 번 시도하고, 실패하거나 처리가 중단되면 같은 ID를 재시도하지 않는다. 정상적인 파싱 거절은 기존 정책에 따라 허용하고, 검사 실패나 종료 중 받은 패킷은 차단 대상으로 처리한다. 엔진은 큐 연결과 해제를 소유한다. 격리 검증기는 자기 네트워크 공간의 임시 방화벽 규칙을 생성하고 정리한다. [NFQUEUE 수신과 판정](../rust/src/nfqueue.rs)

실제 판정 전송 이후에만 JSONL 및 일반 출력 처리를 시작한다. 전송에 성공한 커널 판정은 `enforced=true`로 기록하고 룰 적중 이벤트는 `enforced=false`로 기록한다. 룰의 차단 의도, 실제 허용·차단, 오류 시 차단 건수를 따로 집계한다. [캡처 실행](../rust/src/capture_run.rs) · [이벤트 출력](../rust/src/events.rs)

## Rust 라이브 IDS — 2026-12-04

libpcap은 선택한 Ethernet 인터페이스를 무차별 수신 없이 열고 패킷을 기다린다. 파일 캡처와 라이브 캡처는 길이·시각 검증 및 패킷 파싱부터 룰·JSONL까지 공유한다. Rust가 처음 받은 SIGINT·SIGTERM을 보존하고 패킷 수 제한보다 먼저 확인한다. 수집이 끝나면 장치 핸들을 닫기 전에 libpcap의 카운터를 읽고, 종료 이유와 최종 집계를 출력한다. [라이브 수집](../rust/src/live.rs) · [공통 캡처 실행](../rust/src/capture_run.rs)

라이브 로그에는 `mode=live`와 `enforced=false`를 기록한다. 로그 쓰기가 실패하면 한 번만 진단을 출력하고 이후 패킷의 검사를 이어간다. 수집을 정상적으로 멈췄으면 `run_complete`로 기록하고, `capture_complete`는 저장 파일을 끝까지 읽은 경우에 사용한다. [이벤트 출력](../rust/src/events.rs)

## Rust JSON 룰과 JSONL 로그 — 2026-12-04

[룰 로더](../rust/src/rules/load.rs)는 중복 키와 중첩 깊이를 파싱 중에 검사한다. 이후 필드를 정해진 순서로 읽어 여러 오류가 있어도 같은 오류를 먼저 보고한다. 정수 범위와 `action`·`protocol`·`scope` 이름은 Serde가 검사한다. 포트는 생략할 수 있지만 `null`은 허용하지 않는다.

판정은 우선순위와 SID 순서를 따르며 TCP 스트림은 재조립 단계가 돌려준 연속 바이트와 범위 안에서 검사한다. 같은 스트림 적중의 중복 로그를 억제해도 현재 패킷의 차단 판정은 반영한다. [룰 엔진](../rust/src/rules.rs)

공통 엔진은 패킷 바이트의 수명을 넘겨도 사용할 수 있는 판정과 요약을 반환한다. JSONL 기록은 그 결과를 순서대로 써서 버퍼를 보관할 필요를 줄인다. 파일을 새로 만들 때는 권한 `0600`을 요청하고, 쓰기 실패는 기록기에 남겨 이후의 패킷 판정과 분리한다. PCAP 차단 판정은 `enforced=false`로 기록한다. [공통 엔진](../rust/src/engine.rs) · [JSONL 기록](../rust/src/events.rs)

탐지 건수와 JSONL 경고는 [`DetectionDecision::detections`](../rust/src/rules.rs)에서 함께 `pass`를 제외한다. 콘솔의 `rule_match`에는 모든 적중을 표시한다. [방향별 통계](../rust/src/flow.rs), [큐 통계](../rust/src/nfqueue.rs), [재조립 요약](../rust/src/engine.rs)은 Serde로 직접 기록하므로 내부용 필드를 추가할 때는 `#[serde(skip)]`으로 출력에서 제외하고 [로그 필드 검사](../rust/tests/events.rs)를 실행한다.

## Rust 양방향 Flow와 TCP 재조립 — 2026-12-04

Flow의 키는 IPv4 주소·포트 두 쌍과 프로토콜을 정렬해 만들고, 첫 패킷의 출발지를 정방향으로 삼는다. 캡처에서 가장 늦게 본 시각을 기준으로 유휴 연결을 만료시키며, 용량에 도달하면 새 연결만 거절한다. TCP는 각 방향에서 먼저 관측한 바이트를 유지하고, 순서가 이어진 새 바이트와 현재 패킷이 차지하는 범위를 구분해 반환한다. 데이터와 수신 위치 비트맵을 함께 메모리 한도에 반영한다. 오프라인 출력의 종료 이벤트는 Flow ID 순으로 제공한다. [Flow 추적](../rust/src/flow.rs) · [TCP 재조립](../rust/src/reassembly.rs) · [캡처 실행](../rust/src/capture_run.rs)

## Rust 오프라인 파일 수집과 파싱 — 2026-12-04

Rust 리더는 libpcap의 오프라인 함수만 연결해 원래 파일명 바이트, 마이크로초 시각, 캡처 길이와 실제 길이를 확인한다. 핸들을 소유하는 동안, 데이터는 다음 읽기까지 빌려 쓸 수 있다. 공통 Rust 파서는 Ethernet 및 raw IPv4의 TCP·UDP 헤더를 검사하고 IPv4 길이 안에서 페이로드 범위를 돌려준다. CLI는 패킷 번호·시각·헤더 정보와 오류 건수를 출력한다. [파일 리더](../rust/src/capture.rs) · [공통 파서](../rust/src/packet.rs)

## 목적지 단위 DDoS 오프라인 비교 — 2026-12-04

고정 LightGBM, 목적지에 도착한 최근 1초·5초 패킷 집계 규칙, 두 경고의 결합을 공개 캡처에서 비교했다. 집계 기준은 보정 날짜의 정상 최대값에 1을 더해 정하고, 다음 날짜에 고정한 채 적용했다. 경고는 대상별 30초 단위로 중복을 줄였다. [목적지별 경고 실험](ddos-destination-trial.md)

## DDoS 경고선 전이 실험 — 2026-12-02

기존 목요일의 오탐 한도인 31/7,697을 비율로 사용했다. 기존 금요일 자료에서 두 모델의 실험용 경고선을 따로 정하고, 경고선을 고정한 뒤 독립 IoT-23 캡처에 적용했다. 실험용 값은 기존 B5 설정과 별도 파일에 기록한다. [경고선과 외부 검증](ddos-threshold-transfer.md)

## B5 모델 폴더와 독립 입력 — 2026-11-30

한 버전 폴더에 XGBoost 네이티브 모델, 학습 표준화 값, 특징 스키마, 경고 기준과 실행기를 담는다. `SnapshotScorer`는 원래 단위의 특징 16개에 학습 표준화를 한 번 적용한다. 응답은 점수, 기준, `score >= threshold`로 계산한 경고 여부와 버전을 담는다. [B5 입력과 실행](b5-standalone-inference.md)

## B4 경고 기준과 비교 방법 — 2026-11-30

스냅샷이 여러 개면 Flow의 가장 높은 점수로 경고 여부를 정한다. 목요일에서 오탐 한도 0.5%일 때 깊이 3 XGBoost가, 1.0%일 때 MLP가 공격을 가장 많이 탐지했다. 금요일 `shadow` 실험은 임시 한도 0.5%의 XGBoost와 임계값 `0.9598865509033203`으로 실행했다. B5는 사용자가 기록하도록 요청한 목요일 오탐 한도 31건에서 재현된 동일 모델과 임계값을 적용한다. [모델 비교와 재현](b4-model-selection.md)

## CLI11 옵션 처리와 fmt 출력 — 2026-11-28

CLI11의 옵션 선언에 값 변환, 중복 검사, 룰 설정 의존성을 모았다. AIPS는 옵션과 값을 분리하는 문법, 부호 없는 10진수 범위, 모드별 허용 조합, 인라인 실행의 명시적 플래그를 적용한다. 터미널 출력과 JSONL의 UTC 시각 문자열을 fmt로 만든다. JSONL 직렬화와 쓰기 실패 처리는 기존 로거가 담당한다.

## PcapPlusPlus 공통 파서 — 2026-11-28

PCAP, 라이브 수집, NFQUEUE에서 읽은 패킷은 하나의 Packet++ 파서를 거친다. 엔진은 Ethernet/IPv4 입력과 TCP/UDP 헤더 길이를 검사한 뒤 IPv4 데이터 길이로 라이브러리 입력 범위를 제한한다. 파서는 Packet++가 해석한 주소·포트와 TCP 시퀀스·확인 번호를 엔진에 전달한다. 검사한 헤더와 라이브러리 해석이 일치하지 않으면 처리 오류를 발생시킨다. [실행 방법과 이전 비교 결과](pcapplusplus-offline.md)

TCP 헤더의 최소 크기는 AIPS에서 검사해 잘린 헤더를 분류한다. Packet++의 `TcpLayer::isDataValid()`는 IPv4 범위 안에서 TCP 데이터 오프셋을 검증하며, `getHeaderLen()`이 반환한 길이로 페이로드 시작 위치를 정한다.

CLI와 JSONL은 Common++의 IPv4 문자열 변환을 공유한다. 정상 테스트용 저장 파일은 Pcap++ 작성기로 생성하고, 잘못된 헤더와 손상 레코드는 독립적으로 생성한다. 파일 읽기의 EOF·오류 분리, 라이브 수집의 캡처 길이와 원래 길이, TCP 재전송에 대한 룰 판정에는 기존 구현의 동작이 필요하다. [라이브러리별 적용 범위](pcapplusplus-offline.md#기존-동작-기준의-적용-범위)

## B3 네 후보의 동일 입력 학습 — 2026-11-28

수요일 `Flow-v1`의 같은 16개 특징으로 MLP, 로지스틱 회귀, 랜덤 포레스트, 깊이 3의 XGBoost를 학습했다. 목요일 검증 파일의 스냅샷 식별자에 맞춰 네 모델의 점수를 저장했다. MLP의 학습 회차는 목요일 연결별 최대 점수의 평균 정밀도로 정했다. 후보 간 선택과 경고 임계값은 B4에서 같은 오탐 한도로 결정한다. [학습 설정과 재현](b3-candidate-training.md)

## B2 캡처별 분할 — 2026-11-27

수요일을 학습, 목요일을 검증, 금요일을 최종 평가에 배정한다. 같은 원본과 실행 그룹을 한 분할 안에 두고, 각 분할의 정상·공격 포함 여부를 검사한다. 학습 스냅샷의 모집단 평균과 표준편차를 저장해 검증과 최종 평가에서 재사용한다. 목요일 원본 MD5와 정답을 확인해 이 배정으로 실제 세 분할을 생성했다. [분할 계약과 결과](b2-data-splits.md)

## B0 독립 평가용 금요일 예약 — 2026-11-27

사용자가 확보한 금요일 원본과 `friday.csv`의 정상·DDoS 표본을 수요일과 같은 0µs 결합 기준으로 확인했다. 파일과 실행을 그룹으로 묶어 수요일은 개발, 금요일은 모델 조정이 끝난 뒤의 독립 평가용으로 예약했다. B2에서 학습·검증의 독립 실행 구성과 클래스 분포를 확인한다. [배정 검증](b0-friday-holdout-2026-11-27.md)

## B1 오프라인 Flow-v1 — 2026-11-27

사용자가 승인한 수요일 PCAP 표본을 기존 C++ Flow 만료 방식에 맞춰 Python에서 추적했다. 패킷이 들어올 때 시간 또는 수량 기준으로 특징을 발행하고 마지막 발행 시점과 관측 시점을 각각 보존한다. 라벨 연결은 충분한 시작 맥락과 실제 유휴 만료가 확인된 Flow의 양 끝 시각·양방향 패킷 수를 대조한다. 정답과 식별자는 모델 입력 16값 외부에 저장한다. [B1 계약과 실측](b1-offline-features.md)

## B0 수요일 원본 라벨 결합 실측 — 2026-11-26

CSV 행의 시작과 끝, CSV 방향별 패킷 수를 원본 메타데이터와 대조했다. 오차는 0µs, 구간이 겹치는 후보는 제외한다. AIPS와 개선 CSV는 Flow 종료 기준이 달라 원시 패킷 구간 일치와 AIPS Flow 동등성의 판정을 분리한다. 전체 캡처 및 공격 실행의 중복 배정은 거부한다. [실측과 분할 검사](b0-real-validation-2026-11-26.md)

## B0 등록 후 원본 목록 확인 — 2026-11-18

사용자가 등록을 마친 브라우저에서 PCAPs를 열어 원본5개와 대응 MD5 링크를 확인했다. 화면에 보이는 수요일 링크로만 별도 HEAD/부분GET을 검사했고 자격 증명 없는 요청3개가403이었다. 쿠키/자격 증명을 내보내거나 인증 우회를 시도하지 않았다. 이 결과로 Range 미지원이라고 단정하지 않는다.

기존 소량 수신 범위는 유지한다. 수요일 하루 원본1개(공식 표기13G)를 정상 브라우저로 받는 대안을 [구체적으로 기록](b0-registered-access-2026-11-18.json)하고 규모 변경 결정을 요청했다. 사용자가 다운로드 보류를 선택했으므로 원본과 확인용 파일 수신을 시작하지 않고 자동 재시도하지 않는다. 과거 B0·unittest 검증 JSON은 당시 시점 증거로 보존하며 현재 접근 결과는 [별도 JSON](b0-registered-access-2026-11-18.json)으로 추가한다.

## 16특징 unittest 선행 준비 — 2026-11-18

사용자 unittest 실행 지시를 설명한 합성 계산 테스트 범위의 예외로 해석했다. [설계](superpowers/specs/2026-11-18-b1-unit-preflight-design.md)와 [계획](superpowers/plans/2026-11-18-b1-unit-preflight.md)에 따라 파싱 후 메타데이터를 받는 Python 참조만 작성했다. 실제 PCAP 파서·라벨 매칭·학습은 추가하지 않았다. B0/B1 완료 선언이나 C++ 동등성 실측을 대신하지 않는다.

첫 관측 방향·IP total length·관측 재전송 집계·방향별 역행 간격0·idle120초 경계를 후보 계약에 반영했다. 임시 rate 최소 분모1µs와 버전 flow-v1-unit-preflight-1은 실데이터 검증 전 후보 선택이다. 최종 tensor dtype/버전과 실제 Flow 분리는 후속 계약에서 검증한다. 자세한 정답·한계는 [준비 결과](b1-unit-preflight.md)에 있다.

## B0 데이터셋 후보·라벨 표본 — 2026-11-18

사용자 기본 IPS 테스트 결과와 B0 진행·재개 지시를 확인했다. [B0 설계](superpowers/specs/2026-11-18-b0-design.md)와 [실행 계획](superpowers/plans/2026-11-18-b0.md)에 따라 CIC-IDS2017 + CNS2022 Improved를 **후보로 유지**하며 원본 통신과 결합하기 전 확정하지 않는다.

- 공식 개선 ZIP의 ETag/전체 길이를 고정하고 정확한 HTTP206 범위만 읽어 첫5,000행을 확보했다. 표본 CSV는 필드값·순서를 보존해 줄바꿈을 LF로 정규화했다. 전체 ZIP/PCAP은 받지 않았고 전체 member CRC와 ZIP SHA는 미검증이다.
- 로컬 감사는 UTC 마이크로초, 주소/포트/지원 프로토콜, 필수 숫자, 정확한 라벨 집합, 중복/충돌, 비유한 참조 수치를 검사한다. 잘못된 입력을 정상으로 바꾸지 않는다. `Attempted Category>=0` 또는 라벨의 Attempted 표기 중 하나라도 있으면 주 평가에서 제외하고 표기 불일치를 별도로 센다. 제외 사유는 우선순위에 따라 한 번만 세며 flags는 겹칠 수 있다.
- 같은 캡처·양방향 숫자 tuple은 재사용/역방향도 같은 보수적 그룹으로 둔다. 그룹의 분할 간 중복 거부만 검사했으며 실제 train/validation/test는 만들지 않았다. 포트가 다른 동일 공격 실행까지 묶는 상위 세션 검증이 추가로 필요하다.
- CSV의 Timestamp~Timestamp+Flow Duration을 후보 시간 구간으로 삼고 Total TCP Flow Time을 행 길이나 검증된 연결 ID로 쓰지 않는다. 저자 도구의 절대120초 분할과 AIPS의 idle120초 만료는 다르므로 1:1 동등성을 가정하지 않는다. 실제 결합은 초기 허용 오차0µs에서 패킷 경계·방향·개수를 함께 검증할 예정이다.
- 확보한 표본은 전부 정상이며 공격·Attempted의 실제 구성이나 PCAP 매칭을 입증하지 못한다. 단위 검사 성공과 B0 완료를 구별한다. `pcap_label_join`은 not_run/지표 null로 남긴다. 개선 CSV 수치를 Flow-v1 16특징으로 대신 학습하지 않는다.

상세 출처·권리·측정 결과는 [데이터 카드](ai-data-card.md), 증거는 [B0 기록](b0-validation-2026-11-18.json)에 남긴다. 원본 PCAP이 없는 동안 B0 미완료이며 C++ 엔진/룰/A8 증거를 수정하지 않는다.

## A8 종합 검증 — 2026-11-09

사용자 A8 지시로 [기존 계획](../IMPLEMENTATION_PLAN.md)의 종합 검증·문서화와 성능 기준을 실행한다. 기존 C++ 엔진 경로를 재사용하고 A7 증거는 보존한다. 새 기능/AI 단계로 범위를 넓히지 않는다.

- 고정 시드 mixed input은 이미 있는 Engine의 bounded Flow/TCP/룰 상태와 종료 해제를 검사한다. test-only enum 크기 경고도 strict tidy 기준으로 수정하며 검사를 끄지 않는다.
- TCP 실제 시험은 OS socket과 NFQUEUE를 사용한다. 재전송·FIN/ACK에 고정 packet count를 강요하지 않고 endpoint bytes·SID/action·유효 ID/시도/성공/실패 카운터를 검증한다. TCP 시험 뒤 자체 chain만 정리해 지연 재전송이 UDP 압박을 오염시키지 않게 한다.
- 실제 수신 압박으로 확인한 overflow 분류 결함은 SO_ERROR 확인과 recvmsg ENOBUFS 계수로 수정했다. 기타 socket 오류는 overflow를 꾸며내지 않는다. 판정 재시도/미지원 허용/처리 오류 Drop 정책은 유지한다.
- 벤치마크는 별도 가짜 엔진 대신 실제 Release CLI PCAP→Engine→JSONL /dev/null을 측정한다. 시간 범위와 synthetic 규칙을 명시하고 입력 생성/초기 warm-up은 측정에서 제외한다. 기존 출력 파일을 덮어쓰지 않고 실행 카운터가 맞지 않으면 보고서를 성공으로 쓰지 않는다.
- GNU time의 자식 최대 RSS/CPU와 부모의 monotonic wall을 저장한다. timeout이 GNU time만 죽이고 miniips를 남기지 않도록 독립 프로세스 그룹을 finally에서 종료/회수한다. 제어된 하위 프로세스 시험으로 RED→GREEN을 확인했다.
- [Flow 관찰 계약](flow-observation.md)은 이미 구현된 API만 문서화한다. 후속16특징 추출기/전처리/UDS는 구현하지 않는다. 합성 기준 룰은 해시로 고정하고 실제 보안 탐지율로 일반화하지 않는다.

전체 검사/실제 격리 시나리오·성능 보고서·독립 리뷰·해시 확인을 완료해 A8/A단계 개발자 인수를 판정했다. 신규 리뷰 결함은0건이며 기존 A5/A6 한계는 유지한다. 자동 commit/push 없이 현재 폴더에 보관하고 사용자 자체 IPS 테스트 결과 확인과 명시적 AI 착수 지시를 기다린다.

## A7 NFQUEUE — 2026-11-08

사용자 A7 요청에 따라 [설계](superpowers/specs/2026-11-08-a7-design.md)와 [계획](superpowers/plans/2026-11-08-a7.md)을 실행한다. 독립 설계 검토의 예산 구분 질문을 해결했다. fatal은 processing_error/예외이며, Flow/TCP 제한은 기존 제한 검사 의미를 유지한다. 개별 기본값을 별도 사용자 승인으로 주장하지 않는다.

- PacketLayer::Ipv4에서 Ethernet 없이 같은 IPv4/TCP/UDP 검사를 재사용한다. NFQUEUE callback 수신 system_clock을 receive 시각으로 명시한다.
- 무할당 VerdictGuard는 유효 ID마다 한 번만 sender를 호출한다. 미제출 범위 종료는 fallback Drop, 전송 실패도 재시도하지 않는다. source의 C callback은 모든 C++ 예외를 잡으며 이미 받은 batch의 나머지도 guard한다.
- nfq handle/queue는 RAII로 소유하고 nonblocking/100ms poll, COPY_PACKET65535, queue1024/fail-open off를 사용한다. 다른 listener를 해제하는 protocol unbind를 호출하지 않는다. 사용 중인 legacy API가 upstream 문서에서 deprecated인 한계는 남기며 libmnl 개발 패키지와 직접 netlink 구현을 추가하지 않았다.
- shared CLI는 inline에 --queue-num과 값 없는 --enable-inline을 요구한다. 기존 PCAP/live 인자·검사·단계를 유지하고, main은 플래그 위치와 무관하게 신호/출력 설정을 찾는다. 바이너리는 방화벽 명령을 실행하지 않는다.
- verdict 후 owned receipt를 발행한다. inline에서는 기존 시뮬레이션 verdict를 생략하고 별도 실제 receipt 행을 만든다. 성공한 inline verdict에만 enforced=true를 허용한다. 논리적 룰 Drop/실제 제출 Drop/오류 fallback/시뮬레이션 수를 구분한다.
- source.close는 run 이후 callback 참조의 수명을 보호하기 위해 inspector/After를 해제한다. close 중 받은 ID에도 fallback Drop을 시도하고 최종 카운터에 반영하지만 개별 receipt 로그가 없을 수 있다. /dev/full 실험의9 ACCEPT+1종료 Drop/10시도가 실제9수신과 일치함을 확인했고 잘못된 테스트의 “종료 Drop0” 가정을 수정했다.
- 종료 callback의 fatal 상태는 최초/반복 close 결과에도 유지한다. 성공 fallback Drop은 허용하지만 전송 실패/ID 누락은 CLI run_complete=false·error·종료1로 반영한다. 실제 큐를 열지 않는 ld --wrap 오류 주입4개로 수정 전3실패/수정 후4통과를 확인했다. 생성자 실패 정리에서도 callback 상태가 자원보다 오래 살도록 멤버 순서를 정했다.
- nftables는 apt download/dpkg-deb extract로 ignored 프로젝트 폴더에만 풀었다. 서비스/전역 설치를 하지 않는다. 실제 규칙은 안전 검사를 통과한 임시 netns의 전용 table/시험 포트에만 적용한다. host 규칙·인터페이스를 변경하지 않고 own table 제거 뒤 통신 복구를 확인한다.

A8·AI 및 자동 commit/push는 하지 않는다. IPS 완료 뒤 사용자 자체 테스트·AI 착수 지시 조건을 유지한다.

## A6 라이브 IDS — 2026-11-08

사용자의 A6 요청·중단 작업 재개 지시에 따라 [설계](superpowers/specs/2026-11-08-a6-design.md)와 [계획](superpowers/plans/2026-11-08-a6.md)을 실행한다. 독립 설계 검토는 중요한 미정 사항 없음으로 끝났다. 아래 기본값은 작성자가 기존 단일 처리 구조에 맞춰 선택한 것이며 개별 사용자 승인으로 주장하지 않는다.

- LivePcapSource는 비차단 Ethernet libpcap 핸들을 RAII로 소유한다. promiscuous off, snaplen262144, immediate mode와 최대100ms의 ppoll 대기를 사용한다. 매 대기 전에 required select timeout을 재조회해 짧은 제한을 적용한다. 이 API 때문에 libpcap 최소 버전을1.9.0으로 올렸으며 현재1.10.4는 그대로 사용했다.
- main의 live 전용 sigaction은 SIGINT/SIGTERM을 sig_atomic_t 요청으로 바꾸고 종료 시 복구한다. handler에서 Engine/pcap/log를 호출하지 않는다. source와 run_cli는 일반 StopRequest callback을 받고 임베딩 프로세스의 신호 정책을 바꾸지 않는다. 바쁜 수집에서도 매 패킷 정지 요청을 확인한다.
- pcap와live가 한 consume/finish 경로로 Engine과 renderer/Publisher를 공유한다. 모드는 EventContext/RunPublication의 명시적 값이며 기본값은 Pcap이다. PCAP의 기존225개 계약을 유지한다.
- 정상 live 중지는 Stopped, 처리 오류는 Aborted, 파일 EOF는 Eof로 구분한다. 정상 live의 capture_complete=false/run_complete=true이며 이후 로그 완료는 독립적이다. source 핸들을 유지한 채 pcap_stats를 읽은 뒤 정리한다. 시각/Flow 만료는 실제 캡처 watermark 기준을 유지하고 무입력 벽시계를 섞지 않는다.
- ps_recv/ps_drop/ps_ifdrop은 네이티브 폭의 원시 카운터다. Engine 처리 수·룰 Drop과 같다고 가정하지 않고 인터페이스 유실 통계의 플랫폼 의존성을 표시한다. API 미지원은 null/unavailable로 기록하며 정상 중지 자체를 실패로 바꾸지 않는다.
- live logger 실패를 한 번 즉시 진단한 뒤 요청 정지/packet-count까지 판정한다. SIGPIPE/SIGXFSZ 격리는 A5 main 정책을 유지한다. human/진단 출력 장애는 중단할 수 있다.
- 실제 수집 검사는 익명 network namespace 안의 전용 veth에만 합성 프레임을 주입한다. 스크립트는 호출 전 namespace ID와 현재 ID가 다를 때만 링크를 생성한다. 주소 자동 생성을 끄고 외부 통신·호스트 인터페이스·방화벽을 변경하지 않는다. 기본 CTest와 권한 있는 실제 검사를 구분한다.

자동 commit/push·A7·AI 구현은 하지 않는다. IPS 완성 뒤 사용자 자체 테스트와 명시적 AI 착수 지시 조건을 유지한다.

## A5 JSONL와 공통 파이프라인 — 2026-11-08

사용자가 승인한 [A5 설계](superpowers/specs/2026-11-07-a5-design.md)와 [계획](superpowers/plans/2026-11-07-a5.md)을 현재 폴더에서 구현한다. 자동 commit/push 없이 기존 변경을 보존한다. 아래 A0~A4 절의 미구현 표시는 각 단계 당시의 기록이다.

- Engine inspect는 로그 I/O 없이 파서·Flow·TCP·룰을 처리하고 원본 span 없는 소유 결과를 반환한다. CLI는 한 결과씩 발행·폐기한다. 만료/EOF/abort에서 방향별 요약을 복사한 뒤 버퍼·룰 배열을 정리하며 종료는 Flow ID로 정렬한다. 마지막 Flow active 통계는 유지한다.
- 설정된 룰 상태 예산 실패는 owned processing_error로 반환해 이미 수집된 만료 기록을 보존하고 엔진을 실패 상태로 고정한다. 해당 패킷의 Allow verdict를 만들지 않고 abort로 정리한다. 호출자는 processing_error를 확인해야 한다. 실제 OOM의 강한 예외 보장은 제공하지 않는다.
- EventPublisher가 이벤트7종을 한 건씩 생성하며 Pass/억제된 match는 alert가 아니다. 논리적 emitted(Pass 포함)/suppressed/detections/Drop 집계와 실제 기록 성공 수는 독립적이다. 오류 정보는 ErrorInfo의 이름 있는 필드로 묶어 같은 타입의 인자 혼동을 줄인다.
- schema_version=1, mode=pcap/enforced=false. 시각은 캡처 UTC microseconds와 timestamp_us 정수이며 문자열은 classic locale을 사용한다. 종료는 watermark, 빈 입력은 null, 지원 범위 밖 문자열 시각은 null/out_of_range다. 외부 메시지4096바이트·줄65536바이트 상한, ASCII/DEL escape·invalid UTF-8 replacement를 적용한다. payload 원문을 기록하지 않는다.
- --log PATH는 Linux O_EXCL/O_CLOEXEC 새 파일만0600 요청해 생성한다. 기존 파일·입력·룰·심볼릭/하드 링크를 보존한다. --log -는 stdout JSONL 전용이고 요약/진단은 stderr다. 옵션이 없으면 기존 콘솔 경로를 유지한다.
- 최초 로그 실패를 고정하고 이후 쓰기를 중단·미기록 집계하지만 나머지 PCAP 판정은 계속해 코드1로 종료한다. standalone main은 --log -의 SIGPIPE와 모든 --log 경로의 SIGXFSZ를 무시해 실제 write 오류로 처리한다. 임베딩 라이브러리는 호출자의 신호 정책을 바꾸지 않는다.
- JSON stats는 생성 시점 log_status_at_emit와 자신을 포함한 성공 수만 표시한다. 미래 flush/close 성공을 예상하는 log_complete를 넣지 않는다. finish 이후 stderr의 logger_summary와 종료 코드가 최종 로그 완료 여부를 확정한다. fsync 내구성·I/O 지연 상한은 보장하지 않는다.
- Git을 바꾸는 스크립트 대신 ignored build-a5-work에 기준 복사본/실행 증거/판단 기록을 보관한다. 삭제하면 미커밋 A5의 근거를 잃으므로 보존한다.

**A0~A8 IPS → 사용자 자체 테스트 → 결과·명시적 지시 확인 → B0 AI** 순서를 유지한다. A6/Inline/AI는 이번에 구현하지 않는다.

## 사용자 진행 결정과 A4 — 2026-11-07

**IPS 먼저 완성(A0~A8) → 사용자 자체 테스트 → 결과 확인과 AI 착수 지시 → AI 모델 개발(B0~B5) → 연동(C단계)** 순서를 사용자가 지정했다. A8의 개발자 검증만으로 B0를 자동 시작하지 않는다. AGENTS.md, PROJECT_SPEC.md, IMPLEMENTATION_PLAN.md, README에 같은 조건을 기록했다. 이 결정은 AI를 제거하는 것이 아니라 사용자 자체 테스트 이후로 착수 시점을 정한 것이다.

사용자는 [기존 A4 설계](superpowers/specs/2026-11-07-a4-design.md)의 KMP 방식을 승인했다. Aho–Corasick은 다중 패턴의 타당한 대안이지만 이번에 도입하지 않으며 실제 성능 우위를 측정한 것으로 주장하지 않는다. 현재 폴더에서 직접 실행하고 기존 변경을 보존하며 자동 commit/push는 하지 않는다.

### 검증과 정책

룰 파일은 깊이/중복 키를 파싱 중 검사하고, 전체 필드/타입/범위/중복 SID를 검증한 뒤 불변 RuleSet으로 만든다. 임의의 Rule 벡터로 검증을 우회할 수 없다. 제한된 파일 전체가 유효해야 하며 disabled 룰도 예외가 아니다. KMP 실패 함수를 한 번 만들고 priority/sid 순서로 검색한다.

packet은 현재 payload, stream은 새 연속 구간과 A3가 허용한 현재 payload 위치에 겹친 패턴을 검사한다. A3가 ByteRange를 제공하므로 시퀀스 해석을 중복 구현하지 않는다. 접두어/접미어 컨텍스트를 포함하되 갭을 가로지르지 않는다. 중복 발행 watermark와 terminal 판정을 분리해 같은 악성 세그먼트의 재전송이 Allow로 뒤집히지 않도록 한다. 순수 ACK나 무관한 새 suffix에 과거 stream 룰을 적용하지 않는다.

대표 match는 관련 영역과 겹치는 가장 큰 end-offset이고 룰당 관측당 이벤트 하나다. 더 앞선 과거 위치도 watermark 이하이면 이벤트를 억제한다. 이는 occurrence별 완전 이력을 보관하지 않는 제한된 기본 억제 정책이다.

### 상태와 CLI

TCP Flow 메타데이터는 max_flows로, 방향별 uint64 배열은32 MiB 기본 예산으로 제한한다. 배열은 첫 stream 이벤트 직전에만 할당한다. 예산 부족을 정상 Allow나 무제한 이벤트로 숨기지 않고 분석 오류로 종료한다. 만료/EOF에 정리하고 원본 payload span은 저장하지 않는다.

--rules는 선택 옵션이고 --rule-state-bytes는 함께 사용해야 한다. JSON 오류는 PCAP을 열기 전에 rule_error로 종료한다. 출력 message는 JSON 문자열 인코딩으로 제어문자를 escape하며 payload 원문은 출력하지 않는다. 실제 Drop·JSONL·AI는 구현하지 않는다. 기존 A3 경미 보류는 이번 범위 밖이다.

최종 리뷰 뒤 현재 payload로 생성할 수 없는 재조립 조합을 직접 API가 거부하도록 보완했다. 허용 구간 길이는 payload 길이를 넘을 수 없고, 새 prefix가 늘 때 첫 새 바이트를 현재 허용 payload가 포함해야 한다. 빈 payload/disabled 방향이 새 구간을 주장할 수도 없다. 콘솔 메시지는 UTF-8 원문을 보관하되 ASCII JSON 표현과 별도 DEL escape로 출력해 C1·Unicode 줄/문단 구분자까지 보호한다. 한글 메시지도 콘솔에서는 Unicode escape로 표시된다.

## A3 — 2026-11-07

사용자가 승인한 [설계](superpowers/specs/2026-11-07-a3-design.md)와 [실행 계획](superpowers/plans/2026-11-07-a3.md)에 따라 현재 폴더에서 직접 구현했다. A0~A2 미커밋 파일의 수정 전 복사본과 작업·검증 로그는 Git 제외인 `build-a3-work/`에 보관한다. 자동 커밋·push와 후속 A4 구현은 하지 않는다.

### 소유권, prefix와 자원

`TcpReassembler`가 flow_id별 두 방향의 데이터와 존재 비트맵을 소유한다. 기본 방향별 첫 65536바이트만 보관·검사하며, 존재하지 않는 위치를 가로질러 prefix를 내보내지 않는다. 새 연속 구간과 누적 prefix는 다음 변경 전까지만 유효한 span으로 반환한다. 콜백에서 받은 원본 payload span은 저장하지 않는다.

데이터가 처음 허용될 때 고정 배열을 지연 할당한다. 글로벌 134217728바이트 예산은 payload+ceil(depth/8) 존재 비트맵을 합산하며 기본 방향당 73728바이트다. 메모리 거부 방향은 같은 Flow 내에서 다시 시작하지 않는다. 깊이 밖 데이터는 제외하고 불완전 이력을 남긴다. metadata/map의 개수는 Flow 한도로 제한하지만 예산이 전체 RSS의 정확한 상한은 아니다.

### 순서와 불완전 상태

SYN의 다음 시퀀스를 기준점으로 삼는다. SYN 없이 첫 payload/FIN을 받으면 midstream이며 뒤늦은 과거 데이터로 기준점을 바꾸지 않는다. 시퀀스 비교는 unsigned 차이와 반 공간의 모호함을 구분한다. first-seen은 pending과 이미 내보낸 prefix 모두에 적용한다. 값이 다른 overlap은 관측당 이벤트 1개이고 원래 바이트를 유지한다. 일시적인 gap_pending은 보충 뒤 사라지지만 영구 갭·충돌·한도·midstream 이력은 최종 결과에 남긴다.

FIN은 데이터 바이트가 아닌 종료 경계다. 기존 데이터보다 앞선 새 FIN 세그먼트는 거부하고, 먼저 받은 FIN 뒤로 새 데이터가 늘어나지 않게 한다. 잘못된 SYN+FIN/SYN+RST는 제어 부작용도 실행하지 않는다. 동일 SYN은 유지하고 다른 SYN은 session_reuse로 해당 방향을 중단한다. RST는 두 방향의 배열을 해제하고 같은 ID로 재시작하지 않는다. 이는 완전한 TCP 수신 상태 머신이 아니다.

새 ID는 A2가 처음 관측한 순서대로 증가해야 한다. 추적 거부/정리한 ID를 나중에 재시작하지 않도록 고정 크기의 최고 ID 값 하나를 사용한다. ID 거부 이력을 무제한 목록으로 저장하지 않는 선택이며, 직접 API 사용자도 모든 tracked TCP 관측을 순서대로 전달해야 한다.

### 수명과 출력

FlowTable의 observe/expire에 기본값이 빈 동기 만료 sink를 추가해 기존 호출을 유지했다. 삭제 직전에 재조립기를 최종화하고 해제한다. 콜백 예외 때 이전에 삭제한 Flow의 expired 집계는 유지하고 해당 Flow는 남긴 채 예외를 전파한다. CLI는 이를 런타임 오류로 종료한다. 종료 이벤트 sink 실패도 성공으로 숨기지 않고 재조립 배열을 정리한다. sink 내부 재진입과 뷰 보관은 금지한다.

CLI는 기존 패킷·Flow 필드 뒤 재조립 메타데이터와 별도 콘솔 이벤트를 출력한다. 원문 payload·룰·JSONL·실제 차단은 추가하지 않았다. EOF의 재조립 active=0/memory_bytes=0은 명시적인 정리 이후 값이고 Flow active는 마지막 캡처 시각의 통계다. stream_closed는 관측 FIN까지의 연속성일 뿐 전체 검사 완료 표시가 아니다.

최종 독립 리뷰 뒤에는 RST로 이미 해제한 데이터를 pending으로 다시 계산하지 않게 하고, 시작 SEQ뿐 아니라 FIN/세그먼트 끝의 반 시퀀스 공간 경계도 검사하도록 보완했다. 회귀 3개 RED→GREEN과 세 구성 각각 146/146을 확인했다. 경미 보류 2건과 실제 실행 증거는 [검증 기록](test-plan.md)에 연결한다.

## A2 — 2026-11-06

사용자가 승인한 [설계](superpowers/specs/2026-11-05-a2-design.md)와 [계획](superpowers/plans/2026-11-06-a2.md)에 따라 현재 AIPS 폴더에서 직접 구현했다. 기존 A0/A1 미커밋 변경을 보존하기 위해 수정 예정 파일을 먼저 복사했고, 자동 커밋·push는 하지 않았다. 작업 기록과 원본 검증 자료는 이미 Git 제외인 `build-a2-work/`를 사용했다.

### 키와 방향, 보관 상태

숫자 IPv4·포트 endpoint를 정렬한 5-tuple과 명시적 해시·동등 비교로 한 Flow를 식별한다. 정렬 순서와 통계 방향은 분리하며 처음 관측한 source를 fwd로 유지한다. 같은 endpoint의 양방향은 구별할 수 없어 fwd로 집계한다. ID는 테이블의 성공한 생성 횟수를 사용하는 양의 uint64로, 만료 후 재등장한 키에 새 ID를 준다.

방향별 IP 전체 길이 합계·패킷 수·IAT·TCP flag, 실제 캡처 시각의 최소/최대와 관측 TCP 상태만 보관한다. 패킷·payload·가변 길이 스트림 버퍼는 보관하지 않는다. 외부에는 스냅샷 값을 복사해 반환한다. 기존 엔트리는 복사본에서 checked counter 연산을 마친 뒤 반영해 부분 갱신을 피한다.

### 시간과 용량

기본 max_entries=10000, idle_timeout=120초이며 설정 구조체와 CLI 옵션으로 조절한다. 만료 시계는 관측한 캡처 시각의 최댓값이다. 역순 시각은 시계를 되돌리지 않고 현재 논리 시각에 활동한 것으로 처리하되 캡처 최소/최대는 따로 유지한다. 유휴 간격이 설정값 이상이면 lookup 전에 제거한다. 잘못된 시각·소비 메타데이터는 상태 변경 전에 거부하고, malformed frame의 유효한 캡처 시각은 CLI에서 expire에 전달한다.

용량이 가득 차면 기존 키는 계속 갱신하고 새 키만 거부한다. 거부 횟수와 untracked 표시를 남긴다. EOF는 마지막 관측 시각의 상태를 요약하고 가상의 시간을 더해 전부 만료시키지 않는다. 순회 기반 만료는 단순성과 고정 상태 검증을 택한 승인된 절충이며 O(n) 비용을 한계로 남긴다.

### TCP·CLI·검증

TCP는 SYN/SYN-ACK/최종 ACK의 방향과 FIN/RST를 관측하는 휴리스틱이다. 시퀀스 번호·완전한 연결 정상성을 판정하지 않는다. FIN/RST만으로 엔트리를 즉시 제거하지 않는 설계를 유지하므로 같은 tuple의 빠른 재접속을 구분하지 못할 수 있다.

CLI는 기존 메타데이터 뒤에 ID·방향·방향별 패킷/바이트를, EOF에 Flow 요약을 추가한다. 새 옵션은 양의 정수·중복·표현 범위를 검증하며 초를 마이크로초로 바꾸기 전에 오버플로를 확인한다. EOF 0, 런타임 오류 1, 인자 오류 2의 계약을 유지했다. 용량 거부는 추적 누락이며 패킷 DROP으로 표현하지 않는다.

테스트를 먼저 작성해 없는 인터페이스의 빌드 실패와 기존 CLI에서의 실제 assertion 실패를 확인했다. 이후 기존 67개와 새 34개를 모두 통과시켰다. 정적 분석의 테스트 helper 인자 경고는 TcpMetadata 값 타입으로 정리해 기대값을 유지했다. 의도적 값255 입력의 enum 범위 경고만 해당 테스트 줄에 이유를 적어 제외했다.

fresh-context read-only 리뷰에서 수정 요구는 없었다. Debug·Release/clang-tidy·ASan/UBSan의 101개씩과 포맷 검사가 통과했고, 직접 생성 PCAP으로 동일 ID·정확한 만료 경계·용량 거부를 재현했다. [실행 기록](a2-validation-2026-11-06.json)에 소스·fixture·로그 해시와 실제 출력을 남긴다. 후속 A3는 구현하지 않았다.

## A1 인수 검토 완료 — 2026-11-05

사용자는 A0 완료 보고의 다음 단계인 기존 A1 완료 기준 검토를 요청했다. 오프라인 PCAP 로드, Ethernet/IPv4/TCP/UDP 필드 파싱, 손상 입력 처리와 메타데이터 출력을 검토 범위로 삼았다. F-01의 live 수집은 A6, NFQUEUE 입력은 A7의 범위로 유지했다.

생산 코드의 길이 검사 순서, big-endian 바이트 읽기, IP 길이 안으로 제한한 payload, 콜백 뷰의 수명과 unique_ptr의 pcap_close 경로를 읽고 기존 테스트에 대조했다. 새 기능이나 추가 코드 수정이 필요한 차단 사유는 발견하지 못했다.

전체 Debug 테스트 67개와 A1 관련 ASan/UBSan 테스트 54개를 새로 실행했다. 별도 빌드 디렉터리의 고정 PCAP 5종을 실제 CLI로 재생해 정상 필드, 손상 패킷 후 계속 처리, 빈 파일, 컨테이너 손상·미지원 링크의 오류 종료를 확인했다. 손상 파일과 미지원 링크의 종료 코드 1은 예상된 거부 동작이며 테스트 실패로 집계하지 않는다.

정상 PCAP은 기존 비특권 시스템 계정 nobody(uid 65534)에서도 실행했다. 사용자 계정·비밀번호를 새로 만들지 않았으며 이 한 건의 결과를 전체 비특권 개발 환경의 검증으로 취급하지 않는다.

이번 요청에서는 코드·테스트·빌드 설정을 변경하지 않고 인수 판정과 오래된 미실행 안내를 갱신했다. [A1 실행 기록](a1-validation-2026-11-05-linux.json)에 실제 명령·출력·소스와 fixture 해시를 남긴다. A1은 완료이며 다음 A2 구현은 사용자 지시 후 진행한다.

## A0 실행 검증 완료 — 2026-11-05

사용자의 WSL 복구 및 재부팅 후 Ubuntu 배포판이 아직 없어 설치를 이어서 수행했다. Ubuntu 24.04의 시스템 패키지로 README 의존성을 설치하고 현재 작업 트리에서 검증했다. Linux root 계정을 사용한 초기 설치·검증이며, 사용자 이름이나 비밀번호를 임의로 만들지 않았다.

첫 Debug 빌드와 기존 67개 테스트는 통과했다. 추가 품질 검사에서 발견한 다음 항목만 정리했다.

- 기존 clang-format 설정으로 지적된 9개 파일의 포맷을 적용했다.
- `PacketLayer`와 `ParseError`의 기저형을 `std::uint8_t`로 명시했다. 내부 enum의 표현 크기는 바뀌지만 이름·열거값은 유지되며, 영향을 받는 모든 빌드 대상을 다시 컴파일했다.
- IPv4/TCP 헤더 길이 곱셈을 `std::size_t`에서 수행하도록 명시했다. 원래도 4비트 필드의 최대값이 60 bytes이므로 실제 오버플로를 관측한 수정으로 보고하지 않는다.
- TCP 메타데이터 optional을 확인하는 테스트는 fatal failure가 명확한 분기로 보이도록 작성했다. 기존 필드 검증과 테스트 수를 유지했다.
- 알 수 없는 계층 값99를 전달하는 기존 테스트는 입력 거부를 검증하기 위한 의도적 사례다. 생산 코드에 테스트 전용 enum을 추가하지 않고, 해당 줄에만 이유와 `NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)`를 기록했다. 전역 검사 목록과 warnings-as-errors는 바꾸지 않았다.

최종 Debug, Release/clang-tidy 및 ASan/UBSan의 CTest는 각각 67개 전부 통과했다. A0의 네 인수 조건을 충족했으며, [실행 기록](a0-validation-2026-11-05-linux.json)에 최초 실패와 최종 결과를 함께 남긴다. 후속 기능을 구현하거나 A1/A2의 진행 상태를 자동 승인하지 않는다.

## A0 재검증 — 2026-11-05 (환경 복구 전 기록)

사용자의 현재 검증 요청에 따라 A0 실행 환경을 다시 확인했다. A1 코드와 기존 테스트를 유지하고 기능 구현은 변경하지 않았다. Windows 네이티브 빌드로 목표 환경을 바꾸지 않는다.

WSL 조회를 제한된 환경과 실행 권한을 확장한 환경에서 각각 시도했다. 후자도 `Wsl/CallMsi/Install/REGDB_E_CLASSNOTREG`로 실패했고 빌드 도구도 PATH에서 찾지 못해, A0를 미완료로 유지한다. 설치/등록 오류의 근본 원인은 미확정이며 시스템 복구를 수행한 것으로 기록하지 않는다. 실제 결과는 [검증 기록](a0-validation-2026-11-05.json)에 남긴다.

## A0 — 2026-10-26

### 범위와 인터페이스

사용자가 승인한 A0만 작성했다. 기존 네 문서는 수정하지 않았다. `include/miniips/`, `src/`, `tests/`, `rules/`, `config/`, `docs/`를 구성했으며 rules/config는 자리만 확보했다.

CLI는 `miniips::run_cli(std::span<const std::string_view>, std::ostream&, std::ostream&)` 자유 함수로 작성한다. 인자는 프로그램 이름을 제외하며 함수 호출 중 유효해야 한다. 비소유 뷰를 저장하지 않는다. 숨길 상태나 다형성이 없어 클래스를 추가하지 않았다. main의 표준 컨테이너가 뷰 목록을 소유하고 원본 argv의 수명 안에서 호출한다.

정확히 한 개의 `--help` 또는 `--version`만 지원한다. 성공 출력은 stdout/0, 잘못된 인자는 stderr/2다. `--mode`를 포함한 후속 단계 옵션은 처리하지 않는다. 도움말에도 패킷 처리가 미구현임을 표시한다. 버전은 CMake 프로젝트의 `0.1.0`에서 컴파일 정의로 전달한다.

### 빌드와 의존성

대상은 명세대로 Linux와 GCC/Clang이며 CMake >= 3.22, C++20, 표준 확장 비활성화를 사용한다. Windows용 우회 구현은 추가하지 않았다.

libpcap/libnetfilter_queue는 pkg-config imported target, nlohmann/json·spdlog·GoogleTest는 시스템 CMake package를 사용한다. configure에서 네트워크 다운로드를 하지 않으며 필수 패키지가 없으면 실패한다. A0에서는 의존성 탐색·링크 기반만 마련하고 라이브러리의 패킷 처리 API는 호출하지 않는다.

GoogleTest 대상과 실제 실행 파일을 호출하는 CTest 스크립트를 구분한다. 후자는 종료 코드와 stdout/stderr를 검사하고 실행 파일 부재·실행 실패·시간 초과도 실패 처리한다. 검증용 mock이나 성공만 반환하는 테스트는 없다.

포맷은 Google 기반 4칸/100자다. clang-tidy 및 ASan/UBSan은 독립 옵션으로 켠다. CI에는 Debug/Release와 sanitizer 작업을 구성했다.

### 환경 때문에 적용하지 않은 절차

최초 폴더에는 문서 네 개만 있었으며 Git 저장소가 아니었다. 사용자가 지정한 프로젝트 루트에서 새 파일을 작성했다. worktree 생성, Git 초기화, 커밋, 원격 push는 하지 않았다.

현재 Windows에서 CMake·Ninja·컴파일러를 찾지 못했고 WSL은 접근 오류로 실행되지 않았다. 다운로드도 DNS 해석에 실패했다. 기능 계약을 바꾸거나 테스트를 생략한 성공 판정을 하지 않는다. A0는 실제 빌드·테스트 증거가 확보될 때까지 미완료다.

## A1 — 2026-11-03

### 진행 허가와 현재 상태

사용자는 “A0은 보류하고 A1으로 진행하자”라고 명시적으로 지시했다. AGENTS.md의 사용자 명시적 범위 요구 우선순위에 따라 이번 요청에서는 A0 완료를 요구하는 일반 진행 규칙에 예외를 적용했다. A0는 보류·미완료로 유지하고, A1 코드와 테스트를 작성했다. 빌드 환경 복구, A2 이후 구현은 진행하지 않는다.

기존 PROJECT_SPEC.md/IMPLEMENTATION_PLAN.md/CODING_STYLE.md/AGENTS.md의 기능 계약과 일반 단계 규칙은 변경하지 않았다. 이번 지시는 후속 단계의 자동 진행 허가가 아니다.

### 패킷 파서 계약

- PacketEnvelope는 캡처 바이트 span, 원본 프레임 길이, 마이크로초 캡처 시각과 Ethernet 시작점을 전달한다.
- parse_packet은 ParsedPacket 또는 ParseError를 반환한다. 헤더를 구조체 포인터로 매핑하지 않고 검증된 범위의 big-endian 바이트를 읽는다.
- ParsedPacket의 payload는 비소유 뷰다. 원본이 유효한 동안에만 사용한다. CLI는 PCAP 콜백 안에서 즉시 출력하고 뷰를 저장하지 않는다.
- caplen > 원본 길이는 잘못된 입력, caplen < 원본 길이는 보수적으로 잘린 캡처로 구분한다. padding만 누락된 경우도 건너뛴다.
- IPv4 IHL/Total Length, TCP Data Offset, UDP Length를 검사한다. IPv4 Total Length 밖의 Ethernet padding은 payload에 포함하지 않는다.
- 비조각 UDP Length는 IP payload 길이와 같아야 한다. 작은 UDP Length 뒤의 여분 IP 바이트를 정상으로 해석하지 않는 첫 구현 정책이다.
- IPv6·ARP·VLAN·미지원 링크/IP 프로토콜·fragment는 실패 이유로 구별한다. IPv4 예약 flag도 거부한다.
- IPv4/TCP 옵션의 길이는 처리하되 내용·체크섬·응용 프로토콜은 검사하지 않는다.

### PCAP 소스와 오류

read_pcap은 libpcap의 offline API와 pcap_next_ex를 사용한다. unique_ptr의 deleter가 pcap_close를 호출하므로 정상 EOF, 읽기 실패, 콜백 예외에도 정리 경로가 있다. 실제 핸들 누수 검사는 아직 하지 못했다. 사용 API에 맞춰 libpcap 최소 버전을 1.5.1로 명시했다.

libpcap에 마이크로초 정밀도를 요청하고 음수·잘못된 소수부·정수 오버플로를 거부한다. 나노초 파일의 정밀도는 마이크로초로 줄어든다. libpcap이 보고하는 snapshot을 262144 bytes 이하로 제한하고 전달된 caplen도 검사한다. 파일 안의 잘못된 snapshot이나 oversized record를 libpcap이 보정·거부하는 방식은 버전별 실제 검증이 필요하다. "-"는 stdin 대기 방지를 위해 거부한다.

개별 패킷 오류는 stderr의 원인과 skipped 수로 남기고 다음 레코드를 처리한다. 읽기를 계속할 수 없는 파일 오류는 종료 코드 1이며 성공 summary를 내지 않는다. EOF 완료 0은 모든 패킷의 분석 성공을 의미하지 않는다.

### CLI와 테스트

기존 도움말/버전을 유지하고 --mode pcap --input PATH만 추가한다. A5의 --rules/--log/JSONL 이벤트와 live/inline은 미구현이다. 출력은 주소·포트·시각·IP 길이·TCP 시퀀스/ACK/flags·payload 길이이며 원시 payload는 제외한다.

A0 테스트 중 “PCAP 모드 미구현”을 가정하던 항목만 “PCAP 입력 인자 누락” 검사로 갱신했다. 기존 테스트를 삭제하거나 기대 성공만 반환하는 mock을 만들지 않았다.

독립 정적 리뷰에서 종료 전 버퍼 flush 실패가 늦게 발견되는 경로를 확인했다. 성공 반환 전에 stdout/stderr를 flush하고 상태를 확인하도록 수정했으며 sync() 실패 회귀 테스트를 추가했다. 수정 재검토는 코드상 해소 확인이며 실행 통과 증거는 아니다.

고정 바이트와 별도 PCAP 인코더를 사용하며 실제 캡처·대용량 데이터는 추가하지 않는다. 테스트 파일은 고유 임시 디렉터리 또는 CMake 빌드 디렉터리에서만 생성한다.
