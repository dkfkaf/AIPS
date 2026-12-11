# AIPS Rust 엔진 전환 계획

## 목표

Rust로 빌드한 `miniips`를 AIPS의 실행 파일로 전환한다. 입력 PCAP, CLI 옵션, JSON 룰, JSONL 이벤트, Flow 동작, 허용·탐지·차단 결과를 현재 C++ 엔진과 대조한다. PCAP, 라이브 수집, NFQUEUE까지 확인하면 배포 및 사용자 테스트의 실행 파일을 Rust로 전환한다. [현재 기능 명세](../../../PROJECT_SPEC.md) · [IPS 검증 가이드](../../ips-test-guide.md)

## 구성

Rust 엔진 구축 위치는 `rust/`다. 전환 중에는 기존 C++ 빌드 결과를 비교 기준으로 쓰며, 같은 입력을 두 실행 파일에 주어 결과를 검증한다. Windows의 WSL Ubuntu 24.04에서 빌드하고 검증한다. 패킷 수집과 Linux 패킷 판정에는 현재 환경의 `libpcap`과 `libnetfilter_queue`를 Rust에서 연결한다. 최종 Rust 빌드에서 Packet++와 C++ 엔진에 대한 의존이 사라졌는지 확인한다. [현재 빌드와 의존성](../../../CMakeLists.txt) · [WSL용 Rust 설치](https://rust-lang.org/tools/install/) · [Rust PCAP 라이브러리](https://docs.rs/pcap/latest/pcap/)

기존 테스트에서 사용하는 파일을 공통 입력으로 삼는다. CLI 실행 종료 코드, 캡처 시각, 패킷 건수, 이벤트 순서와 값, 룰 선택 결과를 검사한다. JSON은 키 순서와 공백을 정규화해 비교하고, 이벤트 행 순서와 필드 타입은 검사한다. 실행 환경에 따라 달라지는 필드는 비교 전에 대상과 이유를 기록한다. Rust 쪽 구현은 각 단계의 검증 사례를 먼저 준비한 뒤 작성한다.

## 1. 현재 C++ 엔진의 비교 기준 저장

- [x] 현재 작업 트리 상태와 WSL 버전, 시스템 라이브러리 버전을 기록한다. 기존 작업 파일과 실행 산출물을 보존할 수 있게 새 빌드 디렉터리 `build-rust-work/cpp-reference/`를 사용한다.
- [x] 현재 C++ 소스에서 Release `miniips`와 테스트 입력 생성기를 빌드한다. 기존 CTest를 실행하고 실제 통과 수, 실패 수, 건너뛴 수를 저장한다.
- [x] 정상·빈 파일·잘린 패킷·미지원 패킷·Flow 양방향·룰·로그 시험에 쓸 PCAP과 룰 파일을 고정한다. 입력 SHA-256, 실행 명령, 종료 코드, stdout, stderr, JSONL 결과를 보관한다.
- [x] 모든 고정 입력을 두 번 실행하고 종료 코드와 출력이 같은지 확인한다.

```bash
cmake -S . -B build-rust-work/cpp-reference -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPcapPlusPlus_ROOT="$PWD/build-pcapplusplus-work/full-prefix" \
  -DCLI11_DIR="$PWD/build-pcapplusplus-work/cli11-prefix/usr/share/cmake/CLI11"
cmake --build build-rust-work/cpp-reference --parallel 2
ctest --test-dir build-rust-work/cpp-reference --output-on-failure --no-tests=error
```

기존 A8 검증은 역사적 기준으로 남긴다. 전환 비교표는 현재 소스를 다시 실행해 얻은 결과를 사용한다. [기존 A8 실측](../../a8-validation-2026-11-09.json) · [기존 테스트 목록](../../../tests/CMakeLists.txt)

2026-12-04에 Ubuntu 24.04.5 WSL에서 새 Release 빌드를 생성했다. CLI11 2.4.1이 있는 기존 경로를 빌드에 지정했다. CTest 271개가 통과했고 실패·건너뜀은 0개였다. PCAP·PCAPNG 12개와 룰 3개의 해시를 저장했다. 15개 사례를 두 번씩 실행해 종료 코드, stdout, stderr, 적용되는 경우 JSONL과 파일 권한이 같은지 확인했다. 코드·테스트·룰 등 102개 파일의 해시와 환경도 저장했다. [비교 기준과 파일 해시](../../../build-rust-work/cpp-reference-evidence/manifest.json) · [CTest 로그](../../../build-rust-work/cpp-reference-evidence/ctest-verified.log)

## 2. WSL Rust 환경과 CLI 준비

- [x] WSL에 Rust와 Cargo를 준비한다. 확인한 버전을 `rust-toolchain.toml`에 기록하고 `rust/Cargo.lock`으로 의존성 버전을 고정한다.
- [x] `rust/Cargo.toml`, `rust/src/main.rs`, `rust/src/cli.rs`에 `miniips` 실행 경로를 만든다. CLI 입력을 캡처 모드와 옵션을 담는 설정으로 변환한다.
- [x] 도움말과 버전, 필수 옵션 누락, 잘못된 옵션과 값, 모드별 옵션 조합을 기존 CLI 결과와 대조한다. Rust 빌드, 테스트, 포맷 검사와 Clippy가 실행되면 다음 단계로 넘어간다. [현재 옵션](../../../src/cli.cpp) · [Rust CLI 테스트](../../../rust/tests/cli.rs)

2026-12-04에 WSL에서 Rust·Cargo 1.100.1을 프로젝트 작업 폴더에 준비했다. 외부 Rust 패키지 의존성 없이 모드, 경로, 숫자 범위, 기본값을 타입으로 검증한다. 기준 C++ 바이너리와 명령 195개를 비교했다. 도움말과 버전 2개, 사용 오류 142개의 종료 코드와 출력이 일치했고, 유효 옵션 51개의 수락 여부가 일치했다. 유효한 캡처 명령은 Rust의 캡처 연결 준비 오류와 종료 코드 1을 반환한다. Rust 테스트 8개, 포맷 검사, Clippy, 오프라인 Release 빌드를 통과했다. 명령 대조 결과는 재실행에서 바이트 단위로 일치했다. [명령 대조 기록](../../../build-rust-work/rust-cli-parity.json) · [검증 로그](../../../build-rust-work/rust-cli-verification.log)

```bash
source build-rust-work/rust-env.sh
cargo run --manifest-path rust/Cargo.toml --locked --offline -- --help
```

## 3. 저장 파일 수집과 공통 패킷 파싱

- [x] `rust/src/capture.rs`에서 오프라인 PCAP·PCAPNG의 데이터를 읽는다. 패킷마다 시각, 캡처 길이, 원래 길이, 받은 바이트를 파서에 넘긴다. 정상 EOF와 읽기 오류를 구분한다.
- [x] `rust/src/packet.rs`에서 Ethernet과 IPv4 입력을 처리하고 TCP·UDP 메타데이터와 유효한 데이터 범위를 반환한다. 이 파서는 이후 라이브와 NFQUEUE에서도 사용한다.
- [x] 같은 입력에서 정상·빈 캡처·잘림·미지원 링크나 프로토콜·IP 조각을 대조한다. 시각 정밀도, 길이 검사, 오류 이유, 읽은 수·해석한 수·건너뛴 수가 현재 엔진과 일치해야 한다. [Rust 수집 테스트](../../../rust/tests/capture.rs) · [Rust 파서 테스트](../../../rust/tests/packet.rs) · [기존 파서](../../../src/packet_parser.cpp)

2026-12-04에 Rust `miniips --mode pcap --input PATH`를 연결했다. 64비트 WSL Linux에서 기존 시스템 libpcap 1.10.4를 사용했고, 패킷 헤더는 Rust 슬라이스로 해석했다. 고정 파일 12개와 실제 파일 2개, 경로 오류 2개를 C++ 기준 바이너리와 대조했다. 실제 캡처 393,516패킷에서 패킷 메타데이터, 파싱 오류, 집계와 종료 코드가 각각 일치했다. 비교 범위는 패킷 수집과 파싱 출력이며 Flow·재조립 필드는 4단계에서 대조한다. Rust 테스트 33개, 포맷 검사, Clippy 및 Release 빌드가 통과했고 명령 파싱 195개도 재확인했다. [PCAP 비교 결과](../../../build-rust-work/rust-offline-parity.json) · [명령 비교 결과](../../../build-rust-work/rust-offline-cli-parity.json) · [Rust 테스트 로그](../../../build-rust-work/rust-offline-tests.log)

## 4. 양방향 Flow와 TCP 재조립

- [x] `rust/src/flow.rs`에 양방향 Flow 식별, 방향별 집계, 유휴 만료, 용량 처리와 종료 이벤트를 옮긴다. 반대 방향 패킷도 같은 연결에 포함되는지 대조한다.
- [x] `rust/src/reassembly.rs`에 방향별 TCP 순서 복원과 기존 메모리 한도를 옮긴다. 기존 분할, 재전송, 순서 변경, 중복, 빠진 구간, 종료 사례를 고정 입력으로 확인한다.
- [x] 두 실행 파일의 Flow 종료 이유, 패킷 및 바이트 합계, 룰에 전달되는 새 바이트 범위가 일치해야 한다. [Flow 계약](../../flow-observation.md) · [Flow 테스트](../../../tests/test_flow_table.cpp) · [TCP 재조립 테스트](../../../tests/test_tcp_reassembler.cpp)

2026-12-04에 Rust 오프라인 실행에 Flow와 TCP 재조립을 연결했다. 실제 캡처 2개의 393,516패킷을 포함한 24개 비교 사례에서 고정 C++ 바이너리와 일반 텍스트 표준 출력·오류 및 종료 코드가 각각 일치했다. 별도로 TCP 입력 17개의 연속 바이트, 새 바이트, 현재 페이로드 범위를 두 구현의 함수에서 직접 대조했다. Rust 테스트 61개와 포맷·Clippy·Release 빌드가 통과했고 CLI 옵션 조합 195개도 재확인했다. [단계 검증 기록](../../test-plan.md#rust-flow와-tcp-재조립-검증--2026-12-04) · [PCAP 비교 결과](../../../build-rust-work/rust-flow-parity.json)

## 5. JSON 룰과 JSONL 로그

- [x] `rust/src/rules.rs`에 현재 룰 파일을 읽고 판정하는 동작을 옮긴다. 룰 적용 순서, 패킷 및 스트림 범위, 어떤 룰이 어떤 결정을 냈는지 대조한다.
- [x] `rust/src/engine.rs`와 `rust/src/events.rs`를 연결해 이벤트와 통계를 현재 JSONL 구조로 출력한다. 기존 파일 보존, 신규 파일 권한, 로그 출력·쓰기·종료 오류를 검증한다.
- [x] PCAP에서 룰 적중·허용·경고·시뮬레이션 차단, JSONL 필드와 순서, 종료 코드가 일치해야 한다. 시뮬레이션 로그는 `enforced=false`와 실제 차단 0건으로 집계된다. [룰 엔진 테스트](../../../tests/test_rule_engine.cpp) · [로그 프로세스 검증](../../../tests/check_jsonl_process.py)

2026-12-04에 Rust PCAP 실행에 룰과 JSONL을 연결했다. Release 실행 파일 2종의 31개 사례에서 일반 출력·오류·JSONL 바이트와 종료 코드가 일치했다. 로그 프로세스 검사 7개, Rust 테스트 74개, CLI 비교 195개 및 포맷·Clippy·오프라인 Release 빌드가 통과했다. 10패킷 통합 사례의 결과는 탐지 2건, 시뮬레이션 차단 3건, 실제 차단 0건, JSONL 25행이었다. [검증 기록](../../test-plan.md) · [비교 결과](../../../build-rust-work/rust-stage5-parity.json)

## 6. 라이브 IDS

- [x] `rust/src/live.rs`에 장치 열기, 캡처, 패킷 개수 제한, 종료 신호, 권한과 읽기 오류 처리를 옮긴다. 캡처 길이와 원래 길이 및 시각을 공통 파서로 전달한다.
- [x] 격리된 장치에서 기존 라이브 검증기를 Rust 실행 파일로 실행한다. 수집 및 탐지 건수, 로그 오류 이후 처리, 종료 동작과 실제 차단 0건을 확인한다. [라이브 검증기](../../../tests/check_live_process.py)

2026-12-04에 Rust `--mode live`를 공통 엔진에 연결했다. WSL에서 C++과 Rust를 각각 새 네트워크 네임스페이스에서 실행해 기존 라이브 검사 11개를 두 실행 파일 모두 통과했다. 패킷 10개 중 9개를 파싱해 탐지 2건, 시뮬레이션 차단 3건과 실제 차단 0건을 집계했다. 라이브 JSONL 24행의 순서와 필드는 실행마다 달라지는 캡처 시각, 패킷 간격 합계, libpcap 원시 카운터 값을 제외한 뒤 일치했다. [Rust 라이브 검증](../../../build-rust-work/rust-stage6-rust-live.json) · [JSONL 대조](../../../build-rust-work/rust-stage6-live-trace-comparison.json)

## 7. NFQUEUE 실제 허용·차단

- [x] `rust/src/nfqueue.rs`에 Linux 큐 연결, 패킷 ID 검증, 기존 룰 결과의 허용·차단 반영과 자원 정리를 옮긴다. 시스템 호출 경계를 모듈 안에 모은다.
- [x] 유효한 패킷 ID마다 판정이 정확히 한 번 전달되는지 검사한다. 로그 실패, 수신 오류, 핸들 중복, 종료 후 정리를 기존 검증 사례에 맞춰 확인한다.
- [x] 새 네트워크 격리 공간에서 기존 검사와 같은 실제 허용·차단 및 카운터를 재현한다. [NFQUEUE 검증기](../../../tests/check_inline_process.py) · [종료와 오류 테스트](../../../tests/test_nfqueue_lifecycle.cpp)

2026-12-04에 Rust의 `--mode inline`을 NFQUEUE에 연결했다. WSL의 별도 네트워크 공간에서 C++·Rust 모두 기존 검사 14개를 통과했다. 기준 4패킷의 실제 허용 3건과 실제 차단 1건, 판정 시도 4건이 일치했다. 수신 오류 집계와 실패한 판정의 단일 시도는 단위 테스트로 확인했다. [Rust 실행 결과](../../../build-rust-work/rust-stage7-rust-inline.json) · [JSONL 대조](../../../build-rust-work/rust-stage7-inline-trace-comparison.json)

## 8. 종합 검증과 실행 파일 전환

- [x] PCAP·라이브·NFQUEUE에서 기능별 비교 결과를 한곳에 모았다. 출력 파이프가 닫힐 때의 종료 방식과 로그 집계 차이를 재현하고 호환 범위를 문서에 남겼다.
- [x] 동일한 Release 환경의 같은 PCAP·룰로 처리량과 최대 메모리를 비교했다. [성능 보고서](../../rust-engine-performance-2026-12-05.md)
- [x] 기본 경로에서 빌드한 Rust로 기존 명령과 자체 검증기를 실행했다. README·검증 가이드·CI를 전환했고 패키지 안의 `miniips`가 Rust Release와 바이트 단위로 일치함을 확인했다.
- [x] C++ 소스와 CMake 빌드를 비교 기준으로 저장소에 보존한다.

2026-12-05에 기본 실행 경로를 `rust/target/release/miniips`로 전환했다. Rust 테스트 88개, 명령 195개, PCAP·룰·JSONL 대조 31개, Flow·TCP 재조립 대조 24개, 격리 라이브 11개와 NFQUEUE 14개, 로컬 TCP 통신 3개를 통과했다. 고정 룰에서 처리량 중앙값은 C++의 2.58배, 최대 RSS는 약 44% 낮았다. 같은 바이너리로 사용자 가이드의 검증기를 실행했다. GitHub에서의 실행과 사용자의 직접 실행은 별도이며, 사용자 결과를 확인한 뒤 C0에 착수한다. [종합 검증](../../test-plan.md#rust-종합-검증과-실행-전환--2026-12-05) · [배포 압축 파일](../../../build-rust-work/miniips-linux-x86_64.tar.gz)

## C단계로 이어지는 순서

엔진 단독 전환을 마치면 C0에서 Rust와 Python 사이의 메시지 형식을 정한다. C2에서 기존 `Flow-v1`의 숫자 16개를 Rust가 같은 순서·단위·시점으로 만드는지 Python 기준과 대조한다. 그 뒤 LightGBM의 판단을 기록하는 shadow 모드로 연결 결과를 확인한다. [C단계 순서](../../../IMPLEMENTATION_PLAN.md) · [Flow-v1 특징 스키마](../../../protocol/flow_features.schema.json)
