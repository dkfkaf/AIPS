# MiniSuricata-AI

Rust로 작성한 경량 IDS·IPS 엔진과 Python 보조 탐지기로 구성한 교육·연구용 프로젝트다. Suricata에서 영감을 얻은 독립 구현이다.

**[E2·E3 · 검토용 로그와 TCP 메모리](docs/e23-review.md)** · GUI에서 PCAP을 새로 열 때 적용한다.

**[E1 · Suricata 로그 처리와 Flow 관리](docs/e1-logging-flow.md)** · 출력 종류별 용량과 연결 추적·TCP 메모리 한도의 영향을 금요일 캡처 2개로 검증했다.

**[E0 · Suricata 오프라인 비교](docs/e0-comparison.md)** · 기존 6개 구간의 동일 룰 경고, ET Open 경고, 상세 출력 제외 처리량과 메모리를 비교했다.

**경고 검토 GUI** · Windows에서 [AIPS.cmd](AIPS.cmd)를 더블클릭한다. 이 PC에서는 WSLg를 통해 Rust 데스크톱 창이 열린다. 로컬 웹 서버와 Python 없이 기존 JSONL, PCAP·PCAPNG, 준비한 구간별 결과를 열고 원본 경고와 판정을 확인하며 검토 결과를 저장한다. D0~D4는 AI 없이 동작한다. [사용법과 검증 결과](docs/d4-review.md) · [구조와 평가 방법](docs/alert-triage.md) · [작업 계획](IMPLEMENTATION_PLAN.md#d단계)

기본 실행 파일은 Rust로 빌드하는 `miniips`다. PCAP·PCAPNG 파일 분석, 라이브 IDS, 격리 네트워크의 NFQUEUE 인라인 IPS를 지원한다. C++ 소스와 CMake 빌드는 이전 동작과 성능을 재현하는 비교 기준으로 보관한다. [Rust 전환 계획](docs/superpowers/plans/2026-12-04-rust-engine-migration.md) · [IPS 검증 가이드](docs/ips-test-guide.md)

Rust 릴리스는 WSL에서 오프라인, 격리 라이브 IDS, 실제 NFQUEUE 판정을 검증했다. 선택적으로 연결 통계 16개를 [Python 추론 서버](docs/c1-ai-server.md)에 보내 LightGBM의 점수와 경고를 기록한다. 기본값은 `--ai-mode off`이며 패킷 허용·차단은 룰이 결정한다. [C2~C4 실행법과 평가 결과](docs/c2-c4-integration.md) · [Rust 검증 기록](docs/test-plan.md) · [독립 추론](docs/b5-standalone-inference.md) · [DDoS 추가 실험](docs/ddos-timing.md) · [통신 규격](docs/c0-ai-protocol.md)

[Rust·AI 성능 벤치마크](docs/rust-ai-benchmark.md)에서 출력 없는 엔진, JSONL 기록, AI 연동의 처리량과 응답 시간을 비교할 수 있다.

## Linux 개발 의존성

64비트 Linux용이다. Windows에서는 WSL Ubuntu 24.04의 Linux 셸에서 저장소를 연다. WSL에 rustup을 준비하면 저장소의 [rust-toolchain.toml](rust-toolchain.toml)이 Rust 버전과 검사 도구를 지정한다. 라이브러리 버전은 [Cargo.lock](rust/Cargo.lock)에 기록한다.

```bash
sudo apt-get update
sudo apt-get install --no-install-recommends \
  build-essential libpcap-dev libnetfilter-queue-dev python3
```

libpcap은 파일과 라이브 입력을 수집하고, libnetfilter_queue는 커널에 인라인 판정을 전달한다. Python 3는 실행 파일과 로그를 확인하는 검증기에 필요하다. [rustup 설치](https://rust-lang.org/tools/install/)

<details>
<summary>이전 C++ 엔진 비교 빌드용 추가 의존성</summary>

```bash
sudo apt-get install --no-install-recommends \
  cmake ninja-build pkg-config git nlohmann-json3-dev libspdlog-dev \
  libfmt-dev libcli11-dev libgtest-dev clang-format-18 clang-tidy-18
```

이전 엔진의 CMake와 PcapPlusPlus 설정은 [C++ 빌드 기록](docs/pcapplusplus-offline.md)을 참고한다.

</details>

## 빌드와 실행

저장소 루트에서 실행한다.

```bash
cargo build --manifest-path rust/Cargo.toml --locked --release
./rust/target/release/miniips --help
./rust/target/release/miniips --version
```

기본 Cargo 출력 경로에서 실행 파일은 `rust/target/release/miniips`에 생긴다. CI는 같은 Rust Release 실행 파일을 `miniips-linux-x86_64` 아티팩트의 `miniips-linux-x86_64.tar.gz`로 제공하도록 구성했다. [CI 구성](.github/workflows/ci.yml)

저장소에 포함된 작은 합성 PCAP으로 룰 검사와 로그 출력을 확인할 수 있다.

```bash
./rust/target/release/miniips --mode pcap \
  --input tests/fixtures/smoke/jsonl_pipeline.pcap \
  --rules rules/a5-demo.json --max-flows 1 --tcp-stream-bytes 16 --log -
```

예제의 마지막 통계에는 패킷 10개, 탐지 2건, 모의 차단 3건, 실제 차단 0건이 나온다. `--log -`로 JSONL을 표준 출력에서 읽고 요약은 표준 오류에서 확인한다. `--log PATH`로 지정한 파일은 새로 생성하며, 이미 있는 파일은 보존한다.

| 실행 모드 | 필수 옵션 | 패킷 처리 |
| --- | --- | --- |
| PCAP | `--mode pcap --input PATH` | 저장한 캡처를 분석한다. |
| 라이브 IDS | `--mode live --interface NAME` | 지정한 Ethernet 인터페이스에서 수집해 검사한다. |
| 인라인 IPS | `--mode inline --queue-num N --enable-inline` | 격리 네트워크에서 커널에 실제 허용·차단 판정을 제출한다. |

PCAP과 라이브의 차단은 모의 판정이다. 인라인의 `enforced=true`는 커널에 허용·차단 판정을 성공적으로 제출했다는 뜻이다. 바이너리는 방화벽 규칙을 변경하지 않는다. 격리 실험 절차, 로그 필드, 종료 코드 해석은 [자체 테스트 가이드](docs/ips-test-guide.md)를 따른다.

## 기본 검증

빌드, Rust 테스트, 오프라인 JSONL 검증은 다음 명령으로 실행한다. CI에서도 같은 명령을 사용한다.

```bash
bash tools/verify-rust-release.sh --offline-only
```

격리한 라이브 IDS와 인라인 IPS까지 한 번에 검사하려면 아래 명령을 사용한다. 실제 네트워크 검증에만 관리자 권한이 필요하다. [격리 검증 도구 설치와 결과 해석](docs/ips-test-guide.md#1-릴리스-전체-검증)

```bash
bash tools/verify-rust-release.sh
```

## 구현과 검증 기록

- [기능 명세](PROJECT_SPEC.md), [구현 계획](IMPLEMENTATION_PLAN.md), [작업 규칙](AGENTS.md), [코드 규칙](CODING_STYLE.md)
- [Rust 전환과 C++ 대조 기록](docs/superpowers/plans/2026-12-04-rust-engine-migration.md), [전체 검증 기록](docs/test-plan.md), [알려진 한계](docs/known-limitations.md)
- [Rust·C++ Release 처리량과 메모리 비교](docs/rust-engine-performance-2026-12-05.md)
- [Flow 관찰 계약](docs/flow-observation.md), [Rust 엔진 오류별 점검](docs/rust-engine-troubleshooting.md), [테스트 입력 설명](tests/fixtures/README.md), [설계 결정](docs/design-decisions.md)
- [C++ A8 검증](docs/a8-validation-2026-11-09.json), [당시 자체 테스트 결과](docs/user-tests-2026-11-09.md), [WSL 복구 후 실행 기록](docs/a0-validation-2026-11-05-linux.json)
- [데이터 검증](docs/b0-real-validation-2026-11-26.md), [16개 Flow 특징](docs/b1-offline-features.md), [후보 모델 비교](docs/b4-model-selection.md), [LightGBM 독립 추론](docs/b5-standalone-inference.md)
