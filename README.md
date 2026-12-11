# MiniSuricata-AI

Rust로 작성한 경량 IDS·IPS 엔진과 Python 보조 탐지기로 구성한 교육·연구용 프로젝트다. Suricata에서 영감을 얻은 독립 구현이다.

기본 실행 파일은 Rust로 빌드하는 `miniips`다. PCAP·PCAPNG 파일 분석, 라이브 IDS, 격리 네트워크의 NFQUEUE 인라인 IPS를 지원한다. C++ 소스와 CMake 빌드는 이전 동작과 성능을 재현하는 비교 기준으로 보관한다. [Rust 전환 계획](docs/superpowers/plans/2026-12-04-rust-engine-migration.md) · [IPS 검증 가이드](docs/ips-test-guide.md)

AI 작업에서는 LightGBM으로 독립 경고 추론을 검증했다. Rust 엔진 자체 테스트 결과를 확인한 뒤 C0에서 Rust와 Python 사이의 인터페이스 계약을 정한다. [LightGBM 검증 결과](docs/b5-standalone-inference.md) · [C0 인터페이스 계약](IMPLEMENTATION_PLAN.md#c0--인터페이스-계약-고정)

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
- [Flow 관찰 계약](docs/flow-observation.md), [테스트 입력 설명](tests/fixtures/README.md), [설계 결정](docs/design-decisions.md)
- [C++ A8 검증](docs/a8-validation-2026-11-09.json), [당시 자체 테스트 결과](docs/user-tests-2026-11-09.md), [WSL 복구 후 실행 기록](docs/a0-validation-2026-11-05-linux.json)
- [데이터 검증](docs/b0-real-validation-2026-11-26.md), [16개 Flow 특징](docs/b1-offline-features.md), [후보 모델 비교](docs/b4-model-selection.md), [LightGBM 독립 추론](docs/b5-standalone-inference.md)
