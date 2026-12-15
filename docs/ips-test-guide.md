# IPS 사용자 자체 테스트 가이드

Rust `miniips`의 PCAP 분석, 라이브 IDS, 실제 NFQUEUE 판정을 순서대로 확인한다. Windows에서는 WSL Ubuntu의 Linux 셸에서 저장소를 연다. 빌드와 PCAP 검사는 일반 사용자 권한으로 실행한다. 라이브 수집과 실제 차단은 새 Linux 네트워크 네임스페이스에서 검사한다.

## 1. 릴리스 전체 검증

[README의 Linux 개발 의존성](../README.md#linux-개발-의존성)을 준비한다. 격리 검사에 필요한 도구도 설치한 뒤 저장소 루트에서 검증을 실행한다.

```bash
sudo apt-get install --no-install-recommends iproute2 nftables util-linux
bash tools/verify-rust-release.sh
```

스크립트는 Rust 포맷 검사, 테스트, Clippy, 릴리스 빌드, CLI와 오프라인 JSONL 검사를 실행한다. 그 뒤 라이브 IDS 11건과 인라인 IPS 14건을 각각 새 네트워크 네임스페이스에서 검증한다. 격리 단계에 들어갈 때만 `sudo`를 사용한다. 두 검사에서 `failed=0`과 `isolated=true`를 확인한다.

관리자 권한 없이 빌드와 오프라인 검사만 실행할 때는 `bash tools/verify-rust-release.sh --offline-only`를 사용한다. 기본 실행 파일은 `rust/target/release/miniips`다. `CARGO_TARGET_DIR`을 지정하면 그 위치를 사용한다.

## 2. 먼저 PCAP으로 확인

저장소의 `tests/fixtures/smoke`에 합성 테스트 PCAP이 들어 있다. 아래 명령은 룰을 적용해 표준 출력에 JSONL을 기록한다.

```bash
./rust/target/release/miniips --mode pcap \
  --input tests/fixtures/smoke/jsonl_pipeline.pcap \
  --rules rules/a5-demo.json --max-flows 1 --tcp-stream-bytes 16 --log -
python3 tests/check_jsonl_process.py \
  rust/target/release/miniips tests/fixtures/smoke rules/a5-demo.json
```

첫 실행의 기대 결과는 패킷 10개, 해석 9개, 건너뜀 1개, 탐지 2건, 모의 차단 3건, 실제 차단 0건이다. 표준 오류의 `logger_summary`에서 `log_complete=1`과 종료 코드 `0`을 확인한다. 프로세스 검증기의 결과는 `cases=7`, `failed=0`이다. 정상 로그, 기존 파일 보존, 출력 오류, 잘린 PCAP을 검사한다.

| 종료 코드 | 해석 |
| --- | --- |
| `0` | 요청된 실행이 정상 종료됐다. 건너뜀·추적 거절·재조립 경고는 최종 집계에서 확인한다. |
| `1` | 설정·입력·수집·판정·출력 중 오류가 발생했다. 표준 오류와 로그를 함께 확인한다. |
| `2` | 필수 옵션 누락 등 명령 사용법 오류가 발생했다. |

오류 이름별 원인과 확인할 코드는 [Rust 엔진 오류별 점검](rust-engine-troubleshooting.md)에 있다.

`--log PATH`로 파일을 쓰려면 새 경로를 지정한다. 이미 있는 파일은 보존하며 부모 디렉터리는 미리 만든다. JSONL의 최종 `stats` 행은 집계가 만들어진 시점의 상태다. 로그가 실제로 끝까지 기록됐는지는 `logger_summary`와 종료 코드에서 확인한다. 로컬에 분석 권한이 있는 캡처를 검사하려면 `--input`에 해당 PCAP·PCAPNG 경로를 넣는다.

## 3. 격리 라이브 IDS

이 검사는 네트워크 네임스페이스를 만들고 가상 Ethernet 장치에서 패킷을 캡처할 권한이 필요하다. Linux에서 `ip`와 `unshare`, `setpriv`를 사용할 수 있도록 준비한다. 검증기는 호스트와 다른 네임스페이스인지 확인한 뒤 가상 Ethernet 장치를 생성한다. 합성 프레임은 그 장치에만 전달한다.

```bash
export MINIIPS_A6_HOST_NETNS="$(readlink /proc/self/ns/net)"
sudo --preserve-env=MINIIPS_A6_HOST_NETNS unshare --net -- \
  python3 tests/check_live_process.py \
  rust/target/release/miniips tests/fixtures/smoke rules/a5-demo.json
```

root Linux 셸에서는 `sudo --preserve-env=MINIIPS_A6_HOST_NETNS`를 생략한다. 결과에서 `cases=11`, `failed=0`, `isolated=true`와 실제 차단 0건을 확인한다. 패킷 개수 제한, 종료 신호, 출력 오류 이후 처리, 접근 권한을 검사한다. 라이브 로그는 `mode=live`, `enforced=false`로 기록한다.

## 4. 격리 NFQUEUE 실제 차단

Linux 커널의 NFQUEUE 지원, 네트워크 네임스페이스를 관리할 권한, 실행 가능한 `nft`가 필요하다. 아래 `/usr/sbin/nft`는 설치한 `nft`의 실제 경로로 바꿀 수 있다. 검증기는 새 네임스페이스 안에서 시험용 테이블을 하나 만들고 종료 시 그 테이블을 정리한다. 호스트 방화벽에 적용되는 변경은 0건이다.

```bash
export MINIIPS_A7_HOST_NETNS="$(readlink /proc/self/ns/net)"
sudo --preserve-env=MINIIPS_A7_HOST_NETNS unshare --net -- \
  python3 tests/check_inline_process.py \
  rust/target/release/miniips rules/a7-demo.json /usr/sbin/nft
```

root Linux 셸에서는 `sudo --preserve-env=MINIIPS_A7_HOST_NETNS`를 생략한다. 권한이 부족하거나 `nft`를 실행할 수 없는 환경에서는 명령과 오류를 결과에 기록한다.

예상 결과는 `cases=14`, `failed=0`, `isolated=true`와 실제 허용 3건·차단 1건이다. 대상은 격리된 루프백의 합성 메시지다. 큐 연결·종료, 중복 연결, 로그 쓰기 실패 이후 판정, 임시 규칙 정리 후 통신 복귀를 함께 확인한다. 인라인 로그의 `actual_accept_packets`와 `actual_drop_packets`는 성공적으로 제출한 판정 수이고, `logical_rule_drop_packets`는 룰의 차단 판단 수다.

## 5. 결과를 전달할 때

- 소스 커밋과 변경 여부, WSL 또는 Linux 버전, Rust 버전, 사용한 바이너리 경로
- 실행 명령, 입력 PCAP·룰 파일과 기대 결과
- 실제 종료 코드, 표준 오류 요약, 필요한 JSONL 행, 미실행 검사의 이유

[전환 검증과 성능 비교](superpowers/plans/2026-12-04-rust-engine-migration.md) · [테스트 결과](test-plan.md) · [알려진 한계](known-limitations.md) · [Flow 관찰 계약](flow-observation.md)

Rust 엔진의 자체 테스트 결과를 확인한 뒤 Python LightGBM 연동의 첫 단계인 C0 인터페이스 계약으로 넘어간다. [C0 인터페이스 계약](../IMPLEMENTATION_PLAN.md#c0--인터페이스-계약-고정)
