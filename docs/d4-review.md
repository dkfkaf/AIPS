# AIPS 경고 검토 GUI · D0~D4

2026-12-13 · [실행 파일](../AIPS.cmd) · [기준 룰 조사](d0-inventory-2026-12-13.json) · [검토용 룰 결과](d1-d4-review-2026-12-13.json)

[E2·E3 변경 사항](e23-review.md) · 새 PCAP에는 검토용 로그와 단계별 TCP 버퍼 할당을 적용한다. 준비된 결과는 이전 설정을 유지한다.

## 사용하는 방법

1. Windows 탐색기에서 AIPS 폴더의 **AIPS.cmd**를 더블클릭한다. Rust 데스크톱 창이 열린다. 저장한 자료가 없으면 합성 예시 65건을 묶은 12개 사건이 보인다.
2. **오른쪽 위 자료 목록**에서 수요일 GoldenEye 또는 목요일 웹 공격 구간을 선택한다. 이 PC에 준비한 여섯 결과는 다시 재생할 필요가 없다. 구간 이름은 수집 시점의 맥락을 뜻한다. 개별 경고의 정답은 화면에 전달하지 않는다.
3. **파일 불러오기**로 완료된 MiniIPS JSONL 한 개나 PCAP·PCAPNG 한 개를 고른다. PCAP은 Rust가 검토용 룰로 오프라인 분석한다. 권한을 높이거나 네트워크 설정을 바꿀 필요가 없다. 대용량 파일은 수 분 걸릴 수 있다.
4. 경고명·IP·룰 번호로 찾거나 중요도·최신·반복순으로 정렬한다. **원본 경고 보기**에서 해당 룰 경고와 판정 기록을 펼친다. 메모가 없는 미검토 묶음은 두 번째 경고부터 나눌 수 있다. 분리 작업은 저장되며 자동으로 다시 합치지 않는다.
5. 검토 결과와 메모를 저장한다. **오탐 확인**과 **검토 완료**는 검토 기록 탭으로 이동한다. **검토 중**과 **추가 확인**은 대기열에 남는다. 완료한 사건도 다시 미검토로 돌릴 수 있다.

![예시 데이터로 연 경고 검토 화면](d4-gui.png)

### 실행 환경과 저장 위치

- D4는 Rust와 egui로 작성한 단일 사용자 앱이다. 웹 서버, 브라우저, Python 없이 파일을 직접 읽는다. `AIPS.cmd`는 `build-d-work/aips-gui`가 있으면 Ubuntu-24.04의 WSLg와 GTK 3로 실행한다. 파일 선택기는 프로젝트 폴더에서 시작하고 Windows C 드라이브는 `/mnt/c`로 표시된다.
- Windows에서 PCAP을 직접 열 때는 Ubuntu-24.04 WSL과 기존 Linux 릴리스 `build-rust-work/target/release/miniips` 또는 `rust/target/release/miniips`가 필요하다. JSONL과 준비된 결과 조회에는 패킷 엔진을 시작하지 않는다.
- Windows 네이티브 빌드 `AIPS.exe`도 제공한다. 이 PC의 Windows 앱 제어가 서명 없는 실행 파일을 차단해 해당 창은 검증하지 못했다. 정책을 변경하지 않았다. 실행이 허용된 PC에서는 Windows 빌드만으로 JSONL과 합성 예시를 열 수 있다. 준비된 실측 결과는 프로젝트의 `build-d-work/runs` 폴더에 있다.
- Windows의 `%LOCALAPPDATA%\AIPS\review`에 실행별 원본 경고·관련 판정과 검토 상태를 별도 JSON으로 저장한다. 자동 삭제나 별도 암호화는 없다. PCAP이나 전체 JSONL은 임시 처리하고 사용자가 고른 원본 파일은 수정하지 않는다. IP 등 민감한 항목이 있으므로 해당 폴더를 공유하지 않는다.
- 입력은 최대 2 GiB, JSONL 한 줄 65,536바이트, 실행당 경고 10만 건이다. PCAP 처리에는 임시 JSONL을 위한 여유 공간이 필요하다. 완전히 같은 로그는 SHA-256으로 같은 기록에 연결한다. 한 줄이라도 달라진 파일은 별도 실행이다. 아직 기록 중인 파일은 종료된 뒤 불러온다.

## 데스크톱 검증

`AIPS.cmd`로 WSLg 창을 실행해 기존 Windows 저장 위치가 연결되고 앱에 TCP·UDP 수신 포트가 없음을 확인했다. 이 PC의 WSL 그래픽 드라이버 경고를 피하도록 실행기에서 이 앱에만 소프트웨어 렌더링을 사용한다. 위 그림은 합성 경고를 연 Rust 앱의 실제 화면이다.

Rust 테스트 9건과 기존 Python 대조 테스트 10건을 통과했다. 실측 여섯 구간별 경고 수와 묶음 수가 모두 일치했다. 화면 테스트는 임시 폴더에서 egui 입력으로 행 선택, 한글 메모 저장과 재조회, 메모 검색 및 원본 열기를 확인했다. Windows와 WSL 대상 Clippy 검사도 통과했다.

## 실제 측정

[A8 고정 룰](../rules/a8-baseline.json)은 여섯 구간 모두 탐지 0건이었다. 반복량과 분류를 시험하기 위해 별도 [HTTP 관찰 룰 9개](../rules/d1-review.json)를 만들었다. TCP 80번 포트의 패킷 내용을 검사해 인증·접근 제한·서버 오류·요청 종류를 기록한다. 알림 전용이며 평범한 POST와 범위 요청도 포함한다. 알림을 공격으로 간주하거나 이 룰로 차단하면 안 된다.

| 구간 | 원본 경고 | 검토 항목 | 공격 연결 중 경고 있음 | 정상 연결 중 경고 있음 | 라벨 없는 경고 |
|---|---:|---:|---:|---:|---:|
| 수요일 정상 | 776 | 268 | 해당 없음 | 50 / 1,469 | 725 |
| 수요일 GoldenEye | 4,863 | 3,221 | 521 / 521 | 8 / 261 | 3,919 |
| 목요일 정상 | 320 | 146 | 해당 없음 | 12 / 386 | 286 |
| 목요일 웹 공격 | 1,249 | 370 | 19 / 19 | 136 / 7,311 | 593 |
| 금요일 정상 | 306 | 143 | 해당 없음 | 66 / 1,492 | 222 |
| 금요일 DDoS | 294 | 211 | 0 / 1,611 | 7 / 743 | 285 |
| 합계 | 7,808 | 4,359 | 540 / 2,151 | 279 / 11,662 | 6,030 |

**목록은 3,449개 항목(44.17%) 줄었다.** 관리자가 실제로 절약한 시간은 측정하지 않았다. 경고 6,030건에 대응하는 정답이 없었다. 정상 연결 279건에 경고가 발생했고, 금요일 DDoS 1,611건은 전부 놓쳤다. HTTP 요청에 적중했다는 사실만으로 공격 원인을 식별했다고 해석하지 않는다.

- [B2 분할](b2-data-splits.md)을 유지했다. 수요일을 개발, 목요일을 비교, 금요일을 고정 평가에 사용했다. 금요일은 기존 연구에서도 본 캡처다. 입력과 라벨 파일 해시를 확인하고 같은 구간의 연결 번호로 정답을 대조했다. 경고 수와 고유 연결 수는 다르다. 전체 생성 로그는 2,194,258,351바이트였다.
- 같은 실행·연결·방향·주소와 포트·룰·동작·판정에 대해 직전 경고와 **10초 이내**, 첫 경고부터 **60초 이내**인 기록을 묶었다. 초기 실험값이며 최적값은 미확정이다. 역전된 시각 또는 연결 번호·방향·시각이 불명확한 경고는 별도 표시한다. 묶기 전후 원본 건수와 경고가 발생한 연결 집합이 일치한다. 실제 별개 사건의 오병합 여부를 확정할 관리자 정답은 부족하다.
- 실제 차단은 같은 패킷·연결의 인라인 전송 성공 근거가 있어야 표시한다. 차단 룰 적중만으로 추정하지 않는다. 기존 A8 합성 로그에서 모의 차단, 단위 시험에서 실제 전송 결과 필드의 조합을 확인했다. 이번에는 라이브·인라인 패킷을 전송하지 않았다.
- 기본 우선순위는 차단 룰과 SID 9101·9104·9105를 우선, 9106·9107·9109를 일반, 나머지를 주의로 둔다. 같은 단계에서는 최신순이다. 사용자 정의 룰은 같은 번호를 다른 의미로 쓰지 않는지 확인한다. 룰 실행 순서와 구분한다.
- 구간별로 20개씩 검토한다고 가정하면 **최신순과 중요도순 모두 상위 20개에서 라벨이 확인된 공격 연결이 0건**이었다. 중요도순 상위 120개 중 115개는 라벨이 없었다. 첫 공격 연결의 순위는 수요일 GoldenEye에서 양쪽 모두 2,600위, 목요일 웹 공격에서 최신순 138위·중요도순 142위였다. 검토 중요성에 대한 독립 정답이 없어 우선순위 효과를 입증할 수 없다.
- 다음 D5에서는 실제 검토 필요성에 대한 독립 정답과 표본 확보를 먼저 검토한다. 기존 공격 라벨을 관리자 판단으로 대신하지 않는다. 이번 단계는 AI를 실행하거나 학습하지 않는다.

## 데스크톱 빌드

Windows 네이티브 빌드는 Windows용 Rust와 링커가 설치된 PowerShell에서 실행한다. 실행 파일은 Git에 포함하지 않는다.

```powershell
cargo build --release --locked --manifest-path desktop/Cargo.toml
Copy-Item desktop/target/release/aips.exe AIPS.exe
```

WSL에서는 Rust와 GTK 3 개발 파일, pkg-config를 준비한다. 프로젝트 루트에서 아래 명령을 실행하면 Windows의 AIPS.cmd가 Linux 앱을 선택한다. 실행기는 Windows 사용자 자료 경로와 글꼴 경로를 WSL에 전달한다.

```bash
cargo fmt --manifest-path desktop/Cargo.toml --check
cargo clippy --locked --manifest-path desktop/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path desktop/Cargo.toml --lib
cargo build --locked --release --manifest-path desktop/Cargo.toml
mkdir -p build-d-work
cp "${CARGO_TARGET_DIR:-desktop/target}/release/aips" build-d-work/aips-gui
# 기존 6개 결과와 build-d-work/smoke.jsonl, Linux miniips가 있는 환경
SystemRoot=/mnt/c/Windows cargo test --release --locked --manifest-path desktop/Cargo.toml -- --include-ignored
```

[화면](../desktop/src/ui.rs) · [자료 읽기](../desktop/src/import.rs) · [원본과 판정 연결](../desktop/src/events.rs) · [묶기와 정렬](../desktop/src/cases.rs) · [검토 저장](../desktop/src/archive.rs) · [Rust 검증](../desktop/src/tests.rs) · [화면 조작 검증](../desktop/src/gui_tests.rs)

## D0~D4 실험 재현

프로젝트 루트에서 [기존 B2 자료](b2-data-splits.md)와 Rust 릴리스, [출력 없는 대조군](rust-ai-benchmark.md)을 준비한다. 출력 경로는 새로 지정한다. 대용량 원본과 준비한 구간별 검토 기록은 Git에 포함하지 않는다.

```bash
mkdir -p build-d-work
python3 -m tools.d_inventory build-perf-work/target/release/examples/bench_engine build-d-work/d0.json
python3 -m tools.d_replay build-d-work/runs build-d-work/d0.json
python3 -m tools.d_report build-d-work/runs build-d-work/evaluation.json
python3 -m unittest discover -s tests -p test_review.py
```

Python 모듈은 기존 실험과 대조용으로만 유지한다. [경고 읽기](../review/events.py) · [묶기와 저장](../review/cases.py) · [검증](../tests/test_review.py)
