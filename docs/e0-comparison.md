# E0 · AIPS와 Suricata 오프라인 비교

2026-12-13 · [실측값과 해시](e0-comparison-2026-12-13.json) · [기존 D4](d4-review.md) · [검증 표본](../IMPLEMENTATION_PLAN.md#d단계)

**이 자료에서 DDoS 미탐을 해결하기 위해 엔진 전체를 Rust로 다시 구현할 근거는 부족하다.** 두 엔진에 같은 9개 패킷 조건을 적용하자 경고 7,808건의 패킷 번호와 SID가 모두 일치했다. 공개 룰만 적용한 Suricata에서도 정답이 있는 DDoS 연결 1,611개에 경고가 없었다. 룰을 추가하거나 차단 정책을 바꾸지 않았다.

## 경고가 어느 연결에서 발생했나

```text
기존 PCAP 6개 · 2,352,359프레임
  ├─ AIPS       + D1 관찰 룰 9개           7,808건
  ├─ Suricata   + 같은 패킷 조건 9개        7,808건
  └─ Suricata   + ET Open 53,356개           399건
                   ↓
       원본 패킷 번호 + 시각 + 양방향 주소·포트·프로토콜
                   ↓
       기존 B1 정답 연결과 대조 · 확인 불가 건은 별도 집계
```

| 정답 연결 | AIPS와 D1 | Suricata와 D1 | Suricata와 ET Open |
|---|---:|---:|---:|
| 수요일 GoldenEye 521개 | 521 | 521 | 0 |
| 목요일 웹 공격 19개 | 19 | 19 | 0 |
| 금요일 DDoS 1,611개 | 0 | 0 | 0 |
| 공격 연결 2,151개 중 경고 있음 | 540 | 540 | 0 |
| 정상 연결 11,662개 중 경고 있음 | 279 (2.39%) | 279 (2.39%) | 48 (0.41%) |
| 정답 연결을 확인할 수 없는 **원본 경고 수** | 6,030 | 6,030 | 180 |

한 연결에서 여러 번 울려도 위 표의 연결 수에는 한 번만 반영한다. 같은 공격 실행에서 파생된 여러 연결은 독립 공격 사례로 해석할 수 없다. D1은 일반적인 HTTP 요청이나 응답에도 경고한다. ET Open에도 정보성 알림이 있다. 따라서 공격 연결 경고 수가 공격 종류를 맞힌 횟수와 같다고 볼 수 없으며 정상 연결 경고 수는 관리자 오탐 부담을 추정하는 지표다.

| 구간 | 전체 프레임 | D1 경고 수 (두 엔진 각각) | ET Open 경고 수 | ET Open 정답 미확인 | ET Open 정상 연결 경고 |
|---|---:|---:|---:|---:|---:|
| 수요일 정상 | 1,240,437 | 776 | 49 | 47 | 2 |
| 수요일 GoldenEye | 249,681 | 4,863 | 19 | 19 | 0 |
| 목요일 정상 | 108,250 | 320 | 29 | 29 | 0 |
| 목요일 웹 공격 | 196,054 | 1,249 | 229 | 21 | 41 |
| 금요일 정상 | 159,651 | 306 | 72 | 63 | 5 |
| 금요일 DDoS | 398,286 | 294 | 1 | 1 | 0 |

금요일 DDoS 구간의 ET Open 경고 1건은 IP 평판 관련 SID 2403400이었다. 같은 패킷에 AIPS 연결 ID가 없어 어느 정답 연결인지 판정하지 않았다. 이 구간에서 AIPS는 연결 추적 한도로 44,963패킷을 추적하지 못했고 925프레임을 해석하지 못했다. D1 경고 294건 중 98건은 연결 ID가 없고 187건에는 정답이 없었다. 나머지 9건은 정상 연결에서 발생했다.

## 속도 비교

두 가지 실험을 구분한다. 프로세스 실행부터 종료까지 걸린 시간에는 설정과 룰 로드, 파일 읽기, 통계 출력도 들어간다. WSL 부하, 캐시 상태, 패킷 처리 범위, 기본 메모리 상한은 결과에 영향을 준다. 실제 NIC 처리량이나 장기 상주 성능으로 일반화할 수 없다.

### 같은 9개 룰에서 패킷별·경고별 출력 제외

AIPS는 기존 `bench_engine`으로 검사 후 요약만 출력했다. Suricata는 단일 패킷 처리 작업자와 EVE 통계만 사용했다. 각 구간에서 엔진 순서를 번갈아 3회씩 총 36회 재생했다. 매번 프레임과 경고 수가 상세 출력 실행과 일치하는지 검사했다. 처리량은 전체 프레임을 구간별 경과 시간 중앙값의 합으로 나눴다. CPU 시간은 구간별 사용자·시스템 시간 합의 중앙값을 더했다. 최대 RSS는 각 구간의 최대 상주 메모리 중앙값 중 가장 큰 값이다.

| 엔진 | 초당 프레임 | 경과 시간 | CPU 시간 | CPU 사용률 | 최대 RSS |
|---|---:|---:|---:|---:|---:|
| AIPS | 410,877 | 5.725초 | 5.26초 | 91.87% | 142.1 MiB |
| Suricata | 329,195 | 7.146초 | 7.54초 | 105.52% | 514.3 MiB |

이 구성에서 AIPS의 전체 처리량이 24.8% 높았다. 수요일 정상 구간은 Suricata가 더 빨랐다. CPU 100%는 논리 코어 하나에 해당하며 부가 스레드 사용분까지 합친다. 최대 RSS는 두 엔진 모두 금요일 DDoS 구간에서 가장 컸다. 이때 AIPS 연결 추적 제외가 있으므로 적은 메모리 사용량을 동일한 기능을 수행한 결과로 해석하면 안 된다.

### 상세 출력을 켠 실제 비교 경로

| 구성 | 6회 합산 시간 | CPU 시간 | 최대 RSS | 로그 합계 |
|---|---:|---:|---:|---:|
| AIPS D1 전체 JSONL | 62.12초 | 49.69초 | 143.6 MiB | 2,194,258,351바이트 |
| Suricata D1 경고·통계 | 8.01초 | 7.80초 | 570.8 MiB | 4,716,317바이트 |
| Suricata ET Open 경고·통계 | 253.44초 | 237.55초 | 876.0 MiB | 525,001바이트 |

각 구간을 한 번씩 별도 프로세스로 재생했다. 로그 종류와 크기 차이가 크고 다른 작업의 영향을 받을 수 있다. Suricata가 자체 기록한 재생 시간 합은 D1 6.63초, ET Open 31.85초였다. 나머지는 시작·룰 준비·종료 등 재생 구간 밖의 시간이며 전부 룰 로드 비용으로 간주하지 않는다. AIPS의 출력 비용은 [이전 성능 측정](rust-ai-benchmark.md)과 함께 본다.

## 검증 범위와 판단

- Ubuntu 24.04 WSL2의 Suricata 7.0.3, ET Open 활성 룰 53,356개, 로딩 실패 0개. 기본 사설망 범위를 HOME_NET으로 유지하고 EXTERNAL_NET은 그 외로 뒀다. D1과 공개 룰은 별도로 실행했다. 결과를 본 뒤 특정 공격에 맞춰 룰을 수정하지 않았다.
- Suricata는 오프라인 PCAP 읽기, 단일 패킷 처리 작업자, 체크섬 검사 끔, 제어 소켓 끔으로 실행했다. D1 룰은 TCP와 포트, 패킷 본문 바이트 조건을 보존했다. ET Open에서는 패키지의 프로토콜 분석 설정을 유지했다. 다른 설정과 룰 버전에서 결과가 달라질 수 있다.
- PCAP과 B1 특징 파일 해시를 기존 매니페스트와 대조했다. 두 엔진에 독립적으로 발급된 연결 ID는 직접 비교하지 않았다. AIPS 판정 또는 해석 오류로 전체 프레임 번호가 연속인지 확인했다. EVE의 원본 패킷 번호·마이크로초 시각·양방향 주소·포트·프로토콜이 일치할 때만 같은 AIPS 연결에 연결했다. 실측에서 이 대조 실패나 원본 패킷 번호 누락은 없었다.
- D1은 동일 패킷·SID 조합과 발생 횟수까지 비교했다. 정답 미확인 6,030건 중 98건은 연결 미추적, 5,932건은 참조 라벨 부재였다. ET Open은 각각 1건과 179건이었다. 미확인 건을 정상으로 세지 않았다.
- 세 공격 유형에 대해 제한된 시간 구간을 한 번씩 평가했다. 이 데이터에 경고를 내는 일반 HTTP 조건과 공개 룰의 목적이 다르다. 이 결과만으로 상용 탐지 성능, 정밀한 공격 분류, 차단 효과, 전체 룰 호환성을 판단할 수 없다. 실시간 수집·차단, AI 학습, 엔진 교체는 실행하지 않았다.

**다음 판단** · 전체 재구현은 보류하는 편이 합리적이다. E1을 진행한다면 정상 요청 급증과 실제 공격을 구분할 근거, 공격 시작 후 첫 경고까지의 시간, 연결 추적 누락을 먼저 조사한다. 기존 [목적지 집계 실험](ddos-destination-trial.md)에서는 정상 급증이 공격량을 넘은 사례가 있었다. 경고 전용 출력 경로의 효과도 별도 검증할 가치가 있다.

## 재현 방법

Ubuntu 24.04 WSL2에서 프로젝트 루트를 작업 폴더로 쓴다. 기존 [D4 자료](d4-review.md), [벤치마크 실행 파일](rust-ai-benchmark.md), `build-rust-work/target/release/miniips`, Python 3.12, GNU time이 필요하다. 아래는 이 PC에서 사용한 사용자 전용 구성이다. PCAP과 실행별 상세 로그는 로컬에만 두고 집계와 해시를 저장한다.

```bash
set -euo pipefail
umask 077
export E=$(mktemp -d)
mkdir "$E/pkg" "$E/debs" "$E/inputs" "$E/et"
mkdir -p build-e0-work
(
  cd "$E/debs"
  apt-get -s --no-install-recommends install suricata suricata-update |
    awk '/^Inst / {print $2}' | xargs -r apt-get download
  for f in *.deb; do dpkg-deb -x "$f" "$E/pkg"; done
)
export LD_LIBRARY_PATH="$E/pkg/usr/lib/x86_64-linux-gnu:$E/pkg/usr/lib"
export PATH="$E/pkg/usr/bin:$PATH"
export PYTHONPATH="$E/pkg/usr/lib/python3/dist-packages"
suricata -V
suricata-update -D "$E/et" --suricata-conf "$E/pkg/etc/suricata/suricata.yaml" \
  --suricata "$E/pkg/usr/bin/suricata" --no-reload --no-test --fail
python3 - <<'PY'
import os, shutil
from pathlib import Path
from tools.d_inventory import windows
for pin, src, _ in windows():
    shutil.copyfile(src, Path(os.environ["E"]) / "inputs" / (pin["source"] + ".pcapng"))
PY
python3 -B -m tools.e0_compare
python3 -B -m tools.e0_score
python3 -B -m tools.e0_bench
python3 -B -m unittest discover -s tests -p test_e0.py
```

설치된 패키지가 없는 Ubuntu 환경 기준이다. 이미 설치된 패키지는 apt 모의 설치 목록에서 빠지므로 이 경우 기존 설치 경로나 추출 파일을 먼저 확인한다. 위 명령은 서비스를 등록하지 않는다. 업데이트 도구의 자동 실행 검사는 생략하고 실제 재생 로그에서 로드 오류와 패킷 수를 확인한다. 이번 실험에서는 별도로 `suricata -T` 검사도 수행했다.

동일 입력으로 비교하려면 [집계 JSON](e0-comparison-2026-12-13.json)의 프로그램·설정·룰 해시와 캡처별 해시를 대조한다. 새로 내려받은 공개 룰은 달라질 수 있다. `build-e0-work/scores.json`과 `bench.json`이 있으면 기존 결과를 보존한 후 새 작업 경로에서 실행한다. 두 JSON은 각각 채점과 상세 출력 제외 성능의 기록이다.

- [오프라인 재생](../tools/e0_compare.py) · [채점](../tools/e0_score.py) · [성능 측정](../tools/e0_bench.py) · [검증](../tests/test_e0.py)
- Suricata 7.0.3 공식 문서에서 [오프라인 옵션](https://docs.suricata.io/en/suricata-7.0.3/command-line-options.html), [패킷 단위 검사](https://docs.suricata.io/en/suricata-7.0.3/rules/flow-keywords.html), [EVE 출력](https://docs.suricata.io/en/suricata-7.0.3/output/eve/eve-json-format.html), [공개 룰 관리](https://docs.suricata.io/en/suricata-7.0.3/rule-management/suricata-update.html)를 참조했다.