# B4 — 모델 비교와 금요일 오프라인 평가

**B4 비교 완료.** 사용자 요청에 따라 기록한 목요일 오탐 한도 31건을 B5 독립 추론에 적용하고 깊이 3 XGBoost를 사용했다. 금요일 실험은 정상 Flow 오탐 한도 0.5%로 목요일에서 고른 모델과 경고 점수를 고정해 평가했다. 목요일 오탐 한도를 31건으로 줄였을 때도 동일한 모델과 경고 점수가 재현됐다. [B5 모델 묶음과 사용법](b5-standalone-inference.md)

## 목요일 모델 비교

Flow별 점수는 같은 캡처와 표본, Flow ID를 가진 스냅샷의 최댓값이다. 네 저장 모델 모두 목요일 스냅샷 점수 20,470개를 B3와 정확히 일치하게 재현했다. 동점 점수는 한 묶음으로 처리하며 기준과 같은 점수에도 경고한다. 정상 오탐 한도 안에서 탐지한 공격 Flow 수, 적은 정상 오탐 수, CPU 단건 추론 p95, 모델 파일 크기 순으로 비교했다.

목요일에는 공격 19개와 정상 7,697개가 있었다. 표의 각 칸은 **공격 탐지 건수 / 정상 오탐 건수**다.

| 모델 | 오탐 한도 0.1% (최대 7건) | 오탐 한도 31건 | 오탐 한도 0.5% (최대 38건) | 오탐 한도 1.0% (최대 76건) |
| --- | ---: | ---: | ---: | ---: |
| MLP | 0 / 0 | 0 / 0 | 2 / 35 | **19 / 64** |
| 로지스틱 회귀 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| 랜덤 포레스트 | 0 / 0 | 0 / 0 | 0 / 0 | 4 / 62 |
| 깊이 3 XGBoost | 0 / 0 | **12 / 31** | **12 / 31** | 12 / 31 |

**사용자 요청 기록 — 2026-11-30** 목요일 검증에서 정상 연결 7,697건 중 **오탐을 최대 31건(약 0.403%)** 허용하는 조건을 비교 기준으로 기록한다. 이 조건에서 깊이 3 XGBoost는 공격 19건 중 12건을 탐지했다. 한도를 30건으로 낮추면 탐지는 5건이다. 31건은 이 표본에서 XGBoost가 공격 12건을 탐지하는 데 필요한 최소 오탐 허용치다.

같은 목요일 데이터와 오탐 한도 31건으로 LightGBM, CatBoost, HistGradientBoosting, AdaBoost를 추가 학습해 비교했다. [부스팅 후보 추가 비교](boosting-model-comparison.md)

0.1%에서는 네 후보 모두 한도 안에서 공격을 탐지할 수 있는 점수 기준이 없었다. 0.5%에서는 XGBoost가 앞섰고, 그 경고 점수 기준은 `0.9598865509033203`이었다. 1.0%에서는 MLP가 앞섰고, 그 경고 점수 기준은 `0.793670117855072`였다. 두 한도 모두 공격 탐지 건수에서 순위가 갈렸다. 목요일 공격 표본은 한 실행의 연결 19개로, 1개 차이가 약 5.3%p다.

## 금요일 0.5% 조건 실험

| 실제 정답 | AI 경고 | AI 경고 없음 | 합계 |
| --- | ---: | ---: | ---: |
| DDoS | 121 | 1,490 | 1,611 |
| 정상 | 5 | 2,230 | 2,235 |

- 공격 탐지율 **7.51%**, 정밀도 **96.03%**, 정상 오탐률 **0.224%**다.
- Flow 점수 전체의 평균 정밀도(AP)는 **0.97870**, PR-AUC(사다리꼴 적분)는 **0.96170**, ROC-AUC는 **0.98950**이다. 이 순위 지표와 고정 임계값에서의 탐지 건수는 다른 측정이다.
- 첫 WSL CPU 단일 스레드 실험의 추론 단건 256회에서 p50 **0.256ms**, p95 **0.312ms**였다. 입력·점수 검사를 포함하고 모델 로드는 측정 밖이다. 1,024행 배치 중앙값은 **1.160ms**, 금요일 평가 전체 프로세스의 최대 RSS는 **178.7MiB**다. XGBoost 파일은 **129,846바이트**다. 룰 검사와 회귀 테스트가 함께 실행된 재측정의 p95는 **4.341ms**였고 Flow 점수와 경고는 일치했다.
- 금요일 DDoS는 수요일 학습 공격 및 목요일 검증 공격과 유형이 다르다. 이 실험은 `shadow` 경고 조건으로 수행했다.

## 고정 A8 룰과 비교

C++ 엔진이 금요일 캡처 두 구간의 557,937개 패킷을 읽었다. 정상 구간 1,492개와 DDoS가 포함된 구간 2,354개를 합해 평가 대상 Flow **3,846개 전체**의 룰 결과를 연결했다. 룰의 경고 또는 모의 차단과 AI 경고 가운데 하나라도 있으면 결합 방식에서 경고로 집계했다.

| 방식 | 공격 탐지 | 공격 놓침 | 정상 오탐 | 정상 통과 |
| --- | ---: | ---: | ---: | ---: |
| A8 룰 단독 | 0 | 1,611 | 0 | 2,235 |
| AI 단독 | 121 | 1,490 | 5 | 2,230 |
| A8 룰 + AI | 121 | 1,490 | 5 | 2,230 |

결합 방식에서 룰 단독 대비 공격 탐지 **121개**, 정상 오탐 **5개**가 늘었다. A8은 엔진 작동을 확인하기 위한 합성 룰 7개다. 이 표는 해당 룰과 라벨이 확인된 두 금요일 구간에 대한 결과다. [수치와 입력·출력 해시](b4-validation-2026-11-30.json)

## 재현

WSL 저장소 루트에서 B3 당시 CPU 패키지를 사용한다. 점수 파일·B2 보고서·B3 모델과 기록된 SHA-256의 일치 여부를 확인한다. 실험 결과를 새 이름으로 출력해 기존 파일을 보존한다. `compare`는 `test.jsonl`을 열지 않는다. `final`은 선택 파일과 비교 파일의 일치 여부 및 실제 모델 해시를 확인한 뒤 최종 분할을 연다.

```bash
export PYTHONPATH=build-b3-work/linux-deps:build-b3-work/linux-torch
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
mkdir -p build-b4-work
python3 -m tools.b4_evaluate compare --splits-dir build-b2-work/splits-2026-11-27 \
  --b3-dir build-b3-work/run-2026-11-28 --b3-evidence docs/b3-validation-2026-11-28.json \
  --output build-b4-work/comparison-repeat.json
python3 -m tools.b4_evaluate select --comparison build-b4-work/comparison-repeat.json \
  --fpr-rate 0.005 --output build-b4-work/selection-repeat.json
python3 -m tools.b4_evaluate final --splits-dir build-b2-work/splits-2026-11-27 \
  --b3-dir build-b3-work/run-2026-11-28 --b3-evidence docs/b3-validation-2026-11-28.json \
  --comparison build-b4-work/comparison-repeat.json --selection build-b4-work/selection-repeat.json \
  --output-dir build-b4-work/final-repeat
```

금요일 결과를 만든 후 같은 캡처에서 고정 A8 룰을 오프라인으로 실행한다. C++는 `--mode pcap`으로만 실행되며, 마지막 집계와 로그 개수를 검사한다. TShark로 재생성한 B1 특징 전체의 해시를 먼저 확인하고 양방향 주소·포트·프로토콜, 시작·종료 시각, 방향별 패킷 수·바이트 수가 정확히 일치한 Flow를 비교한다.

```bash
capture_dir=build-b0-work/friday-independent-2026-11-27
common=(--manifest build-b2-work/manifest-2026-11-27.json
  --b2-report build-b2-work/splits-2026-11-27/report.json
  --capture-dir "$capture_dir" --final-dir build-b4-work/final-repeat
  --logs-dir build-b4-work/friday-rule-logs-repeat)
python3 -m tools.b4_rule_comparison collect "${common[@]}" \
  --engine build-pcapplusplus-work/integration/miniips
python3 -m tools.b4_rule_comparison compare "${common[@]}" \
  --labels "$capture_dir/labels.csv" --tshark '/mnt/c/Program Files/Wireshark/tshark.exe' \
  --output-report build-b4-work/rule-comparison-repeat.json \
  --output-flags build-b4-work/rule-flags-repeat.jsonl
python3 -m unittest discover -s tests -p 'test_*.py'
```

최종 Python 테스트 106개가 통과했다. 금요일 Flow별 예측 파일은 반복 실행에서 SHA-256까지 일치했다. 곡선 지표 세 개를 scikit-learn의 독립 계산과도 대조했다.

실측 원자료는 `build-b4-work/validation-2026-11-29.json`, `selection-2026-11-30.json`, `final-2026-11-30/`, `final-pr-auc-2026-11-30/`에 있다. 최종 폴더에는 Flow별 점수·경고와 집계 보고서가 들어 있다.

룰 비교 자료는 `build-b4-work/rule-comparison-native-2026-11-30.json`과 `rule-flags-native-2026-11-30.jsonl`에 있다. C++ 입력은 SHA-256이 같은 Linux 내부 복사본을 사용해 실행했다. `friday-rule-native-2026-11-30/`에 로그와 해시 확인 기록을 보관했다.
