# B5 — LightGBM 모델 내보내기와 독립 추론

`build-b5-work/lightgbm-flow-v1-b5-1/`은 LightGBM 검증용 실행 묶음이다. 연결에서 집계한 숫자 16개를 받아 점수와 경고 여부를 돌려준다. 목요일 정상 오탐 한도 **31건**에서 공격 12건을 탐지하고 정상 17건을 오탐한 경고 기준 `0.9758000793033347`을 적용한다. 실행 모드는 `shadow`다. 금요일 고정 기준 결과는 아래에 있으며, 별개 DDoS 자료의 경고선 보정과 외부 검증 결과도 기록했다. 실제 운용 경고선은 미확정이다. [선택 기준과 해시](lightgbm-selection-2026-11-30.json) · [DDoS 외부 검증](ddos-threshold-transfer.md)

## 모델 폴더 구성

| 파일 | 내용 |
| --- | --- |
| `lightgbm.txt` | 저장한 LightGBM 모델 |
| `scaler.json` | 학습 데이터에서 구한 표준화 평균과 배율 |
| `flow_features.schema.json` | 입력 숫자 16개의 순서, 단위와 타입 |
| `predict.py` | 입력을 확인하고 점수와 경고 여부를 반환하는 프로그램 |
| `manifest.json` | 모델 버전, 경고 기준, 라이브러리 버전, 파일의 SHA-256과 검증 기록 |
| `requirements.txt` | NumPy `2.5.5`와 LightGBM `4.6.0` 설치 목록 |

폴더를 통째로 복사해 실행할 수 있다. 프로그램은 같은 내보내기에서 생성한 모델, 표준화 설정, 입력 스키마와 실행 파일이 들어 있는지 `manifest.json`의 해시를 대조한다.

## 한 건 실행하기

WSL에서 AIPS 폴더를 열고 프로젝트에 설치된 CPU 라이브러리를 사용한다. 입력은 `feature_schema`와 `features`가 들어 있는 JSON 한 건이다. 숫자는 `Flow-v1` 순서의 원래 측정값으로 넣는다. 실행 프로그램에서 학습 때와 같은 표준화를 적용한다. [숫자별 순서와 단위](../protocol/flow_features.schema.json)

```bash
export PYTHONPATH="$PWD/build-boosting-work/linux-deps:$PWD/build-b3-work/linux-deps"
aips_bundle="$PWD/build-b5-work/lightgbm-flow-v1-b5-1"
printf '%s\n' '{"feature_schema":"Flow-v1","features":[48.955,8,12,676,18012,84.5,1501.0,6.960285714285715,3.078,2,19,0,0,1,408.53845368195283,381738.3311204167]}' \
  | python3 "$aips_bundle/predict.py"
```

위 목요일 검증 표본의 점수는 `0.002400560443213493`이다. `suspicious`는 `score`가 `threshold` 이상일 때 `true`다.

```json
{
  "model_version": "lightgbm-flow-v1-b5-1",
  "feature_schema": "Flow-v1",
  "score": 0.002400560443213493,
  "threshold": 0.9758000793033347,
  "suspicious": false
}
```

입력의 버전, 숫자 개수 또는 타입이 다르거나 `NaN`, 무한대가 들어오면 오류 메시지를 반환하고 종료 상태를 `2`로 표시한다. Python 코드에서는 모델 폴더의 `predict.py`를 불러온 뒤 `SnapshotScorer(모델_폴더).predict(입력)`으로 같은 형식의 결과를 얻는다.

## 내보내기와 대조 재현

재현에는 수요일 학습과 목요일 검증만 담은 폴더를 사용한다. 내보내기는 B2 자료, LightGBM 모델과 목요일 점수의 해시를 확인하고 경고 기준을 다시 계산한다. 실행할 때마다 새 출력 경로를 지정한다.

```bash
export PYTHONPATH="$PWD/build-boosting-work/linux-deps:$PWD/build-b3-work/linux-deps"
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
aips_split=build-b4-work/validation-only-2026-11-29
aips_model=build-boosting-work/validation-2026-11-30
aips_selection=docs/lightgbm-selection-2026-11-30.json
aips_out=build-b5-work/lightgbm-flow-v1-b5-1-repeat
mkdir -p build-b5-work
python3 -m tools.b5_export \
  --splits-dir "$aips_split" --model-dir "$aips_model" \
  --selection "$aips_selection" --output-dir "$aips_out"
python3 -m tools.b5_verify \
  --bundle-dir "$aips_out" --b2-manifest build-b2-work/manifest-2026-11-27.json \
  --splits-dir "$aips_split" --model-dir "$aips_model" --selection "$aips_selection"
```

검증기는 저장소 밖에 복사한 모델 묶음을 새 Python 프로세스에서 실행한다. 목요일 원본 특징을 넣고 기존 점수와 경고를 대조한다. 같은 입력을 반복한 결과, 경고 기준과 정확히 같은 점수의 처리, 입력 오류의 종료 상태를 확인한다.

## 경고 시점 검토 — 2026-12-12

후속 [특징 추출 시점 비교 실험](snapshot-timing.md)에서는 원본 패킷으로 네 가지 입력 주기를 재현하고, 경고선 조정과 재학습의 효과를 따로 측정했다. 아래 표는 기존 주기의 결과다.

기존 LightGBM 경고선으로 수·목·금의 원본 특징을 다시 채점했다. 각 연결에서 `emitted_at_us`가 해당 연결의 마지막 `observed_at_us`보다 작은 입력만 조기 경고 기회로 셌다. 이는 입력이 준비된 시점 기준이며 실제 모델 실행 시간이나 전송 지연은 포함하지 않는다. [입력 발행 조건](../tools/b1_extract_features.py) · [연결별 최대 점수 집계](../tools/b4_evaluate.py)

| 자료 | 공격 연결 | 마지막 관측 전 입력이 있었던 연결 | 그때까지 경고한 공격 연결 | 정상 연결 오탐 |
| --- | ---: | ---: | ---: | ---: |
| 수요일 GoldenEye 학습 | 521 | 521 | 519 | 0 / 1,730 |
| 목요일 Brute Force 검증 | 19 | 19 | 12 | 17 / 7,697 |
| 금요일 DDoS 평가 | 1,611 | 0 | 0 | 1 / 2,235 |

금요일 DDoS는 연결당 입력이 한 번이었다. 1,482건은 시간 조건으로 마지막 관측 시각과 같거나 최대 1µs 뒤에 발행됐다. 129건은 약 120초 뒤 유휴 만료 때 발행됐다. 2초 조건은 패킷을 받을 때 검사한다. 따라서 이 표본에서 경고선만 바꿔서는 같은 연결의 마지막 관측 전에 경고할 수 없다. 여러 연결에 걸친 공격의 진행 중 경고 가능성은 별도로 측정해야 한다.

목요일 정상 입력에서 경고 기준 이상인 기록은 22개이고, 연결 단위로 중복을 제외하면 17건이다. 실시간 로그와 비교할 때는 경고를 센 단위를 함께 표시한다. [금요일 보정과 별도 자료 평가](ddos-threshold-transfer.md)

Python 테스트 140건을 통과했다. 독립 실행 묶음으로 목요일 입력 20,470건의 저장된 점수와 판정을 재현했다. IoT-23 평가도 기존 기록과 일치했다. 원본 패킷을 다시 추출하거나 모델을 재학습하지 않고 저장된 특징과 모델을 사용했다.

## 검증 결과 — 2026-12-02

Ubuntu WSL CPU에서 목요일 스냅샷 20,470개의 점수와 경고, 연결 7,716개의 집계를 재현했다. 새 프로세스에서 경고 기준과 같은 점수의 처리, 반복 결과와 잘못된 입력의 오류를 확인했다. Python `unittest` 121개가 통과했다. [LightGBM 검증 기록](lightgbm-b5-validation-2026-12-02.json) · [기존 XGBoost 독립 추론 기록](b5-validation-2026-11-30.json)

금요일의 고정 경고 기준에서 LightGBM은 DDoS 1,611건 중 0건을 탐지했고 정상 2,235건 중 1건을 오탐했다. 같은 금요일 연결에서 기존 XGBoost는 DDoS 121건을 탐지했고 정상 5건을 오탐했다. 두 경고 기준은 각각 목요일에 정했다.

금요일 LightGBM의 공격 최고 점수는 `0.973190`으로 경고 기준 `0.975800`보다 낮았다. XGBoost에서는 공격 121건이 자체 기준 `0.959887` 이상이었다. 금요일 점수의 순위 지표 ROC-AUC는 LightGBM `0.99345`, XGBoost `0.98950`이었다. [금요일 점수 분포와 집계](lightgbm-b5-validation-2026-12-02.json)
