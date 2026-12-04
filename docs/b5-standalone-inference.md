# B5 — LightGBM 모델 내보내기와 독립 추론

`build-b5-work/lightgbm-flow-v1-b5-1/`은 LightGBM 검증용 실행 묶음이다. 연결에서 집계한 숫자 16개를 받아 점수와 경고 여부를 돌려준다. 목요일 정상 오탐 한도 **31건**에서 공격 12건을 탐지하고 정상 17건을 오탐한 경고 기준 `0.9758000793033347`을 적용한다. 실행 모드는 `shadow`다. 최종 모델 교체와 이전 모델 파일 정리는 금요일 결과 확인 후 결정한다. [선택 기준과 해시](lightgbm-selection-2026-11-30.json)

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

## 검증 결과 — 2026-12-02

Ubuntu WSL CPU에서 목요일 스냅샷 20,470개의 점수와 경고, 연결 7,716개의 집계를 재현했다. 새 프로세스에서 경고 기준과 같은 점수의 처리, 반복 결과와 잘못된 입력의 오류를 확인했다. Python `unittest` 121개가 통과했다. [LightGBM 검증 기록](lightgbm-b5-validation-2026-12-02.json) · [기존 XGBoost 독립 추론 기록](b5-validation-2026-11-30.json)

금요일의 고정 경고 기준에서 LightGBM은 DDoS 1,611건 중 0건을 탐지했고 정상 2,235건 중 1건을 오탐했다. 같은 금요일 연결에서 기존 XGBoost는 DDoS 121건을 탐지했고 정상 5건을 오탐했다. 두 경고 기준은 각각 목요일에 정했다.

금요일 LightGBM의 공격 최고 점수는 `0.973190`으로 경고 기준 `0.975800`보다 낮았다. XGBoost에서는 공격 121건이 자체 기준 `0.959887` 이상이었다. 금요일 점수의 순위 지표 ROC-AUC는 LightGBM `0.99345`, XGBoost `0.98950`이었다. [금요일 점수 분포와 집계](lightgbm-b5-validation-2026-12-02.json)
