# AIPS 부스팅 후보 추가 비교

B2의 수요일 학습과 목요일 검증을 사용한다. 기존 깊이 3 XGBoost를 다시 불러오고 LightGBM, CatBoost, HistGradientBoosting, AdaBoost를 새로 학습한다. 모든 후보에 같은 표준화 `Flow-v1` 특징 16개를 입력한다.

새 후보는 CPU 단일 스레드와 기존 학습 시드를 사용한다. 트리 깊이는 최대 3, 학습 반복은 최대 128로 잡는다. 트리 기반 그래디언트 부스팅은 학습률 0.05, AdaBoost는 가중치 갱신에 사용하는 학습률 1.0의 고정 설정으로 비교한다. 각 모델을 저장한 뒤 다시 불러와 검증 점수를 대조한다.

연결별 가장 높은 스냅샷 점수를 사용한다. 모델마다 정상 오탐 최대 31건에서 공격을 가장 많이 탐지하는 경고 점수를 목요일에 찾고, 탐지 건수가 같으면 정상 오탐이 적은 점수를 고른다. 모든 모델의 추론 시간은 같은 CPU 실행에서 잰다.

## 목요일 검증 결과 — 2026-11-30

수요일 스냅샷 3,751개로 학습했고, 목요일 스냅샷 20,470개를 공격 연결 19개와 정상 연결 7,697개로 집계했다. 표의 p95는 회차마다 예열한 뒤 단건 호출 256개를 측정하고, 세 회차의 p95 중 중앙값을 기록했다. AP는 경고 점수 전 범위의 평균 정밀도다.

| 모델 | 공격 탐지 / 19 | 정상 오탐 / 7,697 | 경고 점수 기준 | AP | 단건 p95 | 1,024건 배치 중앙값 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LightGBM | **12** | **17** | 0.9758000793 | **0.2555** | **0.089ms** | 2.045ms |
| HistGradientBoosting | 12 | 27 | 0.9782604367 | 0.1631 | 3.985ms | 5.889ms |
| XGBoost | 12 | 31 | 0.9598865509 | 0.1488 | 0.624ms | 1.310ms |
| AdaBoost | 5 | 11 | 0.5839248471 | 0.1483 | 31.537ms | 21.565ms |
| CatBoost | 0 | 0 | 경고 없음 | 0.0549 | 0.230ms | 0.875ms |

LightGBM과 HistGradientBoosting은 XGBoost와 같은 수의 공격을 탐지했다. LightGBM의 정상 오탐은 XGBoost보다 14건 적었고, 같은 CPU 측정에서 단건 p95가 가장 짧았다. CatBoost는 정상 오탐 31건 이내에서 공격을 탐지하는 경고 점수를 찾지 못했다. 공격 연결 19건은 하나의 목요일 공격 실행에서 나왔으므로 순위는 이 검증 표본과 고정 설정에 해당한다.

## 재현

Ubuntu WSL에서 B3의 CPU 패키지와 추가 실험 폴더의 [LightGBM 4.6.0](https://pypi.org/project/lightgbm/4.6.0/), [CatBoost 1.2.10](https://pypi.org/project/catboost/1.2.10/)을 사용한다. CatBoost를 실행하는 환경에는 pandas, python-dateutil, six도 설치한다. 학습·검증 전용 폴더와 새 출력 경로를 지정한다.

```bash
export PYTHONPATH="$PWD/build-boosting-work/linux-deps:$PWD/build-b3-work/linux-deps"
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
python3 -m tools.compare_boosting \
  --splits-dir build-b4-work/validation-only-2026-11-29 \
  --b3-dir build-b3-work/run-2026-11-28 \
  --b3-evidence docs/b3-validation-2026-11-28.json \
  --output-dir build-boosting-work/validation-repeat
```

실험 폴더에 네 새 모델과 기존 XGBoost 사본, 특징 스키마와 학습 표준화 값, 모델별 검증 점수, `report.json`을 저장한다. 보고서에는 모델 설정, 학습에 걸린 시간, 파일 해시, 검증 혼동 행렬, AP·PR-AUC·ROC-AUC와 추론 시간 원측정값을 담는다.

이번 실험 파일은 `build-boosting-work/validation-2026-11-30/`에 있다. 새 Python 프로세스에서 다섯 파일을 다시 불러와 모델별 목요일 점수 20,470개와 연결 단위 집계가 일치하는 것을 확인했다. 전체 Python `unittest` 120개가 통과했다. [비교 실행 코드](../tools/compare_boosting.py)
