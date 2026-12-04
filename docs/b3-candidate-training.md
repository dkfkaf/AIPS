# B3 — 모델 후보 4종 학습

사용자가 승인한 네 후보는 모두 수요일 학습 데이터의 동일한 스냅샷 3,751개와 `Flow-v1` 입력 16개를 사용한다. 정답은 정상 0과 공격 1이다. 목요일의 20,470개 스냅샷은 검증 점수를 남기는 데 사용한다. 금요일 연결은 B4 최종 평가에 사용한다. [B2 분할과 클래스 분포](b2-data-splits.md)

| 후보 | 첫 학습 설정 |
| --- | --- |
| MLP | PyTorch CPU, 16→32→16→1, ReLU, dropout 0.1, Adam, 최대 80회, 10회 조기 종료 |
| 로지스틱 회귀 | scikit-learn, L2, LBFGS, 최대 1,000회 |
| 랜덤 포레스트 | scikit-learn, 트리 128개, 최대 깊이 8, 잎당 최소 4개 표본 |
| XGBoost | CPU, 트리 128개, 최대 깊이 3, 학습률 0.05 |

모델 입력은 B2에서 수요일 기준으로 표준화한 16개 특징이다. 시드 기본값은 42이고 학습은 CPU 단일 스레드다. MLP는 목요일 연결별 최대 의심 점수로 평균 정밀도(AP)를 계산한다. 이 값이 가장 높았던 학습 회차를 보관한다. B4에서 네 후보에 같은 오탐 한도를 적용해 모델 한 종과 경고 기준을 결정한다.

## 실행 및 산출물

기존 B2 출력과 학습 라이브러리가 필요하다. 실측은 Ubuntu WSL의 Python 3.12.3, PyTorch 2.15.0+cpu, scikit-learn 1.9.1, XGBoost CPU 3.4.1에서 실행했다. Windows에서는 SciPy 확장 로드가 시스템 정책에 걸려 WSL 환경을 사용했다. 학습 라이브러리의 전체 버전은 결과 보고서에 기록했다. 이 PC에서는 이미 준비한 환경으로 아래 명령을 실행할 수 있다.

```powershell
wsl.exe --cd /mnt/c/Users/purt1/OneDrive/Desktop/AIPS --exec env PYTHONPATH=build-b3-work/linux-deps:build-b3-work/linux-torch OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 python3 -m tools.b3_train_candidates --splits-dir build-b2-work/splits-2026-11-27 --output-dir build-b3-work/new-run
```

분할 보고서와 파일의 SHA-256을 대조한 뒤 학습한다. 결과 폴더에는 모델 4개, 후보별 목요일 점수 파일, 표준화 통계, 특징 스키마, 학습 설정과 검증 기록을 담은 `report.json`이 들어간다. 점수 파일의 캡처·연결·스냅샷 ID로 같은 행끼리 비교할 수 있다. 모델은 재로딩 후의 점수가 일치하는지 검사하며, scikit-learn 파일은 이번 실행에서 직접 저장한 로컬 파일만 읽는다.

실제 출력은 `build-b3-work/run-2026-11-28`에 있다. 네 모델은 각각 `mlp.pt`, `logistic_regression.joblib`, `random_forest.joblib`, `xgboost.json`으로 저장했다. MLP는 80회 학습했고 목요일 점검 지표가 가장 높았던 75회차를 저장했다.

단위 테스트 82개가 통과했다. 점수 81,880개가 해당 목요일 스냅샷 ID와 정답에 대응하고 모두 유한함을 검사했다. 금요일 파일이 없는 임시 입력 폴더에서 다시 실행했을 때 네 점수 파일의 SHA-256이 처음 실행과 각각 일치했다. XGBoost 모델 파일에서 트리 128개의 실제 최대 깊이가 3임을 확인했다. [실측 증거](b3-validation-2026-11-28.json)

## 검증 표본 해석

목요일 공격 19개는 한 공격 실행의 연결이다. 모델 간 한 건 차이는 공격 탐지율 약 5.3%p에 해당한다. B4에서는 같은 오탐 한도에서 탐지 건수를 비교하고, 차이가 작으면 CPU 처리 시간과 모델 복잡도를 함께 본다.
