# C1 · Python 추론 서버

기존 LightGBM을 한 번 불러와 로컬 Unix 소켓으로 들어오는 연결 통계 16개를 채점한다. 서버는 점수와 경고 여부만 반환한다. 모델을 다시 학습하거나 패킷을 차단하지 않는다.

```text
Python 검증 클라이언트             Python 서버
       │                             │
       ├── 요청 ID와 통계 16개 ──────▶│ C0 형식 검사
       │                             │ B5 순서 정렬 → 표준화 → LightGBM
       │◀── 같은 ID와 점수·경고 ──────┤
       └── 다음 요청 ────────────────▶│ 같은 모델 재사용
```

[서버 코드](../miniips_ai/server.py) · [소켓 테스트](../tests/test_ai_server.py) · [C0 메시지 규격](c0-ai-protocol.md) · [B5 모델](b5-standalone-inference.md)

## 직접 실행

Ubuntu 24.04 또는 WSL의 저장소 루트에서 일반 사용자로 실행한다. Python 3.12, JSON Schema 2020-12를 지원하는 `jsonschema`, NumPy 2.5.5와 LightGBM 4.6.0을 사용했다. 아래는 현재 작업 폴더의 B5 의존성과 검증된 모델 묶음을 사용하는 명령이다. 빌드 산출물은 Git에 포함되지 않는다. 다른 환경에서는 검증된 B5 묶음과 그 안의 `requirements.txt`에 맞는 환경을 준비한다.

```bash
export PYTHONPATH="$PWD/build-boosting-work/linux-deps:$PWD/build-b3-work/linux-deps:$PWD/build-b3-work/linux-torch"
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
python3 -m miniips_ai.server --model-dir build-b5-work/lightgbm-flow-v1-b5-1
```

`miniips_ai INFO ready`가 나오면 두 번째 터미널에서 같은 폴더로 이동해 아래 예제를 실행한다. 클라이언트는 Python 표준 라이브러리만 사용한다.

```bash
python3 - <<'PY'
import json, os, socket
from pathlib import Path

request = json.loads(Path("protocol/ai.examples.json").read_bytes())["request"]
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(3)
    client.connect(f"/run/user/{os.geteuid()}/miniips-ai.sock")
    client.sendall(json.dumps(request).encode() + b"\n")
    with client.makefile("rb") as replies:
        print(json.loads(replies.readline(16384)))
PY
```

이 요청의 실제 점수는 약 0.001302이고 `suspicious`는 거짓이다. 예제 파일에 함께 들어 있는 성공 응답은 경고선 동점 검사용이다. 첫 터미널에서 Ctrl+C로 종료한다.

기본 경로는 `/run/user/<uid>/miniips-ai.sock`이다. 런타임 디렉터리가 없으면 Linux 파일시스템에서 `mktemp -d`로 전용 디렉터리를 만들고 서버의 `--socket`과 클라이언트의 경로를 같은 절대 경로로 지정한다. 서버는 소유자가 다르거나 권한이 0700이 아닌 디렉터리, 심볼릭 링크, 이미 존재하는 소켓과 파일을 거부한다. 소켓은 0600으로 생성한다. 정상 종료와 SIGINT·SIGTERM에서 자신이 만든 소켓만 지운다. 강제 종료 후 파일이 남았다면 기존 프로세스의 사용 여부를 확인하고 새 경로로 시작할 수 있다.

## 처리 규칙

- 검증된 B5 매니페스트의 SHA-256과 특징 순서가 일치해야 한다. B5 로더가 파일 해시, 모델 구조, 표준화 값과 라이브러리 버전을 추가 확인한다. 시작 검사에 실패하면 소켓을 열지 않는다.
- 최대 16개 클라이언트의 입출력을 비동기로 처리한다. 모델 추론은 한 번에 한 건씩 수행한다. 같은 연결의 여러 요청은 순서대로 응답한다.
- LF를 포함한 한 줄의 상한은 16,384바이트다. 다음 요청을 30초간 보내지 않은 연결은 닫는다. 첫 바이트 이후 한 줄 수신과 응답 쓰기 대기에 각각 100ms 제한을 둔다. C2의 전체 요청 마감은 클라이언트에서 별도로 관리해야 한다.
- 잘못된 형식과 초과 입력은 해당 연결만 종료한다. 읽다가 연결이 끊긴 입력은 채점하지 않는다. 추론 실패 또는 모델의 잘못된 반환값은 동일한 식별자와 `status=error`, `error_code=inference_failed`로 반환한다. 정상 판정으로 대체하지 않는다.

## 검증

```bash
python3 -m unittest discover -s tests -p test_ai_server.py -v
```

소켓 권한과 파일 보존, 시작 실패, 분할 수신, 한 번에 여러 요청, 16 KiB 경계, 중간 단절과 재접속, 동시 접속 제한, 잘못된 요청과 모델 오류 후 복구를 확인한다. 실제 묶음이 있을 때는 별도 서버 프로세스에서 경고선 미만과 정확히 같은 두 입력을 검증하고 SIGTERM과 SIGINT로 각각 종료한 뒤 소켓 정리를 확인한다. 검증된 묶음이 없는 CI에서는 이 실모델 테스트 한 건만 건너뛴다.

2026-12-12 WSL에서 [목요일 기본 주기 입력](snapshot-timing.md) 20,470개를 한 연결로 순차 전송했다. 각 입력의 표본·연결·스냅샷 식별자로 B5 검증 당시 저장한 점수와 대조했다. 저장된 특징에는 전송 프로토콜이 없어 시험 메시지의 `protocol`은 `tcp`로 고정했다. 이 필드는 모델의 입력 16개에 포함되지 않는다. UDP 요청 처리는 별도 소켓 테스트에서 확인했다.

| 측정 항목 | 결과 |
| --- | ---: |
| 점수와 경고가 모두 일치한 요청 | 20,470 / 20,470 |
| 공격 탐지 | 12 / 19 |
| 정상 오탐 | 17 / 7,697 |
| 왕복 시간 중앙값 | 0.77ms |
| 왕복 시간 95백분위 | 1.39ms |
| 최대 왕복 시간 | 11.38ms |
| 100ms 초과 | 0건 |

왕복 시간은 Python 클라이언트가 미리 직렬화한 한 줄을 보내기 직전부터 응답 한 줄을 다 읽을 때까지다. 응답 검증과 Rust 패킷 처리, 대기열, 다중 클라이언트 부하는 포함하지 않았다. Rust 엔진과 연결한 결과와 측정 범위는 [C2~C4 검증 기록](c2-c4-integration.md)에 있다.
