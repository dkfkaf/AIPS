# Rust 엔진 오류와 로그 읽는 법

종료 코드와 표준 오류(`stderr`)를 먼저 확인한다. 코드 `0`은 정상 종료, `1`은 실행 실패, `2`는 명령 사용법 오류다. `--log -`를 쓰면 JSONL이 표준 출력(`stdout`)에 기록되고, `--log PATH`를 쓰면 지정한 새 파일에 기록된다. 아래 표의 콘솔 오류와 `logger_summary`는 표준 오류에서 찾는다. [종료 코드와 실행 예시](ips-test-guide.md#2-먼저-pcap으로-확인) · [CLI 구현](../rust/src/main.rs)

## 자주 보는 메시지

`engine_error` 행은 `error_domain`으로 발생 위치를, `reason`으로 오류 종류를, `message`로 상세 설명을 알려준다. [오류 이벤트 구현](../rust/src/events.rs)

| 콘솔에서 찾을 문구 | JSONL에서 찾을 값 | 뜻 | 먼저 볼 것 |
| --- | --- | --- | --- |
| `parse_error` | `event_type=parse_error` | 패킷 하나를 해석하지 못해 분석에서 건너뛰었다. 다음 패킷은 계속 처리한다. | `reason`과 해당 `packet_number`를 확인한다. `truncated_capture`라면 `captured_bytes`와 `original_bytes`를 비교한다. [파싱 오류 목록](../rust/src/packet.rs) |
| `flow_error`와 `reason=capacity_exceeded` | `error_domain=flow`, `reason=capacity_exceeded` | 추적 중인 통신이 한도에 도달해 새 통신을 등록하지 못했다. 패킷 자체는 패킷 범위 룰로 검사할 수 있다. | 실행의 `--max-flows`와 마지막 `stats` 행의 `flows_rejected`를 확인한다. [Flow 용량 처리](../rust/src/flow.rs) · [패킷 처리](../rust/src/engine.rs) |
| `detection_error` | `error_domain=detection`, `reason=state_limit` | TCP 스트림 룰의 상태 한도 오류로 실행이 중단됐다. | `message`를 읽는다. 메모리 한도 메시지라면 `--rule-state-bytes`와 `stats` 행의 `rule_peak_state_bytes`를 확인한다. [룰 오류 정의](../rust/src/rules.rs) · [탐지 오류 처리](../rust/src/engine.rs) |
| `capture_error` 뒤에 파일·장치·큐 관련 오류가 나옴 | 실행 중 오류가 기록된 경우 `error_domain=capture`, `reason=read_or_processing_failed` | 입력을 열거나 읽는 중, 또는 처리 중에 실행이 멈췄다. | `message`나 콘솔의 상세 문구를 확인한다. PCAP은 경로와 읽기 권한, 라이브는 장치 이름과 수집 권한, 인라인은 큐 번호와 다른 리스너의 사용 여부를 먼저 확인한다. [PCAP 입력](../rust/src/capture.rs) · [라이브 입력](../rust/src/live.rs) · [NFQUEUE 입력](../rust/src/nfqueue.rs) |
| `capture_error: Output stream failed.` | 실행 중 오류가 기록된 경우 `error_domain=capture`, `reason=read_or_processing_failed`, `message=Output stream failed.` | 콘솔 출력 또는 출력 마무리에 실패했다. | 출력을 받는 파이프나 리디렉션 대상이 닫혔는지 확인한다. 별도 JSONL의 기록 결과는 `logger_summary`를 함께 본다. [실행 종료 처리](../rust/src/capture_run.rs) |
| `queue_error: NFQUEUE close failed.` | `error_domain=nfqueue`, `reason=close_failed` | 실행이 끝날 때 큐 또는 연결을 닫는 시스템 호출이 실패했다. | 마지막 `stats` 행의 `queue_stats.close_errors`와 앞선 오류 메시지를 확인한다. [큐 정리](../rust/src/nfqueue.rs) · [종료 오류 기록](../rust/src/capture_run.rs) |
| `log_error` 또는 `logger_summary`의 `log_complete=0` | 기록 도중 오류가 나면 이후 행이 빠질 수 있음 | JSONL 출력 설정이나 기록에 문제가 생겼다. | 파일을 열지 못했다면 새 경로와 부모 폴더의 쓰기 권한을 확인한다. 기록 중 오류라면 출력 대상과 파일 크기 제한을 확인한다. [로그 쓰기와 종료](../rust/src/events/writer.rs) |

JSONL의 마지막 `stats` 행은 그 행을 만들 때의 집계다. 기록 마무리 결과는 표준 오류의 `logger_summary`에서 확인한다. `log_complete=1`이면 기록과 마무리를 완료했다. `io_errors`는 쓰기·마무리 오류 수이고, `dropped`는 앞서 기록이 실패한 뒤 생략된 이벤트 수다. [로그 집계](../rust/src/events/writer.rs) · [콘솔 요약 형식](../rust/src/capture_run/text.rs)

## 인라인 판정과 큐 통계

개별 패킷은 JSONL의 `event_type=verdict` 행을 찾는다. `queue_packet_id`는 큐가 부여한 번호다. `action=allow` 또는 `action=drop`과 함께 `verdict_sent=true`가 있으면 해당 판정 제출에 성공했다. 콘솔 형식에서는 `nfqueue_verdict`의 `sent=1`을 확인한다. [판정 이벤트](../rust/src/events.rs) · [콘솔 판정 형식](../rust/src/capture_run/text.rs)

| 마지막 `stats` 행에서 보는 값 | 뜻 |
| --- | --- |
| `run_complete`, `stop_reason` | 실행을 예정대로 마쳤는지와 멈춘 이유다. `run_complete=false`이면 앞선 오류를 확인한다. |
| `queue_stats.attempts`, `accepted`, `dropped`, `failed` | 커널에 판정을 보내려 한 횟수와 그 결과다. `failed`는 판정 제출 실패 수다. |
| `queue_stats.receive_errors`, `overflow_errors`, `close_errors` | 큐 수신 경로 오류, 그중 커널이 버퍼 부족을 보고한 오류, 큐 정리 오류의 수다. |

[인라인 통계 필드](../rust/src/events.rs) · [큐 오류 집계](../rust/src/nfqueue.rs)
