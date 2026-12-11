# Rust Flow 관찰 계약

PCAP·PCAPNG, 라이브 IDS, NFQUEUE 인라인 IPS는 공통 Rust `Engine`을 통해 패킷과 Flow를 관찰한다. Flow 추적의 요구사항은 기능 명세에, 이전 C++ A8 인터페이스는 비교 기준에 남아 있다. [기능 명세](../PROJECT_SPEC.md#f-02-연결별-flow-추적) · [C++ 비교 기준](../include/miniips/engine.hpp)

## 패킷 검사와 종료

| 인터페이스 | 관찰 시점과 결과 |
| --- | --- |
| `Engine::inspect(PacketEnvelope) -> Result<PacketResult, _>` | 입력 하나를 동기 처리한다. `PacketResult`는 패킷 번호, 입력 시각과 길이, watermark, 파싱된 헤더 메타데이터, Flow 관측, TCP 재조립 요약, 룰 판정, 오류 및 이번 검사에서 만료된 Flow를 소유한다. 검사 중에 빌려 쓴 원본 프레임과 페이로드는 반환값에 포함되지 않는다. |
| `PacketResult.flow` | `Some(FlowObservation)`은 현재 패킷을 반영한 `FlowSnapshot`, 이 패킷의 방향, 새로 생성됐는지를 담는다. `packet`이 있고 `flow`가 `None`이면 FlowTable 용량 때문에 추적하지 못한 패킷이다. 추적된 TCP만 재조립하며, 룰을 켠 경우 추적하지 못한 패킷도 패킷 범위 룰로 검사할 수 있다. |
| `PacketResult.expired` | 현재 검사에서 유휴 만료된 `FlowEnd`를 `flow_id` 오름차순으로 반환한다. 파싱 실패 시에도 watermark를 진행하고 만료를 처리한다. 이때 `parse_error`를 반환하며 `packet`과 `flow`는 비어 있다. |
| `Engine::finish(EngineEnd) -> FinishResult` | 첫 호출은 남은 Flow의 마지막 스냅샷을 `flow_id` 오름차순으로 반환하고 TCP 재조립과 룰 상태를 해제한다. 종료 사유는 `Eof`, `Stopped`, `Aborted`이며 치명적인 룰 상태 한도 오류를 기록했다면 `Aborted`로 확정한다. 반복 호출은 최초 종료 사유와 통계를 반환하며 `flows`는 빈 목록이다. 종료했거나 치명적인 룰 상태 한도 오류를 기록한 뒤에는 `inspect`가 오류를 반환한다. |
| `Engine::stats()` | 현재 누적 통계의 값 복사본을 반환한다. `flow.active`는 테이블 항목 수다. `finish`는 테이블을 순회만 하므로 종료 직전의 항목 수가 그대로 집계된다. TCP와 룰 상태는 해제되므로 각각의 `active_flows`와 현재 메모리 사용량은 0이다. `flow.expired`는 유휴 만료만 세며 `capture_complete`는 `Eof`로 종료했을 때만 참이다. |

파싱에 성공하면 유휴 Flow의 종료 처리를 먼저 수행하고 현재 Flow를 갱신한 뒤 TCP 재조립과 룰 검사를 한다. `FlowEnd`는 종료 사유, 최종 `FlowSnapshot`, `fwd`와 `bwd` 순서의 선택적 재조립 요약을 소유한다. 재조립에서 관측한 방향만 요약을 남긴다. 재조립 종료 사유는 유휴 만료에 `IdleTimeout`, 엔진 종료에 `CaptureEnd`를 사용한다. 요약에는 연속 구간·새로 이어진 구간·대기 중인 바이트의 길이와 관측된 문제 및 종료 상태가 담긴다. [엔진 결과 타입과 처리 순서](../rust/src/engine.rs) · [TCP 재조립 종료](../rust/src/reassembly.rs) · [패킷 범위 룰 테스트](../rust/tests/rules.rs)

## 방향별 통계와 관측 시각

| 필드 | 의미와 단위 |
| --- | --- |
| `key` | 두 IPv4 주소·포트 쌍을 주소, 포트 순으로 정렬하고 전송 프로토콜을 더한 양방향 키다. 같은 주소와 포트를 사용해도 TCP와 UDP는 별도 Flow다. |
| `first_source`, `fwd`, `bwd` | 처리 순서에서 처음 관측한 패킷의 출발지가 `fwd`를 정한다. 양쪽 주소와 포트가 같으면 항상 `fwd`다. 이후 더 오래된 패킷이 들어와도 방향은 유지된다. 실제 클라이언트·서버 역할은 별도 정보가 필요하다. |
| `flow_id` | `FlowTable` 인스턴스에서 1부터 증가한다. 만료 후 같은 키를 관측하면 새 ID가 부여된다. 실행을 넘겨 연결할 때는 캡처나 실행 식별자를 함께 사용한다. |
| `first_seen_us`, `last_seen_us` | 해당 Flow에서 관측한 입력 시각의 최솟값과 최댓값이다. 방향별 `last_seen_us`는 해당 방향의 최댓값이며 패킷이 없으면 `None`이다. 단위는 µs다. |
| `fwd.packets`, `bwd.packets`, `fwd.bytes`, `bwd.bytes` | 파싱에 성공해 추적된 패킷 수와 IPv4 `Total Length`의 합계다. 바이트 합계에는 IPv4 헤더가 포함되고 Ethernet 헤더는 제외된다. TCP 재전송도 패킷과 바이트 수에 포함된다. |
| `iat_sum_us`, `iat_samples` | 각 방향의 두 번째 패킷부터 `max(0, 현재 입력 시각 - 그 방향의 이전 최대 입력 시각)`을 더하고 샘플 수를 1 늘린다. 역행 패킷도 0µs 샘플로 집계하며 방향의 최대 시각은 유지한다. 첫 패킷은 간격 샘플을 만들지 않는다. |
| `syn_count`, `ack_count`, `fin_count`, `rst_count`, `psh_count`, `tcp_state` | TCP 플래그의 방향별 관측 횟수에 재전송도 포함된다. `tcp_state`는 관측한 SYN/ACK/FIN/RST에서 얻은 단순 상태다. UDP의 플래그 카운터는 0이고 `tcp_state`는 `None`이다. |

PCAP·PCAPNG와 라이브의 `captured_at_us`는 libpcap 캡처 시각이다. NFQUEUE에서는 사용자 공간 콜백에서 측정한 수신 시각을 `captured_at_us`와 `InlineReceipt.received_at_us`에 사용한다. 인라인의 IAT에는 사용자 공간까지의 전달 지연도 반영될 수 있다. [입력 변환](../rust/src/capture.rs) · [NFQUEUE 수신 시각](../rust/src/nfqueue.rs) · [인라인 검사와 수신 메타데이터](../rust/src/nfqueue/verdict.rs) · [방향별 통계와 검증](../rust/tests/flow.rs)

## Watermark, 용량과 만료

- Watermark는 지금까지 받은 입력 시각의 최댓값이다. Flow의 내부 활동 시각은 생성하거나 갱신할 때의 watermark다. 늦게 도착한 패킷은 아직 남아 있는 Flow의 활동을 현재 watermark에서 갱신할 수 있다. 같은 키가 이미 만료됐다면 빈 자리가 있을 때 새 Flow를 만들며, 스냅샷의 관측 시각에는 패킷 시각을 사용한다. `watermark - last_activity_us >= idle_timeout_us`일 때 만료하므로 경계에 도착한 패킷은 만료 대상 Flow를 되살리지 않는다. `Engine`은 입력이 없을 때 자체 타이머로 만료를 일으키지 않는다. [Flow 만료 구현](../rust/src/flow.rs) · [역행·경계 테스트](../rust/tests/flow.rs)
- `FlowTable::observe`와 `try_observe`는 먼저 만료를 처리한다. 그 뒤에도 테이블이 가득 차 있으면 새 키는 `rejected`를 1 늘리고 `Ok(None)`을 반환한다. 기존 키는 용량이 가득 찬 상태에서도 갱신할 수 있다. `find`는 소유 스냅샷을 복사해 주며, `visit`은 현재 구현에서 가장 오래전에 활동한 항목부터 공유 참조를 동기 전달한다. `Engine`은 내부 테이블을 공개하지 않으므로 엔진 소비자는 `PacketResult`와 `FinishResult`를 사용한다. [FlowTable 구현](../rust/src/flow.rs) · [오프라인 용량 테스트](../rust/tests/offline_cli.rs)
- `expire`와 `try_expire`는 가장 오래전에 활동한 Flow부터 제거 전에 콜백을 호출한다. `try_expire` 또는 `try_observe`에서 콜백이 오류를 반환하면 실패한 항목과 아직 방문하지 않은 항목은 남는다. 이전에 성공한 제거와 watermark 갱신은 이미 적용된 상태다. `try_observe`는 현재 패킷을 반영하기 전에 멈추며, 다음 만료 호출에서 실패한 항목을 다시 처리할 수 있다. 콜백에서 외부 출력을 일부 완료했다면 재시도에서 같은 Flow가 다시 전달될 수 있다. [만료 콜백 구현](../rust/src/flow.rs) · [실패와 재시도 테스트](../rust/tests/flow.rs)

## Flow-v1 특징과 후속 AI 연동

`PacketResult.flow`는 현재 패킷 반영 직후의 원시 통계를 제공하고 `FlowEnd`는 만료나 종료 시점의 최종 통계를 제공한다. 특징에 반영된 마지막 패킷 시각과 스냅샷 발행 시각은 각각 기록해야 한다. 예를 들어 유휴 만료는 마지막 패킷보다 뒤의 watermark에서 관측된다. 파싱 실패와 용량 부족은 관측 누락으로 처리하고, 실제로 비어 있는 방향의 카운터 0과 구분한다. [Flow-v1 오프라인 발행 계약](b1-offline-features.md) · [엔진 로그 발행](../rust/src/events.rs)

후속 C단계에서 오프라인 Python과 온라인 Rust의 방향, 단위, 특징 순서, 값이 없는 방향의 IAT 평균 0, 지속 시간 0의 rate 처리, 중간·최종 스냅샷 발행 조건을 맞춘다. C2에서는 고정 PCAP으로 값과 발행 시점을 대조한다. Rust의 16개 특징 생성과 Python UDS 추론 요청은 C단계 구현 범위다. [Flow 특징 명세](../PROJECT_SPEC.md#8-flow-특징-스키마와-데이터셋-전략) · [C2 구현 계획](../IMPLEMENTATION_PLAN.md#c2--rust-flow-특징-추출기와-비동기-ipc-클라이언트) · [현재 관찰 한계](known-limitations.md)
