# E2·E3 · 검토용 로그와 TCP 메모리 관리

2026-12-15 · [E1 분석](e1-logging-flow.md) · [E2 실측](e2-results.json) · [E3 실측](e3-results.json) · [비교 도구](../tools/e23_replay.py)

## 사용

AIPS.cmd에서 **파일 불러오기**로 PCAP을 새로 연다. 상단의 **PCAP 검토용**에 마우스를 올리면 최대 동시 연결, TCP 버퍼 사용량, 생략 건수와 진단별 횟수를 볼 수 있다. 기존 준비 구간과 검토 이력은 그대로 둔다. 새 PCAP 검토 ID는 입력 파일·룰·출력 해시를 함께 사용하므로 이전 메모가 자동으로 옮겨지지 않는다.

## E2

[로그 작성기](../rust/src/events/writer.rs)와 [이벤트 선택](../rust/src/events.rs)에서 직렬화와 이벤트 번호 부여 전에 걸러낸다. 오프라인 PCAP에 룰과 로그를 지정하고 AI를 끈 상태에서 `--log-profile review`를 쓸 수 있다. 기본은 전체 출력이다. 검토용은 모든 탐지 경고, 경고가 있거나 차단 판정이 난 패킷의 판정 한 번, 오류와 통계를 보존한다. 연결 시작·종료는 생략하고 파싱·재조립·연결 한도 진단은 사유별 첫 사례와 합계를 남긴다.

- 기존 schema_version 1에 log_profile=review-v1을 표시한다. event_id는 연속이며 source_event_id는 같은 설정의 전체 로그 기준이다. log_events_filtered는 의도한 생략 수이며 기록 실패·유실과 분리한다. [GUI](../desktop/src/events.rs)와 [Python](../review/events.py)에서 engine_error를 인식하고 최종 통계에 잡힌 연결 한도 오류의 중복 표시를 피한다.
- 기존 6개 캡처 2,352,359프레임에서 전체 2,194,258,351바이트, 검토용 9,432,541바이트였다. 7,808개 경고와 판정을 원본 행과 대조했다. E2는 이전 추적 한도에서 출력 정책만 바꾼 비교다. 경고 수와 검토 시간 감소를 뜻하지 않는다.

## E3

[GUI 재생](../desktop/src/import.rs)은 위 옵션에 `--max-flows 20000 --tcp-grow`를 더한다. [TCP 버퍼](../rust/src/reassembly.rs)는 방향별로 첫 데이터에 맞춰 보통 1 KiB부터 두 배씩 늘리고 수신 비트맵도 옮긴다. 예산이 부족하면 필요한 크기만 시도한다. 최대 깊이 64 KiB, 유휴 시간 120초, 버퍼 총 한도 128 MiB는 유지한다. 일반 CLI 기본값과 라이브·인라인 동작은 유지한다.

| 6개 구간 합계 | 기존 | GUI 신규 PCAP |
|---|---:|---:|
| Flow 추적 거절 패킷 | 44,963 | 0 |
| TCP 버퍼 거절 | 9,188 | 0 |
| Flow ID 없는 경고 | 98 | 0 |
| D1 패킷 룰 경고 | 7,808 | 7,808 |

최대 동시 추적은 11,936개, 구간별 TCP 버퍼 정점 중 최댓값은 47.2 MiB였다. 프로세스 전체 메모리와 구분한다. 2만 개·고정 할당 256 MiB 비교군에서 GoldenEye 구간만 2,698회 거절됐다. 경고와 판정의 번호, 판정의 stream_issues가 달라 이 차이를 실측 파일에 기록했다. 이 구간에서는 거절이 없는 512 MiB 대조군도 실행했다. 거절 없는 고정 할당 대조군과 새 방식의 모든 경고와 연결된 판정이 일치했다. 기존 설정과는 패킷 번호와 SID 조합을 비교했다.

## 재현과 한계

프로젝트 루트의 WSL에서 빌드한 Linux miniips와 E0 입력 6개, GNU time이 필요하다. 출력 경로에 기존 파일이 있으면 새 경로를 고른다. E3은 저장된 docs/e2-results.json과 대조한다.

```sh
python3 -B -m tools.e23_replay e2 build-e23-work/recheck-e2.json
python3 -B -m tools.e23_replay e3 build-e23-work/recheck-e3.json
cargo test --locked --manifest-path rust/Cargo.toml
cargo test --release --locked --manifest-path desktop/Cargo.toml -- --include-ignored
```

측정 당시 해시를 확인한 WSL 임시 입력 사본과 단계별 실행 파일을 사용했다. 최종 바이너리로 E2를 재실행하면 추가된 최대 동시 연결 통계 때문에 검토용 파일 크기가 조금 달라진다. 각 조건 1회이며 빌드와 겹친 시간이 있어 속도 개선율을 추정하지 않는다. 실제 차단·라이브 부하·사람의 검토 시간은 측정하지 않았다. 룰이나 AI를 변경하지 않았고 공격 미탐 해결을 주장하지 않는다.

GUI 테스트 11건 통과. 금요일 DDoS 원본을 새로 열어 294개 경고가 164개 검토 묶음에 모두 포함되는 것을 확인했다. 기존 D4 저장 표본은 211개 묶음이었다. 실제 검토 시간이나 판단 정확도를 측정한 결과는 아니다.
