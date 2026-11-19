# 16특징 계산 unittest 준비 결과

2026-11-18 사용자 unittest 진행 지시에 따라 합성 통신 메타데이터의 계산을 검증했다. **신규20개 + 기존 B0 18개 = 전체38개 통과, 실패/skip0**. 이는 제한된 선행 준비다. B0 원본 PCAP·라벨 결합 검증과 B1 전체 완료 조건은 남아 있다.

## 실행

WSL/Linux의 저장소 루트에서 Python3.10 이상(실행 환경3.12)을 사용한다. 추가 패키지·pytest·데이터셋은 필요하지 않다.

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

구현: [계산기](../tools/flow_feature_preflight.py), [unittest](../tests/test_flow_feature_preflight.py), [실행 증거](b1-unit-preflight-validation-2026-11-18.json). `PacketMetadata`는 시각µs·IPv4 주소/포트·TCP/UDP·IP total length·TCP flags를 가진다. `extract_features()`는 한 Flow의 지금까지 관측한 메타데이터만 받고, 변경 불가능한 FeatureVector를 반환한다. `as_dict()`는 독립된 복사본이다.

## 손계산 정답

| 시각 | 방향 | IP 전체 길이 | TCP flags |
| --- | --- | ---: | --- |
| 0초 | A→B | 100 | SYN |
| 1초 | B→A | 60 | SYN+ACK |
| 2초 | A→B | 140 | ACK |

| 출력 항목 | 기대값 |
| --- | --- |
| duration_ms | 2000.0 |
| fwd_packets / bwd_packets | 2 / 1 |
| fwd_bytes / bwd_bytes | 240 / 60 |
| fwd_pkt_len_mean / bwd_pkt_len_mean | 120.0 / 60.0 |
| fwd_iat_mean_ms / bwd_iat_mean_ms | 2000.0 / 0.0 |
| SYN / ACK / FIN / RST / PSH | 2 / 2 / 0 / 0 / 0 |
| packets_per_second / bytes_per_second | 1.5 / 150.0 |

기대값은 구현 함수를 호출해서 만들지 않고 손계산 상수로 고정했다.

## 확인한 상황

- 16개 전체 정답, 순서·버전·유한성, 출력에 IP/정답 라벨이 없는지 확인.
- 첫 관측 방향을fwd로 사용. 주소 정렬과 실제 client/server 역할을 가정하지 않음.
- UDP flag0, 단일/일방향·동시각·1µs 통신, 음수 간격0·시각 역행 방지.
- 반복 관측 패킷은 다시 집계, 복합flag는 각 bit를 집계, FIN/RST 이후 idle창 내 tuple 유지.
- 중간 결과를 만든 뒤 입력에 패킷을 추가해도 이전 결과가 변경되지 않음.
- 다른 tuple/프로토콜은 합치지 않고 거부. idle120초 경계에서 거부하고 caller가 Flow를 나누도록 함. 전체 기간이120초를 넘더라도 활동 간격이120초 미만이면 계속 계산.
- 빈 입력·잘못된 주소/숫자·IPv6/미지원 프로토콜·IP 최소길이 미달·TCP flag 모순 등은 오류로 거부.

정수는 타입과 값이 정확히 일치해야 한다. 소수 비교의 허용 오차는 절대1e-9/상대1e-12다. 기대값은 계산기에서 생성하지 않고 테스트에 직접 명시했다.

## 후보 계산 규칙과 한계

버전은 `flow-v1-unit-preflight-1`이다. 속도 계산의 임시 최소 분모는1µs(1e-6초)로 고정했다. duration/IAT는ms, 속도는초 기준이다. 관측 순서에서 방향별 음수 간격은0이며 last time은 뒤로 가지 않는다. 개수/바이트/flag는int, 평균·시간·속도는float인 참조 출력으로, 학습 tensor의 최종 dtype까지 확정한 것은 아니다.

입력은 **이미 파싱되었다고 가정한 합성 메타데이터**다. raw PCAP 읽기·Ethernet/IP/TCP/UDP 헤더 파싱·체크섬·실제 공격/정상 라벨 조인·전체 Flow 테이블·메모리 포화·동시성은 이번 검사 범위 밖이다. 중간 결과는 호출자가 관측한 prefix를 전달하는 방식이며 시간 기반 발행 스케줄러를 구현하지 않았다. C++ 엔진과16특징 실측 동등성은 C2에서 검증한다.

정확한 B0 남은 조건은 [데이터 카드](ai-data-card.md)에 보존되어 있다. 이 테스트 통과로 실제 데이터의 정답 품질이나 AI 탐지 성능을 주장하지 않는다. 모델·scaler·train/test 분할·C++ AI 출력은 생성하지 않았다.
