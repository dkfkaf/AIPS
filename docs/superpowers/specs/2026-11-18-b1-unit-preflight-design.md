# B1 특징 계산 unittest 준비

사용자 승인 범위: 설명한 합성 통신의 16특징 테스트를 `unittest`로 진행한다. B0 미완료 상태의 **제한된 계산 검증 준비**이며, 실제 PCAP 읽기·라벨 결합·B1 완료·B2 이후를 승인한 것으로 확대하지 않는다. 기존 B0 파일과 IPS 엔진/룰/증거를 보존한다.

## 접근

손으로 지정한 파싱 후 IPv4 TCP/UDP 패킷 메타데이터를 작은 Python 참조 계산기에 전달한다. 손계산한 기대 벡터와 모든16항목을 대조한다. 원본 PCAP 파서를 추가하거나 기존 엔진의 AI 특징을 개발하는 접근은 이 범위를 넘으므로 선택하지 않는다. 실제 통신 파일을 읽는 검증은 B0 데이터 확보 후, Python/C++ 특징 동등성 실측은 C2다.

## 후보 계약

- `tools/flow_feature_preflight.py`: frozen PacketMetadata, frozen FeatureVector, extract_features(iterable). 한 양방향 Flow의 **지금까지 관측한 prefix**만 받는다. 혼합 tuple/프로토콜, idle120초 이상 경계는 오류로 거부한다. 그룹 분리/PCAP 파싱/라벨 조인은 하지 않는다.
- 16특징 순서와 단위는 PROJECT_SPEC §8.1. 개수/바이트/flag는 int, 평균·ms·rate는 float인 후보 참조 출력이다. 정식 float32/64 학습 스키마 확정은 후속 B1/B2에서 수행한다. 버전 `flow-v1-unit-preflight-1`은 실서비스/학습용 확정 스키마가 아니다.
- fwd는 첫 관측 source endpoint다. IP total length를 더하고 관측 재전송도 센다. TCP flag 비트마다 개별 계수한다. UDP TCP flag는0이며 모순된 TCP 메타데이터는 거부한다.
- duration은 관측 최소~최대 captureµs를 ms로 변환한다. 방향별 IAT는 음수 간격0, 마지막 시각은 역행하지 않고 간격 샘플은 후속 관측마다1 증가한다. 방향 패킷0/1개일 때 평균/IAT는0이다.
- 선택한 임시 최소 rate 분모는 **1µs = 1e-6초**다. 현재 캡처 정밀도에 맞춘 제안 값이며 후보 버전에 고정한다. 실제 분포 검증 후 변경되면 버전도 변경한다.
- 불량 주소·범위·형식·bool/float 정수 필드·미지원 프로토콜·잘린 IP 메타데이터는 ValueError. 잘못된 입력을 0벡터/정상 라벨로 바꾸지 않는다. raw packet 해석/체크섬 검증은 이 API의 책임이 아니다.

## 검증

기본3패킷(0초 A→B100 SYN,1초 B→A60 SYN+ACK,2초 A→B140 ACK)의 기대16벡터를 상수로 고정한다. 역방향 시작,UDP,0초,미세 시각,순서 역행,재전송,복합flag,FIN/RST 후유지,다른tuple,120초 경계,출력 순서/유한성,스냅샷 독립성,메타데이터 오류를 unittest로 검증한다. 기대값을 구현 함수로 계산하지 않는다. B0 기존18검사도 전체 unittest discover로 함께 실행한다.

실행 로그·RED/GREEN·보존 해시·실제/미실행 범위와 새 증거를 기록한다. 최종 독립 리뷰1회 후 중요 결함 수정은1회, 경미 항목은 기록한다. 자동 commit/push 없음.
