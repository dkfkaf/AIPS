# AIPS 라이브러리 리팩토링 최초 검토 — 2026-11-29

**검토 결론.** 기존 fmt로 시각 출력은 작게 줄일 수 있다. 성능 개선의 우선 후보는 Flow 만료 인덱스다. 기존 파이프라인의 동시 Flow 수가 많을 때 전수 순회 비용이 드러났다. Vectorscan은 많은 룰에서 따로 비교할 가치가 있고, 현재 요구사항을 모두 지키는 어댑터와 빌드를 포함하면 코드가 늘어날 것으로 예상한다.

이 문서는 승인 전 조사 및 기준 측정 결과다. 기준은 작업 트리의 C++20 코드와 로컬 Release 빌드다. Git의 기준 커밋은 `ab0d307`이며 앞선 작업이 반영된 변경 상태에서 측정했다. 실제 리팩토링은 이 보고서에 대한 사용자 승인 후 라이브러리별로 적용한다.

## 라이브러리별 최초 보고

물리 줄 수에는 빈 줄과 주석이 포함된다. 표의 삭제·추가는 조사한 변경안의 추정치이며 실측 절감량은 승인 후 diff로 확인한다. 외부 라이브러리 본체는 제외하고 AIPS에서 관리할 어댑터, 패치, 스키마, CMake 및 CI는 추가량에 포함했다. 추가 회귀 테스트는 실행·빌드 코드와 구별해 표 아래에 따로 추정했다. 한 파일이 여러 변경에 해당하므로 행별 기존 줄 수는 합산하지 않는다.

| 라이브러리 | 대상 파일 및 함수 | 기존 코드량 | 제거 예상 코드량 | 추가 예상 코드량 | 기능 차이 | 위험 요소 | 도입 권장 여부 |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| PcapPlusPlus 26.07 · 파서 | `src/packet_parser.cpp`의 `validate_packet_layout()`, `parse_packet()` | 파일 208줄, 사전 검사 약 77줄 | 타이핑 정리 후보 6–9줄 | 6–11줄, 새 의존성 0 | Ethernet·IPv4·UDP 라이브러리 검사가 AIPS의 세분화된 오류를 그대로 표현하기 어려움 | 오류 우선순위, 비정렬 바이트, 입력 버퍼 소유권 | 현재 부분 통합 유지. 필드 접근 정리는 별도 이득을 확인할 때 검토 |
| PcapPlusPlus 26.07 · 라이브 수집 | `src/live_pcap_source.cpp`의 `Impl`, `run()`, `snapshot_stats()` | 파일 136줄 | 초기화 일부 26줄, 전체 어댑터 약 95–105줄 | 초기화 일부 41–82줄, 전체 85–165줄. 패치·어댑터·빌드 포함 | 원래 길이, 양수 활성화 경고, 통계 실패, 유휴 종료의 계약 차이 | upstream 패치 유지, 수신 루프와 통계 오류의 회귀, 종료 순서 | 두 범위를 모두 검토한 결과 현재 libpcap 유지 권장 |
| Boost.MultiIndex 1.83 | `src/flow_table.cpp`의 `expire()`, `observe()`, `find()`, `visit()` 및 `flow_table.hpp` 저장소 | 278줄 | 20–28줄 | 34–48줄 | 해시 조회와 만료용 두 번째 인덱스를 같은 항목에 유지 | 만료 콜백 순서·예외, 인덱스 갱신 비용·RSS | **성능 개선 검증 1순위** |
| Abseil `HashOf()` | `src/flow_table.cpp`의 `mix_hash()`, `FlowKeyHash::operator()` | 대상 약 13–14줄, 파일 220줄 | 13–14줄 | 8–10줄 | 해시 결합을 라이브러리로 이전. 키 동등성은 모든 필드로 비교 | 반복 순서가 바뀔 수 있음. Flow ID를 해시값으로 대체하면 안 됨 | 단독 의존성은 보류. 컨테이너 변경과 함께 재평가 |
| Abseil `flat_hash_map` | TCP 재조립의 Flow 상태와 룰 엔진의 Flow별 캐시. Boost와 동일 저장소에 중복 적용하지 않음 | TCP 구현·헤더 489줄, 룰 엔진 구현·헤더 303줄 | 5–9줄 | 10–16줄 | 평면 슬롯 배치, 재해시 시 참조·포인터 무효화, `erase(iterator)` 반환형 차이 | 예외 안전성, 수명, 큰 값 타입의 RSS | 성능과 실패 동등성 근거가 확보될 때까지 보류 |
| Vectorscan 5.4.14 | `src/rule_engine.cpp`의 `last_match()`, `evaluate()`, `src/rule_loader.cpp` 실패표, `Rule::failure` | 대상 파일·헤더 557줄, 직접 교체 56줄 | 약 56줄 | 100–170줄. C++ 85–140줄, 빌드·CI 15–30줄 | 여러 리터럴 동시 검색. 콜백 결과를 관련 범위와 룰 순서에 맞게 따로 해석 | 마지막 일치·재전송 판정·조기 종료·CPU·메모리·컴파일 실패 | **다수 룰에서 성능 확인 후 조건부 검토** |
| JSON Schema Validator 2.4.1 | `src/rule_loader.cpp`의 `parse_rule()`, `load_rules()` | 파일 204줄, 구조·필드 검증 후보 약 98줄 | 25–50줄 | 63–110줄. C++ 18–35줄, 스키마 35–55줄, 빌드 10–20줄 | 스키마 검증과 기존 검증 순서·문자열 바이트 길이의 의미가 다름 | 첫 오류가 달라질 수 있음. 정수 범위·Enum 변환 보완 필요 | 런타임 도입 보류 |
| fmt 9.1.0 · chrono | `src/event_logger.cpp`의 `timestamp()` | 함수 17줄, 파일 269줄 | 약 6줄 | 약 4–5줄, 새 빌드 설정 0 | 날짜·범위 검사는 C++20으로 유지하고 하루 안의 시간을 fmt `%T`로 포맷 | 6자리 소수초·UTC·최대 날짜를 바이트 단위 확인 | **작고 독립적인 변경으로 권장** |

채택 후보에서 더해지는 회귀 테스트의 예상 규모는 fmt 12–24줄, Flow 인덱스 40–80줄, Vectorscan 70–140줄이다. 라이브 호환 패치까지 시험할 경우 초기화 일부 20–40줄 및 전체 대체 40–80줄의 검증 코드가 추가될 수 있다. 실제 변경 보고에는 이 줄 수도 함께 집계한다.

## API 차이가 설계에 미치는 영향

- **패킷 파서.** Packet++는 IPv4 주소, TCP·UDP 포트, TCP SEQ·ACK와 플래그 필드를 읽는다. TCP 데이터 오프셋은 이미 `TcpLayer::isDataValid()`와 `getHeaderLen()`을 사용한다. EtherType·IPv4 버전/IHL·전체 길이·단편화·예약 플래그는 AIPS 검사 순서에 반영된다. `IPv4Layer::isDataValid()`는 버전과 최소 IHL을 검사하지만 전체 길이와 단편화까지 분류하지 않는다. UDP 검사 함수는 최소 크기를 확인하며 AIPS는 광고한 UDP 길이까지 대조한다. 라이브러리의 구조체나 getter로 안전하게 옮길 필드는 바이트 순서·경계 확인을 동반해 검토하되, 빌린 입력에 소유권을 가진 계층 객체를 직접 만들면 버퍼 해제 문제가 생긴다. IPv4 범위를 한정한 span에서 헤더 길이를 제외해 페이로드를 만들고 기존 `ParsedPacket`과 재조립 엔진에 전달한다. 최종 IP 문자열 출력은 이미 Common++를 사용한다. [현재 파서](../src/packet_parser.cpp) · [IPv4 검사](https://github.com/seladb/PcapPlusPlus/blob/v26.07/Packet%2B%2B/header/IPv4Layer.h#L626) · [UDP 검사](https://github.com/seladb/PcapPlusPlus/blob/v26.07/Packet%2B%2B/header/UdpLayer.h#L96) · [Layer 수명](https://github.com/seladb/PcapPlusPlus/blob/v26.07/Packet%2B%2B/src/Layer.cpp#L12)
- **EtherType·플래그·페이로드의 구체 후보.** `EthLayer::isDataValid()`는 일반 Ethernet II를 검사한다. AIPS는 헤더 길이와 IPv4 EtherType `0x0800`을 확인해 별도 오류로 분류한다. Ethernet/IPv4 헤더를 크기 검사 후 packed 타입으로 복사하면 일부 바이트 읽기를 옮길 수 있다. 이 경우에도 IPv4 전체 길이 대조·예약 플래그 검사·UDP 길이 일치 판단은 남는다. TCP 플래그는 `getTcpHeader()`의 필드를 기존 8비트 형식으로 조합한다. `getLayerPayload()`와 길이 getter를 쓰려면 빌린 바이트 span으로 변환해야 하므로 현재 범위 산출 한 줄보다 간결해지는지 확인이 필요하다. [Ethernet 구현](https://github.com/seladb/PcapPlusPlus/blob/v26.07/Packet%2B%2B/src/EthLayer.cpp) · [TCP API](https://pcapplusplus.github.io/api-docs/v26.07/classpcpp_1_1_tcp_layer.html)
- **Packet++의 디코딩 비용.** 버전 26.07의 `parseUntil`은 종료 범위에 든 계층 다음을 한 번 해석한 뒤 결과에서 제거한다. 일부 포트에서 합성 입력으로도 추가 DNS 진단 출력이 관찰됐다. 성능 측정에서는 Flow 수에 따라 이 동작이 섞이지 않도록 포트 범위를 고정했다. 전송 계층 직후에 멈추는 upstream 옵션은 별도 성능 후보로 볼 수 있다. 라이브러리 진단 출력까지 호환성을 검증한 뒤 판단한다. [Packet++ 파싱 루프](https://raw.githubusercontent.com/seladb/PcapPlusPlus/v26.07/Packet%2B%2B/src/Packet.cpp)
- **라이브 수집과 파일 읽기.** PcapLiveDevice는 두 길이 중 캡처 길이만 콜백으로 넘긴다. 장치 활성화의 양수 경고를 오류로 처리하며, 통계 API는 실패 시 로그만 남긴다. 현재 AIPS는 idle 상태에서도 종료 요청을 확인하고 수집·통계 오류를 서로 다른 위치에서 보고한다. 콜백 어댑터로 누락된 길이·경고·오류를 복구하기 어렵고, 서브클래스에서 직접 libpcap으로 열고 대기하면 현재 코드가 다시 필요하다. 최소 upstream 설계는 수신 전용 열기, 경고·길이·통계 결과 전달, 수신 대기·예외 반환 계약을 제공하는 것이다. 초기화만 옮겨도 수집·통계 코드는 남는다. 파일 읽기도 Pcap++의 정상 EOF·일부 잘린 레코드가 같은 반환값이어서 기존 libpcap 오류 구분을 유지하는 편이 적합하다. [Pcap++ 라이브 구현](https://github.com/seladb/PcapPlusPlus/blob/v26.07/Pcap%2B%2B/src/PcapLiveDevice.cpp) · [AIPS 검증](test-plan.md)
- **Flow 만료.** `hashed_unique(FlowKey)`와 `ordered_non_unique(last_activity)`로 조회와 만료 탐색을 분리한다. 만료가 없는 경우 맨 앞 한 항목을 확인하고, 만료가 있으면 해당 구간만 처리할 수 있다. 타임스탬프 순위가 실제로 바뀌는 갱신은 비용이 생기며 인덱스 링크가 늘어난다. `watermark`가 감소하지 않으므로 해시+순서 인덱스로 이동을 상수 시간에 처리하는 설계도 비교할 가치가 있다. 검사와 통계 갱신이 끝난 값으로 `replace`하고, 만료 콜백 성공 후 해당 항목을 제거한다. Engine의 출력은 Flow ID로 정렬되지만 직접 콜백 순서는 달라질 수 있다. 동시 만료에서 예외가 났을 때 어떤 항목들이 남아야 하는지 기존 계약을 검증한다. [현재 FlowTable](../src/flow_table.cpp) · [Boost 인덱스와 replace/modify 보장](https://www.boost.org/doc/libs/1_83_0/libs/multi_index/doc/reference/ord_indices.html)
- **Abseil.** `HashOf`에는 FlowKey 전체 필드를 넣고 실제 키의 동등성을 유지한다. 평면 맵은 재해시 때 슬롯 주소를 유지하지 않으며 upstream 헤더에 예외 안전성 보장이 없다. 재조립이 노출하는 바이트는 별도 배열에 있지만 Flow 엔트리 주소, 반복자, 종료 콜백의 참조와 메모리 관리 방식은 재검증해야 한다. 평면 맵 변경만으로는 현재 Flow 만료 전수 순회가 사라지지 않는다. [Abseil 해시](https://abseil.io/docs/cpp/guides/hash) · [컨테이너](https://abseil.io/docs/cpp/guides/container) · [공식 구현](https://github.com/abseil/abseil-cpp/blob/master/absl/container/flat_hash_map.h)
- **Vectorscan.** `hs_compile_lit_multi()`로 대소문자를 구분하는 리터럴을 컴파일한다. 활성 Packet·Stream 룰을 구분해 Block DB로 구성하고, 종료 오프셋과 리터럴 길이로 일치 범위를 얻는다. Stream은 기존 재조립이 제공하는 현재 패킷 범위와 새 연속 범위를 사용한다. 경계의 패턴까지 포함한 뒤 실제 관련 범위에 겹치는 룰별 마지막 종료 위치를 집계한다. 그 결과를 기존 priority·SID 순서로 판정하므로 콜백 순서와 중복 경고 억제에 DROP이 종속되지 않는다. DB·컴파일 오류·Scratch는 RAII로 관리하고 빈 룰셋은 컴파일을 생략한다. CPU 지원·컴파일·Scratch 실패는 수집 전 확인하고, 실행 중 실패는 기존 상태 예산 오류와 구분한다. 단일 Engine 당 Scratch 수명, DB·Scratch 크기, 컴파일 시 최대 RSS, 기존 Flow별 상태 한도를 따로 계량한다. 기존 지원 CPU의 실행 계약과 실패 판정이 검증 대상이다. [5.4.14 리터럴 API](https://raw.githubusercontent.com/VectorCamp/vectorscan/vectorscan/5.4.14/src/hs_compile.h) · [Scratch·실행 API](https://raw.githubusercontent.com/VectorCamp/vectorscan/vectorscan/5.4.14/src/hs_runtime.h) · [검색 의미](https://github.com/VectorCamp/vectorscan/blob/vectorscan/5.4.11/doc/dev-reference/compilation.rst)
- **JSON Schema.** Draft 7에서 필수·금지 필드, 필드 타입, enum, 포트 범위, 최대 룰 개수, TCP 전용 Stream 조건, ASCII 범위를 표현할 수 있다. 현재의 파일 상한, 원문 NUL, 파싱 중 깊이·중복 키 검사, 중복 SID, 정렬, `RuleLoadError`는 별도로 처리한다. `maxLength`는 UTF-8 코드 포인트를 세므로 바이트 상한은 별도다. 검사기의 정수와 실수 분류만 기대지 말고 현재 signed/unsigned 범위 검사를 유지해야 한다. 문서 전체를 먼저 검증하면 기존 오류 우선순위와 메시지가 달라질 수 있다. 기본 enum 매크로가 미등록 값을 첫 매핑으로 보내므로 현재 nlohmann/json 3.11.3에서는 엄격한 명시 매핑이 필요하다. [2.4.1 검사기 소스](https://github.com/pboettch/json-schema-validator/blob/2.4.1/src/json-validator.cpp) · [엄격 Enum 매크로 버전](https://json.nlohmann.me/api/macros/nlohmann_json_serialize_enum_strict/)
- **fmt.** UTC 날짜와 기존 범위 분기는 C++20 `sys_time<microseconds>`와 `floor<days>()`로 계산한다. 하루에서 경과한 마이크로초를 `{:%T}`에 전달하면 수동 시·분·초·소수초 분해를 제거할 수 있다. 로컬 fmt 9.1.0에서 타임존을 서울로 두고 epoch, 윤년+마이크로초, 최대 유효 시각, 상한, 음수 값의 샘플 5개를 통과했다. JSONL 스키마·파일 권한·독점 생성·부분 쓰기와 실패 집계는 현재 로거 계약을 적용한다. [fmt 9.1 chrono 소스](https://github.com/fmtlib/fmt/blob/9.1.0/include/fmt/chrono.h) · [검증 코드](../build-pcapplusplus-work/library-refactor-baseline/fmt_chrono_probe.cpp)

## 변경 전 코드량과 복잡도

실행 소스 16개 **3,177줄**, 실행 헤더 18개 **957줄**, 실행 C++ 합계 **4,134줄**이다. C++ 테스트·테스트 픽스처 35개 4,921줄, 유지보수 대상 CMake·CI·PcapPlusPlus 설치 스크립트 4개 368줄을 포함한 집계는 **9,423줄**이다. Python 도구와 테스트 23개 3,968줄은 별도다. 패키지 소스·빌드 출력·데이터셋·기존 예시 룰 데이터는 제외했다. [파일별 줄 수·해시](../build-pcapplusplus-work/library-refactor-baseline/structure.json)

Lizard 1.26.0 `-Ecognitive`로 `src`와 `include/miniips`를 동일 조건에서 분석했다. 감지된 함수 138개의 순환 복잡도 합계 1,001, 최댓값 75이며 인지 복잡도 합계 1,232, 최댓값 124다. 토큰 기반 지표이므로 전후에 같은 버전과 범위를 사용한다. [Lizard 1.26.0](https://github.com/terryyin/lizard/releases/tag/1.26.0) · [함수별 원자료](../build-pcapplusplus-work/library-refactor-baseline/complexity.csv)

| 주요 함수 | 순환 복잡도 | 인지 복잡도 |
| --- | ---: | ---: |
| `validate_packet_layout()` | 24 | 27 |
| `parse_packet()` | 9 | 11 |
| `LivePcapSource::run()` | 25 | 40 |
| `FlowTable::expire()` | 5 | 8 |
| `FlowTable::observe()` | 5 | 5 |
| `TcpReassembler::observe()` | 19 | 24 |
| `last_match()` | 9 | 13 |
| `RuleEngine::evaluate()` | 31 | 50 |
| `parse_rule()` | 27 | 35 |
| `load_rules()` | 21 | 25 |
| `timestamp()` | 3 | 2 |

## 변경 전 성능

Ubuntu 24.04.5 LTS, WSL2 커널 6.18.58.1, Intel i3-10100F, 논리 CPU 8개, WSL 메모리 약 3.78 GiB, GCC 13.3.0 C++20 `-O3 -DNDEBUG`. `cmake --build build-pcapplusplus-work/integration`로 확인한 Release의 SHA-256은 `f3ad97c894423b8a421030c91911f83dc2f252d5c3a2c633f8d0a6f5fda48033`이다. ASan을 켠 빌드와 측정 수치를 섞지 않았다.

**PCAP부터 JSONL까지.** 기존 `benchmark_pipeline.py` 기준 합성 UDP 50,000개와 128개 Flow를 사용했다. 워밍업 1회 후 5회 중앙값과 범위를 기록했다. 출력은 `/dev/null`로 보냈고 읽기·로그 직렬화·프로세스 시작을 포함한다. 룰 파일은 총 7개이며 UDP 패킷에서 해당 프로토콜의 룰이 실행된다. 경과 시간/패킷은 처리량의 환산 비용이다. [명령과 입력 생성](../tools/benchmark_pipeline.py) · [전체 측정 원자료](../build-pcapplusplus-work/library-refactor-baseline/pipeline.json)

| 경우 | PPS 중앙값 | PPS 범위 | 패킷당 환산 시간 | CPU 사용자+시스템 시간 중앙값 | 최대 RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| 룰 없음 | 57,917 | 55,046–61,084 | 17.27µs | 0.74초 | 8,168 KiB |
| 고정 룰 7개 | 44,174 | 42,231–48,709 | 22.64µs | 1.01초 | 8,412 KiB |

CPU 사용률은 각 반복의 CPU 시간/벽시계 시간 중앙값 기준으로 룰 없음 86.2%, 고정 룰 91.9%였다. 논리 CPU 하나를 100%로 본 값이다.

**엔진 호출.** Release 엔진에 합성 Ethernet/IPv4/UDP 바이트를 직접 전달했다. 각 시나리오에서 Flow를 채운 후 500회 워밍업하고 프로세스별 6,000회 검사했다. 각 경우의 3회 중앙값과 최대 RSS를 표시했다. 룰은 모두 활성인 불일치 리터럴이다. p50·p95·p99는 타이머가 측정한 호출 구간이며, JSONL·파일 읽기·NIC·커널 대기 비용과는 별도다. CPU 시간과 PPS는 측정 반복 구간의 값이며 RSS는 워밍업·룰 로드를 포함한 프로세스 최대값이다. 이 표에서 Flow 수 또는 룰 수 중 하나만 바꾼다. [측정 코드](../build-pcapplusplus-work/library-refactor-baseline/engine_baseline.cpp) · [반복 측정 원자료](../build-pcapplusplus-work/library-refactor-baseline/engine-scaling-clean.json)

| 활성 Flow | 룰 | PPS | p50 | p95 | p99 | CPU 시간 | 최대 RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 128 | 0 | 1,817,790 | 0.50µs | 0.60µs | 0.60µs | 0.0033초 | 5,324 KiB |
| 1,024 | 0 | 199,132 | 4.80µs | 5.40µs | 19.20µs | 0.0301초 | 5,708 KiB |
| 8,192 | 0 | 9,801 | 92.10µs | 136.18µs | 238.66µs | 0.5649초 | 7,936 KiB |
| 128 | 1 | 1,361,340 | 0.65µs | 0.76µs | 1.08µs | 0.0041초 | 5,396 KiB |
| 128 | 64 | 133,861 | 5.74µs | 11.05µs | 23.62µs | 0.0414초 | 5,624 KiB |
| 128 | 256 | 41,930 | 21.13µs | 38.35µs | 54.60µs | 0.1321초 | 5,788 KiB |
| 128 | 1,024 | 11,496 | 81.36µs | 119.06µs | 153.18µs | 0.4818초 | 6,988 KiB |

이 수치로 Flow 전수 순회와 룰 수 증가의 영향을 비교할 수 있다. Vectorscan 및 Boost의 개선량, TCP 스트림의 검색 이득, 실제 회선·인라인 지연은 채택 후보의 A/B 검증 항목이다. Release 빌드와 CTest 271개는 통과했다. [CTest 출력](../build-pcapplusplus-work/library-refactor-baseline/ctest.log)

기준 재현은 저장소 루트에서 실행한다. 파이프라인 도구는 기존 파일의 덮어쓰기를 거부하므로 새 결과 파일명을 지정한다.

```sh
cmake --build build-pcapplusplus-work/integration --parallel 4
python3 tools/benchmark_pipeline.py build-pcapplusplus-work/integration/miniips \
  rules/a8-baseline.json build-pcapplusplus-work/pipeline-repeat.json --packets 50000 --repeats 5
```

## 버전과 재현성

| 의존성 | 현재 또는 검토 버전 | 라이선스와 설치 방식 |
| --- | --- | --- |
| PcapPlusPlus | 현재 26.07, `0dbbb9c75eb232135f13fdb794318c4da3270ebc` | Unlicense. 기존 설치 스크립트에서 커밋 확인. [릴리스](https://github.com/seladb/PcapPlusPlus/releases/tag/v26.07) · [라이선스](https://github.com/seladb/PcapPlusPlus/blob/v26.07/LICENSE) |
| fmt | 현재 Noble 9.1.0+ds1-2 | MIT 및 컴파일된 실행 파일 예외. 기존 fmt 의존성 재사용. [라이선스](https://github.com/fmtlib/fmt/blob/9.1.0/LICENSE.rst) |
| Boost.MultiIndex | 후보 Boost 1.83, Noble `libboost-dev` | BSL-1.0. 배포판 패키지로 CI와 WSL의 버전을 맞춘다. [Noble 패키지](https://packages.ubuntu.com/noble/libboost-dev) · [라이선스](https://www.boost.org/LICENSE_1_0.txt) |
| Abseil | 후보 Noble `20220623.1-3.1ubuntu3.2` | Apache-2.0. 채택 시 Noble 패키지와 링크 타깃을 고정한다. [Noble 패키지](https://packages.ubuntu.com/noble/libabsl-dev) · [라이선스](https://github.com/abseil/abseil-cpp/blob/20220623.1/LICENSE) |
| Vectorscan | 후보 5.4.14 | BSD-3-Clause. Noble x86-64의 로컬 패키지 목록에서 Vectorscan 개발 패키지는 확인되지 않았다. x86-64에서 시험할 경우 검증한 태그·커밋과 빌드 옵션을 고정한다. [릴리스](https://github.com/VectorCamp/vectorscan/releases/tag/vectorscan%2F5.4.14) · [Noble 패키지](https://packages.ubuntu.com/noble/libvectorscan-dev) · [라이선스](https://github.com/VectorCamp/vectorscan/blob/develop/LICENSE) |
| JSON Schema Validator | 후보 2.4.1, 기존 nlohmann/json 3.11.3 | MIT. 채택 시 소스 태그와 커밋을 고정한다. [2.4.1 소스와 라이선스](https://github.com/pboettch/json-schema-validator/tree/2.4.1) |

기준 빌드는 위의 기존 라이브러리에 CLI11 2.4.1, libpcap 1.10.4, libnetfilter_queue 1.0.5, spdlog 1.12.0, GoogleTest 1.14.0을 사용했다. 분석 도구와 측정용 파일은 빌드 폴더에 두었다. [현재 CMake](../CMakeLists.txt)

## 승인 후 적용 및 검증 순서

1. **fmt/chrono.** 한 파일에서 포맷을 교체한다. 범위 밖·윤년·최대 시각·지역 설정·6자리 소수초와 JSONL 바이트 동등성을 확인한다.
2. **Boost.MultiIndex.** 해시와 순서 기반 만료를 비교하고, 업데이트가 잦은 상황과 큰 만료 묶음 모두 측정한다. 128·1,024·8,192 Flow에서 PPS, 호출 지연, CPU 시간, RSS를 대조한다. 역행 시각과 동시 만료, 용량 경계, 콜백 예외를 검증하고, 각 Flow ID·방향·통계·출력 해시를 확인한다.
3. **Vectorscan 비교 실험.** 기존 KMP와 0·1·16·64·256·1,024개 룰을 별도로 측정한다. 룰에 맞지 않는 입력, 드문 일치, 일치가 많은 입력, 초기 Pass/Drop, TCP 경계·겹침·재전송을 포함한다. 일치 종료 위치, 룰 우선순위·SID, 경고 억제, 패킷별 차단이 동일해야 한다. 빌드·패치·어댑터를 포함한 총 코드량, Scratch·DB 메모리, 지원 CPU, 실패 처리 및 성능으로 채택 여부를 판단한다.
4. 각 라이브러리의 변경은 독립적으로 리뷰·되돌릴 수 있게 구성한다. 기존 회귀 기준에 더해 정상/잘림/손상 PCAP, 재전송·겹침·순서 뒤바뀜, 메모리 제한, 수집·로그 실패를 확인한다. 승인된 변경을 적용한 뒤 이 보고서의 코드 집계, 복잡도, 동일 입력 출력 해시와 두 성능 시험을 반복한다.

AIPS의 TCP 재조립 정책과 바이트 구간 추적, 스트림 깊이·메모리 한도, 패킷별 VerdictGuard, 감사 로그 실패 정책을 동등성 기준으로 삼는다.

Vectorscan의 56줄 삭제 추정은 지원 환경이 동등해 KMP를 제거할 수 있을 때의 수치다. 기존 CPU 호환을 위해 별도 경로가 필요하면 남을 KMP 코드와 두 검색기 유지 비용을 재집계한다.
