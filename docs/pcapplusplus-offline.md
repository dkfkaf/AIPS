# PcapPlusPlus 파서 빌드와 실행

PcapPlusPlus Packet++는 PCAP, 라이브 수집, NFQUEUE의 공통 파서다. libpcap이 파일과 라이브 패킷을 읽고, Linux NFQUEUE가 인라인 패킷을 전달한다. 엔진은 캡처 길이와 헤더를 검사한 뒤 확인한 IPv4 범위를 Packet++에 전달한다. Packet++에서 가져온 주소·포트와 TCP 시퀀스·확인 번호를 캡처 시각 및 검사한 데이터 범위와 함께 사용한다. [PcapPlusPlus 26.07 API](https://pcapplusplus.github.io/api-docs/v26.07/)

## 빌드하고 실행하기

Ubuntu에서 README의 시스템 패키지를 준비한다. 설치 스크립트는 공식 26.07 소스의 `0dbbb9c75eb232135f13fdb794318c4da3270ebc`로 `Common++`, `Packet++`, libpcap이 활성화된 `Pcap++`를 빌드한다. Pcap++는 일반 PCAP 테스트 입력 생성과 PCAPNG 읽기 검증에 사용한다. [시스템 패키지](../README.md#linux-개발-의존성) [공식 릴리스](https://github.com/seladb/PcapPlusPlus/releases/tag/v26.07)

```sh
bash tools/install_pcapplusplus.sh "$PWD/build-pcapplusplus-work/full-prefix"
```

CMake에서 PcapPlusPlus 설치 경로를 `PcapPlusPlus_ROOT`로 지정한다. 이전의 `parser-prefix`를 사용했다면 전체 구성을 설치한 `full-prefix`를 지정한다. 예시 입력은 CTest가 생성하는 PCAP이다.

```sh
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPcapPlusPlus_ROOT="$PWD/build-pcapplusplus-work/full-prefix"
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure --no-tests=error
./build/miniips --mode pcap --input build/tests/fixtures/rules_packet.pcap --log -
```

지원 범위는 비조각 IPv4의 TCP/UDP다. PCAP과 라이브 수집은 Ethernet 프레임을 사용하고 NFQUEUE는 IPv4 헤더부터 전달한다. 잘리거나 미지원인 입력은 사유를 기록한다. 검사를 통과한 입력에서 Packet++가 필요한 계층을 해석하지 못하면 처리 오류로 PCAP과 라이브 실행을 중단한다. 인라인 모드는 NFQUEUE의 처리 오류 경로에서 해당 패킷을 차단한다.

## 기존 동작 기준의 적용 범위

| 기능 | 적용 범위와 이유 |
| --- | --- |
| 패킷 해석과 주소 출력 | Packet++로 주소·포트·TCP 필드를 해석한다. Common++의 주소 변환을 CLI 패킷 출력과 JSONL 로그에서 공유한다. |
| 테스트 캡처 작성 | 일반 PCAP과 PCAPNG 작성은 Pcap++가 맡는다. 파일 끝 잘림과 잘못된 헤더를 만드는 데는 원시 바이트 생성기를 사용한다. |
| 저장 파일 읽기 | libpcap으로 정상적인 파일 끝과 읽기 오류를 구분하고, 캡처 길이·원래 길이·스냅샷 한도를 검사한다. Pcap++ 26.07 읽기는 파일 끝과 일부 읽기 오류를 같은 값으로 반환한다. |
| 라이브 수집 | libpcap에서 패킷 길이 두 종류, 활성화 경고, 통계 오류, 유휴 종료를 처리한다. Pcap++ 26.07 라이브 콜백은 캡처 길이만 전달한다. |
| TCP 재조립 | AIPS 재조립 결과에는 현재 패킷에서 기존 스트림과 일치하는 바이트 구간이 들어 있다. 룰 엔진은 이 정보로 같은 데이터의 재전송에 판정을 적용한다. Pcap++ 26.07 TCP 재조립은 새 바이트를 콜백으로 전달하며 동일한 재전송은 무시한다. |
| NFQUEUE | Packet++가 IPv4부터 파싱하고, Linux `libnetfilter_queue`가 패킷 ID별 허용·차단을 처리한다. |
| B0·B1 전처리 | TShark의 프로토콜 체인과 중첩 헤더 검사, 마이크로초 정밀도 검사를 적용해 라벨 결합과 Flow-v1을 재현한다. AIPS 엔진의 파서 결과에는 이 전처리 분류에 필요한 필드가 모두 들어 있지 않다. |

[파일 장치 소스](https://github.com/seladb/PcapPlusPlus/blob/v26.07/Pcap%2B%2B/src/PcapFileDevice.cpp) · [라이브 장치 소스](https://github.com/seladb/PcapPlusPlus/blob/v26.07/Pcap%2B%2B/src/PcapLiveDevice.cpp) · [TCP 재조립 API](https://pcapplusplus.github.io/api-docs/v26.07/classpcpp_1_1_tcp_reassembly.html)

주소 변환과 작성기 통합 후 CTest 269개와 Python `unittest` 82개가 통과했다. 저장 캡처의 총 304,314패킷에서 JSONL 및 진단 출력 해시가 이전 단일 파서 빌드와 일치했다. [통합 검증 결과](test-plan.md#pcapplusplus-주소캡처-작성-통합--2026-11-28)

## 교체 후 검증 — 2026-11-28

실제로 검증한 실행 파일은 `build-pcapplusplus-work/replacement/miniips`다. 기존 자체 디코더와 파서 선택 인자를 제거했고, 실행 파일에 단일 `parse_packet` 진입점과 Packet++가 연결된 것을 확인했다. CTest 268개와 프로젝트 파서의 ASan/UBSan 테스트 30개를 통과했다. 실제 캡처 두 개와 통합 파일의 총 304,314패킷에서 교체 전 기록과 교체 후 JSONL·오류 출력의 SHA-256이 각각 일치했다. 라이브와 NFQUEUE는 기존 모의 입력 및 가드 테스트로 확인했다. [교체 후 실측 증거](pcapplusplus-replacement-2026-11-28.json)

## 이전 선택형 오프라인 비교 실험 — 2026-11-28

두 파서를 선택할 수 있었던 구성의 측정 기록이다. Ubuntu WSL에서 비활성 Release 테스트 269개, 활성 Release 테스트 274개, 프로젝트 파서 코드의 ASan/UBSan 테스트 32개를 통과했다. 실제 PCAPNG 두 개와 작은 통합 테스트 파일의 총 304,314패킷에서 두 파서의 패킷 텍스트, JSONL과 오류 출력의 해시가 각각 일치했다. 통합 테스트는 탐지 2건과 모의 차단 3건을 동일하게 기록했다. [테스트 결과와 해시](pcapplusplus-validation-2026-11-28.json)

| 파서 | 108,250패킷 처리 시간 중앙값 | 최대 메모리 사용량 중앙값 |
| --- | ---: | ---: |
| 기존 파서 | 18.96초 | 87.8MiB |
| PcapPlusPlus | 20.27초 | 88.5MiB |

같은 Release 실행 파일, PCAPNG, 룰을 사용해 파서별로 5번 실행했다. 실행 순서를 번갈아 바꾸고 JSONL은 `/dev/null`로 출력했다. 측정 범위는 파일 읽기, 패킷 처리, 로그 생성을 포함한 전체 오프라인 실행이다.
