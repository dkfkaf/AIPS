# B0 데이터 카드 — CIC-IDS2017 PCAP + CNS2022 Improved 라벨 후보

확인일: **2026-11-18**. 상태: **B0 미완료 / 데이터셋 최종 확정 전 / B1 착수 불가**.

**같은 날 추가 확인:** 사용자가 공식 등록을 마친 브라우저에서 원본 PCAP5개와 MD5 목록을 직접 확인했다. 수요일 실제 파일명은 `Wednesday-workingHours.pcap`이다. 별도 자격 증명 없는 HEAD/부분 GET은403으로 거부되었고 본문0bytes를 수신했다. 이는 Range 미지원의 증거가 아니다. 현재 도구로 등록 브라우저의 일부만 수신하는 방법은 미확인이다. 수요일 원본1개(공식 소개13G)를 먼저 받는 대안에 사용자가 다운로드 보류를 선택하여 실행하지 않는다. [접근 결과와 구체적 대안](b0-registered-access-2026-11-18.md), [요청 증거](b0-registered-access-2026-11-18.json).

이 카드는 A0~A8 및 사용자 기본 테스트 이후 허가된 B0 조사 결과다. 목표는 기존 룰이 놓친 악성 Flow의 추가 탐지를 위한 데이터의 출처와 라벨 연결 가능성을 확인하는 것이다. 첫 AI 운영은 경고 전용(shadow)이며, 이 표본으로 모델을 학습하거나 탐지 성능을 주장하지 않는다. 적용 범위는 [PROJECT_SPEC §8](../PROJECT_SPEC.md), [IMPLEMENTATION_PLAN B0](../IMPLEMENTATION_PLAN.md), [B0 설계](superpowers/specs/2026-11-18-b0-design.md)를 따른다.

## 1. 후보와 현재 확보 상태

| 역할 | 선택 후보 | 현재 상태 |
| --- | --- | --- |
| 원시 패킷 | UNB CIC-IDS2017 원본 PCAP | **미확보**. 사용자가 아직 보유하지 않았다고 확인했다. 실제 PCAP 읽기·Flow 대조 미실행. |
| 정답 라벨 후보 | CNS2022 Improved CIC-IDS2017 | 공식 ZIP의 `wednesday.csv` 첫 5,000행만 확보·감사했다. |
| 공개 CSV의 통계 특징 | 원본/개선판의 완료 Flow 특징 | 라벨·형식·결합 가능성 확인용 참고 자료. C++ 실시간 특징으로 치환하거나 학습에 사용하지 않았다. |

원본은 2017-07-03~07-07 실험망에서 수집되었다. 2017년의 시나리오 기반 연구 벤치마크이며, 현재 인터넷 트래픽·실서비스·미지 공격의 대표성을 보장하지 않는다. 월요일은 정상 트래픽, 화~금요일은 공격과 정상 트래픽을 포함한다고 저자가 안내한다. 원본 페이지의 일별 표시 용량은 월 11.0G, 화 11G, 수 13G, 목 7.8G, 금 8.3G이며 정확한 파일별 byte 수는 확인하지 못했다. [UNB 원본 설명](https://www.unb.ca/cic/datasets/ids-2017.html)

## 2. 공식 경로와 이용조건

| 항목 | 확인된 사실 | 남은 불확실성 |
| --- | --- | --- |
| 원본 데이터 공개 | PCAP·프로필·라벨 Flow·ML CSV를 연구자에게 공개하고 관련 논문 인용을 요구한다. | CC/SPDX 등의 표준 라이선스명은 확인하지 못했다. |
| 원본 재배포 | UNB 공통 FAQ는 자체 데이터셋의 재배포·재출판·미러를 허용하며, 모든 사용·재배포에 데이터셋과 해당 연구논문 인용을 요구한다. 상업 사용 문답에도 같은 취지의 안내가 있다. | 이 허락을 별도 연구진이 만든 Improved CSV의 독립된 이용조건이라고 간주하지 않는다. |
| Improved CSV | 연구진 공식 사이트가 수정 데이터·문서·라벨링 코드를 공개하고 CNS2022 논문 인용 정보를 제공한다. | 확인한 공식 안내에서 수정 CSV 자체의 명시적 라이선스명·별도 재배포 조건은 찾지 못했다. 이 조건은 미해결로 남긴다. |
| 코드 | 연구진 코드 README는 코드 사용 시 논문 인용을 요청한다. | 코드 저장소나 CICFlowMeter의 코드 라이선스를 데이터 ZIP의 권리로 대체하지 않는다. |

권리 근거: [UNB 개별 License 문단](https://www.unb.ca/cic/datasets/ids-2017.html), [UNB 공통 Datasets FAQ](https://www.unb.ca/cic/datasets/index.html), [CNS2022 공식 홈페이지](https://intrusion-detection.distrinet-research.be/CNS2022/index.html), [연구진 코드 README](https://github.com/GintsEngelen/CNS2022_Code).

인용할 원 출처는 다음 두 연구다.

- Iman Sharafaldin, Arash Habibi Lashkari, Ali A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP, 2018. [UNB 인용 안내](https://www.unb.ca/cic/datasets/ids-2017.html)
- Lisa Liu, Gints Engelen, Timothy Lynar, Daryl Essam, Wouter Joosen, *Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018*, IEEE CNS, 2022, pp.254–262. [저자 BibTeX](https://intrusion-detection.distrinet-research.be/CNS2022/index.html)

원본의 현재 공식 경로는 **[UNB 소개 페이지](https://www.unb.ca/cic/datasets/ids-2017.html) → Download this dataset → [CIC 등록폼](https://cicresearch.ca/CICDataset/CIC-IDS-2017/)**이다. 2026-11-18 실제 GET은 HTTP 200이었다. HTML의 `Server error. Please try again later.`는 `display:none`인 초기 오류 안내이며, 등록 제출 후 오류 응답/예외가 발생할 때 표시하도록 되어 있다. 텍스트 추출에 이 문구가 포함됐다는 사실로 서버 고장을 단정하지 않는다.

등록 필수 필드는 이름, 성, 이메일, 기관/회사, 직함, 국가다. 코드상 등록 성공 후 Browse files로 진행하며, 공식 FAQ도 폼 완료 후 파일에 접근한다고 안내한다. 개인정보를 대신 작성·제출하지 않았고, 실제 등록 성공과 이후 파일 목록은 미검증이다. 등록 없는 `browse.php` HEAD는 403, 과거형 `Dataset/CIC-IDS-2017/PCAPs/` 경로는 UNB 데이터셋 소개 목록으로 302 이동했다. 확인한 공식 안내에서는 등록 없이 받을 수 있는 원본 PCAP sample·유효한 직접 파일 링크를 찾지 못했다. [공식 폼](https://cicresearch.ca/CICDataset/CIC-IDS-2017/), [공식 FAQ](https://www.unb.ca/cic/datasets/index.html)

## 3. 실제 개선 라벨 표본과 무결성 범위

다운로드 출처는 [CNS2022 공식 다운로드 안내](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html)에서 연결한 [공식 파일 목록](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/)의 [CICIDS2017_improved.zip](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip)이다. 획득·감사 근거는 로컬 `build-b0-work/label-acquisition.json`, `build-b0-work/labels-audit.json`이며, 데이터와 로컬 작업 산출물은 Git 제외 대상이다.

| 항목 | 관측값 |
| --- | --- |
| ZIP 총 크기 | 343,549,013 bytes |
| ZIP ETag | `"147a2455-5fa525a6eab30"` |
| 선택 member | `wednesday.csv` |
| member 압축/해제 크기 | 89,163,460 / 291,290,505 bytes (ZIP metadata) |
| member CRC32 metadata | `f5b1c8f4` (**전체 member CRC 검증 미실행**) |
| 표본 수신 | HTTP 206 Range, 합계 1,049,108 bytes, 8 MiB 한도 이내 |
| 표본 정책 | member의 첫 5,000 source rows. 무작위·균형 표본 아님. |
| 로컬 파일 | `data/b0/cns2022-wednesday-prefix.csv`, 2,578,249 bytes |
| 표본 파일 SHA-256 | `ddf31d3da5d71abe6b62aff30e6f0e159cf93c09688e142be73aebefebc2982f` |
| 전체 ZIP SHA-256 | `null` — 전량 미수신으로 미검증 |

표본은 원본 헤더·필드값·행 순서를 보존한 **normalized CSV 재직렬화 파일**이다. 직렬화는 Python 표준 `csv.DictWriter`의 헤더 순서·기본 quoting, UTF-8(BOM 없음), LF(`lineterminator="\n"`)를 사용했다. 압축 스트림의 원시 byte prefix 또는 저자가 별도로 배포한 독립 CSV 파일이 아니다. 위 SHA는 이 로컬 재직렬화 결과만 식별한다. Range를 성공적으로 읽고 CSV로 파싱했다는 사실은 전체 ZIP·전체 member 무결성 검증을 뜻하지 않는다. 전량 ZIP/PCAP 다운로드는 하지 않았다.

재현 시 같은 ETag와 정확한 `206 Content-Range` 응답을 확인한 뒤 다음 inclusive byte 범위만 읽었다. metadata 및 압축 member 접근 과정의 중복 수신도 위 합계에 포함한다.

```text
343548991-343549012
343548971-343549012
343548545-343549012
254384994-254909281
254905261-255429548
```

원시 CSV·획득 표본과 `build-b0-work/`의 로컬 산출물은 Git에 제공하지 않으므로 **새 checkout에는 없다**. 실제 실행한 획득기와 byte 단위로 동일한 [획득 스크립트 snapshot](b0-acquisition-script-2026-11-18.py)을 보존했다. Linux/Python 3 환경의 저장소 루트에서 다음 명령으로 재현한다. 인터넷과 공식 서버의 동일 ETag ZIP 접근이 필요하다.

```sh
mkdir -p build-b0-work
python3 docs/b0-acquisition-script-2026-11-18.py
```

스크립트는 기존 표본이 있으면 네트워크 획득 전에 중단하며, 동일 ETag·정확한 HTTP 206/Content-Range·8 MiB 수신 한도를 검사한다. 새로 획득한 표본 SHA를 위 값과 비교해야 하고 서버 버전이 바뀌면 같은 표본이라고 간주하지 않는다. 이 snapshot은 실제 실행본의 이력 보존이며, 스크립트를 보존하기 위해 네트워크 획득을 재실행하지 않았다. 전체 ZIP/전체 member SHA·CRC 미검증 한계도 유지한다.
## 4. 관측 schema·분포·제외량

실제 헤더는 **91열**이다. 결합에 필요한 실제 열 이름은 `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `Protocol`, `Timestamp`, `Flow Duration`, `Total Fwd Packet`, `Total Bwd packets`, `Total TCP Flow Time`, `Label`, `Attempted Category` 등이다. 열 이름의 대소문자·단복수를 임의 변경하지 않는다. 전체 헤더는 획득 manifest와 감사 JSON에 보존했다.

| 항목 | 실제 CSV 감사 결과 |
| --- | ---: |
| 읽은 행 | 5,000 |
| 원시 `BENIGN` 라벨 | 5,000 |
| TCP (`Protocol=6`) | 904 |
| UDP (`Protocol=17`) | 4,073 |
| 미지원 protocol 0 / 1 | 22 / 1 |
| 구조상 지원되는 IPv4 TCP/UDP 행 | 4,977 |
| `eligible_label_rows` | 4,977 (`BENIGN`만 존재) |
| 상호 배타적 미지원 제외 | 23 |
| invalid / duplicate interval / unknown label / Attempted 제외 | 각각 0 |
| nonfinite / nonnumeric reference / zero port 제외 | 각각 0 |
| Attempted 표기 불일치 flag | 0 |
| 보수적 Flow 그룹 | 2,589 |
| 같은 tuple이 여러 행에 재등장한 그룹 | 1,074 |
| mixed-label tuple / duplicate interval / conflicting interval 그룹 | 각각 0 |

각 제외 건수는 현재 감사 도구의 배타적 처리 순서에 따른 CSV 행 계수다. 별도 flag 계수와 합산해 이중 차감하지 않는다. `eligible_label_rows=4,977`는 로컬 CSV 구조·라벨 검사에 남은 수이며, **PCAP에 연결된 Flow 수나 학습 데이터 확정 수가 아니다.** 미지원 protocol 0/1을 TCP/UDP로 추정하거나 정상 0특징으로 바꾸지 않았다.

지원 행의 `Timestamp` 최솟값은 **2017-07-05T11:42:42.282021+00:00**, `Timestamp + Flow Duration` 최댓값은 **2017-07-05T12:23:45.929800+00:00**다. UTC와 microsecond 정밀도로 해석했다. 이는 전체 Wednesday 파일이나 원본 PCAP의 시간 범위가 아니다. 첫 행 순서는 전체 시각 정렬·대표성을 보장하지 않는다.

현재 표본은 전부 BENIGN이고 공격 표본이 없다. 따라서 라벨 비율·공격별 품질·악성/정상 분리·공격 실행 그룹·전체 파일의 중복 또는 오염을 검증하지 못했다. 표본 내 충돌 0건만으로 전체 라벨의 정확성이나 누수 부재를 보장하지 않는다.

## 5. Attempted·불명 라벨 정책

최초 이진 분류 주 평가에서는 **`Attempted Category >= 0` 또는 `Label`에 저자 표기 `Attempted`가 포함되는 행을 제외**한다. 두 신호가 불일치하면 별도 계수하고 조용히 BENIGN으로 정정하지 않는다. 미확인 라벨·형식 오류·미지원 입력·중복/충돌·비유한 참고 수치도 사유별로 계수한다. 라벨의 부재나 결합 실패를 정상으로 간주하지 않는다.

저자는 Attempted를 독립 ML 정답 클래스로 사용하지 말고, 의심스러우면 BENIGN으로 재매핑할 것을 권한다. 이 프로젝트의 주 평가는 명세대로 제외하며, BENIGN 재매핑은 이후 별도 민감도 분석에서만 구분할 수 있다. 이번 표본의 Attempted 0건은 필터링할 실제 공격/Attempted 사례를 확보했다는 뜻이 아니다. [저자 Attempted 설명](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html)

## 6. PCAP 결합 계약과 현재 미실행 결과

행번호·CSV `id`·문자열 `Flow ID`만으로 결합하지 않는다. 현재 표본에서도 같은 `Flow ID`와 tuple이 여러 행에 나타난다. 다음 실제 검증의 후보 키는 **capture ID + protocol + numeric IPv4/port의 양방향 endpoint tuple + UTC 시간 구간**이다. 구간은 `Timestamp`부터 `Timestamp + Flow Duration`이며, 두 시간은 microsecond 단위로 계산한다. `Total TCP Flow Time`을 각 CSV 행의 구간 길이로 쓰지 않는다.

오차 허용 기본값은 **0 µs**다. 실제 캡처 정밀도나 저자 처리 과정 때문에 보정이 필요하면 근거·원본 시각·보정값을 별도 기록하고, 성공률을 높이기 위해 임의로 허용 오차를 넓히지 않는다. 첫/마지막 패킷 시각과 방향별 패킷 수를 추가 대조하고, 다중 후보·잘린 샘플 경계·충돌·Attempted·미지원 입력의 제외량을 분리해야 한다. 연구진은 PCAP에 `pcapfix`, `reordercap`을 적용한 뒤 수정 CICFlowMeter로 CSV를 생성했다고 설명하므로, 원본과 처리본의 순서·복구 이력도 보존해야 한다. [연구진 재현 절차](https://github.com/GintsEngelen/CNS2022_Code), [개선판 시간/Flow 변경](https://intrusion-detection.distrinet-research.be/CNS2022/Tools_Documentation.html)

AIPS는 기본 **idle 120초** 만료를 사용한다. FIN/RST는 TCP 관측 상태를 바꾸지만 해당 tuple을 즉시 제거하지 않아, idle 만료 전 재사용은 같은 Flow에 포함될 수 있다. 개선 CICFlowMeter의 절대 Flow timeout 120초 분할 및 상호 FIN/RST 종료 방식과 다르다. 따라서 C++ Flow 하나와 CSV 행 하나의 1:1 대응을 가정할 수 없다. 이 차이를 감추려고 B0에서 엔진을 바꾸지 않는다. [현재 Flow 관찰 계약](flow-observation.md), [연구진 timeout/실행 절차](https://github.com/GintsEngelen/CNS2022_Code), [FIN/RST 변경 설명](https://intrusion-detection.distrinet-research.be/CNS2022/Tools_Documentation.html)

| 실제 PCAP 결합 측정 항목 | 현재 값 |
| --- | --- |
| `status` | `not_run` |
| 사유 | `original_pcap_missing` |
| `denominator_flows` | `null` |
| `matched_flows` | `null` |
| `match_rate` | `null` |
| `excluded_flows` | `null` |

실제 결합률을 0% 또는 100%로 보고하지 않는다. CSV 구조 감사와 합성 fixture 검증은 실제 PCAP 결합 측정을 대체하지 않는다.

## 7. 특징 호환성과 누수 방지 계획

공개 CSV의 완료 Flow 통계와 AIPS의 진행 중 16특징은 같지 않다. `fwd`는 AIPS에서 처음 관측한 패킷 방향이고, 바이트는 IPv4 total length이며, duration/IAT는 capture 시각을 사용한다. 재전송·역행 시각·일방향/단일 패킷·zero duration 처리와 Flow 종료/스냅샷 시점도 계약의 일부다. CSV의 유사 이름만으로 패킷 길이·payload·IP 길이 또는 µs·ms·초를 치환하지 않는다. `Label`, IP, 시각, 행번호/ID, 공격 시나리오 식별자, 현재 룰 결과를 신경망 입력으로 넣지 않는다. B1 특징 추출이나 16특징 schema는 이번에 구현하지 않았다. [PROJECT_SPEC §8.1~8.4](../PROJECT_SPEC.md), [Flow 관찰 계약](flow-observation.md)

현재 그룹은 **capture ID + protocol + 숫자로 정렬한 IPv4/port endpoint 쌍**으로 만든다. 반대 방향과 같은 tuple의 재사용 행을 함께 묶는 보수적 정책이다. 관측된 2,589그룹과 재사용 1,074그룹은 이 정책의 집계이며, 실제 연결 또는 공격 실행 세션 수를 뜻하지 않는다.

후속 분할은 같은 Flow의 패킷/스냅샷과 동일 공격 실행 세션이 여러 분할에 걸치지 않게 해야 한다. 후보 그룹 배정에 대한 중복 검사와 별개로, 실제 전체 파일·저자 공격 실행창을 대조한 **attack execution group 검증은 미완료**다. 실제 train/validation/test는 만들지 않았고, 따라서 실제 분할 간 그룹 중복 0을 주장하지 않는다. 날짜별 공격 편중 때문에 단순 날짜 홀드아웃 역시 분할별 클래스·시나리오 분포를 검증해야 한다. 향후 scaler는 train에서만 fit하고 threshold는 validation에서 선택하며 test는 독립 보존한다. B2 전처리·분할·scaler·학습은 실행하지 않았다.

## 8. B0 완료까지 필요한 작업

1. **사용자가 등록 후 연 브라우저에서 원본 파일 목록 접근 확인 완료.** 에이전트는 개인정보를 대신 제출하지 않았다. 수요일 원본 전체1개를 받는 대안은 사용자 지시로 보류했으며, 등록 브라우저의 소량 수신·전체 파일 다운로드 완료·Range 지원은 미확인이다.
2. **Wednesday의 정상 구간과 DoS GoldenEye 구간**을 Flow 경계 여유를 포함해 작게 확보하고, 대응 수정 라벨도 필요한 범위만 추가 확보한다. GoldenEye는 저자 수정 문서상 2017-07-05 약 14:10 UTC부터이며, 현재 BENIGN prefix는 이를 포함하지 않는다. 전체 Wednesday PCAP/ZIP을 받지 않고, 전달·구간 추출 방법과 byte 한도를 먼저 기록한다. [수정 GoldenEye 라벨 문서](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html)
3. PCAP의 파일 해시·패킷 수·링크 계층·캡처 시각 정밀도·시각 범위·처리 이력을 기록하고 실제 Flow/CSV 후보 대조를 수행한다. 분모·유일 매칭·불일치·다중 후보·미지원·Attempted·경계 제외 수를 실측한다.
4. Improved CSV의 불명확한 이용조건을 해결하고 정상/공격·Attempted 표본 및 공격 실행 그룹을 확인한다. 결과를 데이터 카드에 반영해 후보의 적합성을 판단한다.

**현재 결론:** 읽을 수 있는 작은 개선 라벨 표본과 재현 가능한 CSV 감사는 확보했다. 원본 PCAP·정상/공격 결합 실측·공격 실행 그룹 검증·수정 데이터 이용조건 확인이 남아 **B0는 미완료**다. 데이터셋 최종 확정, B1 특징 추출, B2 분할, 모델 학습으로 진행하지 않는다.
