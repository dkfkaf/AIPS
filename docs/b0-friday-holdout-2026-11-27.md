# B0 금요일 독립 평가 표본 검증 — 2026-11-27

수요일 개발 표본과 별개로 기록된 금요일 PCAP에서 **정상 2,307행과 DDoS 2,397행**을 확보했다. 핵심 구간의 개선 라벨 4,704행 전부가 원본 패킷 구간과 일치했다. 수요일은 개발 후보로, 금요일은 독립 평가용으로 예약한다. [수치·해시·분할 검사 증거](b0-friday-holdout-2026-11-27.json)

| 금요일 대조 구간(UTC) | 주변 맥락을 포함한 PCAP 패킷 | 대상 라벨 | 정상 일치 | 공격 일치 | 제외 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 12:05:00–12:06:00 | 159,651 | 1,537 | 1,537 | 0 | 0 |
| 18:57:00–18:57:30 | 398,286 | 3,167 | 770 | 2,397 | 0 |
| 합계 | 557,937 | 4,704 | 2,307 | 2,397 | 0 |

금요일 공격 구간은 연구진의 수정 라벨 문서에 기록된 DDoS 실행 시간대 안에서 정했다. 일치 판정은 수요일과 같은 양방향 주소·포트·프로토콜, 시작·종료 시각과 방향별 패킷 수 대조다. 시각 허용 오차는 0µs다. 100%의 분모는 **고정한 두 핵심 구간에서 시작한 CSV 4,704행**이다. 이들과 대조한 핵심 구간의 지원 패킷 중 2,440개는 연결된 CSV 행으로 설명되지 않았다. 앞서 시작한 Flow의 패킷도 포함될 수 있다. [공식 원본 데이터](https://www.unb.ca/cic/datasets/ids-2017.html) · [연구진 수정 라벨 문서](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html)

- 기존 로컬 `Friday-WorkingHours.pcap`의 실제 형식은 PCAPNG다. 8,839,309,056바이트를 읽어 공식 MD5 `7366c552425956e610bd69f57feb7e7a`와 대조했다. `capinfos`는 두 추출 파일을 끝까지 읽었고 Ethernet, µs 정밀도, 역순 시각 존재를 확인했다. 캡처에는 관측 순서를 보존했다.
- 공개 개선 라벨 ZIP의 `friday.csv` 멤버만 HTTP 범위 요청으로 읽었다. 77,595,156바이트를 받았고 원본 멤버 547,557행과 CRC32 `2acdecd2`를 확인했다. 두 캡처 구간의 맥락에 필요한 32,829행을 남겼고, 보관 범위보다 먼저 시작해 핵심 구간과 겹치는 행은 0건이었다. `Attempted` 제외 규칙은 수요일과 같으며 이번 금요일 핵심 구간의 대상 행 중 `Attempted`는 0건이었다. [개선 데이터 사용 안내](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html)

## 평가용 예약

`CICIDS2017-Wednesday` 전체와 그 GoldenEye 실행은 개발 쪽에, `CICIDS2017-Friday` 전체와 그 DDoS 실행은 평가 쪽에 배정하는 안을 검사했다. 그룹 중복은 0개이고, 금요일 캡처 또는 실행 그룹을 개발 쪽에 추가하면 검사가 거부했다. 이 범위에서 **B0의 독립 정상·공격 표본 검증 및 평가 예약 완료**로 기록한다. 두 날짜는 같은 연구 벤치마크다. 실제 학습·검증·테스트 파일 분할, 클래스 분포, Flow-v1 특징 생성 가능 여부는 B2에서 점검한다. 금요일을 모델 훈련, 경고 임계값 선택과 다른 모델 조정에 사용하지 않는다.

## 재현

Python 단위 테스트 64건이 통과했다. 재현 시 Python 3.12, Wireshark 4.6.9 및 공식 MD5로 확인한 `$original`을 사용한다. `$tshark`는 TShark 실행 파일 경로다. 새 출력 디렉터리를 지정한다.

```powershell
New-Item -ItemType Directory -Path build-b0-work/friday-check
python -m tools.b0_wednesday_labels --day friday --output-dir build-b0-work/friday-check
editcap -A 2017-07-07T18:55:00Z -B 2017-07-07T19:01:31Z $original build-b0-work/friday-check/ddos.pcapng
python -m tools.b0_pcap_join --capture build-b0-work/friday-check/ddos.pcapng `
  --labels build-b0-work/friday-check/labels.csv --capture-id CICIDS2017-Friday --tshark $tshark `
  --core '2017-07-07 18:57:00.000000' '2017-07-07 18:57:30.000000' `
  --captured '2017-07-07 18:55:00.000000' '2017-07-07 19:01:31.000000' `
  --output build-b0-work/friday-check/ddos-join.json
```

정상 표본은 추출 범위를 12:03:00–12:10:01, 핵심 대조 범위를 12:05:00–12:06:00 UTC로 바꾼다. 원시 데이터의 저장 위치는 로컬이며, 저장소에 집계와 해시를 기록한다.
