# B0 수요일 원본과 개선 라벨 대조 — 2026-11-26

수요일 검증 당시의 기록이다. 별도 평가 표본은 다음 날 금요일 캡처 검증에서 확보했다. [금요일 독립 평가 표본](b0-friday-holdout-2026-11-27.md)

**소규모 실제 결합 실측 완료.** 검증 구간의 CSV 3,000행 중 2,997행이 원본 패킷과 정확히 연결됐다. 정상 2,268행, 공격 729행이다. `Attempted` 2행과 미지원 프로토콜 1행을 주 집계에서 제외했다. [기계 판독용 결과](b0-real-validation-2026-11-26.json)

| 2017-07-05 UTC 대조 구간 | 전체 CSV 시작 행 | 지원 행 | 정확히 연결 | 주 집계 제외 |
| --- | ---: | ---: | ---: | --- |
| 11:51:00–11:52:00 | 1,826 | 1,826 | 1,826 | 0 |
| 14:10:03.231753–14:11:00 | 1,174 | 1,173 | 1,171 | Attempted 2, 미지원 1 |
| 합계 | 3,000 | 2,999 | 2,997 | 3 |

- 전체 CSV 시작 행 기준 **99.90%**, 미지원 프로토콜을 뺀 2,999행 기준 **99.93%**다. Attempted도 제외한 적격 2,997행은 모두 일치했다. `Attempted` 2행은 패킷과 연결됐지만 학습·주 평가에서 제외하는 정책을 적용했다. 시작·종료 시각 불일치, 방향별 수량 불일치, 겹치는 라벨 구간, 잘린 행은 이 범위의 적격 행에서 0건이었다.
- 원본에서 시작·끝 양쪽에 여유를 둔 5분 구간 두 개를 택했다. 정상 표본 1,240,437패킷, 공격 시간대 표본 249,681패킷이다. `capinfos`가 두 파일을 끝까지 읽었고 Ethernet·µs 정밀도를 확인했다. 두 파일 모두 원본 관측 순서에 역행 시각이 존재한다. 라벨 대조에서 같은 키의 시각을 정렬했으며 타임스탬프 보정은 0µs다.
- IPv4 양방향 주소·포트와 프로토콜로 후보를 좁힌 뒤 CSV 시작과 `시작 + Flow Duration`을 양쪽 닫힌 구간으로 비교했다. 구간의 첫·마지막 패킷 시각과 CSV 원래 방향별 패킷 수가 같아야 일치로 집계한다. 구간이나 라벨이 겹치면 제외한다. 지원 패킷 중 정상 67,274개, 공격 시간대 9,066개는 이번에 일치한 행으로 설명되지 않는다. 지정 구간 이전에 시작한 Flow의 패킷도 이 숫자에 포함될 수 있다.
- 원본 `Wednesday-workingHours.pcap`은 실제 형식이 PCAPNG이며 13,420,789,612바이트다. 발행기관 MD5 `a8c9cd0ea22e3df6acc1c5972f38f0bf`와 일치했다. 수정 라벨은 ZIP 전체가 아닌 `wednesday.csv` 멤버만 HTTP Range로 읽었다. 원본 멤버 496,641행과 CRC32 `f5b1c8f4`를 확인했고, 두 구간과 경계 검사용 15,073행을 로컬 CSV로 남겼다. [공식 원본 설명](https://www.unb.ca/cic/datasets/ids-2017.html) · [개선 라벨 다운로드](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html)
- 수요일 라벨 전체를 재검사해 보관 범위보다 일찍 시작해 대조 구간까지 이어지는 행이 두 구간 모두 0건임을 확인했다. 재획득한 15,073행의 정규화 CSV SHA-256도 첫 검증 입력과 같았다.
- 공격 시간대 5분 표본을 기존 Release AIPS로 별도 오프라인 검사했다. 249,681패킷 중 248,781개를 읽어 Flow 8,167개를 생성했고, 미지원 Ethernet 타입 900패킷을 건너뛰었다. EOF 완료, 종료 코드 0, 처리 오류 0건이다. 이 결과는 패킷을 읽을 수 있다는 증거다. AIPS Flow의 시작·종료 규칙과 개선 CSV 구간의 일대일 일치는 별도 검증 항목이다.

## 분할과 판정

두 구간 사이에 주소·포트·프로토콜 조합 8개가 재사용됐다. 수요일 캡처 전체를 한 파티션에 배정하는 안을 검사했다. 동일 캡처와 GoldenEye 실행을 각각 학습·테스트에 중복 배정했을 때 검사가 거부했다. 이번에 관측한 공격 실행 그룹은 1개다. 분할 정책의 차단 동작을 검증했고, 실제 학습 분할과 독립 공격 평가 표본은 아직 확보하지 않았다.

연구진은 개선 라벨을 연구용으로 공개했고 Attempted 처리 방식도 안내한다. 별도의 명시적 재배포 허락은 확인되지 않아 저장소에는 집계와 코드만 보존한다. 실측은 통과했으며, 독립 평가 표본 구성이 확인될 때까지 **B0 전체 인수는 보류**한다. 이후 필요한 파일은 분할에 들어갈 실행과 클래스 구성을 먼저 확인해 정한다. [개선 라벨 사용 안내](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html)

## 재현

저장소 루트에서 Python 3.12와 Wireshark 4.6.9의 `editcap`, `capinfos`, `tshark`를 사용했다. 아래는 공격 시간대 재현 예다. 정상 시간대는 캡처 범위 11:49–11:54, 대조 범위 11:51–11:52 UTC로 바꾼다. 새 출력 경로를 사용한다.

```powershell
python -m unittest discover -s tests -p 'test_*.py'
python -m tools.b0_wednesday_labels --output-dir build-b0-work
editcap -A 2017-07-05T14:08:00Z -B 2017-07-05T14:13:00Z $original build-b0-work/goldeneye.pcapng
capinfos -M -t -E -l -c -s -a -e -o -I build-b0-work/goldeneye.pcapng
python -m tools.b0_pcap_join --capture build-b0-work/goldeneye.pcapng `
  --labels build-b0-work/labels.csv --capture-id CICIDS2017-Wednesday --tshark $tshark `
  --core '2017-07-05 14:10:03.231753' '2017-07-05 14:11:00.000000' `
  --captured '2017-07-05 14:08:00.000000' '2017-07-05 14:13:00.000000' `
  --output build-b0-work/goldeneye-join.json
```

`$original`은 공식 MD5와 대조한 원본 경로, `$tshark`는 설치된 TShark 경로다. Python 표준 `unittest` 47건(기존 38, 신규 구간 대조 9)이 통과했다. 날짜와 호스트에 따라 Python 명령은 전체 실행 파일 경로를 쓸 수 있다.
