# B1 Flow-v1 오프라인 특징 검증 — 2026-11-27

수요일 PCAP 표본에서 실제 패킷을 관측 순서대로 읽고, Python 참조 추출기로 Flow-v1 스냅샷 3,751개를 생성했다. 2,251개 Flow에 수정 라벨을 연결했다. [실행 집계·입출력 해시·정답 벡터](b1-validation-2026-11-27.json)

| 수요일 표본 | 후보 CSV 행 | 라벨 연결 Flow | 비최종 스냅샷 | 최종 스냅샷 |
| --- | ---: | ---: | ---: | ---: |
| 정상 시간대 | 1,826 | 1,469 | 330 | 1,469 |
| 공격 포함 시간대 | 1,174 | 782 | 1,170 | 782 |
| 합계 | 3,000 | 2,251 | 1,500 | 2,251 |

전체 CSV 행 기준 연결률은 **75.03%**다. 연결된 정상은 1,730개, 공격 라벨은 521개다. 제외 749행 중 605행은 끝 시점에 Flow 유휴 만료가 관측되지 않았고, 141행은 AIPS식 Flow의 전체 구간 또는 방향별 수량이 수정 라벨과 달랐다. Attempted 2행과 미지원 1행도 제외했다. B0에서 구한 99.90%는 주어진 CSV 구간 내의 패킷 대조율이다. B1에서는 캡처 전체의 기록 순서에 따라 Flow를 독립 추적하므로, 라벨 발행기관의 세션 경계와 다를 수 있다. [B0 실측 범위](b0-real-validation-2026-11-26.md)

## 계산과 발행 계약

- [Flow-v1 스키마](../protocol/flow_features.schema.json)에 순서, 단위, 숫자 형식을 정의한다. 부동소수 통계는 Python `float`로 계산하고 JSON에 유한수로 기록한다. 패킷·바이트·TCP 플래그 수는 정수다. rate 분모 하한은 1µs다.
- 같은 IPv4 주소·포트와 프로토콜의 양방향 조합을 묶는다. 최초 관측 방향이 forward이고, 바이트는 IPv4 전체 길이다. 재전송도 관측으로 센다. 역행 시각은 방향별 IAT를 0으로 제한한다. UDP의 TCP 플래그 수는 0이다.
- 전역 캡처 시각은 역행하지 않는다. 읽고 건너뛴 프레임도 유휴 시계를 진행시킨다. 유효 Flow는 새 관측 전 idle 120초에 만료하며 FIN/RST만으로 분리하지 않는다. 활성 Flow 한도는 10,000개이고, 생성 스냅샷 누적 한도(제외 후보 포함)는 250,000개다.
- 이전 발행 이후 새 패킷이 20개 쌓이거나 해당 Flow의 최대 캡처 시각이 2초 진행하면 스냅샷을 발행한다. 첫 시간 기준은 최초 패킷의 시각이다. 그 순간까지 관측한 패킷으로 16개 값을 계산한다. 마지막 패킷에서 이미 발행했다면 그 레코드에 최종 표시를 추가하고, 그렇지 않으면 종료 시 최종 스냅샷을 추가한다.
- `observed_at_us`는 특징에 반영된 최대 캡처 시각이다. `emitted_at_us`는 발행 시점의 전역 캡처 시각이다. 유휴 만료로 처음 발행되는 최종 값은 마지막 패킷 시점보다 늦게 사용 가능하다. `sample_id`는 원본 캡처 ID, 표본 해시 및 대조 구간에 기반한다. 레코드 식별자는 `sample_id + flow_id + snapshot_id`다. 정답 라벨과 식별자는 16값 외부에 있다.

## 검증과 재현

Python `unittest` 61건을 통과했다. 수요일 공격 시간대의 정상 Flow 한 건에서 TShark로 6개 패킷을 별도 읽고 계산한 값 16개가 모두 일치했다. 3,751개 벡터 전체의 길이, 유한성, 순서, 정수 형식, 중복 ID 부재와 출력 SHA-256을 검사했다. 공격 포함 5분 표본의 지원 패킷 248,781개와 Flow 8,167개가 B0의 기존 Release AIPS 실행과 같았다. 온라인 Rust와 Python의 특징값 및 발행 시점 동등성은 C2에서 확인한다.

저장소 루트에서 Python과 TShark 4.6.9를 사용했다. `$tshark`는 로컬 설치 경로다. `build-b0-work/real-2026-11-24/`의 두 PCAPNG·검증 CSV를 사용한다. 원본과 개선 라벨을 다시 얻는 방법은 B0 보고서에 있다. 출력은 새 경로를 지정한다.

```powershell
python -m unittest discover -s tests -p 'test_*.py'
New-Item -ItemType Directory -Path build-b1-work -Force | Out-Null
python -m tools.b1_extract_features --capture build-b0-work/real-2026-11-24/goldeneye.pcapng `
  --labels build-b0-work/real-2026-11-24/labels.csv --tshark $tshark --capture-id CICIDS2017-Wednesday `
  --captured '2017-07-05 14:08:00.000000' '2017-07-05 14:13:00.000000' `
  --core '2017-07-05 14:10:03.231753' '2017-07-05 14:11:00.000000' `
  --output build-b1-work/goldeneye-flow-v1.jsonl --report build-b1-work/goldeneye-report.json
```

정상 구간의 `--captured`는 11:49–11:54, `--core`는 11:51–11:52 UTC이고, 파일은 `benign.pcapng`다. 이 보고서의 두 입력은 같은 수요일 캡처의 일부다. B0에서 별도 금요일 표본을 평가용으로 예약했으며, 실제 특징 결합과 분할은 B2에서 확인한다. [금요일 예약](b0-friday-holdout-2026-11-27.md)
