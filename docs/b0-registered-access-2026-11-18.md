# B0 원본 파일 목록 접근 확인

2026-11-18 사용자가 등록 후 파일 목록이 보인다고 알렸다. 기존 인앱 브라우저의 등록된 탭에서 CIC-IDS-2017 → PCAPs로 이동해 목록을 직접 확인했다. 개인정보 입력·제출·쿠키/자격 증명 내보내기는 하지 않았다.

관측 URL: https://cicresearch.ca/CICDataset/CIC-IDS-2017/browse.php?p=CIC-IDS-2017%2FPCAPs

목록의 실제 대소문자를 보존한다.

| PCAP | 함께 제공되는 checksum |
| --- | --- |
| Friday-WorkingHours.pcap | Friday-WorkingHours.md5 |
| Monday-WorkingHours.pcap | Monday-WorkingHours.md5 |
| Thursday-WorkingHours.pcap | Thursday-WorkingHours.md5 |
| Tuesday-WorkingHours.pcap | Tuesday-WorkingHours.md5 |
| Wednesday-workingHours.pcap | Wednesday-workingHours.md5 |

후보는 Wednesday-workingHours.pcap이다. 같은 날 정상과 DoS GoldenEye 구간을 검증하려는 기존 B0 계획을 유지한다. 파일 목록 자체는 byte 크기를 표시하지 않았다. UNB 소개의 수요일 용량은13G이며, 정확한 현 서버 Content-Length는 미확인이다.

## 소량 수신 사전 확인

화면에 보이는 실제 download.php 링크만 사용했다. PCAP HEAD, bytes0-63 GET, MD5 bytes0-255 GET을 자격 증명 없는 별도 요청으로 검사했고 모두 HTTP403이었다. 파일 본문은0bytes 수신했다. 이는 등록된 브라우저 밖의 요청이 거부되었다는 관측이며 서버가 Range 자체를 지원하지 않는다는 증거는 아니다. 등록된 브라우저의 부분 수신은 현재 도구로 수행하지 못했다. 전체 PCAP/MD5 다운로드는 아직 시작하지 않았다.

상세 요청 결과는 [접근 증거](b0-registered-access-2026-11-18.json)에 보존한다. 최초 B0 검증 기록은 과거 시점 증거로 수정하지 않는다.

## 사용자 결정 — 다운로드 보류

2026-11-18 사용자는 수요일 약13GB 원본1개와 확인용 파일을 받는 대안에 **“다운로드 보류”**로 답했다. 해당 다운로드는 시작하지 않으며 자동으로 재시도하지 않는다.

제안: 현재 등록된 브라우저에서 **수요일 PCAP1개와 대응 MD5만** 받아 작은 검증 구간을 로컬에서 추출한다. 다른 요일·원본 CSV·전체 데이터셋은 대상이 아니다. 약13GB의 원본 하루 파일을 받는 범위 변경이므로 사용자 결정 전에는 실행하지 않는다. 브라우저의 다운로드 위치에 원본을 유지하고 프로젝트에는 필요한 작은 구간만 보관한다. C드라이브 여유는 확인 시점131.5GiB이며 수신 시간·정확한 파일 byte 크기·체크섬 일치는 아직 미측정이다.

승인 후에도 먼저 파일 크기/정상 완료/제공 MD5를 확인하고, 해시·패킷 수·시간 범위를 기록해 작은 정상+공격 구간의 라벨 결합을 실측해야 한다. Improved CSV의 별도 이용조건과 공격 실행 그룹 검증도 남아 있으므로 목록 접근만으로 B0를 완료 처리하지 않는다.
