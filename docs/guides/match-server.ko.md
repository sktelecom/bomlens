---
description: 회사 서버 한 대에 전체 DB와 일치 검색 엔진을 띄워, 각 컴퓨터에 DB를 설치하지 않고도 복사해 넣은 소스를 찾게 하고 BomLens를 그 서버에 연결하는 방법입니다.
---

# 팀에서 함께 쓰는 일치 검색 서버는 어떻게 운영하나요?

[복사해 넣은 소스 식별](identify-vendored.ko.md)은 컴퓨터마다 설치한 DB로 동작합니다. 스캔하는 사람이 많거나, 부분 일치까지 찾고 싶거나(전체판은 디스크를 약 66GB 씁니다), 각 컴퓨터에 DB를 둘 공간이 없으면 서버가 낫습니다. DB는 서버에만 있고, 각 컴퓨터는 파일 지문만 보내며 소스는 보내지 않습니다.

DB와 엔진 이미지는 아직 게시된 릴리스가 없습니다. 게시될 때까지는 묶음 폴더와 이미지를 제공자에게서 직접 받아야 합니다.

## 서버에는 무엇이 필요한가요?

- rootful Docker 엔진이 있는 Linux
- 디스크: 전체판을 설치할 때 Docker 저장 공간에 약 83GB가 비어 있어야 하고, 설치한 뒤에는 65.5GB를 씁니다. 갱신할 때는 두 버전이 함께 있는 동안 같은 공간이 한 번 더 필요합니다.
- CPU와 메모리: CPU 4개로 파일 3,180개를 줄까지 조회하는 데 한 명은 4초, 동시에 4명이면 각각 10초, 8명이면 각각 16초가 걸렸습니다. 엔진이 쓰는 메모리는 200MB보다 적었습니다. 남는 메모리에는 운영체제가 DB 파일을 올려 두므로 많을수록 좋습니다. 시작한 직후의 첫 조회와 느린 디스크에서는 이보다 오래 걸립니다.

## 어떻게 시작하나요?

전체판을 줄 색인 없이 설치합니다. 서버는 줄 색인을 쓰지 않습니다.

```bash
./scripts/bomlens.sh --install-match-db --match-db-from /media/usb/match-db-2027.01/full --no-match-index
```

서버 이름으로 발급한 TLS 인증서와 키, 접속을 허용할 주소 목록을 한 폴더에 둡니다. 엔진은 권한이 없는 사용자로 실행되므로 그 사용자가 키를 포함한 파일을 읽을 수 있어야 합니다. 접근 제한은 호스트에서 폴더에 거세요.

```text
/srv/match/cert.pem
/srv/match/key.pem
/srv/match/allow.txt      한 줄에 주소나 네트워크 하나, 예: 10.20.0.0/16
```

그다음 설치한 볼륨으로 엔진을 띄웁니다.

```bash
docker run -d --name match-server --restart unless-stopped \
  --read-only --tmpfs /tmp:rw,size=1g --cap-drop ALL --security-opt no-new-privileges \
  -p 443:5443 \
  -v bomlens-match-db-full-2027.01:/var/lib/ldb:ro \
  -v /srv/match:/etc/match:ro \
  -e SCAN_TLS_CERT=/etc/match/cert.pem -e SCAN_TLS_KEY=/etc/match/key.pem \
  -e SCAN_ALLOW_LIST=/etc/match/allow.txt -e SCAN_BLOCK_BY_DEFAULT=true \
  ghcr.io/sktelecom/bomlens-match-engine:1.0.0
```

`SCAN_WORKERS`는 이 이미지의 기본값인 1로 두세요. 늘리면 요청의 일부가 실패해도 오류 없이 그 부분만 답에서 빠집니다.

## 누가 쓸 수 있나요?

엔진은 키나 로그인을 확인하지 않습니다. `SCAN_ALLOW_LIST`만으로는 아무도 막지 않으며, `SCAN_BLOCK_BY_DEFAULT=true`를 함께 줘야 목록에 없는 주소를 HTTP 403으로 거절합니다. Docker가 클라이언트 주소 대신 자기 게이트웨이 주소를 엔진에 보여 주는 경우가 있으므로(userland 프록시를 거칠 때), 목록에 없는 컴퓨터에서 거절되는지 확인하세요.

로그인이나 키, 동시 요청 수 제한이 필요하면 앞에 리버스 프록시를 두세요. 이때 엔진에 전용 호스트 이름을 주어야 합니다. 클라이언트가 호스트 루트의 `/scan/direct`로 요청을 보내므로 `https://tools.example.com/match/` 같은 경로 접두사는 쓸 수 없습니다. 프록시에서 큰 요청 본문을 허용하고, 응답을 180초 이상 기다리게 하세요. 엔진의 허용 목록도 계속 쓰려면 `SCAN_TRUST_PROXY=true`로 프록시가 알려 주는 클라이언트 주소를 읽게 하고, 프록시만 엔진에 접속할 수 있게 하세요.

## 잘 실행되는지 어떻게 확인하나요?

목록에 있는 컴퓨터에서 실행합니다.

```bash
curl https://match.example.com/health
curl https://match.example.com/kb/details
```

첫 명령은 `{"alive": true}`를, 둘째 명령은 DB 버전(2027.01이면 `27.01`)을 출력합니다. 회사 CA를 쓰면 `--cacert company-ca.pem`을 더하세요.

## 각 컴퓨터에는 무엇을 설정하나요?

```bash
SCANOSS_API_URL=https://match.example.com ./scripts/bomlens.sh --project MyApp --version 1.0.0 --target ./src --identify-vendored --generate-only
```

`--ui`, `bomlens-ui.bat`, 데스크톱 앱도 환경 변수에서 `SCANOSS_API_URL`을 읽습니다. 필요하면 다음 세 가지도 설정합니다.

- `SBOM_EXTRA_CA_CERTS`: 서버 인증서를 회사 CA가 서명했으면 그 CA 파일을 지정합니다([회사 네트워크](company-network.ko.md#사내-인증서는-어떻게-신뢰하게-하나요)). 지정하지 않으면 스캔이 인증서를 신뢰할 수 없다고 알리고 식별을 하지 않습니다.
- `NO_PROXY`: 컴퓨터가 쓰는 프록시로는 서버에 닿지 않으면 서버 이름을 넣습니다.
- `SCANOSS_VERSION_INDEX`: 그 컴퓨터에 둔 줄 색인 파일을 지정하면 일치한 버전을 바로잡습니다. 엔진만으로는 그 파일이 든 초기 릴리스를 알려 주므로 버전이 대체로 낮게 나옵니다. DB와 같은 버전의 색인 묶음에서 `bomlens-snippet-versions.sqlite3.xz`를 풀어(`xz -dk`, 8.6GB) 그 경로를 지정하세요. `bomlens.sh`에서만 동작하며 `bomlens-ui.bat`과 데스크톱 앱에서는 쓸 수 없습니다.

서버가 답하지 않으면 스캔은 약 2분 뒤에 조회를 포기하고, 식별을 하지 않았다고 결과에 기록합니다. 다른 서비스로 바꿔 보내지 않습니다.

## 어떻게 갱신하나요?

실행 중인 버전을 둔 채 새 버전을 설치합니다. 이전 볼륨은 서버가 쓰고 있으므로 남고, 명령이 그 사실을 알려 줍니다.

```bash
./scripts/bomlens.sh --install-match-db --match-db-from /media/usb/match-db-2027.04/full --no-match-index
docker rm -f match-server
```

새 볼륨 이름으로 서버를 다시 띄우고 `/kb/details`를 확인하세요. 이전 볼륨은 다음 `--install-match-db`가 지우며, `docker volume rm`으로 직접 지워도 됩니다. 줄 색인을 쓰는 사람에게는 같은 때에 새 색인으로 바꾸라고 알리세요. 버전이 다른 색인은 DB와 맞지 않는 릴리스를 알려 줍니다.
