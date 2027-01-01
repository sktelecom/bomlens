---
description: 리눅스 배포판 위에 자체 데몬을 올린 네트워크 장비를 납품하는 공급사가 펌웨어 이미지, 루트 파일시스템, 컨테이너 이미지, 동작 중인 장비, 소스 트리에서 BomLens로 제품 SBOM 하나를 만드는 방법.
---

# 리눅스 장비 SBOM 가이드

이 가이드는 리눅스 배포판(Debian, Ubuntu, RHEL, Yocto 빌드, Buildroot, OpenWrt) 위에 자체 통신 소프트웨어를 올린 네트워크 장비를 납품하는 공급사를 위한 것입니다. 공급사의 데몬은 대개 C/C++로 작성되며, 소스 트리에 복사해 넣은 오픈소스나 정적으로 링크한 오픈소스를 포함하는 경우가 많습니다. 목표는 이 모든 것을 담은 제품 SBOM 하나입니다.

이 가이드는 Debian 12 기반 게이트웨이 `telco-gw 1.0.0`을 예로 듭니다. 이 장비에는 배포판의 패키지와 커널, 그리고 공급사 데몬 `/usr/sbin/telcod` 3.2.1이 들어 있습니다. `telcod`는 배포판의 OpenSSL을 동적으로 링크하고, 소스 트리에 복사해 둔 zlib 1.2.13을 함께 컴파일해 포함합니다.

## 제품 SBOM에는 무엇이 들어가나요?

| 구성 | SBOM에 나타나는 모습 | 출처 |
|------|----------------------|------|
| 제품 | `metadata.component`, 의존성 그래프의 루트 | `--project`와 `--version` |
| 배포판 패키지 | 패키지마다 배포판 purl을 가진 컴포넌트 하나, 예: `pkg:deb/debian/libssl3@3.0.22-1~deb12u2?arch=arm64&distro=debian-12.15` | 납품 파일시스템의 패키지 데이터베이스 |
| 운영체제 | `operating-system` 컴포넌트, 예: `debian@12.15` | `/etc/os-release` |
| 커널 | 커널 패키지(예: `linux-image-6.1.0-59-arm64`). 이 패키지가 설치한 모듈은 따로 다시 나열하지 않음 | 패키지 데이터베이스 |
| 자체 프로그램 | `bomlens:origin = first-party` 표시가 붙은 `application` 또는 `library` 컴포넌트. 공급자, 라이선스, 납품 파일의 SHA-512 포함 | 선언 파일 |
| 자체 프로그램 안의 오픈소스 | upstream 저장소 purl(예: `pkg:github/madler/zlib@v1.2.13`)을 가진 `third-party` 컴포넌트 | 선언 파일, 또는 소스에 대한 `--identify-vendored` |
| 의존성 | 제품은 패키지와 프로그램에, 각 프로그램은 자신이 불러오는 라이브러리와 선언한 컴포넌트에 의존 | 스캔 결과와 선언 파일 |

[제출 적합성 프로필](supplier-sbom.ko.md#직접-만든-sbom을-제출할-때)은 SK텔레콤이 요구하는 항목을 NTIA 최소 요소, BSI TR-03183-2와 함께 검사합니다. SBOM 형식은 CycloneDX 1.6입니다.

## 무엇을 스캔하나요?

납품하는 것을 그대로 스캔합니다. 납품 파일시스템에는 패키지 데이터베이스가 있으므로 배포판 패키지가 실제 purl을 얻습니다. 소스 트리만으로는 이 패키지들이 보이지 않습니다.

| 납품 형태 | `--target` | 참고 |
|-----------|------------|------|
| 펌웨어 이미지(`.bin`, `.img`, squashfs, UBI) | 이미지 파일과 `--firmware` | 먼저 압축을 풉니다. [펌웨어 분석 가이드](firmware.ko.md) 참고 |
| 루트 파일시스템 폴더나 그 tar 파일 | 폴더나 압축 파일 | 루트 파일시스템으로 스캔 |
| 컨테이너 이미지 | 이미지 이름이나 저장한 이미지 압축 파일 | 이미지 이름으로 스캔하면서 선언 파일을 줄 때는 Docker 소켓이 필요하고, `docker save`로 만든 압축 파일은 필요 없음 |
| 동작 중인 장비나 VM | 아래처럼 만든 파일시스템 tar 파일 | 루트 파일시스템으로 스캔 |
| Yocto 빌드 디렉터리 | 빌드 디렉터리 | [Yocto 빌드 SBOM 가이드](yocto.ko.md) 참고 |
| 소스 트리와 빌드 산출물 | 소스 트리 | 자체 기록용. [소스와 빌드 산출물](#소스와-빌드-산출물) 참고 |

동작 중인 장비는 가상 파일시스템을 빼고 파일시스템을 복사해 옵니다.

```bash
ssh root@device 'tar -C / --one-file-system -cf - .' > telco-gw-rootfs.tar
```

BomLens를 실행하는 장비 자체를 스캔하려면 웹 UI를 `--ui --mount /`로 실행합니다([웹 UI 사용](server-delivery.ko.md#웹-ui-사용) 참고).

이미지나 컨테이너, 게스트가 든 루트 아래의 컨테이너 저장소(Docker, containerd, Podman, Kubernetes, LXC, LXD 등. 전체 목록은 [이미지 레퍼런스](../reference/docker-image.ko.md#환경-변수)의 `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES` 항목 참고)는 제외하고 경고로 알립니다. 기기가 그 이미지를 함께 제공한다면 이미지마다 스캔한 뒤 `--merge`로 SBOM을 합치거나, `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1`을 설정해 루트의 일부로 읽으세요.

## 자체 프로그램 선언하기

패키지 데이터베이스에는 배포판이 설치한 것만 있습니다. 공급사의 데몬은 어떤 패키지에도 속하지 않으므로 스캔만으로는 누구의 것인지 알 수 없습니다. 선언 파일(직접 작성하는 CycloneDX 문서)에 이 프로그램들을 적고, `bomlens:artifact`에 납품 파일시스템 안의 경로를 적습니다.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {
      "type": "application",
      "bom-ref": "declared:telcod@3.2.1",
      "name": "telcod",
      "version": "3.2.1",
      "supplier": { "name": "Example Telecom Systems", "url": ["https://example.com"] },
      "licenses": [ { "license": { "name": "LicenseRef-Example-Proprietary" } } ],
      "properties": [
        { "name": "bomlens:origin", "value": "first-party" },
        { "name": "bomlens:artifact", "value": "usr/sbin/telcod" }
      ]
    },
    {
      "type": "library",
      "bom-ref": "declared:zlib@1.2.13",
      "name": "zlib",
      "version": "1.2.13",
      "purl": "pkg:github/madler/zlib@v1.2.13",
      "supplier": { "name": "zlib project", "url": ["https://zlib.net"] },
      "licenses": [ { "license": { "id": "Zlib" } } ],
      "properties": [ { "name": "bomlens:origin", "value": "third-party" } ]
    }
  ],
  "dependencies": [ { "ref": "declared:telcod@3.2.1", "dependsOn": ["declared:zlib@1.2.13"] } ]
}
```

프로그램에 함께 컴파일된 오픈소스는 납품 파일시스템에 자기 파일을 남기지 않습니다. 위의 zlib처럼 `third-party` 컴포넌트로 선언하고 의존성도 직접 적습니다. 컴포넌트에 쓸 수 있는 필드와 거부되는 경우는 [자체 구성요소 선언](declared-components.ko.md)에 있습니다.

## 납품 파일시스템 스캔하기

`--components`로 선언 파일을 주고 제출 프로필을 고릅니다.

```bash
SBOM=./scripts/bomlens.sh

# 펌웨어 이미지
$SBOM --project telco-gw --version 1.0.0 \
  --target ./telco-gw-1.0.0.bin --firmware \
  --components ./sbom-declared.cdx.json \
  --supplier "Example Telecom Systems" --sbom-author "Example Telecom Systems" \
  --conformance-profile skt-submission --generate-only

# 루트 파일시스템 폴더나 tar 파일(동작 중인 장비에서 복사해 온 것 포함)
$SBOM --project telco-gw --version 1.0.0 \
  --target ./telco-gw-rootfs.tar \
  --components ./sbom-declared.cdx.json \
  --supplier "Example Telecom Systems" --sbom-author "Example Telecom Systems" \
  --conformance-profile skt-submission --generate-only

# 컨테이너 이미지
$SBOM --project telco-gw --version 1.0.0 \
  --target telco-gw:1.0.0 \
  --components ./sbom-declared.cdx.json \
  --supplier "Example Telecom Systems" --sbom-author "Example Telecom Systems" \
  --conformance-profile skt-submission --generate-only
```

취약점 보고서와 오픈소스 고지문은 기본으로 만들어집니다. SPDX 2.3도 내보내려면 `--all`을 더합니다. 납품 파일시스템에서는 기본 선언 파일을 읽지 않으므로 `--components`를 항상 줍니다.

로그에 자체 프로그램을 어떻게 처리했는지 나옵니다.

```text
[declared-components] telcod loads libc6, libssl3
```

## 스캔은 무엇을 기록하나요?

패키지와 운영체제부터 보겠습니다. 설치된 패키지는 `distro` 한정자에 배포판 릴리스를 담은 purl을 얻고, 배포판은 `operating-system` 컴포넌트로 나타납니다. 취약점은 이 정보를 근거로 배포판 자체의 보안 권고와 대조합니다.

커널 패키지는 다른 패키지와 똑같이 나열됩니다. 이 패키지가 `/lib/modules` 아래에 설치한 모듈은 패키지의 파일이므로 별도 컴포넌트로 다시 나열하지 않고, 몇 개를 뺐는지 로그에 남깁니다. 발견된 모든 위치를 SBOM에 있는 패키지가 소유한 모듈만 빼고, 나머지는 SBOM에 남깁니다. 모두 남기려면 `FW_DROP_OWNED=false`를 설정합니다. 자세한 내용은 [입력 형태별 파이프라인](../concepts/pipeline-by-input.ko.md#패키지가-소유한-커널-모듈)에 있습니다.

선언한 프로그램은 납품된 파일에서 SHA-512와 파일 속성을 얻습니다. ELF 실행 파일이나 라이브러리이면 필요한 라이브러리(`DT_NEEDED`)를 동적 로더와 같은 방식으로 `RUNPATH`, `/etc/ld.so.conf`, 표준 라이브러리 폴더와 멀티아키텍처 라이브러리 폴더에서 찾고, 그 파일을 소유한 패키지나 그 파일을 선언한 컴포넌트에 프로그램이 의존한다고 기록합니다. 예에서 `telcod`는 Debian의 `libssl3`, `libc6`과 선언한 zlib에 의존합니다.

프로그램이 필요로 하는 라이브러리가 어떤 패키지에도, 어떤 선언에도 없으면 로그에 이름이 나오므로 그 라이브러리를 선언하면 됩니다.

```text
[delivered-files] WARN: telcod needs libvendor.so.2 (found at /usr/lib/libvendor.so.2, owned by no package or declared component); declare it in the --components file to record the link
```

## 스캔이 판별하지 못한 프로그램 채우기

펌웨어, 루트 파일시스템, 컨테이너 이미지 스캔은 어떤 패키지에도 속하지 않고, 선언에도 없고, 다른 방법으로도 식별되지 않은 ELF 프로그램과 라이브러리를 `telco-gw_1.0.0/telco-gw_1.0.0_components.template.cdx.json`에 나열합니다. 각 항목에는 `bomlens:artifact`가 채워져 있고 `bomlens:origin`과 공급자는 비어 있습니다. 항목마다 `first-party`나 `third-party`를 표시하고, 제3자 컴포넌트에는 공급자와 버전을 채우고, 납품하지 않는 것은 지운 뒤, 채운 파일을 선언 파일과 함께 두 번째 `--components`로 주어 다시 스캔합니다(이 옵션은 여러 번 쓸 수 있습니다). 비어 있는 항목은 거부됩니다. 남은 항목이 없으면 이 파일을 만들지 않습니다. 다만 모두 확인했다고 보기 전에 로그를 살펴봅니다. 파일이 200,000개를 넘어 앞의 200,000개만 확인했을 때, 읽지 못한 폴더가 있을 때, 이미지를 풀지 못했을 때는 로그에 그 사실이 나옵니다.

스캔이 버전 없이 찾은 컴포넌트(예: 이름으로만 식별된 바이너리)는 `telco-gw_1.0.0_component-versions.template.csv`에 나열됩니다. 이 파일을 채워 `--component-versions`로 줍니다([스캔이 읽지 못한 버전 채우기](firmware.ko.md#스캔이-읽지-못한-버전-채우기) 참고).

## 소스와 빌드 산출물

자체 프로그램 안에 어떤 오픈소스가 들어 있는지는 빌드에서 가장 잘 알 수 있습니다. 각 데몬의 소스 트리를 `--identify-vendored`로 스캔해 복사해 넣은 오픈소스를 찾고, 그 결과를 납품 파일시스템 스캔에 주는 선언 파일에 옮겨 적습니다.

```bash
$SBOM --project telcod --version 3.2.1 --target ./telcod-src \
  --identify-vendored --generate-only
```

`third_party/zlib-1.2.13` 같은 잘 알려진 프로젝트의 사본은 프로젝트 이름(`zlib` 1.2.13)과 upstream 저장소 purl로 나오고, 같은 폴더에 대해 빌드 시스템이 만든 항목은 이 컴포넌트에 합쳐집니다. [복사해 넣은 오픈소스 식별](identify-vendored.ko.md)을 참고하세요. 미리 빌드된 아카이브에서 정적으로 링크한 오픈소스는 소스 트리에 없으므로 빌드 스크립트를 보고 선언 파일에 적습니다.

## 제출 전 확인

`telco-gw_1.0.0/telco-gw_1.0.0_conformance.md`를 엽니다. 같은 스캔에서 선언 파일을 주었다면 자체 프로그램에는 purl이 없어도 됩니다. purl 항목은 공급자와 SHA-512를 가진 자체 컴포넌트를 인정하고, 그렇게 인정한 개수를 보고서에 적습니다. 실패한 항목이 있으면 그 항목이 가리키는 내용을 고쳐 다시 스캔합니다. 제출하는 파일은 `telco-gw_1.0.0_bom.json` 하나입니다([무엇을 제출하나요?](supplier-sbom.ko.md#무엇을-제출하나요)).

## 한 번 스캔할까요, 층별로 나눠 병합할까요?

선언 파일과 함께 납품 파일시스템을 한 번 스캔하는 방식을 권장합니다. 그 SBOM 하나에 패키지, 커널, 자체 프로그램, 그 안의 오픈소스, 이들 사이의 연결이 모두 들어갑니다.

층마다 SBOM을 따로 만든 경우에는 `--merge`로 제품 SBOM 하나로 합칠 수 있습니다. 장비라면 `--merge-type device`를 더합니다([선택: 단일 SBOM으로 병합](server-delivery.ko.md#선택-단일-sbom으로-병합)). `skt-submission`에서는 병합한 SBOM에서도 자체 프로그램에 purl이 필요 없습니다. `bomlens:origin`, 공급자, SHA-512가 남아 있고 purl이 없어야 합니다. 입력 SBOM마다 하나씩 남는 층 항목(`bomlens:layerRoot`)은 purl과 버전을 채워 적습니다. 생성한 `pkg:generic` purl은 병합 보고서와 수신자의 검사 모두에서 추적할 수 없는 것으로 읽으므로, 입력 SBOM의 루트마다 실제 purl과 버전을 넣거나 입력 SBOM을 하나씩 제출합니다.

## 한계

- 심볼을 제거한 바이너리에 정적으로 링크된 오픈소스는 바이너리에서 찾지 못합니다. 선언하거나 [바이너리 지식 베이스](firmware.ko.md#바이너리-지식-베이스로-컴포넌트-식별하기)로 식별합니다.
- 패키지가 설치한 파일은 해시 없이 `file` 컴포넌트로 나열됩니다. 식별 정보는 패키지 컴포넌트에 있습니다.
- 이미지 이름으로 스캔하는 컨테이너 이미지는 Docker 소켓을 쓸 수 있을 때만 선언 단계에서 풀 수 있습니다. 저장한 압축 파일에는 한 플랫폼용 이미지가 하나만 들어 있어야 합니다.
- 웹 UI에서는 이 스캔에 선언 파일을 지정할 수 없으므로 CLI를 씁니다.
- Buildroot와 OpenWrt 이미지는 대개 패키지 데이터베이스가 없거나 opkg 데이터베이스만 있습니다. 이때 컴포넌트는 바이너리에서 식별하며, [펌웨어 분석 가이드](firmware.ko.md#한계)의 한계가 그대로 적용됩니다.
