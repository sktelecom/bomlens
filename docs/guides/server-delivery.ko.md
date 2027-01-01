---
description: 서버의 SBOM을 만드는 방법. OS rootfs, 애플리케이션, 정적 링크 의존성을 층별로 따로 스캔하고, 외부 시스템이 단일 BOM을 요구할 때만 병합합니다.
---

# 서버 SBOM 작성 가이드

## 개요

서버는 단일 소스 트리가 아닙니다. 운영체제가 있고, 그 위에 설치된 애플리케이션이 있으며, 빌드 과정에서 바이너리에 링크된 라이브러리가 있습니다. 이 중 하나만 스캔하면 나머지가 빠지고, 이것이 서버 SBOM이 불완전해지는 흔한 원인입니다.

이 가이드는 서버를 두 층(OS와 애플리케이션)으로 보고 각 층을 BomLens로 스캔합니다. 층별 SBOM을 따로 두는 것이 기본이며, 그래야 각 층을 그 자체로 검토할 수 있습니다. 외부 시스템이 단일 파일을 요구할 때만 하나의 제품 SBOM으로 병합합니다([선택: 단일 SBOM으로 병합](#선택-단일-sbom으로-병합) 참고).

| 층 | 대상 | 누락 시 증상 |
|----|------|--------------|
| OS | 운영체제와 설치된 패키지 전체 (예: CentOS와 rpm 데이터베이스의 모든 패키지) | OS 취약점 누락 |
| 애플리케이션 | 대상 애플리케이션과 패키지 매니저 의존성(직접·전이) | 앱 의존성 누락 |

두 층 외에, 정적 링크된 라이브러리(빌드 시 바이너리에 포함된 openssl·liblfds 등)는 사각지대입니다. 패키지 매니저가 선언하지 않고 OS 패키지 데이터베이스에도 올라 있지 않아 두 층의 스캔이 모두 놓칩니다. 따라서 별도로 탐지·기재해야 하며, 이를 빠뜨리는 것이 가장 흔한 누락 원인입니다. 아래 [두 층이 놓치는 정적 링크 라이브러리](#두-층이-놓치는-정적-링크-라이브러리)를 참고하세요.

두 층 모두 BomLens 하나로 만듭니다. 층마다 입력만 바꾸면 됩니다. 요구사항은 OS·애플리케이션·정적 링크 라이브러리를 모두 빠짐없이 담는 것이지, 하나의 파일로 합치는 것이 아닙니다.

## 공통 준비

> **Windows**: 아래 명령은 macOS/Linux 기준입니다. `bomlens.bat`와 WSL2 사용법은 [첫 스캔](../start/first-scan.ko.md)를 참고하세요.

```bash
# Docker 20.10+ 필요. 스캐너 이미지는 첫 스캔이 릴리스에 맞는 것을 받습니다.

# 스크립트 경로와, 모든 층의 산출물을 모을 공유 디렉터리를 변수에 둡니다
# (각 층은 그 안에서도 자기만의 {project}_{version}/ 하위 폴더에 생깁니다.
# CLI 레퍼런스의 "산출물 위치" 참고).
SBOM=/path/to/bomlens/scripts/bomlens.sh
OUT=/path/to/server-sboms
```

## OS 패키지 층

서버의 rootfs(추출한 루트 파일시스템)나 그 컨테이너 이미지를 스캔합니다. Syft가 rpm/dpkg/apk 데이터베이스를 읽어 설치된 패키지를 모두 실제 purl(`pkg:rpm/...`)로 기록합니다.

```bash
# rootfs 디렉터리를 대상으로:
$SBOM --project mms-relay-os --version 6.10 \
  --target /path/to/server-rootfs \
  --output-dir "$OUT" \
  --all --generate-only

# 서버가 컨테이너 이미지로 패키징돼 있다면:
$SBOM --project mms-relay-os --version 6.10 \
  --target mms-relay:6.10 \
  --output-dir "$OUT" \
  --all --generate-only
```

대상에는 패키지 데이터베이스가 들어 있어야 합니다. 설치 파일만 풀어 놓고 rpm 데이터베이스가 없는 폴더를 스캔하면 purl이 비어 결과가 쓸모없어집니다. 실제 rootfs나 이미지를 대상으로 하세요.

## 애플리케이션 층

빌드를 마친 뒤 애플리케이션 소스를 스캔합니다. 패키지 매니저(Maven, npm, pip, Go modules, Conan 등)를 쓰면 전이 의존성까지 자동으로 해석됩니다.

```bash
cd /path/to/app-source
$SBOM --project mms-relay-app --version 2.0.0 --output-dir "$OUT" --all --generate-only
```

빌드를 먼저 하세요. 빌드나 설치 전 상태에서 스캔하면 전이 의존성이 해석되지 않습니다. 매니페스트가 없는 순수 CMake/Make 애플리케이션은 컴포넌트 목록이 희소해지므로, `--deep-license`로 자체 소스의 라이선스를 보강합니다.

## 두 층이 놓치는 정적 링크 라이브러리

소스 스캐너는 바이너리에 정적 링크된 라이브러리를 보지 못하고, OS 패키지 데이터베이스에도 올라 있지 않습니다. 이것이 두 층이 남기는 사각지대입니다. 납품할 바이너리를 스캔해 도구가 찾을 수 있는 만큼 잡고, 나머지는 직접 선언합니다.

도구가 찾을 수 있는 만큼은 빌드 산출물 바이너리나 펌웨어 이미지를 분석해 잡습니다.

```bash
$SBOM --project mms-relay-bin --version 2.0.0 \
  --target /path/to/delivered-binary \
  --output-dir "$OUT" \
  --all --generate-only
```

찾으려는 라이브러리의 소스로 만든 바이너리 지식 베이스를 쓰면 버전 문자열을 남기지 않은 라이브러리를 포함해 일부를 자동으로 찾습니다(`--binary-kb <경로>`, [CLI 레퍼런스](../reference/cli.ko.md#옵션-레퍼런스)와 [펌웨어 가이드](firmware.ko.md#바이너리-지식-베이스로-컴포넌트-식별하기) 참고). 버전 없이 찾은 컴포넌트는 `component-versions.template.csv`에 모이므로, 버전을 채워 `--component-versions`로 다시 넘기세요.

스캔으로도 빠지는 부분은 빌드 스크립트를 보고 직접 선언합니다. 예를 들어 빌드가 가져오는 openssl 버전(`openssl 1.1.1za`)이 그런 경우입니다. 소스 스캔에서는 그 라이브러리를 `sbom-declared.cdx.json`에 `third-party` 컴포넌트로 적습니다. 루트 파일시스템이나 바이너리 스캔에서는 그 파일을 `--components`로 넘기고 의존 관계도 직접 적습니다([자체 구성요소 선언](declared-components.ko.md#납품하는-루트-파일시스템)).

## 층별 자가 검증

층별 SBOM과 정적 링크 SBOM을 그대로 둡니다. 합친 파일이 아니라 각 SBOM을 따로 확인해, 문제를 해당 위치에서 바로 잡습니다. 각 SBOM이 올바른 형식이고 컴포넌트가 실제 purl을 갖는지 봅니다.

```bash
cd "$OUT"
for bom in mms-relay-os_6.10/mms-relay-os_6.10_bom.json \
           mms-relay-app_2.0.0/mms-relay-app_2.0.0_bom.json \
           mms-relay-bin_2.0.0/mms-relay-bin_2.0.0_bom.json; do
  echo "$bom: $(jq '.components | length' "$bom") 컴포넌트, \
$(jq '[.components[] | select(.purl)] | length' "$bom") purl 보유"
done
```

각 층에서 두 값은 비슷해야 합니다. 차이가 크면 purl 없는 컴포넌트가 많다는 뜻이고, 보통 원시 디렉터리 스캔이나 수기 작성이 원인입니다. 그다음 [CycloneDX validator](https://github.com/CycloneDX/cyclonedx-cli)로 스키마 유효성을 확인합니다.

층을 분리해 두는 것이 기본인 이유가 있습니다. 검토자가 어느 층이 빠졌는지, 취약점이 어디 있는지 한눈에 보고, 각 층의 의존성 그래프가 그 층 범위로 깔끔하게 유지되기 때문입니다.

## 선택: 단일 SBOM으로 병합

외부 시스템이 제품당 단일 BOM을 요구할 때만 병합합니다(Dependency-Track과 TRUSCA 모두 프로젝트당 BOM 하나를 등록합니다). `--merge`는 층을 합치고 purl 기준으로 컴포넌트 중복을 제거한 뒤, 최상위 컴포넌트를 제품명·버전으로 기재합니다.

<!-- runnable -->
```bash
cd "$OUT"
$SBOM --project mms-relay-server --version 1.0.0 \
  --merge mms-relay-os_6.10/mms-relay-os_6.10_bom.json \
          mms-relay-app_2.0.0/mms-relay-app_2.0.0_bom.json \
          mms-relay-bin_2.0.0/mms-relay-bin_2.0.0_bom.json \
  --generate-only
```

이 명령은 `mms-relay-server_1.0.0/mms-relay-server_1.0.0_bom.json`을 만들고, `metadata.component`를 서버 제품으로 설정하며, 병합된 컴포넌트 집합 위에 고지문과 오픈소스 위험 보고서를 생성합니다. 각 컴포넌트에는 그 층을 스캔할 때 쓴 `--project` 값이 `bomlens:layer` 속성으로 남으므로 층별로 걸러 볼 수 있습니다(`jq '.components[] | select(any(.properties[]?; .name == "bomlens:layer" and .value == "mms-relay-os"))'`).

병합본은 각 층의 `dependencies` 그래프를 보존합니다. 따라서 전이 의존성 정보가 그대로 남아 적합성 검사의 전이 의존성 항목을 통과합니다. 각 층의 루트 컴포넌트는 `bomlens:layerRoot` 표시와 함께 병합본에 남고, 제품 루트(`bomlens-root:<Project>@<Version>`)가 모든 층의 루트에 의존하므로 제품에서 각 층까지 그래프가 이어집니다. 층의 루트는 입력 SBOM이 적은 버전과 purl을 그대로 유지합니다. purl이 없으면 `pkg:generic/<이름>@<버전>`(퍼센트 인코딩)을 만들어 `bomlens:purl-source` = `generated`로 표시하고, 버전이 없으면 병합의 버전(`--version`)을 쓰며 `bomlens:version-source` = `merge-version`으로 표시하고 경고를 남깁니다. 그러면 purl과 버전 항목은 통과하지만, 생성한 `pkg:generic` purl은 추적할 수 없는 것으로 읽습니다. `skt-submission`에서는 pkg:generic 없음 항목이 불합격하고 upstream purl 항목이 경고이며, 병합 보고서와 받는 쪽의 `--analyze`가 같은 결과를 냅니다. 병합 보고서의 권고 항목이 해당 입력을 하나씩 알려 주므로, 병합하기 전에 그 입력의 `metadata.component`에 실제 purl과 버전을 넣거나 입력을 만들 때 `--project`와 `--version`을 맞게 지정합니다. 같은 패키지가 두 층에 있으면 빠진 쪽의 엣지와 그 안에 든 하위 컴포넌트를 남은 쪽으로 옮기고, 어느 층에도 없는 컴포넌트를 가리키는 엣지는 지웁니다. 두 층이 서로 다른 컴포넌트에 같은 `bom-ref`를 쓰면 뒤에 넘긴 층의 ref를 새 값으로 바꾸고 그 층의 엣지도 함께 바꾸므로 층이 섞이지 않습니다.

병합본에는 컴포넌트와 `dependencies`(`provides` 포함) 외에 `services`와 `compositions`도 들어갑니다. `compositions`에서 층끼리 내용이 다른 항목과 제품 자체는 `unknown`으로 적습니다. 컴포넌트를 지정하지 않고 층 SBOM 문서 전체에 대해 적은 내용은 옮기지 않습니다. 층 SBOM의 나머지 항목인 `vulnerabilities`, `annotations`, `formulation`, `declarations`, `definitions`와 문서 자체의 메타데이터, 외부 참조, 서명은 옮기지 않습니다. 같은 패키지의 라이선스나 CPE 같은 다른 필드가 층마다 다르면 먼저 넘긴 층의 값이 남습니다. 이런 정보가 필요하면 층별 SBOM을 함께 보관하세요.

제품이 애플리케이션이 아니라 장비라면 `--merge-type device`(또는 `firmware`, `operating-system`)를 붙입니다. `--merge-root <파일>`은 제품이 specVersion과 루트 컴포넌트를 물려받을 입력 하나를 지정합니다(예: ML-BOM의 1.7과 모델 카드). `--merge` 파일 중 하나여야 합니다.

제출 프로필은 병합본에서도 purl이 없는 자체개발 컴포넌트와 벤더 컴포넌트를 PURL 항목에서 뺍니다. 컴포넌트에 `bomlens:origin`, 공급자, SHA-512가 남아 있어야 하며, 자체 파일이 없는 라이브러리와 프레임워크는 SHA-512 대신 버전이 있어야 합니다([자체개발 구성요소에 purl이 필요 없는 경우](declared-components.ko.md#자체개발-구성요소에-purl이-필요-없는-경우) 참고). 입력 SBOM마다 하나씩 남는 층 항목(`bomlens:layerRoot`)은 purl과 버전을 채워 적으며(위 설명 참고), 자체 소프트웨어이고 `bomlens:origin`, 공급자, SHA-512가 있는 입력 루트는 생성한 purl이 있어도 purl이 없을 때처럼 제외됩니다. 그 밖의 항목은 생성한 purl을 추적할 수 없는 패키지로 읽으며, 병합 보고서와 수신자의 `--analyze`가 같은 결과를 냅니다. 병합은 이런 항목을 권고 행에 적으므로, 병합하기 전에 입력을 스캔할 때 `--purl <purl>`(과 `--version`)을 주거나, 자체 소프트웨어라면 `--first-party --supplier <공급자> --first-party-hash <파일>`(납품 파일의 SHA-512)을 줍니다. 제출 프로필은 이 경우 PURL 항목에서 제외합니다. 직접 스캔하지 않은 입력은 루트(`metadata.component`)에 실제 purl과 버전을 넣고, 그렇지 않으면 입력 SBOM을 하나씩 제출합니다. 항목에 purl이 전혀 없는 병합 파일(이전 버전이나 다른 도구가 만든 것)만 병합 실행에서 PURL 항목에서 제외하고, 수신자는 그렇게 하지 않는다는 점을 로그와 권고 행에 알립니다. SHA-256만으로 인정된 Yocto 벤더 컴포넌트는 병합본에서 SHA-512나 purl이 필요하므로, Yocto SBOM은 합치지 말고 따로 제출합니다. 제품이 리눅스 장비라면 납품하는 루트 파일시스템을 선언 파일과 함께 한 번에 스캔합니다([리눅스 장비 SBOM 가이드](linux-device.ko.md) 참고).

## 서버 SBOM이 불완전해지는 경우

- **수기 작성 SBOM.** `tool: manual` SBOM은 거의 항상 컴포넌트가 누락됩니다. 반드시 도구로 생성하세요.
- **`pkg:generic` 컴포넌트.** 취약점 매칭이 되도록 표준 purl 타입(`pkg:rpm`, `pkg:maven` 등)을 쓰세요.
- **메타데이터 없는 원시 디렉터리 스캔.** 패키지 데이터베이스 없이 설치 파일만 풀어 놓은 폴더를 스캔하면 purl이 비어 결과 전체가 쓸모없어집니다. 실제 rootfs나 이미지를 대상으로 하세요.
- **빌드 전 스캔.** 빌드 전 소스로 SBOM을 만들면 전이 의존성이 빠집니다.

## 웹 UI 사용

OS층과 애플리케이션층은 웹 UI(`$SBOM --ui`)에서도 실행할 수 있습니다. UI를 실행한 폴더 하위에 rootfs를 두고 **폴더 선택** 입력을 쓰거나, 컨테이너 이미지를 **Docker 이미지** 입력으로 스캔합니다. 실행 폴더 밖 경로는 안전을 위해 거부되는데, 다른 위치에 있는 rootfs를 스캔하려면 `--ui --mount <dir>`로 UI를 실행하세요. 마운트한 폴더가 그 입력의 폴더 목록에 읽기 전용으로 나타납니다. `--mount /`를 쓰면 실행 중인 호스트 OS 자체도 같은 방식으로 스캔할 수 있습니다(`/proc`, `/sys` 같은 시스템 경로는 자동으로 제외되고, 결과는 그대로 실행 폴더에 저장됩니다). 이미지나 컨테이너, 게스트가 든 루트 아래의 컨테이너 저장소(Docker, containerd, Podman, Kubernetes, LXC, LXD 등. 전체 목록은 [이미지 레퍼런스](../reference/docker-image.ko.md#환경-변수)의 `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES` 항목 참고)는 제외하고 경고로 알립니다. 서버가 그 이미지를 함께 제공한다면 이미지마다 스캔한 뒤 `--merge`로 SBOM을 합치거나, `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1`을 설정해 루트의 일부로 읽으세요. 정적 링크 단계와 선택적 병합은 CLI에서 다루는 것이 가장 직접적입니다.

관련 문서: [입력 시나리오별 처리 가이드](by-input.ko.md), [펌웨어 분석 가이드](firmware.ko.md), [공급사 SBOM 검증 가이드](supplier-sbom.ko.md), [CLI 레퍼런스](../reference/cli.ko.md).
