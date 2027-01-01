---
description: 네트워크 장비 펌웨어 바이너리(.bin, squashfs 등)를 언패킹해 컴포넌트를 식별하고 SBOM과 라이선스, 취약점을 점검하는 BomLens 펌웨어 분석 방법.
---

# 펌웨어 분석 가이드

네트워크 장비 펌웨어 바이너리(`.bin`, `.img`, squashfs 등)에서 컴포넌트를 식별하고 SBOM과 라이선스, 취약점을 점검하는 방법을 설명합니다. 협력사에서 받은 펌웨어처럼 소스 없이 바이너리만 있을 때 씁니다. 리눅스 배포판 위에 자체 데몬을 올린 장비를 납품한다면 [리눅스 장비 SBOM 가이드](linux-device.ko.md)부터 보세요. 그 가이드가 압축 해제 단계에서 이 문서를 씁니다.

## 동작 방식

펌웨어는 운영체제와 라이브러리 수십 개가 통째로 압축·밀봉된 파일입니다. 그래서 펌웨어 파일을 그대로 일반 스캔에 넣으면 거의 검출하지 못하고 빈 SBOM이 나옵니다. 펌웨어 분석은 먼저 압축을 풀어 내용물을 꺼낸 뒤 컴포넌트를 식별합니다.

1. 언팩(unblob, 폴백으로 `unsquashfs`·`7z`·`binwalk`)으로 펌웨어를 풀어 rootfs를 추출합니다.
2. `syft`로 패키지 매니저(opkg, dpkg, apk, rpm)가 설치한 컴포넌트를 식별합니다. 컨테이너 이미지 저장소, 자체 패키지 데이터베이스를 가진 또 하나의 파일시스템, Python `site-packages` 같은 인터프리터 라이브러리 묶음도 함께 식별합니다([방식](../concepts/pipeline-by-input.ko.md#이미지-안의-추가-파일시스템)). `--binary-kb`를 쓰면 지식 베이스는 압축을 푼 트리의 나머지도 읽습니다([자세히](../concepts/pipeline-by-input.ko.md#바이너리-지식-베이스)). 두 경우 모두 rootfs만 읽으려면 `FW_EXTRA_ROOTS=false`로 둡니다.
   rootfs나 그런 두 번째 파일시스템 안에 있는 Docker 데이터 디렉터리(기기에 미리 넣은 이미지가 든 `/var/lib/docker` 등, Docker의 이미지 색인으로 알아봄)는 그 파일시스템의 스캔에서 빼내 rootfs 옆의 저장소처럼 따로 읽습니다. 각 패키지에는 어느 이미지에 속하는지가 `bomlens:container:image`로 남고, 배포판도 기기가 아니라 그 이미지의 배포판으로 기록되며, 기기 자체의 패키지와 섞이지 않습니다. 바이너리 지식 베이스와 Java 지문 검사도 이 저장소를 읽으며, 파일 이름은 이미지 안에서 저장소가 있던 자리로 적습니다. rootfs 옆의 저장소와 마찬가지로 여기서 찾은 컴포넌트에는 `bomlens:container:image`가 붙지 않습니다. 이 저장소도 `FW_MAX_EXTRA_ROOTS`(기본값 16, rootfs 밖에서 읽는 트리의 수)에 포함되며, 의도에 따라 rootfs 옆의 트리보다 먼저 읽습니다. 상한 때문에 읽지 못한 저장소는 제외한 저장소로 기록합니다. 이미 읽은 저장소와 이미지 색인과 계층이 같은 사본(unblob이 rootfs를 한 번 더 풀어 둔 것 등)은 다시 읽지 않습니다. 그 밖의 컨테이너 저장소(containerd, Podman, LXC 등)는 루트 파일시스템 스캔과 같은 방식으로 제외합니다. 그 안의 패키지는 기기 자체의 패키지가 아닌데도 기기의 배포판으로 기록되기 때문입니다. 제외한 저장소는 경고와 `bomlens:excluded-container-stores` 속성에 적고, 결과를 부분(`container-stores-excluded`)으로 판정합니다. 그 이미지까지 목록에 넣으려면 이미지마다 `--image`로 스캔한 뒤 `--merge`로 SBOM을 합치거나, `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1`을 설정해 저장소를 루트와 함께 읽으세요([대상 저장소와 규칙](../reference/docker-image.ko.md#환경-변수)).
3. `cve-bin-tool`의 시그니처 검사기로 stripped 정적 바이너리(busybox, openssl, dropbear 등)를 식별하고 CPE를 붙입니다.
   이 단계는 네트워크가 필요 없습니다. 검사기가 읽는 데이터(SQLite 릴리스 목록 등)는 이미지를 빌드한 시점 기준으로 이미지에 들어 있으므로, 네트워크가 없거나 프록시를 거치는 환경에서도 같은 바이너리를 식별합니다. 이미지를 빌드한 뒤에 나온 SQLite 릴리스는 이 목록에 없어서, 버전이 릴리스 번호 대신 SQLite 소스 ID(날짜와 해시)로 나올 수 있습니다.
   시그니처 검사기만 실행합니다. `requirements.txt`나 `go.mod` 같은 패키지 매니페스트를 읽는 cve-bin-tool의 언어별 파서는 끕니다. 이런 파일은 2단계에서 syft가 읽습니다. 검사기가 읽지 못한 파일은 그 파일 이름을 밝힌 경고와 함께 건너뛰고, 나머지 파일은 계속 읽습니다. cve-bin-tool은 스캔이 확인을 마친 릴리스에서만 실행합니다. 다른 릴리스가 설치되어 있으면 바이너리 식별을 실행하지 않습니다.
4. 두 결과를 하나의 SBOM으로 병합한 뒤, 일반 스캔과 동일한 후처리(라이선스, CVE, 서명)를 거칩니다. 패키지 PURL이 없는 컴포넌트의 CVE는 이미지에 들어 있는 NVD CPE 인덱스에서 찾습니다([CVE 대조 방식](#cve-대조-방식) 참고).

## 펌웨어 이미지 준비

펌웨어 분석에는 언팩과 바이너리 식별 도구(unblob, cve-bin-tool 등)가 들어 있는 별도 이미지가 필요합니다. 이 도구들은 GPL 계열이라 경량 기본 이미지에는 넣지 않고, opt-in 펌웨어 이미지로 분리되어 있습니다.

CLI에서는 첫 `--firmware` 스캔이 스캐너 이미지와 같은 릴리스 태그로 받습니다. 패키지 데이터베이스가 없는 루트 파일시스템은 이 이미지가 이미 있을 때만 이를 쓰고, 없으면 실행할 `docker pull` 명령을 출력합니다.

데스크톱 앱과 웹 UI에서는 펌웨어 입력에 내려받을 용량과 함께 **지금 받기** 버튼이 나오고, 받는 동안 진행 상황을 보여 줍니다.

다른 태그나 사내 미러 레지스트리를 쓰려면 `SBOM_FIRMWARE_IMAGE`로 지정합니다. 실제 환경변수를 설정했을 때만 적용되며, `.bat` 더블클릭이 읽는 설정 파일(`bomlens.settings.txt`)에는 이 항목이 없습니다.

## 실행하기

### 데스크톱 앱이나 웹 UI에서

데스크톱 앱이나 웹 UI를 엽니다(설치는 [첫 스캔](../start/first-scan.ko.md) 참고). 프로젝트 이름과 버전을 입력하고, 펌웨어 업로드 타일을 골라 파일을 올린 뒤 스캔을 실행합니다.

### CLI에서

받은 펌웨어 파일을 `--target`에 넘기고 `--firmware`를 붙입니다.

```bash
./scripts/bomlens.sh --project device-fw --version 1.0.0 \
  --target "./device.bin" --firmware \
  --all --generate-only
```

- 인식 가능한 확장자(`.bin`, `.img`, `.squashfs`, `.sqsh`, `.ubi`, `.ubifs`, `.trx`, `.chk`, `.fw`, `.rom`, `.dlf`, `.bix`)는 `--firmware` 없이도 자동 감지되지만, 명시를 권장합니다. 압축된 이미지(`.bin`, `.img`, `.squashfs`, `.sqsh`, `.ubi`, `.ubifs`, `.ext4`, `.jffs2`에 `.gz`나 `.xz`가 붙은 것, 그리고 `.img.bz2`, `.img.zst`, `.img.lzma`)도 펌웨어로 받으며, OpenWrt가 배포하는 `.img.gz` 루트 파일시스템이 그 예입니다. 압축 스트림이 파일시스템 이미지로 시작하면 내용으로 판단합니다. `.tar.gz`는 받지 않습니다.
- 산출물은 일반 스캔과 같습니다. 고지문(`_NOTICE`), SBOM(`_bom.json`), 보안 보고서와 오픈소스 위험 보고서(`_risk-report`)이며, `--all`이면 SPDX 2.3이 더해집니다. 템플릿 두 가지도 `--all` 없이 함께 나옵니다. `_component-versions.template.csv`는 [스캔이 읽지 못한 버전](#스캔이-읽지-못한-버전-채우기)용이고, `_components.template.cdx.json`은 어느 패키지에도 속하지 않는 프로그램용입니다([리눅스 장비 가이드](linux-device.ko.md#스캔이-판별하지-못한-프로그램-채우기)).
- 릴리스 폴더를 그대로 넘겨도 됩니다. `--target`이 최상위에 매니페스트나 빌드 파일이 없는 폴더이고, 바로 아래에 펌웨어 이미지나 압축을 푼 루트 파일시스템을 하나만 담고 있으면(예: `rootfs/`, `install/`, 커널, 이미지 파일이 함께 있는 `images/`) 그 이미지나 루트 파일시스템을 분석하고 무엇을 골랐는지 출력합니다. 펌웨어 이미지는 펌웨어나 파일시스템 시그니처, 또는 펌웨어에 쓰는 확장자(`.bix`, `.trx`, `.chk`, `.dlf`, `.ubi`, `.ubifs`, `.squashfs`, `.sqsh`, `.rom`, `.fw`, `.jffs2`, `.cramfs`)로 판단하며, `.bin`과 `.img`는 시그니처가 있어야 합니다. 최상위에 실행 파일, 공유 라이브러리, `.asar`, `node_modules`, 모델 가중치나 토크나이저 파일이 있거나 최상위 파일이 20개를 넘는 폴더는 소스로 분석합니다. 압축을 푼 데스크톱 앱, 모델 스냅샷, 빌드 결과 스테이징 폴더가 여기에 해당합니다. 여러 개가 있으면 스캔을 멈추고 각각에 쓸 `--target`을 보여 줍니다. 고른 루트 파일시스템에 패키지 데이터베이스가 없고 펌웨어 이미지도 없으면, 경고에 같은 폴더의 큰 파일(1 MiB 초과, 최대 5개)을 `--target "<파일>" --firmware` 명령으로 함께 보여 줍니다. 폴더 자체를 소스로 분석하려면 `--as-source`를 붙입니다.
- 펌웨어 파일 대신 빌드에서 나온 루트 파일시스템 폴더를 넘겨도 됩니다. 폴더에 패키지 데이터베이스(apk, dpkg, rpm)가 없고 펌웨어 이미지가 있으면, 펌웨어 파일의 압축을 푼 뒤와 같은 방식으로 바이너리를 식별하므로 결과와 버전 양식이 같습니다. 펌웨어 이미지가 없으면 폴더를 루트 파일시스템으로 읽고, 받아야 할 이미지를 알려 줍니다. `--firmware`에 폴더를 주면 압축을 푼 이미지가 든 어떤 폴더든 같은 방식으로 분석합니다. 폴더는 스캔용으로 복사하고 읽기 전용으로 마운트하므로 원본은 바뀌지 않습니다. Yocto 빌드 디렉터리에 `--firmware`를 붙이면 거부합니다. 이 경우는 빌드가 기록한 내용을 읽습니다.

## 결과 읽는 법

산출물은 다른 스캔과 같은 고지문, SBOM, 오픈소스 위험 보고서입니다(일반적인 구성은 [보고서 읽는 법](../concepts/reports-explained.ko.md)과 [산출물 레퍼런스](../reference/artifacts.ko.md) 참고). 다만 펌웨어 SBOM을 읽기 전에 알아둘 점이 하나 있습니다. 일부 컴포넌트는 버전이 아예 없습니다. 바이너리의 버전 문자열이 빌드 과정에서 남지 않은 경우에도, BomLens는 그 라이브러리가 링크돼 있다는 사실만은 기록합니다. 문자열 매칭이 아니라 ELF의 SONAME·NEEDED 항목이라는 구조 자체에서 읽은 것이며, 이런 컴포넌트에는 `bomlens:evidenceGrade = presence-only` 속성이 붙습니다. 버전이 없다고 해서 스캔이 놓친 것이 아니라, 바이너리 자체에 읽을 버전이 없다는 뜻이며 컴포넌트 자체는 실재합니다. 라이선스 의무 판단에는 이것으로 충분하지만(어느 릴리스인지와 무관하게 그 라이브러리는 존재하므로), 버전 기반 CVE 매칭은 이 컴포넌트를 판단할 근거가 없습니다.

언패커는 이미지를 어디까지 열 수 있었는지도 함께 보고하며, BomLens는 이를 결과 옆에 기록합니다. 합계는 펌웨어 컴포넌트의 `bomlens:firmware:*` 속성(`input-bytes`, `recognized-regions`, `unknown-regions`, `unknown-bytes`, `unknown-top-level-percent`, `nested-unknown-regions`, `encrypted-regions`, `extraction-failed`, `extraction-failed-formats`, `missing-extractors`)으로 남고, 열지 못한 부분이 있으면 오픈소스 위험 보고서에 "펌웨어 분석 범위" 절이 추가됩니다. 이 값은 스캔의 범위로 읽습니다. 식별하지 못한 영역, 암호화된 영역, 스캐너 이미지에 없는 추출 도구가 필요한 영역 안의 컴포넌트는 SBOM에 없으므로, 취약점이 0건이어도 그것은 열어 볼 수 있었던 범위에 대한 결과입니다. 식별하지 못한 비율과 바이트 수는 이미지 최상위 기준이고, 추출된 내용 안의 미식별 영역은 따로 셉니다. 이 절은 BomLens가 직접 실행한 스캔에만 쓰며, 검토용으로 제출받은 SBOM에는 쓰지 않습니다. 합계만 남기며, 언패커의 전체 보고서는 산출물 폴더에 쓰지 않습니다.

syft의 패키지 식별 단계가 실패해도 스캔은 멈추지 않습니다. syft 자체의 오류가 스캔 로그에 남고, SBOM에는 어느 단계가 실패했는지 `bomlens:pipeline-step-failed`로 기록됩니다(메인 rootfs는 `firmware-packages`, 압축 해제 중 함께 발견되는 별도 패키지 소스, 예를 들어 내장된 컨테이너 이미지 저장소나 독자적인 패키지 데이터베이스를 가진 파일시스템은 `firmware-extra-roots`). 예상보다 컴포넌트 수가 적으면 펌웨어에 실제로 그만큼만 있다고 단정하기 전에 스캔 로그에서 이 기록부터 확인하는 편이 좋습니다.

3단계의 바이너리 식별이 끝까지 진행되지 않으면(파일을 읽다가 멈추거나, 언어별 파서가 호출되거나, cve-bin-tool이 정상 종료 코드인 0과 1이 아닌 코드로 끝나면), 경고에 그때 읽던 파일이 나오고 SBOM에 `bomlens:pipeline-step-failed = firmware-binaries`가 기록되며, SBOM의 도구 목록에서 cve-bin-tool이 빠집니다. 스캔은 바이너리 컴포넌트 없이 계속 진행합니다. 식별은 끝났지만 발견마다 읽은 파일을 적은 기록이 없거나 온전하지 않을 때, 또는 발견을 설치 패키지와 대조하는 단계가 실패할 때는 cve-bin-tool이 보고한 발견을 그대로 두고, cve-bin-tool도 도구 목록에 남기며, SBOM에 같은 `firmware-binaries`를 기록합니다.

설치 패키지가 파일을 이미 설명하면 바이너리 발견 항목은 SBOM에서 빠집니다. 규칙은 아래 [바이너리 발견 항목이 빠지는 때는 언제인가요?](#바이너리-발견-항목이-빠지는-때는-언제인가요)에 있습니다.

## upstream 저장소 purl

바이너리나 펌웨어의 패키지 데이터베이스에서 읽은 컴포넌트에는 purl이 없거나, `pkg:generic` 또는 `pkg:opkg` purl이 붙습니다. 어느 것도 프로젝트를 가리키지 않으므로, purl로 컴포넌트를 조회하는 도구는 이름과 버전이 맞아도 그 컴포넌트를 식별하지 못합니다. Yocto 빌드가 남긴 기록에서 읽은 컴포넌트도 마찬가지입니다. 펌웨어, 루트 파일시스템, 바이너리 스캔과 Yocto 빌드의 기록에서 읽은 SBOM(`--target`으로 지정한 Yocto 빌드 디렉터리, 또는 `--analyze`로 넘긴 그 빌드의 SPDX나 매니페스트)에서 BomLens는 프로젝트의 upstream 소스 저장소와 릴리스 태그로 purl을 붙입니다. 예를 들어 `pkg:github/mirror/busybox@1_22_1`, `pkg:github/gregkh/linux@v3.10.18`, `pkg:sourceforge/boa@0.94.13`, `pkg:gnu/readline@5.2`입니다.

저장소와 태그 표기를 확인한 프로젝트만 담은 변환표로 바꾸므로, 변환표에 없는 컴포넌트는 원래 식별자를 그대로 둡니다. 버전, CPE, 식별 근거는 바꾸지 않으므로 이를 근거로 찾은 CVE도 보고서에 그대로 남습니다. 새 purl에는 `bomlens:purlSource = upstream-map`이 붙고, 바꾸기 전 purl은 `bomlens:originalPurl`에 남습니다. 끄려면 `ENRICH_UPSTREAM_PURL=false`를 설정합니다. 다루는 프로젝트와 찾는 규칙은 [입력 형태별 파이프라인](../concepts/pipeline-by-input.ko.md#upstream-저장소-purl)에 있습니다. 이 SBOM을 나중에 `--analyze`에 넘기면, `--analyze-cpe-index`로 이 컴포넌트를 같은 인덱스와 대조할 수 있습니다([자세히](reports.ko.md)).

## 스캔이 읽지 못한 버전 채우기

`presence-only` 컴포넌트에는 버전이 없어 CVE 조회에도 purl 조회에도 쓸 수 없습니다. 펌웨어, 루트 파일시스템, 바이너리 스캔은 이런 컴포넌트를 콘솔에 보여 주고 실행 결과 하위 폴더 `<Project>_<Version>/`에 `<Project>_<Version>_component-versions.template.csv` 파일로 씁니다. 각 이름 뒤에 제품에 들어간 버전을 적고 그 파일을 다시 넘깁니다.

```bash
./scripts/bomlens.sh --project device-fw --version 1.0.0 \
  --target "./device.bin" --firmware \
  --component-versions device-fw_1.0.0/device-fw_1.0.0_component-versions.template.csv --generate-only
```

파일은 `name,version,reason` 세 열로 된 CSV입니다. 세 번째 열은 넣지 않아도 되므로 `name,version` 두 열 파일도 전처럼 읽습니다. `#`으로 시작하는 줄과 버전도 사유도 비워 둔 행은 건너뜁니다. 양식 파일은 그 자리에서 채워도 됩니다. 넘긴 파일이 그 양식이면 스캔은 적은 내용을 그대로 두고, 아직 빠진 항목만 알려 줍니다. 채운 버전에는 `bomlens:versionSource = supplier-declared`가 붙고, 위의 upstream purl도 붙습니다. 스캔이 배포 파일에서 버전을 읽었다면 그 버전을 유지하고 두 값을 경고로 보여 줍니다. 소스 트리에는 한 프로젝트의 여러 릴리스가 함께 있을 수 있고, 실제로 들어간 것은 바이너리가 보여 주기 때문입니다. 스캔이 찾지 못한 이름은 `bomlens:identifiedBy = supplier-declared` 컴포넌트로 추가합니다. 256 KiB를 넘는 파일, 두 열이나 세 열이 아닌 행, 영문자와 숫자와 `. _ + -` 밖의 문자가 든 이름, 그 문자와 `~` 밖의 문자가 든 버전, 5,000행을 넘는 파일, 한 이름에 두 버전을 적은 파일은 줄 번호와 함께 거부합니다. 이때 SBOM과 다른 파일은 그 파일의 버전 없이 쓰고, 스캔은 1로 끝납니다. 버전이 `UNKNOWN`인 컴포넌트(메타데이터에 버전이 없는 커널 모듈)는 버전이 없는 것으로 보고 양식에 넣습니다. 이름에 공백 같은 다른 문자가 든 컴포넌트는 양식 대신 콘솔에 따로 보여 줍니다.

넣을 버전이 없는 컴포넌트는 버전을 비우고 사유를 적습니다. 사유는 `own-code`(제조사가 직접 작성한 코드), `not-open-source`(이름만 오픈소스 프로젝트와 같음), `version-unknown`(오픈소스이지만 제품에 들어간 버전을 확인할 수 없음) 중 하나이며, 대소문자는 구분하지 않습니다. 다른 값을 적거나 한 이름에 서로 다른 사유를 적으면 줄 번호와 함께 파일 전체를 거부합니다. 사유를 적은 컴포넌트는 버전 없이 SBOM에 남고 `bomlens:versionReason` 속성에 그 사유가 담깁니다. 한 행에 버전과 사유를 함께 적으면 버전을 적용하고 사유는 경고와 함께 무시합니다. 스캔이 버전을 읽은 컴포넌트나 스캔이 찾지 못한 이름에 적은 사유도 경고와 함께 무시합니다. `version-unknown` 컴포넌트는 보안 보고서에서 여전히 확인하지 못한 컴포넌트 목록에 나옵니다.

```text
name,version,reason
busybox,1.36.1,
libvendor,,own-code
telnetd,,not-open-source
libfoo,,version-unknown
```

양식 파일은 `name,version,reason` 머리글과 세 가지 사유를 설명하는 주석 줄로 시작하며, 이미 사유가 붙은 컴포넌트는 넣지 않습니다.

## 바이너리 지식 베이스로 컴포넌트 식별하기

서명 검사기는 빌드가 남긴 문자열에서 버전을 읽습니다. 프로그램에 링크된 라이브러리나 배너를 컴파일에서 뺀 데몬은 그런 문자열이 없어서, 컴포넌트가 SBOM에 빠지거나 버전 없이 나옵니다. 바이너리 지식 베이스는 반대쪽에서 이 빈 곳을 채웁니다. 찾으려는 컴포넌트의 릴리스 소스로 베이스를 만들고, 바이너리에서 그 릴리스들이 가진 문자열 리터럴과 큰 상수 테이블을 찾습니다.

옵트인이며 로컬에서만 동작합니다. 이미지에는 베이스가 들어 있지 않고 아무것도 내려받지 않습니다. 믿을 수 있는 소스로 베이스를 한 번 만들어 스캔에 넘깁니다.

아래 명령은 `docker/lib/`의 보조 스크립트를 내 컴퓨터에서 실행하며, Python 3만 있으면 됩니다(표준 라이브러리만 씁니다). 이 스크립트는 명령줄 압축본 두 가지(`bomlens-cli.tar.gz`, `bomlens-cli-windows.zip`)에 모두 들어 있으므로, 압축을 푼 폴더나 저장소를 클론한 폴더에서 실행하세요.

```bash
# kb.csv: 릴리스마다 한 줄, 컴포넌트,버전,tarball 경로[,주소[,purl]]. 컴포넌트의 모든 릴리스를 적는다.
# 목록에 없는 버전은 목록에 있는 가장 가까운 릴리스로 나온다. 주소는 tarball을 공개한 곳이고,
# purl(버전 없이, 예: pkg:generic/busybox)을 적으면 그 컴포넌트의 결과에 붙는다. 병합 단계는
# 다른 검사가 그 컴포넌트에 purl을 주지 않았을 때만 이 purl을 남긴다.
python3 docker/lib/binarykb.py build --kb kb.csv --bg ./background-tarballs \
  --release my-kb-2026-11 --out kb/kb.sqlite3

./scripts/bomlens.sh --project device-fw --version 1.0.0 \
  --target "./device.bin" --firmware --binary-kb ./kb --generate-only
```

소스가 디스크에 한꺼번에 들어가지 않으면 나눠 받은 묶음마다 `binarykb.py extract --cache DIR --jobs N --kb part.csv`를 실행하고 그 tarball을 지운 다음, `--cache DIR`로 빌드합니다. tarball 경로 자리에 `sha256:<hex>:<path>`를 적으면 해시가 다른 파일은 읽지 않고, 파일을 지운 뒤에는 캐시 항목을 쓰므로 같은 `kb.csv`를 두 단계에 그대로 씁니다. 배경 목록과 참조 목록의 형식은 파일 맨 위에 있습니다. 배경 그룹의 순서는 `--bg` 인자 순서가 아니라 디렉터리나 목록 파일의 이름이 정하고 결과에 영향을 주므로, `01.list`, `02.list`처럼 번호를 붙입니다.

`--bg` 폴더에는 보고하지 않을 패키지의 tarball, 특히 스캔 대상의 이웃(C 라이브러리, 셸 도구, 공유기의 자체 데몬)을 넣습니다. 이웃이 없는 베이스는 코드만 공유하는 다른 프로그램을 컴포넌트로 보고합니다. 베이스에서 맞는 릴리스가 정확히 하나일 때만 `version`을 씁니다. 그렇지 않으면 후보만 적고 취약점은 대조하지 않으며, 그 컴포넌트는 위의 버전 보충용 템플릿에 들어갑니다. 빌드 옵션, 판정 기준값, 결과에 붙는 모든 항목은 [입력 형태별 파이프라인](../concepts/pipeline-by-input.ko.md#바이너리-지식-베이스)에 있습니다.

한 프로젝트가 다른 프로젝트의 코드를 복사 규칙으로는 읽을 수 없는 이름과 비율로 담고 있으면, `binarykb.py build --declared-copies <파일>`에 `component`, `path`, `original`과 선택 열 `versions`를 탭으로 구분해 적어 줍니다. 그 컴포넌트의 지정한 파일은 원본이 가진 문자열만 내놓으며, 빌드 로그가 행마다 제거한 문자열 수를 알려 줍니다. 복사 규칙이 문자열을 가진 모든 컴포넌트에서 가져가는 문자열은 `bg:copies` 아래에 남으므로 어떤 점수도 바뀌지 않습니다. 규칙 전체는 [입력 형태별 파이프라인](../concepts/pipeline-by-input.ko.md#바이너리-지식-베이스)에 있습니다.

검토 화면은 결과를 판정할 대기열로 바꿔 줍니다. 네트워크에서 아무것도 불러오지 않는 HTML 파일 하나입니다.

```bash
python3 docker/lib/binary-kb-review.py device-fw_1.0.0/device-fw_1.0.0_bom.json --lang ko > kb-review.html
```

판정이 필요한 컴포넌트가 먼저 나옵니다. 맞는 릴리스가 하나로 정해지지 않은 것, 실제 버전이 베이스가 아는 것보다 새것일 수 있는 것, 상수 테이블로만 찾은 것입니다. 근거가 분명한 것은 목록에 있지만 접혀 있습니다. 결과마다 점수, 찾은 파일, 맞은 문자열(긴 순), 근거 파일의 해시를 보여 줍니다. `1`은 맞음, `2`는 제외, `3`은 버전 정정(둘 다 사유를 묻는다), `4`는 나중에, `j`와 `k`는 이동, `u`는 되돌리기입니다. **판정 파일 내려받기**는 아래 형식의 파일을 쓰고, 탭이 열려 있는 동안 판정한 내용은 브라우저에 남습니다.

결과에 대해 사람이 내린 판정은 JSON 파일에 적어 `--kb-decisions`로 넘깁니다.

```json
[{"component": "busybox", "decision": "version", "version": "1.36.1",
  "reason": "/bin/busybox에서 배너를 읽음", "reviewer": "이름", "evidence_sha256": "<파일의 sha256>"}]
```

`exclude`는 컴포넌트를 빼고, `version`은 버전을 바꾸고, `confirm`은 결과를 검토한 것으로 표시합니다. 각각 `bomlens:review`로 기록합니다. 사유가 없는 항목은 무시합니다. `evidence_sha256`을 적으면 결과가 나온 파일의 해시가 그대로일 때만 적용되므로, 바뀐 파일은 다시 검토 대상이 됩니다.

한계: 베이스에 없는 컴포넌트는 찾지 못합니다. 라이브러리의 일부만 링크한 프로그램은 문자열과 테이블이 기준에 못 미칠 수 있습니다. 보안 수정을 적용하고도 버전 문자열을 그대로 둔 제조사 제품은 모든 버전 기반 검사와 마찬가지로 옛 릴리스처럼 보입니다.

## CVE 대조 방식

Trivy는 컴포넌트를 패키지 PURL로 대조하며, 다른 스캔과 마찬가지로 스캔할 때 데이터베이스를 내려받습니다. 패키지 PURL이 없는 컴포넌트(PURL이 없거나 `pkg:generic`, `pkg:opkg`, 또는 `pkg:github`처럼 소스 저장소를 가리키는 경우)는 CPE를 이미지에 들어 있는 NVD CPE 인덱스(`cpe_match.sqlite`)와 대조하고, 찾은 CVE를 같은 보안 보고서에 합칩니다. 이 대조는 펌웨어, 루트 파일시스템, 바이너리 스캔과 Yocto SPDX 2.2 아카이브(`<image>.spdx.tar.zst`)에서 보안 보고서를 만들 때(기본값) CPE를 붙이는 단계가 모두 끝난 뒤 한 번 실행됩니다. 그래서 시그니처 검사기가 CPE를 붙인 컴포넌트뿐 아니라, BomLens가 관리하는 이름별 CPE 목록(`cpe-name-map.json`)으로 이름과 버전에서 CPE를 얻은 컴포넌트(예: OpenSSH, BusyBox)도 대조합니다. Yocto 빌드에서의 세부 동작과 이 대조를 끄는 설정은 [입력 형태별 파이프라인](../concepts/pipeline-by-input.ko.md#cpe로-cve-대조하기)에 있습니다.

인덱스는 이미지를 빌드할 때 NVD 데이터에서 추려 만들므로, 대조에는 네트워크도 NVD API 키도 필요 없고 데이터는 이미지를 빌드한 시점 기준입니다. 새 릴리스를 쓰면 인덱스도 새것이 됩니다.

버전이 없거나, 패키지 PURL이 없고 인덱스에 대조한 CPE도 없거나, 버전이 git 커밋 id인 컴포넌트는 보안 보고서의 "Components that could not be checked" 목록(`_security.json`의 `UncheckedComponents`)에 나옵니다. 따라서 취약점 표에 항목이 적어도, 그 결과는 대조할 수 있었던 컴포넌트에 대한 것입니다.

스캔은 "This product uses NVD data but is not endorsed or certified by the NVD." 고지를 출력하고, 데이터 출처 고지는 이미지의 `/opt/cve-bin-tool-home/CVE-DATA-NOTICE.txt`에 들어 있습니다. OSV(Open Source Vulnerabilities) 권고는 재배포 이미지에 share-alike 데이터를 넣지 않으려고 번들하지 않습니다.

커널 이미지의 배너(`Linux version ...`)는 커널을 빌드한 컴파일러가 적혀 있을 때만 인정합니다. 문서에 인용한 부팅 기록에는 이 부분이 없습니다. 커널 이미지의 배너에 적힌 릴리스가 실행 중인 커널이고 그 릴리스의 모듈이 있으면, 다른 릴리스용으로 빌드했고 자체 `lib/modules` 디렉터리가 없는 모듈은 `bomlens:kernelMatch=other-build`가 붙은 `linux_kernel`로 목록에 남기고 CVE는 대조하지 않습니다. 커널 이미지가 없거나 배너와 모듈의 릴리스가 서로 다르면 모든 릴리스를 대조합니다. 모듈에서만 확인한 릴리스에는 `bomlens:kernelInferredFrom=module`이 붙습니다. 보고하는 릴리스 수는 `FW_KERNEL_MAX_VERSIONS`(기본값 2)로 제한합니다.

HTTP 헤더의 `PHP/x.y.z`처럼 `name/version` 문자열 하나만 있고 rootfs에 해당 제품 파일이 없고 같은 파일에 다른 종류의 근거(오류 메시지, 설정 이름, 엔진 심볼)도 없는 컴포넌트는 `evidence.identity`의 신뢰도를 낮게 적고 CVE를 대조하지 않습니다. CPE는 `bomlens:suppressedCpe`에 남습니다. 그래도 대조하려면 `FW_LOW_CONFIDENCE_CVE=true`를 줍니다.

언어 런타임은 릴리스를 적어 둔 파일에서 읽습니다. Java `release` 파일, Python의 `patchlevel.h`나 빌드 문자열, `node_version.h`, Perl 라이브러리 디렉터리, `php_version.h`입니다. wheel이나 패키지가 `_vendor` 아래에 담은 패키지는 그 `vendor.txt`에서 읽고, 없으면 dist-info 메타데이터나 버전 상수에서 읽습니다.

## 바이너리 발견 항목이 빠지는 때는 언제인가요?

스캔은 컴포넌트의 파일을 소유한 패키지가 이미 목록에 있으면 그 바이너리 컴포넌트를 SBOM에서 뺍니다. SBOM을 패키지 목록과 비교하다가 컴포넌트가 빠진 것처럼 보일 때 읽으세요.

바이너리 컴포넌트는 파일 단위로 판단합니다. 컴포넌트를 읽어 낸 파일마다, 같은 프로젝트이고 같은 릴리스인 설치 패키지가 그 파일을 소유하거나 아래의 내용 규칙 중 하나가 맞으면 그 파일은 설명된 것으로 봅니다. 모든 파일이 설명되면 그 패키지가 배포판의 버전으로 이미 목록에 있으므로 컴포넌트를 뺍니다. 그렇지 않으면 컴포넌트를 남기고, 근거(evidence)에는 설명되지 않은 파일만 펌웨어 안의 경로로 적습니다. 그 파일을 다른 프로젝트의 패키지가 소유하면 `bomlens:insidePackage`에 그 패키지 이름을 적습니다(klibc 안의 zlib). 규칙은 다음과 같습니다.

- 같은 프로젝트인지는 패키지 이름, 소스 패키지, apk origin, purl의 upstream 이름으로 판단합니다. 패키지 이름 뒤에 숫자가 붙어도(`libgcrypt20`, `lua5.1`) 같은 프로젝트로 보지만, 숫자나 `lib` 하나로만 이름이 다른 별개 제품은 구분합니다(`pcre`와 `pcre2`, `libssh`와 `libssh2`, `git`과 `libgit2`, `memcached`와 `libmemcached`, `rsync`와 `librsync`).
- 같은 릴리스인지는 에포크와 배포판 리비전을 떼고, 발견된 버전의 자리들이 패키지 버전과 같거나 패키지 버전의 앞부분과 같은지로 판단합니다. 5.23과 5.23.2, 257과 257.13은 같은 릴리스입니다. 1.2.3과 1.2.13은 다르고, 패키지 버전이 발견된 버전보다 짧은 경우(1.2.3에 대한 1.2)도 같은 릴리스로 보지 않습니다. 양쪽에 모두 `pN` 접미사가 있고 서로 다르면 같은 릴리스가 아닙니다(9.0p1과 9.0p2). 예외는 OpenSSH 10.0p1로, 이 포터블 릴리스는 스스로를 10.0p2라고 밝힙니다. deb 패키지는 다시 묶은 상류 소스에 붙는 `+` 접미사(`+dfsg`, `+ds`, `+20250216`)를 떼고, `+really` 표기는 그 뒤의 릴리스로 읽습니다. Berkeley DB 버전은 11.2.a.b.c 형식 전체일 때만 a.b.c로 읽습니다(11.2.5.3.28은 5.3.28).
- 패키지로 파일을 설명하는 것은 설치 패키지를 그 배포판의 취약점 데이터와 대조하는 경우에만 합니다. rootfs의 `os-release`(`ID`와 `VERSION_ID`)와 설치 패키지의 purl이 같은 릴리스를 가리키고, 그 릴리스가 취약점 스캔에 권고 데이터가 있고 보안 지원이 끝나지 않은 릴리스(Debian, Ubuntu, Alpine, Red Hat Enterprise Linux, CentOS, Rocky Linux, AlmaLinux, Amazon Linux의 릴리스)이며, 파일을 소유한 패키지의 purl도 그 릴리스여야 합니다. OpenWrt, Yocto, Buildroot의 패키지 데이터베이스, 권고 데이터가 있는 것으로 알려지지 않은 릴리스, 보안 지원이 끝난 릴리스(예: Debian 10), `os-release`와 purl이 서로 다르거나 배포판을 알 수 없는 경우에는 패키지로 설명되는 파일이 없고, 스캔 로그에 그 이유가 나옵니다. 패키지 데이터베이스가 없거나 `FW_DROP_OWNED=false`이면 패키지로 설명되는 파일은 없습니다.
- rootfs 안의 압축 파일에서 풀려 나온 파일은 그 압축 파일의 경로로 적습니다. 다만 풀려 나온 경로 그대로를 패키지가 소유하면 그 경로를 씁니다. 이름만 그렇게 붙은 디렉터리는 일반 경로로 다룹니다. 설치 때 만들어지는 initramfs처럼 어느 패키지도 소유하지 않은 압축 파일에서 풀려 나온 파일은, 내용(바이트)이 같은 설치 파일로 봅니다.

내용 규칙은 다음과 같습니다.

- 매뉴얼(`usr/share/doc`, `usr/share/info`, `usr/share/man`).
- Rust 크레이트의 소스 경로(`cargo/registry/<crate>-<version>/` 또는 `.cargo/registry/src/<index>/<crate>-<version>/`)에만 나오는 버전.
- 스스로를 libjpeg-turbo라고 밝히는 라이브러리 안의 libjpeg 6b. 이 규칙과 바로 앞 규칙은 파일 전체를 읽어야 하므로, 읽기 한도보다 긴 파일은 발견을 남깁니다.
- syft가 같은 릴리스의 `stdlib`로 올린 프로그램의 Go 릴리스.
- 커널 이미지 안의 binutils. 커널 이미지 자체의 배너가 커널을 빌드한 링커로 그 버전을 적고 있어야 합니다(binutils 2.44라면 `GNU ld (GNU Binutils for Debian) 2.44`). cve-bin-tool이 직접 푼 압축 커널 이미지와 빌드 번호가 없는 배너가 든 커널 이미지 조각도 여기에 들어갑니다. 링커는 자기 코드를 넣지 않습니다. 배너에 링커가 없거나 다른 버전이 적혀 있으면 발견을 남깁니다.

gcc가 컴파일한 결과물의 `.comment` 섹션에 남기는 표시(`GCC: (GNU) 4.4.6`, 예: jar 안의 네이티브 라이브러리)로만 읽힌 gcc는 빼지 않습니다. 컴포넌트를 CPE, CVE와 함께 남기고, 남은 파일이 모두 그 표시만 가진 경우 `bomlens:evidenceGrade = compiler-mark`를 붙입니다. 웹 UI의 컴포넌트 표는 이런 발견에 "컴파일러 표시" 라벨을 답니다. 이 표시는 파일을 빌드한 컴파일러를 알려 줄 뿐 gcc가 함께 배포된다는 뜻은 아닙니다. 다만 gcc CVE 가운데에는 gcc가 생성한 코드의 결함도 있고, GCC 런타임(`libstdc++`, `libgcc`)을 정적으로 링크한 파일에도 같은 표시만 남으므로 검토할 수 있도록 남겨 둡니다. 이 규칙과 binutils 규칙은 모두 파일 전체를 읽으며, 파일에 cve-bin-tool의 gcc나 binutils 검사기가 찾는 다른 문자열이 없어야 합니다. gcc나 binutils 자체의 파일은 빼지도 표시하지도 않습니다. 라이브러리나 프로그램 이름이 그 프로젝트의 것인 파일(`libgcc_s`, `libstdc++`, `libbfd`, `ld`, `objdump`), `gcc` 디렉터리 아래의 파일, 그 프로젝트의 패키지가 소유한 파일이 그렇습니다(`FW_DROP_OWNED=false`일 때도 확인합니다). 설치된 cve-bin-tool의 gcc나 binutils 검사기 패턴이 확인한 릴리스와 다르면 둘 다 적용하지 않고 스캔 로그에 경고를 남깁니다. 컴파일러 표시나 커널 배너를 읽지 못하면 그 파일의 발견은 표시 없이 그대로 남기고 스캔 로그에 경고를 남깁니다.

## 라이선스 주의

펌웨어 이미지에는 GPL 도구(cve-bin-tool, sasquatch, unblob이 의존하는 일부 extractor)가 들어 있습니다. 셸 스크립트는 이 도구들을 별도 프로세스로 호출만 하므로 copyleft가 이 저장소의 코드로 전파되지는 않습니다. 다만 GPL 바이너리를 이미지에 담아 재배포하므로, 라이선스 텍스트 동봉과 소스 오퍼 의무는 그대로 적용됩니다. 상세 목록은 [번들 도구 라이선스](https://github.com/sktelecom/bomlens/blob/main/THIRD_PARTY_LICENSES.ko.md)를 참고하세요. GPL 분석 도구는 이 펌웨어 이미지에만 들어갑니다. 다만 기본 이미지를 포함한 모든 이미지는 Debian 기반이라 GPL 시스템 패키지를 함께 담고 있으며, 그 소스 안내도 같은 문서에 있습니다.

## 한계

- 무엇이 검출되는지는 펌웨어 종류, strip 정도, 언팩 성공 여부에 따라 달라집니다. 이미지의 일부를 열지 못했다면 위험 보고서의 "펌웨어 분석 범위" 절이 열지 못한 범위를 알려 줍니다.
- 버전 문자열이 제거된 컴포넌트는 버전 없이(존재만) 나오거나 나오지 않습니다. [바이너리 지식 베이스](#바이너리-지식-베이스로-컴포넌트-식별하기)에 그 라이브러리의 릴리스가 있으면 프로그램에 링크된 라이브러리를 찾을 수 있습니다.
- 암호화·서명된 이미지와 이름을 바꾼 라이브러리는 검출하지 못하거나 부정확합니다.
- 결과 SBOM은 완전하지 않은 근사 추정이므로, 라이선스 준수 여부를 법적으로 판단하는 단일 근거로 사용하지 마세요.

관련 문서: [첫 스캔](../start/first-scan.ko.md), [입력 시나리오별 처리 가이드](by-input.ko.md), [CLI 레퍼런스](../reference/cli.ko.md), [고지문·보안·위험 보고서 생성](reports.ko.md), [리눅스 장비 SBOM 가이드](linux-device.ko.md).
