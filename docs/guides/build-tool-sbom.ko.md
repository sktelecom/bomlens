---
description: 빌드에서 이미 만든 SBOM을 --analyze나 웹 UI의 SBOM 업로드로 검사하고 분석하는 방법을 설명합니다. CycloneDX Maven과 Gradle 플러그인, Yocto, AOSP m sbom을 다루고 각 출력에 무엇이 들어가는지 설명합니다.
---

# 빌드 도구가 만든 SBOM은 어떻게 분석하나요?

빌드에서 SBOM을 직접 만들었다면 다른 수신 SBOM과 똑같이 `--analyze`에 넘기거나, 데스크톱 앱이나 웹 UI의 **SBOM 업로드**로 올리면 됩니다. BomLens는 파일에 적힌 컴포넌트를 검사하고 분석합니다. 프로젝트의 의존성을 다시 풀지 않고 파일에서 컴포넌트를 빼지도 않으므로, 보고서가 다루는 범위는 빌드 도구가 넣은 그대로입니다. 검사 항목과 보고서는 공급사 SBOM과 같습니다([공급사 SBOM 검증 가이드](supplier-sbom.ko.md)).

## Maven (CycloneDX Maven 플러그인)

프로젝트 폴더에서 플러그인을 실행한 뒤, 플러그인이 쓴 `target/bom.json`을 분석합니다.

```bash
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
./scripts/bomlens.sh --project my-app --version 1.0.0 \
  --analyze target/bom.json --generate-only
```

플러그인은 기본값으로 `provided` 범위 의존성(예: Lombok)을 남깁니다. 같은 프로젝트를 BomLens로 소스 스캔하면 이 의존성이 빠지므로([Java (Maven)](../reference/ecosystems.ko.md#java-maven)) 두 결과의 컴포넌트 수가 다를 수 있습니다. 플러그인 출력에서도 빼려면 플러그인 `<configuration>`에 `<includeProvidedScope>false</includeProvidedScope>`를 넣습니다.

## Gradle (CycloneDX Gradle 플러그인)

`build.gradle`의 `plugins` 블록에 플러그인(`id 'org.cyclonedx.bom' version '<version>'`)을 추가하고 작업을 실행한 뒤 결과를 분석합니다. 플러그인 2.x는 결과를 `build/reports/bom.json`에 씁니다.

```bash
./gradlew cyclonedxBom
./scripts/bomlens.sh --project my-app --version 1.0.0 \
  --analyze build/reports/bom.json --generate-only
```

플러그인은 기본값으로 시험용 구성까지 포함하므로 JUnit 같은 시험 라이브러리가 출력에 들어갑니다. 같은 프로젝트의 BomLens 소스 스캔은 실행 시점 의존성만 나열합니다. 플러그인 1.x와 2.x에서는 `cyclonedxBom { includeConfigs = ["runtimeClasspath"] }`로 출력을 실행 클래스패스로 한정할 수 있습니다. 이후 버전에서는 일부 설정 이름이 바뀌었으니 쓰는 버전의 플러그인 문서를 확인하세요.

## Yocto

Yocto 빌드는 SPDX를 직접 씁니다. 어떤 파일을 넘기는지와 어떻게 읽는지는 [Yocto 빌드 SBOM 가이드](yocto.ko.md)에 있습니다.

## Android (AOSP `m sbom`)

AOSP 빌드에서는 `lunch` 뒤에 `m sbom`을 실행하면 SPDX 2.3 JSON 문서가 만들어집니다. ci.android.com도 빌드마다 산출물과 함께 이 파일(`sbom.spdx.json`)을 공개합니다. 다른 SPDX 파일과 같은 방법으로 넘깁니다.

```bash
./scripts/bomlens.sh --project my-device --version 1.0.0 \
  --analyze sbom.spdx.json --generate-only
```

적합성 검사와 컴포넌트 목록, 라이선스 고지문은 만들어지지만 다음 한계가 있습니다.

- 읽고 나면 패키지 일부만 남습니다. 이 문서는 `syft convert`로 변환하는데, 이 변환은 문서 안의 파일이 `GENERATED_FROM` 관계로 가리키는 패키지를 모두 버립니다. AOSP 문서에서는 프로젝트마다 트리 안에 둔 사본과 미리 빌드된 바이너리, 플랫폼 패키지가 여기에 해당합니다. 상류 프로젝트 패키지는 남으므로 컴포넌트 목록은 상류 프로젝트마다 대략 한 항목이 됩니다. 공개된 AOSP 빌드 하나에서는 패키지 853개 중 425개가 남았습니다. `STATIC_LINK` 관계도 옮기지 않으므로 변환된 SBOM에는 의존성 연결이 없습니다.
- 패키지에 purl이 없어서 Trivy가 어느 패키지도 조회하지 못합니다. AOSP 문서의 CPE는 대부분 버려지는 패키지 쪽에 있고, 대부분 `cpe22Type` 참조로 적혀 있어 변환에서 옮겨지지 않습니다(적합성 검사는 원본 문서에서 이 참조도 셉니다). 수신한 SBOM은 번들 CPE 색인과도 대조하지 않습니다([보안 취약점 보고서](reports.ko.md#보안-취약점-보고서---security)). 그래서 기본 설정에서 보안 보고서는 이 컴포넌트들을 취약점이 없다고 세지 않고 "Components that could not be checked" 아래에 나열합니다.
- purl이 없으므로 적합성 검사의 PURL 커버리지 행은 `fail`이 됩니다.

관련 문서: [공급사 SBOM 검증 가이드](supplier-sbom.ko.md), [입력 시나리오 가이드](by-input.ko.md#기존-sbom), [사내 네트워크](company-network.ko.md).
