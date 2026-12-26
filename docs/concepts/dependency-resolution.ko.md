---
description: BomLens가 생태계마다 빌드 도구를 직접 실행해 의존성 그래프를 해석하고, 배포되는 구성만 남기고, 여러 오픈소스 도구를 조합하는 방식을 설명합니다.
---

# 의존성을 해석하는 방식

BomLens는 의존성 파일을 글자 그대로 읽는 데서 그치지 않습니다. 소스 코드를 스캔할 때는 그 생태계의 빌드 도구를 컨테이너 안에서 실행해(완전한 lock 파일이 트리 전체를 덮으면 예외입니다. [lock 파일만으로 충분할 때](#lock-파일만으로-충분할-때) 참고) 전체 의존성 그래프를 해석하고, 그중 실제로 배포되는 것만 남깁니다. 이 페이지는 이 방식이 왜 필요한지, 생태계마다 무엇을 실행하는지, 그 대가로 무엇이 필요한지 설명합니다.

## 파일을 읽는 것과 해석하는 것의 차이

`pom.xml`, `package.json`, `composer.json` 같은 매니페스트에는 직접 의존성만 적혀 있고, 버전도 `^2.0`, `>=1.4`처럼 범위로 적히는 경우가 많습니다. 그 의존성이 다시 필요로 하는 전이 의존성과, 빌드에 실제로 들어가는 정확한 버전은 여기에 없습니다. 이 정보는 lock 파일(`package-lock.json`, `Cargo.lock`, `composer.lock`)에 있습니다. 하지만 lock 파일을 커밋하지 않는 프로젝트가 많습니다. 라이브러리는 보통 lock 파일을 저장소에 넣지 않고, Maven과 Gradle은 기본적으로 lock 파일을 쓰지 않습니다.

그래서 파일만 읽는 스캐너는 입력에 따라 결과가 셋으로 갈립니다.

- lock 파일이 있으면 전체 그래프를 얻습니다.
- 매니페스트만 있으면 직접 의존성만 얻고, 버전이 빠지기도 합니다.
- 빌드 도구 없이는 읽을 수 없는 입력(예: `composer.lock`이 없는 Composer 프로젝트)에서는 아무것도 얻지 못합니다.

![lock 파일이 있으면 두 방식 모두 전체 그래프를 얻고, 매니페스트만 있으면 파일만 읽는 스캐너는 직접 의존성만 얻지만 BomLens는 전체 그래프를 해석하며, lock 파일 없는 composer.json에서는 파일만 읽는 스캐너가 아무것도 찾지 못한다](../images/diagrams/resolution-parse-vs-resolve.ko.png)

답을 아는 것은 빌드 도구입니다. Maven, Gradle, Composer, Bundler, Cargo, Go 도구 모음은 매니페스트와 패키지 저장소를 보고 그래프를 해석합니다. BomLens는 이 도구들을 직접 실행하므로, lock 파일이 없는 프로젝트도 빌드 도구가 고른 버전으로 전이 의존성까지 얻습니다.

다만 전체 그래프가 곧 배포되는 소프트웨어는 아닙니다. 빌드 도구는 테스트 프레임워크와 린터, 빌드 플러그인까지 함께 해석합니다. BomLens는 생태계가 의존성의 용도(scope)를 기록하는 경우 이런 항목을 걸러 냅니다. 자세한 내용은 [배포되는 구성만 남기기](#배포되는-구성만-남기기)에 있습니다.

## lock 파일만으로 충분할 때

완전한 lock 파일(`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock`, `gradle.lockfile`)이 트리 전체를 덮으면 소스 스캔은 빌드하지 않고 그 파일을 읽습니다. 기본값인 `--detection auto`의 동작입니다. `--detection build`는 항상 빌드하고, `--detection static`은 절대 빌드하지 않습니다. 정적으로 읽으면 빌드와 언어 이미지 내려받기를 건너뜁니다. `--detection auto`는 `pom.xml`이 있을 때, 루트 아래 다른 매니페스트가 있을 때, 워크스페이스 루트일 때, 스캔에서 제외한 폴더에 매니페스트가 있을 때, `--byte-stable`일 때, `FETCH_LICENSE`나 `LICENSE_REGISTRY`가 `false`일 때(정적 읽기는 라이선스를 deps.dev에서 조회하므로 둘 다 필요합니다)는 빌드를 유지합니다. [CLI 레퍼런스](../reference/cli.ko.md)를 참고하세요.

## 빌드 도구는 어디에 있나

`bomlens` 이미지 자체에는 언어 도구 모음이 없고, BomLens가 그런 이미지를 따로 배포하지도 않습니다. [cdxgen](https://github.com/CycloneDX/cdxgen) 프로젝트가 `ghcr.io/cdxgen`에 언어마다 이미지를 하나씩 배포하며, 각 이미지에 빌드 도구가 들어 있습니다. Java는 JDK와 Maven, Gradle, 그 밖에는 Node.js와 npm, Python과 pip, Go, Cargo, Ruby와 Bundler, PHP와 Composer, .NET SDK, Swift입니다. 소스 스캔을 시작하면 `bomlens.sh`가 언어를 감지하고, 그 언어의 이미지를 BomLens가 고정한 태그로 내려받아 소스 폴더를 연결한 채 실행합니다. 이미지는 그 언어를 처음 스캔할 때 한 번 내려받고, 이후에는 Docker에 남아 있는 것을 다시 씁니다.

![cdxgen 프로젝트가 ghcr.io/cdxgen에 언어별 이미지를 배포하고, 스캔하는 컴퓨터에서는 bomlens.sh가 언어를 감지해 그 이미지를 내려받아 소스 폴더를 연결해 실행한 뒤 bomlens 이미지가 SBOM을 후처리한다. Android 이미지는 스캔하는 컴퓨터에서 빌드한다](../images/diagrams/resolution-image-source.ko.png)

Android는 예외입니다. Android SDK는 재배포할 수 없으므로, 이미지를 사용하는 컴퓨터에서 프로젝트의 `compileSdk`에 맞춰 직접 빌드합니다. 이미지가 없으면 `bomlens.sh`가 빌드 명령을 안내합니다. `ghcr.io`에 접속할 수 없는 네트워크에서는 `CDXGEN_IMAGE_PREFIX`로 사내 레지스트리 미러를 지정할 수 있습니다([CLI 레퍼런스](../reference/cli.ko.md)). 이미지 목록은 [아키텍처](architecture.ko.md#소스-코드-modesource-cdxgen-언어-이미지)에 있습니다.

스캔하는 컴퓨터에는 Docker 말고 설치할 것이 없고, 결과가 그 컴퓨터에 설치된 도구 버전에 좌우되지도 않습니다.

## 생태계마다 실행하는 것

![소스의 언어를 감지해 cdxgen 이미지를 실행하고, 소스 폴더를 스냅샷한 뒤, 필요한 곳에서 빌드 도구를 실행한다. cdxgen이 그래프를 만들고, 배포되는 구성만 남긴 뒤 소스 폴더를 복원한다. cdxgen이 실패했으면 이어서 syft가 폴더를 스캔하고 그래프는 불완전으로 표시된다](../images/diagrams/resolution-source-flow.ko.png)

cdxgen이 프로젝트를 읽기 전에 `docker/lib/build-prep.sh`가 프로젝트를 준비합니다. 커밋된 lock 파일을 바꾸지는 않습니다. lock 파일을 만드는 것이 목적인 단계(Cargo, Bundler, Composer, Swift)는 lock 파일이 커밋돼 있으면 건너뛰므로, SBOM에 프로젝트가 실제로 빌드하는 버전이 담깁니다. 나머지 단계는 그래프를 완성하거나 cdxgen이 이어서 읽을 정보를 모으므로 스캔할 때마다 실행합니다.

| 생태계 | 실행하는 것 | 실행 조건 |
|--------|-------------|-----------|
| Java (Maven) | cdxgen이 Maven을 실행해 그래프를 만듭니다. 컴포넌트 해시를 구하려고 의존성 jar도 내려받습니다 | 매번 |
| Java (Gradle) | Gradle을 한 번 실행해(`./gradlew`가 있으면 그것을 씀) 모든 프로젝트의 `runtimeClasspath`를 해석하고 아래 범위 필터에 씁니다. 이 실행이 시간 초과가 아닌 이유로 실패하면(6.6 미만 Gradle 등) 루트 프로젝트에서 `gradle dependencies`를 대신 실행합니다 | 매번 |
| Android | Gradle로 release 런타임 클래스패스를 해석해 아래 범위 필터에 씁니다 | 매번 |
| Node.js (npm) | cdxgen이 이미지 안의 npm으로 `package.json`을 해석하고, 범위 필터용 프로덕션 의존성 목록을 따로 해석합니다 | 매번 |
| Python | `pip install -r requirements.txt`. 한꺼번에 설치하다 실패하면 항목마다 다시 시도해, 고정 버전 하나가 실패해도 나머지는 잃지 않습니다 | `requirements.txt`가 있을 때 |
| Python (Poetry) | `[tool.poetry.dependencies]`의 정확한 고정 버전을 `requirements.txt`로 씁니다. 범위, git, 경로 항목은 빠집니다 | `poetry.lock`과 `requirements.txt`가 모두 없을 때 |
| Go | `go mod tidy`, 실패하면 `go mod download`. `go.sum`을 채웁니다 | `go.mod`가 있으면 항상 |
| Rust | `cargo generate-lockfile`(cdxgen은 Cargo를 스스로 실행하지 않음) | `Cargo.lock`이 없을 때 |
| Ruby | `bundle lock`, 실패하면 `bundle install` | `Gemfile.lock`이 없을 때 |
| PHP | `composer.json`에서 `require-dev`를 뺀 뒤 `composer update --no-dev`를 실행하고, 끝나면 원래 파일로 되돌립니다(cdxgen은 `composer.json`을 스스로 해석하지 않음) | `composer.lock`이 없을 때 |
| Swift | `swift package resolve`. CocoaPods는 `Podfile.lock`에서 읽습니다 | `Package.resolved`가 없을 때 |
| .NET | cdxgen이 이미지 안의 .NET SDK로 프로젝트를 읽습니다. `packages.lock.json`을 커밋하면 버전이 고정됩니다 | 매번 |

이 단계들은 스캔 대상 폴더에 파일을 씁니다. 새 `Cargo.lock`이 생기거나, `go.mod`가 바뀌거나, `vendor/`나 `build/` 폴더가 생깁니다. BomLens는 실행 전에 스냅샷을 떠 두었다가 끝나면 폴더를 원래대로 되돌리므로, 스캔이 소스에 변경을 남기지 않습니다. 폴더가 git 작업 트리이면, 스캔하는 동안 새로 생긴 파일과 폴더 가운데 git이 무시하는 것도 지웁니다(내려받은 `gradle/wrapper/gradle-wrapper.jar`, 빌드가 만든 문서 폴더 등). 스캔 전부터 있던 것, git이 추적하던 파일, SBOM은 남깁니다. git이 무시하지 않는 새 미추적 파일은 남기고 경고에 이름을 적습니다. 중단된 스캔의 뒷정리는 파일 이름 목록만으로 합니다. 해석 결과를 남겨 두려면 `BOMLENS_KEEP_BUILD_OUTPUT=1`을 설정하세요.

실행한 단계와 커밋된 lock 파일로 대신한 단계는 SBOM에 기록되고, 실패한 단계는 따로 기록됩니다. 이 두 기록으로 SBOM이 자신의 의존성 그래프를 완전(complete)과 불완전(incomplete) 중 어느 쪽으로 표시할지 정합니다. [의존성 그래프 완전성](../reference/artifacts.ko.md#의존성-그래프-완전성)을 참고하세요.

## 배포되는 구성만 남기기

해석한 그래프에는 빌드와 테스트 도구가 섞여 있습니다. 작은 Node.js 앱에서도 개발용 의존성(테스트 실행기, 린터, 번들러)이 프로덕션 의존성보다 몇 배 많을 수 있습니다. BomLens는 생태계가 용도를 기록하는 경우 SBOM을 배포 대상으로 좁힙니다.

![빌드 도구가 해석한 그래프 가운데 Maven의 compile과 runtime, Android의 release 런타임 클래스패스, npm의 dependencies, PHP의 require는 SBOM에 남고, Maven의 test, provided, system, Android의 테스트, lint, 빌드 도구, npm의 devDependencies, PHP의 require-dev는 빠진다](../images/diagrams/resolution-scope-filter.ko.png)

| 생태계 | 남기는 것 | 빼는 것 | 전부 남기려면 |
|--------|-----------|---------|---------------|
| Maven | `compile`, `runtime` 범위(`system`은 Spring Boot repackage가 `includeSystemScope`를 켤 때만) | `test`, `provided`, `system` | `BOMLENS_MAVEN_FULL_GRAPH=1`(`provided`와 `system`만 남기려면 `BOMLENS_MAVEN_INCLUDE_PROVIDED=1`) |
| Gradle(Java) | 각 프로젝트의 런타임 클래스패스 | 테스트, compileOnly, annotation processor 의존성 | `BOMLENS_GRADLE_FULL_GRAPH=1` |
| Android | release 런타임 클래스패스, 없으면 알파벳순 첫 flavor의 release 변형 | 테스트, lint, 빌드 도구 | `BOMLENS_ANDROID_FULL_GRAPH=1` |
| Node.js (npm) | 임시 사본에서 `npm install --omit=dev --package-lock-only`로 해석한 프로덕션 의존성 | `devDependencies`와 그것만 필요로 하는 것 | `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1` 또는 `BOMLENS_NODE_FULL_GRAPH=1` |
| PHP | `require` | `require-dev` | `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1` 또는 `BOMLENS_PHP_FULL_GRAPH=1` |

Gradle(Java)은 BomLens의 init script로 Gradle을 한 번 실행해(그 실행에서만 configuration cache를 끔) 모든 프로젝트의 `runtimeClasspath`를 해석하고, 그 결과를 SBOM에 남깁니다. `runtimeClasspath`가 없는 프로젝트(Kotlin Multiplatform, 커버리지 플러그인만 쓰는 루트 등)는 테스트 구성과 커버리지, lint, 컴파일러, 문서 생성, annotation processor 도구의 구성을 뺀 나머지 구성이 해석한 의존성을 남깁니다. 빌드가 코드를 쓰려고 다른 빌드를 포함하거나(`includeBuild`, `pluginManagement`로만 포함한 빌드는 해당하지 않음, 아래 참고), 해석하지 못한 구성이 있거나, Gradle 실행이 실패하거나 시간을 넘기면 Gradle 전체 그래프를 그대로 둡니다. configuration cache를 끄는 옵션을 모르는 6.6 미만 Gradle은 실행이 실패하는 경우에 해당합니다. Android에서 release 런타임 클래스패스가 없는 빌드(Android SDK 이미지로 스캔한 Java Gradle 빌드)는 Android 단계가 시간을 넘기지 않았다면 Java 방식으로 좁힙니다. 두 경우 모두 Gradle 해석이 아니라 소스 트리에서 찾은 jar는 항상 남습니다.

런타임 클래스패스만 읽는 데는 한계가 두 가지 있습니다. `runtimeClasspath`가 있는 프로젝트가 다른 구성(사용자 정의 `agent`나 `distribution` 구성, Shadow 플러그인의 `shadow` 구성)으로 배포하는 의존성은 SBOM에서 빠집니다. 이런 빌드는 `BOMLENS_GRADLE_FULL_GRAPH=1`로 스캔하세요. 코드를 쓰려고 다른 빌드를 포함하는 빌드는 전체 그래프를 그대로 둡니다. cdxgen이 그 빌드 자신의 의존성을 SBOM에 넣고, 그 의존성은 이 실행에서 해석하지 않기 때문입니다. 이때 SBOM에는 이 필터가 생기기 전처럼 테스트와 compileOnly 의존성이 남습니다. 컨벤션 플러그인에 쓰는 `pluginManagement { includeBuild("build-logic") }`처럼 `pluginManagement`로만 포함한 빌드는 플러그인 빌드이므로 필터를 끄지 않습니다. 그 플러그인 빌드 자신의 의존성(cdxgen이 나열하며, Kotlin DSL 플러그인 빌드는 Kotlin 컴파일러까지 가져옴)은 빌드 도구로 보고 SBOM에서 뺍니다. 플러그인이 자기 라이브러리를 빌드 결과물에 복사해 넣는 경우(`jar` 작업에 jar를 합치거나 생성한 리소스에 지원 클래스를 쓰는 경우)에는 그 라이브러리가 어느 프로젝트의 클래스패스에도 없이 배포되므로, 이런 빌드는 `BOMLENS_GRADLE_FULL_GRAPH=1`로 스캔하세요. 어느 빌드가 플러그인 빌드인지는 Gradle의 내부 클래스로 settings에서 읽으며(Gradle 7 이상), 읽지 못하면 포함된 빌드를 모두 코드를 쓰려고 포함한 빌드로 봅니다. 같은 빌드를 두 방식(`pluginManagement`와 `includeBuild`)으로 포함해 그 빌드의 모듈이 의존성을 대체할 수 있거나, 프로젝트가 다른 빌드의 프로젝트에 의존하면 전체 그래프를 그대로 둡니다.

`package-lock.json`이 없는 yarn, pnpm, bun 워크스페이스 루트는 프로덕션 의존성 목록에 멤버의 의존성이 잡히지 않으므로 Node.js 전체 그래프를 그대로 둡니다. 환경 변수 목록은 [Docker 이미지](../reference/docker-image.ko.md#환경-변수)에, 그 밖에 생태계마다 다른 제약은 [지원 생태계](../reference/ecosystems.ko.md)에 있습니다.

## 도구마다 맡는 일

모든 입력을 잘 다루는 오픈소스 도구는 하나도 없습니다. 그래서 BomLens는 여러 도구를 실행하고, 각 도구에 가장 잘하는 일을 맡깁니다.

![소스 코드는 cdxgen이, 이미지와 바이너리, 폴더는 syft가, 펌웨어는 unblob, syft, cve-bin-tool이, 패키지 매니저 없는 C/C++ 소스는 SCANOSS가 읽고, 결과는 Trivy, --deep-license를 준 경우의 ScanCode Toolkit, 고지문과 보고서를 만드는 후처리를 거친다](../images/diagrams/resolution-tool-roles.ko.png)

| 도구 | 맡는 일 |
|------|---------|
| cdxgen | 언어별 이미지에서 소스 코드의 의존성 그래프 생성 |
| syft | 컨테이너 이미지, 단일 바이너리, 루트 파일시스템 스캔과 소스 코드의 폴백 |
| Trivy | 컴포넌트에 대응하는 취약점(CVE) 매칭 |
| ScanCode Toolkit | 프로젝트 자신의 파일에 적힌 라이선스 탐지(`--deep-license`) |
| SCANOSS | 패키지 매니저 없이 C/C++ 소스에 복사해 넣은 오픈소스 식별(`--identify-vendored`) |
| unblob, cve-bin-tool | 펌웨어 압축 해제와 정적 링크된 바이너리 식별(`--firmware`) |

cdxgen을 실행할 수 없거나 처리 도중 실패하면 BomLens는 폴더를 syft로 대신 스캔합니다. syft는 lock 파일을 직접 읽지만 빌드 도구를 실행하지 않으므로 전이 의존성이 줄어듭니다. 이때 SBOM에는 사유와 함께 `bomlens:sbom-tool-degraded`가 남고, 그래프는 불완전으로 표시됩니다. 입력 형태별 흐름은 [입력 형태별 파이프라인](pipeline-by-input.ko.md)에, 고정된 도구 버전은 [Docker 이미지](../reference/docker-image.ko.md)에 있습니다.

## 그 대가로 필요한 것

- 컨테이너가 패키지 저장소(Maven Central, npm, PyPI, crates.io, Packagist 또는 사내 미러)에 접속할 수 있어야 합니다. 빌드하지 않는 정적 lock 파일 읽기는 예외이며, 이때는 라이선스를 deps.dev에 묻습니다. 접속하지 못하면 Maven과 Gradle은 직접 의존성만 내고 라이선스도 많이 빕니다.
- lock 파일이 없으면 빌드 도구는 스캔 시점에 범위 안에서 가장 새로운 버전을 고릅니다. 한 달 간격으로 스캔하면 결과가 다를 수 있고, 어느 쪽도 실제 배포한 버전과 같다는 보장은 없습니다. SBOM을 빌드와 일치시키는 방법은 lock 파일을 커밋하는 것뿐입니다.
- 해석은 파일을 읽는 것보다 오래 걸립니다. 캐시가 빈 Gradle 프로젝트는 15분 넘게 걸릴 수 있습니다. Docker 엔진의 메모리가 부족하면 엔진이 Java나 Android 빌드를 강제로 종료할 수 있고, 그러면 직접 의존성만 남습니다(BomLens는 빌드 전에 약 3.5 GiB 미만이면 경고합니다).
- 범위 필터는 생태계가 기록한 정보에 의존합니다. release 설정이 없는 Android 프로젝트처럼 용도를 읽을 수 없으면, 배포되는 컴포넌트를 잘못 빼지 않도록 전체 그래프를 그대로 둡니다.
