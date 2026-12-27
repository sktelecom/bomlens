---
description: 사내 패키지 저장소에서 의존성을 받는 프로젝트를 스캔하는 방법을 설명합니다. 프로젝트가 이미 빌드되는 곳에서 스캔하거나, 빌드 없이 lock 파일을 읽거나, 빌드로 만든 SBOM을 분석합니다. 프록시와 사내 인증서 설정은 보조 수단입니다.
---

# 사내 패키지 저장소가 필요한 프로젝트는 어떻게 스캔하나요?

소스 스캔은 컨테이너 안에서 패키지 관리자를 실행해 의존성을 해석합니다. 프로젝트가 쓰는 정확한 버전은 그 프로젝트를 빌드하는 환경에서 나옵니다. 사내 저장소 로그인, 미러, VPN이 그 환경에 있습니다. 스캔 컨테이너에는 이것들이 다 갖춰져 있지 않습니다. 그래서 사내 저장소가 필요한 프로젝트는 이미 빌드가 되는 곳에서 스캔하고, 아래의 프록시와 인증서 설정은 보조 수단으로 씁니다.

## 어디에서 스캔해야 하나요?

아래에서 맞는 첫 번째 방법을 고릅니다.

1. 프로젝트에 완전한 lock 파일이 있는 경우입니다. `--detection static`을 쓰면 BomLens가 lock 파일을 읽고 빌드를 하지 않으므로 사내 저장소에 접근할 필요가 없습니다. `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock`, `gradle.lockfile` 중 하나가 트리 전체를 덮으면 `auto`가 알아서 이 방식을 씁니다. lock 파일에 없는 라이선스는 deps.dev(`api.deps.dev`, 미러는 `LICENSE_REGISTRY_API`로 지정)에서 조회하므로, 사내 패키지 이름이 그 외부 서비스로 전송되고 사내 패키지의 라이선스는 비어 있을 수 있습니다. `auto`는 이 라이선스 조회가 켜져 있을 때만 lock 파일을 읽습니다. `FETCH_LICENSE=false`나 `--byte-stable`이면 `--detection static`을 직접 지정하세요. lock 파일을 커밋하지 않았더라도 이 컴퓨터에서 설치한 Node.js 프로젝트는 npm이나 pnpm이 `node_modules` 아래에 써 둔 lock 파일을 읽으므로, 레지스트리 없이 전체 의존성 그래프를 해석합니다. 이 lock에는 한 컴퓨터의 설치 결과만 담기므로 이 스캔은 여전히 빌드합니다([Node.js](../reference/ecosystems.ko.md#nodejs)).
2. 빌드에서 SBOM을 이미 만들거나 만들 수 있는 경우입니다. 프로젝트를 빌드하는 기계에서 SBOM을 만든 뒤(예: Maven용 CycloneDX 플러그인 `mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom`, 또는 `npx @cyclonedx/cyclonedx-npm --output-file bom.json`) `--analyze bom.json`으로 검증하고 분석합니다. 검사 항목과 얻는 보고서는 [공급사 SBOM 검증 가이드](supplier-sbom.ko.md)에, Maven과 Gradle 플러그인 사용법과 그 출력에 들어가는 범위는 [빌드 도구가 만든 SBOM](build-tool-sbom.ko.md)에 있습니다. BomLens는 입력한 SBOM을 바꾸지 않습니다.
3. CI 러너나 빌드 기계에서 BomLens를 실행할 수 있는 경우입니다. 빌드가 이미 설정을 갖춘 그 자리에서 스캔합니다. Docker가 없는 러너를 포함한 방법은 [CI/CD 연동](ci-cd.ko.md)을 참고합니다.
4. 위 방법을 모두 쓸 수 없는 경우입니다. 본인 기계에서 아래의 프록시와 인증서 설정으로 스캔합니다. Maven과 Gradle 설정 파일은 스캔에 전달됩니다([Maven 가이드](java-maven.ko.md#사내-저장소도-되나요)). 빌드가 저장소를 고르는 데 쓰는 Maven 프로파일은 `--maven-args "-P<프로파일>"`로 넘깁니다([Maven 가이드](java-maven.ko.md#maven-프로파일이나-그-밖의-인자는-어떻게-넘기나요)). 이 컴퓨터에서 빌드한 Maven 프로젝트는 스캔이 사내 저장소에 접속하지 못해도 사용자의 Maven 로컬 저장소(`~/.m2/repository`, 또는 `settings.xml`의 `<localRepository>`, 읽기 전용)에서 해석합니다([Java (Maven)](../reference/ecosystems.ko.md#java-maven)). 이 컴퓨터에서 빌드한 Gradle 프로젝트는 스캔이 사내 저장소에 접속하지 못해도 사용자의 Gradle 캐시(`~/.gradle/caches`, 읽기 전용)에서 해석합니다([Java (Gradle)](../reference/ecosystems.ko.md#java-gradle)). 이 컴퓨터의 가상 환경(`.venv/`, `venv/`)에 의존성을 설치해 둔 Python 프로젝트는 스캔이 패키지 저장소를 쓰지 못하면 그 환경을 읽기 전용으로 읽어 해석합니다([Python](../reference/ecosystems.ko.md#python)). npm과 pip 설정 파일, 그리고 미러 변수는 전달되지 않으므로([엔진 실행기](../reference/engine-runner.ko.md)는 npm 사용자 설정을 받습니다), 로그인이 있어야 해석되는 npm 프로젝트와 가상 환경이 폴더에 없는 pip 프로젝트는 이 방식에서 결과가 적게 나오는 것이 보통입니다.

컴포넌트 개수를 본인 빌드가 보고하는 개수와 비교합니다. 훨씬 적으면 해석이 실패한 것입니다. 패키지 저장소가 일부 다운로드의 로그인을 거부한 채 SBOM이 만들어졌으면 스캔 로그에 `[WARN]` 한 줄이 나오고, SBOM에 `bomlens:registry-refused`가 기록되며, 웹 UI 개요에 "일부 의존성이 빠졌을 수 있습니다" 경고가 나타납니다([산출물](../reference/artifacts.ko.md)).

lock 파일이 없는 Node.js 프로젝트는 프로젝트 `.npmrc`가 가리키는 레지스트리에서 npm install로 해석합니다. 스캔은 먼저 그 레지스트리에 로그인 정보 없이 한 번 응답을 요청합니다. 응답이 없거나 TLS 인증서를 신뢰할 수 없으면 npm의 재시도를 기다리지 않습니다. npm은 캐시만으로 해석하고, 스캔은 몇 초 안에 끝나며, `node_modules`나 그 캐시에 있는 것만 목록에 올리고, 실패한 단계 `npm-registry:network` 또는 `npm-registry:tls-trust`를 기록합니다. 스캔 로그에는 레지스트리와 원인이 남습니다([Node.js](../reference/ecosystems.ko.md#nodejs)). 캐시에 의존성이 모두 있었다면 실패한 단계를 지우고 대신 `bomlens:prep-step-applied`에 `npm-offline-cache`를 기록합니다. CLI는 `[INFO]` 줄을, 웹 UI 개요는 안내를 보여 줍니다. 두 곳 모두 버전이 `package.json`이 허용하는 범위에서 캐시에 있는 가장 새 버전이라 최신 릴리스가 아닐 수 있다고 알립니다.

lock 파일이 없는 폴더에서는 프로젝트 `.npmrc`의 프록시와 TLS 설정(`proxy`, `https-proxy`, `strict-ssl`, `ca`, `cafile`)을 그 npm install에 쓰지 않습니다. 스캔 자체의 설정이나 npm 기본값이 적용됩니다. yarn이나 pnpm을 쓰는 프로젝트(`package.json`의 `packageManager`)이거나, 이런 설정을 레지스트리나 스코프 하나에만 지정했으면(`//registry.example.com/:strict-ssl=false`) cdxgen이 install을 거부합니다. 그러면 폴더 전체의 의존성 해석이 멈추고, 스캔은 매니페스트만 읽는 방식으로 넘어갑니다. 이 방식으로도 선언된 의존성을 하나도 찾지 못하면 스캔은 SBOM 없이 오류로 끝납니다. cdxgen 로그에는 `Refusing to run pnpm install with the dangerous configuration strict-ssl`처럼 해당 설정이 적힙니다. lock 파일을 커밋하거나, `.npmrc`에서 그 설정을 지우고 프록시와 인증기관을 환경 변수(아래의 `HTTPS_PROXY`, `SBOM_EXTRA_CA_CERTS`)로 전달합니다.

## 프록시는 어떻게 설정하나요?

`bomlens.sh`를 실행하는 셸의 `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`(소문자 이름 포함)는 이름 그대로 스캔 컨테이너에 전달됩니다. 이 기계의 루프백 주소(`127.0.0.1`, `localhost`)에 있는 프록시는 전달하지 않습니다. 컨테이너 안에서 그 주소는 컨테이너 자신이기 때문입니다. 이때는 Docker 자체의 프록시 설정이 적용됩니다. `bomlens-ui.bat`은 Windows 환경 변수에 있는 같은 세 변수를 웹 UI에 전달합니다. 더블클릭한 `.bat`은 명령 프롬프트에서 입력한 변수를 보지 못하므로, 스크립트 옆의 `bomlens.settings.txt`나 `%USERPROFILE%\.bomlens\settings.txt`에 적거나([설정 파일](../start/troubleshooting.ko.md#설정-파일-명령줄-불필요), 예: `HTTPS_PROXY=http://proxy.example:8080`) `setx`로 지정한 뒤 다시 더블클릭합니다. 데스크톱 앱도 자기 환경 변수에서 같은 방식으로 전달합니다. Windows에서는 `setx`로 지정한 뒤 앱을 다시 실행하고, macOS에서는 터미널에서 `launchctl setenv HTTPS_PROXY http://proxy.example:8080`을 실행한 뒤 앱을 다시 시작합니다(재부팅하면 설정이 사라집니다).

PowerShell에서 `bomlens.bat`을 쓸 때는 같은 줄에서 변수를 먼저 지정합니다.

```powershell
$env:HTTPS_PROXY="http://proxy.example:8080"; scripts\bomlens.bat --project MyApp --version 1.0.0 --target .\my-project --generate-only
```

## 사내 인증서는 어떻게 신뢰하게 하나요?

HTTPS를 검사하는 프록시는 사내 인증기관(CA)으로 다시 서명하고, 스캔 컨테이너는 그 인증기관을 믿지 않습니다. 호스트마다 검사 여부가 달라서 한 저장소는 실패하고 다른 저장소는 되는 경우도 있습니다. 인증기관을 PEM 파일로 BomLens에 줍니다.

```bash
SBOM_EXTRA_CA_CERTS=/path/to/company-ca.pem ./scripts/bomlens.sh --project MyApp --version 1.0.0 --target ./my-project --generate-only
```

이 파일은 스캔 컨테이너의 시스템 저장소, Node.js, Java 신뢰 저장소에 추가됩니다. `docker build`에는 적용되지 않아서, 안드로이드 SDK 이미지는 레시피에 인증기관을 직접 추가해 빌드합니다([Gradle로 빌드하는 안드로이드 앱](android-gradle.ko.md#사내망이-https를-검사하면-어떻게-하나요) 참고). 신뢰할 수 없는 인증서 때문에 스캔이 실패하면 이 옵션을 알려 주는 `[WARN]` 줄이 출력됩니다. npm은 cdxgen 로그에 `SELF_SIGNED_CERT_IN_CHAIN`으로 보고하며, 그런 저장소를 상대로 의존성 단계가 진행 없이 몇 분씩 이어지는 것도 같은 원인을 가리킵니다.

`SBOM_EXTRA_CA_CERTS`를 지정하는 방법은 BomLens를 실행하는 방식에 따라 다릅니다.

- `bomlens.sh`와 `bomlens.bat`은 위 명령처럼 환경 변수에서 읽습니다. 설정 파일은 읽지 않습니다.

  PowerShell에서는 같은 줄에서 변수를 먼저 지정합니다.

  ```powershell
  $env:SBOM_EXTRA_CA_CERTS="C:\path\to\company-ca.pem"; scripts\bomlens.bat --project MyApp --version 1.0.0 --target .\my-project --generate-only
  ```

- `bomlens-ui.bat`을 더블클릭해 실행하면 명령 프롬프트에서 설정한 변수를 보지 못하므로, 스크립트 옆의 `bomlens.settings.txt`나 `%USERPROFILE%\.bomlens\settings.txt`에 적은 `SBOM_EXTRA_CA_CERTS=C:\경로\company-ca.pem`도 읽습니다([설정 파일](../start/troubleshooting.ko.md#설정-파일-명령줄-불필요)). 경로에는 `&`, `^`, `|`, `<`, `>`, `%`, `!`가 없어야 합니다. 환경 변수가 설정되어 있으면 파일보다 우선합니다.
- 데스크톱 앱은 환경 변수에서만 읽습니다. Windows에서는 명령 프롬프트에서 `setx SBOM_EXTRA_CA_CERTS C:\경로\company-ca.pem`을 한 번 실행한 뒤 앱을 종료했다가 다시 실행합니다. macOS에서는 터미널에서 `launchctl setenv SBOM_EXTRA_CA_CERTS /경로/company-ca.pem`을 실행한 뒤 앱을 다시 실행합니다. 이 설정은 재부팅하면 사라집니다. 경로에 쉼표나 큰따옴표가 있으면 시작하지 않습니다.

## Docker 엔진 자체의 프록시와 인증서는 어떻게 하나요?

이미지 내려받기는 BomLens가 아니라 Docker 엔진이 하므로, 셸에 설정한 프록시나 인증기관은 여기에 효과가 없습니다. 첫 스캔이 이미지 내려받기에서 멈추면 다음을 순서대로 확인합니다.

- 터미널에서 `docker pull hello-world`를 실행합니다. 같은 방식으로 실패하면 BomLens가 아니라 엔진 설정의 문제입니다.
- 사용하는 Docker 제품의 프록시 설정입니다. Docker Desktop은 `Settings > Resources > Proxies`, Windows의 Rancher Desktop은 `Preferences > WSL > Proxy`에 있습니다. 프록시가 `localhost`까지 가로채면 웹 UI가 정상 동작해도 브라우저에 오류가 뜨므로 프록시 우회 목록에 `localhost`를 추가합니다.
- 엔진이 사내 인증기관을 신뢰하는지 확인합니다. HTTPS를 검사하는 프록시는 내려받기 오류에 `x509: certificate signed by unknown authority`로 나타납니다. 인증기관을 추가하는 방법은 제품과 호스트 시스템마다 달라서 해당 제품의 문서를 따릅니다. `SBOM_EXTRA_CA_CERTS`는 이미지 내려받기에는 적용되지 않습니다.
- 어떤 저장소에도 닿지 않는 호스트는 파일에서 이미지를 불러올 수 있습니다. `bomlens-ui.bat`에서는 `docker save`로 저장한 이미지를 `SBOM_IMAGE_TAR`로 지정합니다([CLI 레퍼런스](../reference/cli.ko.md)). `bomlens.sh`에서는 직접 불러오고(`docker load -i bomlens-image.tar`) `SBOM_PULL=never`를 지정합니다. 소스 스캔에는 프로젝트의 언어별 이미지도 같은 방식으로 불러와야 합니다.

## 로그와 결과 파일에는 무엇이 남나요?

스캔의 콘솔 출력, 웹 UI 로그, `{Project}_{Version}_cdxgen.log`로 남기는 cdxgen 로그에서는 자격 증명을 가립니다. 가리는 대상은 URL의 사용자와 비밀번호, `Authorization`·`Bearer`·`Basic` 뒤의 값, `token`·`password`·`secret`·`api_key` 같은 이름 뒤의 값, `<password>` 요소의 내용입니다. SBOM에는 URL의 사용자와 비밀번호가 들어가지 않습니다. 가리기는 패턴으로 동작하므로, 이름 없이 줄에 토큰만 적힌 경우처럼 어느 패턴에도 맞지 않는 형태는 가려지지 않습니다. cdxgen 로그는 다른 사람에게 보내기 전에 직접 읽어 봅니다.
