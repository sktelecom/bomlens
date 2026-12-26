---
description: Maven으로 빌드하는 자바 프로젝트를 스캔합니다. Maven과 Gradle 선택, 사내 저장소와 settings.xml, 프록시와 사내 CA 인증서, 의존성 목록이 짧을 때 확인할 점을 안내합니다.
---

# Maven으로 빌드하는 자바 프로젝트는 어떻게 스캔하나요?

Maven 스캔은 컨테이너 안에서 Maven을 실행해 의존성 트리를 해석합니다. 그래서 본인의 빌드와 같은 네트워크 접근과 인증 정보가 필요합니다. 이것이 없으면 결과에는 `pom.xml`에 적힌 의존성만 담기고, 스캔은 그대로 정상 종료됩니다. 이 문서는 무엇을 설정하고 무엇을 확인할지 정리합니다.

## 어떻게 실행하나요?

데스크톱 앱이나 웹 UI에서는 프로젝트 폴더를 추가하고 스캔을 실행합니다. 명령줄에서는 다음과 같이 실행합니다.

```bash
./scripts/bomlens.sh --project "MyApp" --version "1.0.0" --target ./my-maven-project --generate-only
```

Windows의 PowerShell이나 명령 프롬프트에서는 `scripts\bomlens.bat --project MyApp --version 1.0.0 --target .\my-maven-project --generate-only`로 실행합니다.

처음 자바를 스캔하면 디스크에서 약 3.8~5.6GB인 Java 이미지를 받습니다([디스크 사용량과 정리](../reference/docker-image.ko.md#이미지가-디스크를-얼마나-차지하나요) 참고). 엔진의 여유 공간이 그 크기에 2GB를 더한 값보다 적으면 받기 전에 멈추며, `BOMLENS_SKIP_DISK_CHECK=1`을 지정하면 그대로 스캔합니다. Docker 엔진에 메모리 약 4GB를 할당하세요. 모자라면 빌드 단계가 종료되어 결과가 직접 의존성만 담긴 얕은 결과로 바뀝니다.

## pom.xml과 build.gradle이 함께 있으면 어떻게 되나요?

기본값은 Gradle 프로젝트로 읽는 것입니다. Maven으로 읽으려면 `--build-tool maven`(또는 `BOMLENS_BUILD_TOOL=maven`)을 쓰세요. 웹 UI와 데스크톱 앱에서는 두 파일이 모두 있는 폴더에서 새 스캔 화면에 "Maven과 Gradle 빌드 도구" 선택이 나타납니다. 스캔 로그에는 어떤 도구로 읽었는지가 적히고, SBOM에는 `bomlens:build-tool-choice`로 기록됩니다. 두 도구가 같은 프로젝트에서 서로 다른 의존성 집합을 해석할 수 있으니, 고르기 전에 컴포넌트 개수를 비교해 보세요.

## Maven 프로파일이나 그 밖의 인자는 어떻게 넘기나요?

`--maven-args`(또는 환경변수 `BOMLENS_MAVEN_ARGS`)로 넘깁니다.

```bash
./scripts/bomlens.sh --project MyApp --version 1.0.0 --maven-args "-Pprod -Dfoo=bar" --generate-only
```

넘긴 인자는 BomLens가 Maven에 붙이는 인자에 더해지고, cdxgen의 Maven 실행과 BomLens가 프로젝트 안에서 실행하는 Maven 단계에 전달됩니다. 새 Maven을 프로젝트 밖에서 내려받는 Maven 한 곳에는 전달하지 않습니다(그곳에서 `-pl`이나 `-P`는 가리킬 대상이 없습니다). 값에 비밀이 있을 수 있으므로 스캔 로그에는 `-D` 속성을 이름만 보여 줍니다. 의존성을 더하거나 빼는 프로파일은 SBOM에도 같은 차이를 만듭니다. 쓸 수 있는 인자는 `-P`(`--activate-profiles`), `-pl`(`--projects`), `-am`, `-amd`, `-N`, 값에 공백과 따옴표가 없는 `-D<이름>[=<값>]`, `-o`, `-U`, `-nsu`입니다.

값에 다음이 들어 있으면 스캔을 시작하기 전에 멈추고, 고칠 부분을 메시지로 알려 줍니다.

- `;`, `|`, `&`, `$`, 역따옴표, 따옴표, `<`, `>`, `*` 같은 셸 문자. 값은 셸을 거치지 않습니다.
- 목표나 단계(`clean`, `install`), 또는 그 밖의 옵션
- `-s`, `-gs`, `-t`, `-f`, `-l`. Maven의 설정, 툴체인, pom, 로그 파일은 스캔이 직접 정하기 때문입니다(사내 저장소는 아래의 설정 파일로 연결합니다).
- 스캔이 관리하는 폴더를 옮기는 `-D` 이름: `maven.repo.local` 등 `maven.repo.*`, `maven.home`, `settings.*`, `user.*`
- 스캔이 실행하는 Maven 목표의 출력, 건너뛰기, 포함 범위를 정하는 `-D` 이름: `mdep.*`, `cyclonedx.*`, `quarkus.dependency.sbom.*`, `quarkus.analytics.*`, `skip`, `includes`, `excludes`, `outputEncoding`, `outputFile`, `outputType`, `outputName`, `outputFormat`, `outputDirectory`, `outputAbsoluteArtifactFilename`, `appendOutput`, `artifact`, `schemaVersion`, `projectType`, `scope`, `verbose`, `tokens`, `sort`, `silent`, 범위 필터(`includeScope`, `excludeScope`, `include*Scope`, `excludeTransitive`), 포함과 제외 필터(유형, 분류자, artifact id, group id의 `include*`와 `exclude*`, `excludeTestProject`, `includeLicenseText`, `includeBomSerialNumber`, `skipNotDeployed`). cdxgen은 사용자의 인자를 자신의 인자 뒤에 붙이므로, 이 이름을 허용하면 의존성 목록이 다른 곳에 쓰이거나 만들어지지 않습니다. `-DskipTests`, `-Drevision=1.2` 같은 일반 프로젝트 속성은 쓸 수 있습니다.

값은 스캔이 Docker를 찾기 전에 검사하므로, 엔진이 실행 중이 아니어도 이 메시지가 나옵니다. 메시지에는 `-D` 값을 출력하지 않습니다.

## Maven 스캔은 어느 Java 버전을 쓰나요?

대부분 Java 21 이미지를 씁니다. `java.version`, `maven.compiler.release`, `maven.compiler.source`, `maven.compiler.target`, 컴파일러 플러그인의 `<release>`, `<source>`, `<target>`은 코드를 컴파일할 Java 버전이고, Maven 자체가 실행되는 JDK가 아닙니다. 의존성 해석은 이 값 없이 실행되므로 Java 8용으로 컴파일하는 프로젝트도 Java 21에서 해석됩니다. Java 8 이미지로 바꾸면 Java 11 이상이 필요한 Maven 확장과 플러그인이 깨지고, 3.8~5.6 GB를 추가로 내려받아야 합니다. Gradle과 달리 Maven 빌드는 실패해도 다른 JDK에서 다시 실행하지 않습니다.

최상위 `pom.xml`에서 읽은 값이 아래 두 경우에 해당하면 이미지를 바꿉니다.

- 컴파일러 값이 21보다 큰 경우. 그 JDK 이상인 이미지 가운데 가장 작은 것을 씁니다. 25는 Java 25 이미지, 22는 Java 24 이미지입니다. 값이 여러 개면 가장 높은 값을 따릅니다.
- 빌드가 요구하는 Java 버전을 Java 21이 만족하지 못하는 경우. Maven Enforcer 플러그인의 `<requireJavaVersion><version>`과 Maven Toolchains 플러그인의 `<jdk><version>`을 읽습니다. Enforcer에서 `17`처럼 버전만 적으면 최소 버전이라 21을 허용하고, `[17,18)`은 허용하지 않습니다. Toolchains에서 버전만 적으면 그 버전과 정확히 같아야 합니다. 둘 다 제외 경계와 합집합을 포함한 Maven 버전 범위(`[11,17),[21,)`)를 받습니다. 요구를 모두 허용하면서 컴파일러 값 이상인 이미지 가운데 21에 가장 가까운 것을 씁니다(같은 거리면 낮은 쪽). Enforcer는 이미지의 JDK를 그 버전의 최근 패치 릴리스(Java 17은 `17.0.99`)로 보므로, `(,17]`은 Java 17 이미지를 허용하지 않고 `(21,)`와 `[21.0.5,)`는 Java 21을 허용합니다. Toolchains 플러그인은 `toolchains.xml`에 적는 대로 버전 자체로 봅니다. `1.8`은 8로 읽습니다.

이미지는 [Java (Gradle) 표](../reference/ecosystems.ko.md#java-gradle)에 있는 것입니다. Java 21이 아닌 이미지를 고르면 `[INFO]` 줄이 남습니다(예: `The Maven build (pom.xml) asks for Java [17,18); using the cdxgen Java 17 image.`). 맞는 이미지가 없거나 요구 값을 읽을 수 없으면 Java 21을 유지하고 `[INFO]` 한 줄로 알립니다. 같은 pom의 `${property}`는 값을 풀어 읽습니다. `CDXGEN_JAVA_IMAGE`는 그대로 우선합니다.

읽는 파일은 최상위 `pom.xml` 하나입니다. 부모 POM, 모듈, 프로파일은 읽지 않습니다. Enforcer와 Toolchains 플러그인은 `<build><plugins>`에 있을 때만 읽고, `<pluginManagement>`에만 있는 플러그인은 실행되지 않으므로 읽지 않습니다. 컴파일러 값은 두 곳 모두에서 읽되 `maven-compiler-plugin`의 것만 씁니다. `pom.xml`과 `build.gradle`이 함께 있는 폴더는 Gradle로 읽으므로(위 참고) `--build-tool maven`을 고르지 않으면 pom을 보지 않습니다. 여러 모듈로 된 빌드는 최상위 pom에 요구 사항을 적거나 이미지를 직접 지정하세요. 같은 폴더의 Gradle 빌드가 Java 툴체인을 선언했다면 그것을 먼저 읽습니다.

## 여러 모듈로 된 빌드는 어떻게 스캔하나요?

최상위 폴더를 스캔하세요. 부모 POM 역할을 하고 `<modules>`를 나열한 `pom.xml`이 있는 폴더입니다. 같은 빌드의 다른 모듈에 의존하는 모듈(예: `core`에 의존하는 `web`)은 빌드 안에서 읽으므로, `core`를 가진 저장소가 없어도 됩니다. 스캔은 모듈을 빌드하지 않으므로 로그에는 그 모듈의 jar를 받지 않았다는 안내가 남고, 결과는 그대로 complete 등급입니다.

모듈 폴더만 따로 스캔하면 한 단계 위 폴더에 있는 부모 POM이 빠집니다(Maven의 기본 `<relativePath>`는 `../pom.xml`입니다). 저장소에 그 부모 POM이 없으면 Maven이 모듈을 읽지 못해, SBOM에는 그 모듈의 `pom.xml`에 직접 적힌 의존성만 담깁니다. 로그에는 `pom.xml names the parent POM ... outside the scanned folder`가 적히고, 완전성 결과는 partial이며 해결 방법으로 최상위 폴더를 스캔하라고 안내합니다.

## 메타데이터가 없는 jar의 라이브러리도 찾을 수 있나요?

이름을 바꾸었거나, war 안에 다시 묶었거나, `pom.properties` 없이 복사한 jar는 스스로 아무것도 알려 주지 않습니다. 클래스 지문 데이터베이스가 있으면 BomLens는 jar, war, ear 파일(안에 든 jar 포함)의 클래스를 공개된 릴리스의 클래스와 비교해 찾은 라이브러리를 나열합니다. 기본값은 꺼짐이며, 배포하는 데이터베이스는 없습니다. 찾고 싶은 라이브러리로 직접 만들어야 합니다.

결과는 후보 탐지일 뿐입니다. 라이브러리가 들어 있다는 것을 알려 주고 버전은 후보 목록으로 보여 주며, 이 결과로는 취약점을 대조하지 않습니다. 후보가 정확히 하나이고 의심할 근거가 없을 때만 컴포넌트에 `version`이 들어갑니다. 무엇이 기록되는지는 [산출물](../reference/artifacts.ko.md#클래스-지문으로-찾은-라이브러리)을 참고하세요.

데이터베이스를 만들려면 `groupId`, `artifactId`, `version`, `released`를 머리글로 둔 탭 구분 파일에 라이브러리마다 모든 릴리스를 적고, 두 단계를 실행합니다.

```bash
python3 docker/lib/javafp.py fetch --releases releases.tsv --cache ./jfp-cache
python3 docker/lib/javafp.py index --releases releases.tsv --cache ./jfp-cache --out java-fingerprints.db
```

`fetch`는 Maven Central에서 jar를 동시에 네 개씩 내려받고(`--workers`로 바꾸며, `--repository`로 저장소도 바꿀 수 있습니다) jar마다 세 번까지 다시 시도하며(`--retries`) 지문을 캐시에 저장합니다. 다음에 실행하면 새로 추가한 릴리스만 내려받습니다. `--keep-jars`를 주면 jar도 남깁니다. `index`는 데이터베이스를 씁니다. 버전은 모든 릴리스를 받은 라이브러리만 보고합니다.

그런 다음 스캔에 데이터베이스를 지정합니다.

```bash
BOMLENS_JAVA_FINGERPRINT_DB=./java-fingerprints.db ./scripts/bomlens.sh --project "MyApp" --version "1.0.0" --target ./app.war --generate-only
```

명령줄에서 실행하는 소스, 루트 파일시스템, 바이너리, 펌웨어 스캔에 적용됩니다. 웹 UI에서 시작한 스캔은 읽지 않습니다. SBOM에 이미 있는 라이브러리(그룹과 아티팩트 이름으로 비교하고, 그룹이 없는 Java 컴포넌트는 이름으로 비교)는 다시 추가하지 않습니다.

## 오래된 라이브러리의 CVE를 더 찾을 수 있나요?

`--deep-cve`는 선택형 `bomlens-deep-cve` 이미지에서 Maven 컴포넌트를 NVD와도 CPE로 대조해, NVD에만 있는 권고를 찾습니다. CPE로 찾은 항목에는 버전 미확인 표시가 붙으며, `SECURITY_NVD_VERIFY=true`(`NVD_API_KEY` 필요)를 주면 NVD 버전 범위로 검증합니다. [고지문·보안·위험 보고서 생성](reports.ko.md#정밀-cve-대조---deep-cve)을 참고하세요.

## 사내 저장소도 되나요?

본인의 Maven 설정에 인증 정보가 있으면 됩니다. BomLens는 아래 파일 중 있는 것만 읽기 전용으로 스캔에 넘기고, 내용은 로그에 남기지 않습니다.

| 도구 | 홈 폴더에서 읽는 파일 |
|------|----------------------|
| Maven | `.m2/settings.xml`, `.m2/settings-security.xml` |
| Gradle | `.gradle/gradle.properties`, `.gradle/init.gradle`, `.gradle/init.gradle.kts`, `.gradle/init.d/` |

CLI, `--ui`, 데스크톱 앱은 모두 이렇게 합니다. 더블클릭하는 `bomlens-ui.bat`은 이 파일도 Maven 로컬 저장소도 넘기지 않으므로, 빌드에 이 파일이 필요한 Windows 사용자는 데스크톱 앱이나 `bomlens.bat`을 쓰세요. 미러 주소와 서버 인증 정보가 든 `settings.xml`은 그대로 사용됩니다. 비밀번호를 암호화했다면 `settings-security.xml`이 같은 폴더에 있어야 합니다. Maven 스캔은 파일을 찾으면 `maven: using the mounted settings.xml`을 로그에 남깁니다.

이 컴퓨터에서 빌드한 프로젝트는 스캔이 사내 저장소에 접속하지 못해도 해석됩니다. BomLens는 사용자의 Maven 로컬 저장소(`settings.xml`의 `<localRepository>`, 없으면 `~/.m2/repository`)도 읽기 전용으로 붙이고, Maven은 BomLens 자체 저장소 다음에 이 폴더를 읽되 여기에 쓰지는 않습니다. Maven이 내려받을 저장소가 응답하지 않으면 Maven을 오프라인(`-o`)으로 실행하고, 로그에 그 사실을 한 줄로 남깁니다. Maven 3.9 이상이 필요하며, 오프라인에서 프로젝트의 `mvnw`가 그보다 낮은 Maven을 실행하면 이미지의 Maven을 대신 씁니다. 저장소에 `maven-dependency-plugin`과 Maven의 플러그인 접두어 정보도 있어야 하므로, `mvn package`만 실행해 왔거나 3.9보다 낮은 Maven만 써 왔다면 먼저 Maven 3.9 이상으로 `mvn dependency:tree`를 한 번 실행하세요. 붙이지 않으려면 `BOMLENS_MAVEN_USER_REPOSITORY=false`를 설정하세요. 자세한 동작은 [지원 생태계](../reference/ecosystems.ko.md#java-maven)에 있습니다.

사내 의존성이 여전히 빠질 때는 다음을 확인하세요.

- `settings.xml`의 미러 주소는 컨테이너 안에서 접속할 수 있어야 합니다. VPN 클라이언트를 거쳐야만 열리는 주소나 `localhost`는 안 됩니다.
- 받지 못한 의존성은 스캔 로그에 `Could not find artifact ...`로 나옵니다. 의존성 준비 단계가 실패하면 결과 옆에 `{Project}_{Version}_cdxgen.log` 파일이 남습니다.
- 본인 컴퓨터에서 `mvn dependency:tree`로 나오는 개수와 컴포넌트 개수를 비교하세요. 훨씬 적다면 해석이 실패한 것입니다.

## 프록시 뒤에서는 어떻게 하나요?

이미지는 Docker 엔진이 받으므로 프록시는 셸이 아니라 Docker Desktop이나 Rancher Desktop에서 설정합니다. 스캔 안에서는 환경의 `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`가 전달됩니다. 프록시가 HTTPS를 검사하고 사내 CA로 다시 서명한다면, 그 CA를 PEM 파일로 BomLens에 알려 주세요.

```bash
SBOM_EXTRA_CA_CERTS=/path/to/company-ca.pem ./scripts/bomlens.sh --project MyApp --version 1.0.0 --target ./my-maven-project --generate-only
```

이 파일은 스캔 컨테이너의 시스템 인증서 저장소, Node.js, Java 신뢰 저장소에 추가됩니다. `PKIX path building failed`나 `certificate signed by unknown authority`로 실패하면 이 옵션을 알려 주는 `[WARN]` 줄이 출력됩니다. 데스크톱 앱, `bomlens-ui.bat`, `bomlens.bat`에서 지정하는 방법은 [사내 네트워크](company-network.ko.md#사내-인증서는-어떻게-신뢰하게-하나요)에 있습니다. 이미지 다운로드 자체를 위해서는 Docker Desktop이나 Rancher Desktop에서도 그 CA를 신뢰해야 합니다.

테스트 스코프, 부모 POM 라이선스, Maven 3.10 같은 Maven 동작 전반은 [지원 생태계](../reference/ecosystems.ko.md#java-maven)를 보세요.
