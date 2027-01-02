---
description: BomLens 스캐너 Docker 이미지를 docker run으로 직접 호출하는 방법. 스크립트를 둘 수 없는 CI 러너, Kubernetes 잡 등의 환경을 위한 안내입니다.
---

# Docker 이미지 직접 사용

평소에는 [`bomlens.sh`](../reference/cli.ko.md) 스크립트 사용을 권장합니다. 스크립트가 언어 감지와 이미지 선택, 볼륨 마운트를 대신 처리하기 때문입니다. 이 문서는 스크립트를 둘 수 없는 환경(CI 러너, 쿠버네티스 잡 등)에서 이미지를 `docker run`으로 직접 호출하는 방법을 설명합니다.

## 이미지와 태그

| 이미지 | 용도 |
|--------|------|
| `ghcr.io/sktelecom/bomlens` | 스캔과 후처리 (대표 이름) |
| `ghcr.io/sktelecom/sbom-generator`, `ghcr.io/sktelecom/sbom-scanner` | 같은 이미지의 별칭 (이전 이름, 같은 다이제스트) |
| `ghcr.io/sktelecom/bomlens-firmware` | 펌웨어 분석용 (GPL 도구 포함, opt-in) (legacy alias: sbom-scanner-firmware) |
| `ghcr.io/sktelecom/bomlens-deep-cve` | 심층 CVE 매칭용 grype 포함 (opt-in). CLI의 `--deep-cve`와 웹 UI의 심층 CVE 매칭 토글이 쓰며, 둘 다 지금 실행 중인 이미지가 이 이미지가 아니면 곁들임 컨테이너로 자동으로 내려받습니다 |
| `ghcr.io/sktelecom/bomlens-deep-license` | 프로젝트 자체 파일의 라이선스 탐지용 scancode 포함 (opt-in). 소스 스캔에서 CLI의 `--deep-license`가 쓰며, 자동으로 내려받습니다. LGPL 컴포넌트(linux/amd64의 7-Zip, intbitset, chardet)가 들어 있습니다. 7-Zip과 intbitset의 소스는 이미지 안 `/usr/share/bomlens/sources/`에 있고, chardet은 파이썬 소스 형태로 들어 있습니다 |
| `ghcr.io/sktelecom/bomlens-aibom` | AI 모델 ML-BOM 생성용 (opt-in, legacy alias: sbom-scanner-aibom). `--model`/`--model-file`과 웹 UI의 AI 모델 타일이 쓰며, 곁들임 컨테이너로 자동으로 내려받습니다 |

`latest`와 버전 태그를 제공합니다. 발행되는 모든 이미지(`ghcr.io/sktelecom/bomlens`, `bomlens-firmware`, `bomlens-deep-cve`, `bomlens-deep-license`, `bomlens-aibom` 및 별칭)가 `linux/amd64`와 `linux/arm64`를 모두 지원하므로, `arm64` 호스트(Apple Silicon 맥, Arm 서버)에서도 그대로 pull해 쓸 수 있습니다. 이미지는 cosign으로 서명되어 발행됩니다.

`arm64` 호스트에서는 `linux/amd64`를 강제하지 마세요(`--platform linux/amd64`나 `DOCKER_DEFAULT_PLATFORM=linux/amd64`). 그러면 이미지가 에뮬레이션으로 돌고, 펌웨어 이미지 안의 syft가 비정상 종료할 수 있습니다. 펌웨어 스캔은 실패한 syft 실행을 한 번 더 시도하고(시간 제한을 넘겼거나 메모리 부족으로 강제 종료된 실행은 다시 시도하지 않음), 에뮬레이션으로 돌고 있다는 사실을 로그에 남깁니다. 두 번째 시도도 실패하면 `bomlens-result.json`에 `generate`를 `degraded`로 기록합니다.

```bash
docker pull ghcr.io/sktelecom/bomlens:1.19.7   # 릴리스 태그. :latest는 main에서 빌드한 이미지
```

## 이미지에 들어 있는 것

언어 툴체인이 없는 경량 이미지(python 3.12 slim 기반)입니다. 소스 스캔의 전이 의존성 해석은 스크립트가 cdxgen 언어별 이미지를 따로 받아 처리합니다. 구조는 [아키텍처](../concepts/architecture.ko.md)를 참고하세요.

| 도구 | 버전 | 역할 |
|------|------|------|
| syft | v1.57.2 | 이미지, 바이너리, 디렉터리 스캔 |
| Trivy | v0.77.0 | 취약점 보고서 |
| cosign | v3.1.3 | SBOM 서명 |
| jq | — | SBOM 정규화와 고지문 생성 |
| ScanCode Toolkit | 32.5.0 | 정밀 라이선스 탐지(`bomlens-deep-license` 이미지 전용) |
| SCANOSS | 1.54.3 | C/C++ 소스에 복사해 넣은 오픈소스 식별(`--identify-vendored`) |
| docker CLI | 29.10.2 | 웹 UI가 소스 스캔에서 cdxgen 컨테이너를 sibling으로 띄울 때 사용 |
| cdxgen | 13.9.0 | 모델 계보 정보 보강(`bomlens-aibom` 이미지 전용) |
| govulncheck | v1.8.0 | Go 권고의 코드에 실제로 도달하는지 판정(`--reachability`) |
| picklescan | 1.0.5 | pickle 형식 모델 가중치 검사(`--model-file`, `--verify-weights`) |
| grype | v0.122.1 | 심층 CVE 매칭(`bomlens-deep-cve` 이미지 전용) |
| cve-bin-tool | 3.4 | 바이너리 안의 컴포넌트 식별(`bomlens-firmware` 이미지 전용) |
| unblob | 26.3.30 | 펌웨어 이미지 압축 해제(`bomlens-firmware` 이미지 전용) |
| ubi_reader | 0.8.16 | 펌웨어의 UBI, UBIFS 볼륨 읽기(`bomlens-firmware` 이미지 전용) |
| sasquatch | v4.5.1-6 | 벤더별 squashfs 변형 읽기, GPL-2.0(`bomlens-firmware` 이미지 전용) |
| OWASP AIBOM Generator | 커밋 `c5a3f2f` | AI 모델 ML-BOM 생성(`bomlens-aibom` 이미지 전용) |
| Node.js, npm | v24.22.3, 11.20.0 | cdxgen의 실행 환경과 설치 도구(`bomlens-aibom` 이미지 전용) |
| WeasyPrint | 63.1 | NOTICE를 PDF로 변환(`SBOM_PDF=true`로 빌드할 때만, 발행 이미지에는 없음) |

도구 버전은 `docker/Dockerfile`의 `ARG`로 고정됩니다.

모든 이미지에는 NVD CPE 인덱스(`cpe_match.sqlite`, 약 146 MB)도 들어 있으며, 이미지를 빌드할 때 NVD 데이터로 만듭니다. 펌웨어, 루트 파일시스템, 바이너리 스캔에서 `--security`를 켜면 패키지 PURL이 없는 컴포넌트의 CPE를 네트워크 없이 이 인덱스와 대조합니다([CVE 대조 방식](../guides/firmware.ko.md#cve-대조-방식) 참고). 인덱스를 만들 때 GitHub에서 NVD 데이터 피드를 복제합니다. GitHub에 접속할 수 없는 환경에서 이미지를 직접 빌드하면 빌드가 이 단계에서 멈추고 `--build-arg SBOM_CPE_INDEX=false`를 안내하며, 이 옵션으로 인덱스를 뺄 수 있습니다. 펌웨어 빌드는 이 옵션을 받지 않으므로 펌웨어 이미지에는 항상 인덱스가 들어갑니다.

## 이미지가 디스크를 얼마나 차지하나요?

스캐너 이미지 `ghcr.io/sktelecom/bomlens`는 압축을 풀면 디스크에서 약 1.4GB입니다. 소스 스캔은 여기에 프로젝트 언어용 이미지를 하나 더 받는데, 이쪽이 훨씬 큽니다. 아래 크기는 `docker/lib/image-sizes.json`에 기록된 cdxgen 태그로 측정한, 디스크에서 차지하는 크기입니다.

| 이미지 | 쓰이는 곳 | 디스크 크기 |
|--------|-----------|-------------|
| `bomlens` | 모든 스캔 | 약 1.4GB |
| `cdxgen-alpine-node24` | Node.js | 약 2.9GB |
| `cdxgen-debian-golang124` | Go | 약 3.8GB |
| `cdxgen-java17` | Java 17 툴체인을 쓰는 Java | 약 3.8GB |
| `cdxgen-debian-rust` | Rust | 약 4.0GB |
| `cdxgen-debian-ruby34` | Ruby | 약 4.2GB |
| `cdxgen-debian-php84` | PHP | 약 4.3GB |
| `cdxgen-python312` | Python | 약 4.9GB |
| `cdxgen-temurin-java21` | Java(기본) | 약 5.6GB |
| `bomlens-android-sdk<API>` | Android, 직접 빌드, API 레벨마다 하나 | 약 6.3GB |
| `cdxgen-debian-dotnet9` | .NET | 약 14.7GB |
| `cdxgen` | 여러 언어가 섞인 트리 | 약 16GB |

Swift 이미지와 선택형 이미지(`bomlens-firmware`, `bomlens-aibom`, `bomlens-deep-cve`)는 크기가 `image-sizes.json`에 기록되어 있지 않아 표에 없습니다. v1.19.0 amd64 기준으로 압축된 내려받기 크기는 `bomlens-firmware`가 약 0.5GB, `bomlens-aibom`이 약 3.9GB, `bomlens-deep-cve`가 약 1.1GB입니다([AI 모델 SBOM](../guides/ai-model.ko.md)).

`bomlens.sh`는 이미지를 받기 전에 크기를 출력하고, Docker 엔진의 여유 공간이 그 크기에 2GB를 더한 값보다 적으면 여유 공간, 내려받을 크기, 정리 방법을 알리며 멈춥니다. 웹 UI는 경고만 합니다. `BOMLENS_SKIP_DISK_CHECK=1`을 지정하면 이 점검을 건너뜁니다. 여유 공간을 읽지 못하면 경고만 하고 스캔을 계속합니다. macOS와 Windows에서는 엔진이 가상 머신 안에서 돌고 그 디스크가 호스트의 파일이라, 일부 엔진(Rancher Desktop, WSL 2의 Docker Desktop)은 가상 디스크의 최대 크기를 여유 공간으로 알려 줍니다. 그래서 엔진이 알려 준 값과 홈 폴더가 있는 호스트 디스크의 여유 공간 중 작은 값을 씁니다. `scripts/check-setup.sh`(Windows는 `check-setup.bat`)는 이 컴퓨터의 BomLens 이미지(`SBOM_SCANNER_IMAGE`로 지정한 스캐너 이미지 포함)와 크기, 합계, 엔진의 여유 공간을 보여 줍니다.

### 패키지 내려받기 캐시는 어디에 있나요?

소스 스캔은 Cargo, Go, pip, npm이 내려받은 파일을 BomLens 캐시 폴더(macOS와 Linux는 `~/.cache/bomlens`, Windows는 `%LOCALAPPDATA%\bomlens\cache`) 아래의 `cargo/registry`, `go/mod`, `go/build`, `pip`, `npm`에 두며, Maven과 Gradle용 `m2`, `gradle` 폴더도 같은 곳에 있습니다. 다음 스캔은 이를 다시 내려받지 않습니다. `--ui`도 같은 폴더를 마운트합니다. Trivy 데이터베이스도 `trivy` 아래에 있습니다. 이 폴더를 지워도 안전하며, 다음 스캔이 다시 채웁니다.

### 디스크 공간은 어떻게 비우나요?

BomLens가 받은 이미지만 이름으로 골라 지우면 다른 이미지는 그대로 남습니다.

```bash
docker image ls --format '{{.Repository}}:{{.Tag}}' \
  | grep -E '^ghcr\.io/(cdxgen/|sktelecom/)|^bomlens-android-sdk' \
  | xargs docker image rm
```

`docker image prune -a`는 BomLens 이미지만이 아니라 컨테이너가 쓰지 않는 이미지를 모두 지웁니다. 지운 이미지는 스캔에 필요해지면 다시 받습니다. 스캔 결과는 건드리지 않습니다.

웹 UI와 데스크톱 앱은 파일과 폴더 스캔에 쓰는 Trivy 데이터베이스를 Docker 볼륨 `bomlens-trivy-cache`에 둡니다. `docker volume rm bomlens-trivy-cache`로 지울 수 있고, 다음 스캔이 데이터베이스를 다시 내려받습니다.

Docker 안에서 이미지를 지워도 엔진의 디스크 파일 크기는 줄지 않아 컴퓨터에 공간이 돌아오지 않을 때가 있습니다. 그럴 때는 디스크를 압축하세요.

- Docker Desktop과 Rancher Desktop: Settings > Resources에서 디스크 크기를 늘리거나 디스크를 압축합니다. Windows에서 엔진의 디스크는 `.vhdx` 파일이며(Rancher Desktop은 `%LOCALAPPDATA%\rancher-desktop\distro-data` 아래 `ext4.vhdx`), 앱을 닫고 관리자 권한으로 `Optimize-VHD`나 `diskpart`로 압축할 수 있습니다.
- Colima: `colima ssh -- sudo fstrim -av`.

## 직접 실행

분석 모드는 환경 변수 `MODE`로 지정합니다. 모든 예시는 산출물을 현재 디렉터리에 남기고 업로드는 하지 않습니다(`UPLOAD_ENABLED=false`). 예시의 `:latest`는 `main`에서 빌드한 이미지입니다. 쓰고 있는 릴리스의 이미지로 실행하려면 위의 `docker pull` 줄처럼 그 자리에 릴리스 태그를 넣습니다.

### Docker 이미지 분석

Windows Git Bash에서는 MSYS가 `/var/run/docker.sock`과 컨테이너 쪽 경로인
`/host-output`을 둘 다 Docker에 넘기기 전에 자기 마음대로 Windows 경로로
바꿔버려서 두 마운트가 조용히 깨집니다. 아래 `MSYS_NO_PATHCONV`와
`MSYS2_ARG_CONV_EXCL`은 그 변환을 끄고, `cygpath -m`으로 호스트 쪽 경로만
직접 변환합니다(`scripts/bomlens.sh`도 같은 이유로 같은 조합을 씁니다).
WSL2·macOS·Linux 셸은 경로를 바꾸지 않으므로 그냥 평범한 `docker run` 줄로
바로 넘어갑니다.

<!-- runnable -->
```bash
HOSTPATH="$(cygpath -m "$(pwd)" 2>/dev/null || pwd)"
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run --rm \
  -v "$HOSTPATH":/host-output \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e MODE=IMAGE \
  -e TARGET_IMAGE="nginx:alpine" \
  -e UPLOAD_ENABLED=false \
  -e HOST_OUTPUT_DIR=/host-output \
  -e PROJECT_NAME="Nginx" \
  -e PROJECT_VERSION="alpine" \
  ghcr.io/sktelecom/bomlens:latest
```

### 바이너리 파일 분석

```bash
HOSTPATH="$(cygpath -m "$(pwd)" 2>/dev/null || pwd)"
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run --rm \
  -v "$HOSTPATH":/target:ro \
  -v "$HOSTPATH":/host-output \
  -e MODE=BINARY \
  -e TARGET_FILE=/target/firmware.bin \
  -e UPLOAD_ENABLED=false \
  -e HOST_OUTPUT_DIR=/host-output \
  -e PROJECT_NAME="Firmware" \
  -e PROJECT_VERSION="1.0" \
  ghcr.io/sktelecom/bomlens:latest
```

### 공급사 SBOM 분석

SBOM을 적합성 프로필에 따라 검증하고 변환한 뒤 위험 보고서를 씁니다. 입력 파일은 바꾸지 않습니다.

```bash
HOSTPATH="$(cygpath -m "$(pwd)" 2>/dev/null || pwd)"
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run --rm \
  -v "$HOSTPATH":/in \
  -v "$HOSTPATH":/host-output \
  -e MODE=ANALYZE \
  -e ANALYZE_SBOM=/in/supplier.json \
  -e UPLOAD_ENABLED=false \
  -e HOST_OUTPUT_DIR=/host-output \
  -e PROJECT_NAME="Supplier" \
  -e PROJECT_VERSION="1.0" \
  ghcr.io/sktelecom/bomlens:latest
```

### 소스 디렉터리 분석

<!-- runnable -->
```bash
HOSTPATH="$(cygpath -m "$(pwd)" 2>/dev/null || pwd)"
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run --rm \
  -v "$HOSTPATH":/src \
  -v "$HOSTPATH":/host-output \
  -e MODE=SOURCE \
  -e UPLOAD_ENABLED=false \
  -e HOST_OUTPUT_DIR=/host-output \
  -e PROJECT_NAME="MyApp" \
  -e PROJECT_VERSION="1.0.0" \
  ghcr.io/sktelecom/bomlens:latest
```

직접 실행의 `SOURCE` 모드는 트리 전체를 덮는 lock 파일(`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock`, `gradle.lockfile` 중 하나이고 루트 아래 다른 매니페스트가 없을 때)을 빌드도 Docker 소켓도 없이 그대로 읽고, 빠진 라이선스는 패키지 레지스트리에서 채웁니다. SBOM에는 이 방식이 `bomlens:detection`으로 남습니다. 사이드 컨테이너를 띄울 Docker가 없는 환경, 예를 들어 이 이미지를 작업 이미지로 쓰는 CI 작업에서 쓰는 형태입니다. 그 밖의 트리는 컨테이너 안에서 syft가 패키지 매니페스트를 읽는 방식이라 직접 의존성만 잡힐 수 있습니다. 전이 의존성까지 필요하면 cdxgen 언어 이미지를 라우팅하는 `bomlens.sh`를 쓰세요. syft의 매니페스트 판독기는 의존성을 하나라도 풀어내려면 락파일(Node는 `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, 다른 생태계도 마찬가지)이 있어야 합니다. 락파일이 없으면 직접 실행의 `SOURCE` 모드는 읽을 것이 없어, 빈 결과를 완료로 보고하는 대신 안내와 함께 실패합니다.

### 고지문과 보고서까지 한 번에

직접 실행에서는 고지문과 보안 보고서가 기본으로 꺼져 있습니다. 다음 변수를 켜면 CLI의 `--all`과 같은 산출물이 나옵니다.

<!-- runnable -->
```bash
HOSTPATH="$(cygpath -m "$(pwd)" 2>/dev/null || pwd)"
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run --rm \
  -v "$HOSTPATH":/host-output \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e MODE=IMAGE \
  -e TARGET_IMAGE="nginx:alpine" \
  -e GENERATE_NOTICE=true \
  -e GENERATE_SECURITY=true \
  -e GENERATE_REPORT=true \
  -e UPLOAD_ENABLED=false \
  -e HOST_OUTPUT_DIR=/host-output \
  -e PROJECT_NAME="Nginx" \
  -e PROJECT_VERSION="alpine" \
  ghcr.io/sktelecom/bomlens:latest
```

## 환경 변수

| 환경 변수 | 필수 | 기본값 | 설명 |
|-----------|------|--------|------|
| `MODE` | X | `POSTPROCESS` | 분석 모드: `SOURCE`, `IMAGE`, `BINARY`, `ROOTFS`, `FIRMWARE`, `ANALYZE`, 또는 `AIBOM`, `MODELFILE`, `DATASET`, `AIDECLARE`, `MERGE`, `DIFF`, `PLAN`(소스 스캔의 실행 계획 작성, [엔진 계약](engine-contract.ko.md#실행-계획) 참조), `REVIEW`(v1.19.1부터. 끝난 스캔의 파일로 소스 일치 검토 동작 하나 실행, [엔진 계약](engine-contract.ko.md#검토-모드) 참조), `UI`(웹 UI 시작). AI 모드, 병합 모드, `FIRMWARE`는 아래의 입력 변수가 필요하고, `AIBOM`과 `FIRMWARE`는 각각 `bomlens-aibom`, `bomlens-firmware` 이미지가 필요합니다. `bomlens.sh`가 이를 대신 준비합니다. 지정하지 않으면 출력 디렉터리에 이미 있는 SBOM을 후처리만 하므로, 실제로 무언가를 스캔하려면 명시적으로 지정해야 한다. |
| `ANALYZE_SBOM` | `ANALYZE`일 때 | - | 검증하고 분석할 SBOM의 컨테이너 안 경로(CycloneDX JSON 또는 XML, SPDX JSON 또는 tag-value, 또는 Yocto 빌드가 만드는 `.spdx.tar.zst`). 없으면 `ANALYZE_SBOM not found`로 멈춤 |
| `MODEL_ID` | `AIBOM`일 때 | - | Hugging Face 모델 id. 예: `org/name` |
| `DATASET_REF` | `DATASET`일 때 | - | 설명할 데이터셋. Hugging Face는 `hf:<id>`, 아니면 Figshare 참조 |
| `AI_DECLARATION_FILE` | `AIDECLARE`일 때 | - | AI 선언 JSON의 컨테이너 안 경로([AI 선언 파일](cli.ko.md#ai-선언-파일)) |
| `MERGE_FILES` | `MERGE`일 때 | - | 합칠 CycloneDX SBOM들의 컨테이너 안 경로(공백 구분) |
| `DIFF_OLD`, `DIFF_NEW` | `DIFF`일 때 | - | 비교할 AI 모델 SBOM 두 개의 컨테이너 안 경로. 보고서는 `/host-output/model-diff.json`에 쓰며(`DIFF_OUT_NAME`으로 이름 변경), `PROJECT_NAME`과 `PROJECT_VERSION`은 필요 없습니다 |
| `PROJECT_NAME` | O | — | 프로젝트 이름 |
| `PROJECT_VERSION` | O | — | 프로젝트 버전 |
| `TARGET_IMAGE` | 모드별 | — | `IMAGE` 모드의 이미지. docker.sock을 마운트하면 Docker 데몬에서 읽고, 마운트하지 않으면 레지스트리에서 읽거나 형식 접두사가 붙은 아카이브(`docker-archive:`, `oci-archive:`, `oci-dir:`, 컨테이너에 마운트한 경로)에서 읽음 |
| `SYFT_REGISTRY_AUTH_USERNAME`, `SYFT_REGISTRY_AUTH_PASSWORD`, `SYFT_REGISTRY_AUTH_TOKEN`, `SYFT_REGISTRY_AUTH_AUTHORITY` | — | — | `IMAGE` 모드: 비공개 레지스트리의 자격 증명. docker 설정 파일을 마운트하고 `DOCKER_CONFIG`로 지정해도 됨. `SYFT_REGISTRY_INSECURE_SKIP_TLS_VERIFY`와 `SYFT_REGISTRY_INSECURE_USE_HTTP`는 자체 서명 인증서나 HTTP 레지스트리에 접속할 때 씀. `SYFT_PLATFORM`은 여러 플랫폼 이미지에서 플랫폼을 고름. `BOMLENS_REGISTRY_AUTH_FILE`은 Docker `config.json`을 대신 지정하는 변수로, 엔진이 파일을 점검한 뒤 syft와 Trivy에만 넘기며, 이미지를 읽지 못한 이유는 결과 매니페스트의 `input.image.read_error`에 적힙니다([엔진 계약](engine-contract.ko.md)) |
| `TARGET_FILE` | 모드별 | — | `BINARY`/`FIRMWARE`/`MODELFILE` 모드의 파일 경로 (컨테이너 내부 경로) |
| `TARGET_DIR` | 모드별 | — | `ROOTFS` 모드의 디렉터리 경로 |
| `UPLOAD_ENABLED` | — | `true` | `false`면 업로드 없이 로컬 저장만 (CLI `--generate-only`와 동일) |
| `HOST_OUTPUT_DIR` | — | — | 산출물을 복사할 마운트 경로 |
| `BOMLENS_STAGE1_EXIT`, `BOMLENS_STAGE1_OOM`, `BOMLENS_STAGE1_LOG`, `BOMLENS_STAGE1_REASON` | — | — | 1단계를 직접 실행한 뒤의 `POSTPROCESS`: 그 종료 코드, 메모리 부족으로 종료됐으면 `true`, 출력 폴더에 둔 로그 파일 이름. 뒤의 두 값 대신 이미 분류한 사유(`oom`, `disk-space`, `tls-trust`, `registry-auth`, `npmrc-refused`, `network`, `cdxgen-crash`, `cdxgen-unavailable`)를 넘겨도 됨. 종료 코드 127은 `cdxgen-unavailable`로 읽으므로, 1단계를 실행하지 않는 `unsupported` 계획에서는 이 값을 넘김. 1단계가 SBOM을 남기지 않았으면 2단계가 syft 스캔으로 대신함([엔진 계약](engine-contract.ko.md#실행-계획) 참조) |
| `BOMLENS_EVENTS` | — | — | `file` 또는 `stderr`: 진행 이벤트를 한 줄에 JSON 객체 하나씩 출력 폴더의 `bomlens-events.jsonl` 또는 표준 오류에 씀([엔진 계약](engine-contract.ko.md#진행-이벤트) 참조) |
| `BOMLENS_IMAGE_REF`, `BOMLENS_IMAGE_DIGEST` | — | — | 호출자가 실행한 이미지 참조와 다이제스트. `bomlens-result.json`에 그대로 적습니다([엔진 계약](engine-contract.ko.md) 참고) |
| `CONFORMANCE_PROFILE` | — | `default` | 적합성 프로필: `default`, `skt-submission`, `bsi-tr-03183-2`(CLI `--conformance-profile`) |
| `REPORT_LANG` | — | `en` | `en` 또는 `ko`. 사람이 읽는 보고서의 언어(CLI `--lang`) |
| `PROJECT_LICENSE` | — | - | 프로젝트의 배포 라이선스(SPDX id)(CLI `--license`) |
| `SBOM_AUTHOR` | — | - | SBOM을 생성한 주체. `metadata.authors`에 기록(CLI `--sbom-author`) |
| `PRODUCT_SUPPLIER` | — | - | 제품 공급자. `Name <https://...>` 또는 `Name <email>` 형식이며 `metadata.component.supplier`에 기록(CLI `--supplier`) |
| `SECURITY_ENRICH` | — | `true` | 보안 보고서에 EPSS와 CISA KEV 신호를 보강. `false`면 조회 생략 |
| `DEEP_CVE` | — | 미지정 | `GENERATE_SECURITY=true`일 때: `true`면 grype 매칭을 실행하며 `bomlens-deep-cve` 이미지가 필요. `false`면 생략. 미지정이면 이미지에 grype가 있을 때 실행(CLI `--deep-cve`) |
| `VEX_FILE` | — | - | 가져올 VEX 문서의 컨테이너 안 경로(CLI `--vex`) |
| `FAIL_ON` | — | - | `--fail-on` 조건. 판정은 `{Project}_{Version}_gate.result`에 기록하며 컨테이너의 종료 코드로는 전달되지 않습니다 |
| `SIGN_SBOM` | — | `false` | `true`면 cosign으로 SBOM에 서명(CLI `--sign`). 컨테이너 안의 키 파일 경로 `COSIGN_KEY`가 필요하고, 키에 비밀번호가 있으면 `COSIGN_PASSWORD`도 필요 |
| `IDENTIFY_VENDORED` | — | `false` | C/C++ 소스에 복사해 넣은 오픈소스를 식별(CLI `--identify-vendored`). `SCANOSS_API_URL`과 `SCANOSS_API_KEY`로 엔진을 고르는 방식은 CLI와 같음. 웹 UI 컨테이너에서 둘 다 없고 Docker 소켓이 있으면 설치한 일치 DB를 스캔이 띄운 엔진으로 씀. `BOMLENS_MATCH_ENGINE=off`로 끄고, `BOMLENS_MATCH_ENGINE_IMAGE`로 엔진 이미지를 지정 |
| `GENERATE_NOTICE` | — | `false` | 오픈소스 고지문 생성 (CLI `--notice`) |
| `GENERATE_SECURITY` | — | `false` | Trivy 보안 보고서 생성 (CLI `--security`) |
| `DEEP_LICENSE` | — | `false` | scancode로 프로젝트 자체 파일의 라이선스 탐지 (CLI `--deep-license`, 이미지에 scancode 필요) |
| `DEEP_LICENSE_MAX_FILES` | — | `20000` | `DEEP_LICENSE`: 프로젝트 자체 파일이 이보다 많은 트리는 검사하지 않음 |
| `DEEP_LICENSE_TIMEOUT` | — | `600` | `DEEP_LICENSE`: scancode를 멈출 때까지의 초 |
| `BOMLENS_DEEP_LICENSE_ALL` | — | — | `DEEP_LICENSE`: `1`이면 의존성, 빌드, 도구 폴더까지 검사 (기본은 제외) |
| `DETECTION` | — | `auto` | `SOURCE` 모드 전용. `auto`는 트리를 덮는 lock 파일이 있으면 정적으로 읽고 그 외에는 예전처럼 빌드나 syft 경로를 쓴다. `static`은 항상 정적으로 읽고, `build`는 정적으로 읽지 않는다(CLI `--detection`). 정적 검출은 빠진 라이선스를 패키지 레지스트리에서 채우므로 `BYTE_STABLE=true`나 `FETCH_LICENSE=false`에서는 `auto`가 빌드한다 |
| `REACHABILITY` | — | `false` | 각 Go 보안 권고의 코드에 도달하는지 govulncheck로 판정 (CLI `--reachability`). `BINARY` 모드는 실행 파일을 읽고, `SOURCE`와 `POSTPROCESS`는 1단계가 남긴 govulncheck 출력을 읽는다(CLI가 이미지의 govulncheck를 1단계에 넘긴다) |
| `GENERATE_SPDX` | — | `false` | SBOM을 SPDX 2.3 JSON으로도 내보내기 (CLI `--spdx`) |
| `GENERATE_SPDX3_SBOM` | — | `false` | 소프트웨어 SBOM을 SPDX 3.0.1 JSON(`{Project}_{Version}_bom.spdx-3.0.json`)으로도 내보내기 (CLI `--spdx3`) |
| `GENERATE_REPORT` | — | `false` | 오픈소스 위험 보고서 생성 (CLI 기본값과 달리 직접 실행은 꺼짐) |
| `ENRICH_MAVEN_CPE` | — | `true` | maven 컴포넌트에 groupId로 유도한 NVD 매칭용 `cpe:2.3`을 부여해 CPE 기반 엔진이 NVD 전용 CVE를 찾게 함. 매핑 불가한 group은 CPE를 붙이지 않음 (AI SBOM은 건너뜀) |
| `ENRICH_GITHUB_CPE` | — | `true` | 소수의 손검증된 `pkg:github/` 컴포넌트(패키지 매니저 생태계가 없는 대형 C/C++ 프로젝트에 흔한, 소스 저장소 좌표로만 식별되는 컴포넌트)에 NVD 매칭용 `cpe:2.3`을 부여해 CPE 기반 엔진이 NVD 전용 CVE를 찾게 함. 큐레이션 목록에 없으면 CPE를 붙이지 않음 (AI SBOM은 건너뜀) |
| `ENRICH_UPSTREAM_PURL` | — | `true` | 펌웨어, 루트 파일시스템, 바이너리 스캔과 Yocto 빌드의 기록에서 읽은 SBOM에서 purl이 없거나 `pkg:generic`, `pkg:opkg` purl인 컴포넌트에 upstream 소스 저장소 purl(`pkg:github/<owner>/<repo>@<tag>`, `pkg:sourceforge`, `pkg:gnu`)을 붙임. `docker/lib/upstream-purl-map.json`의 변환표에 있는 프로젝트와, 소스 내려받기 주소가 GitHub이나 GNU 릴리스를 밝히는 컴포넌트만 바꾸고, 나머지는 원래 식별자를 둠. 소스 스캔에서는 cdxgen이 찾은 C/C++ 소스 내장 오픈소스(`cdx:vendored`)에도 같은 표를 씀 |
| `FW_DROP_OWNED` | — | `true` | 펌웨어, 루트 파일시스템, 컨테이너 이미지 스캔에서 커널 모듈이 발견된 모든 위치를 SBOM에 있는 패키지가 소유하면 그 모듈을 목록에서 뺀다. `false`이면 모든 모듈을 남긴다 |
| `FW_LOW_CONFIDENCE_CVE` | — | `false` | 펌웨어 스캔에서 신뢰도가 낮음으로 표시한 컴포넌트(`name/version` 문자열 하나만 있고 rootfs에 해당 제품 파일이 없는 것)도 CPE를 남겨 CVE를 대조한다 |
| `BOMLENS_JAVA_FINGERPRINT_DB` | — | — | 자바 클래스 지문 데이터베이스. 지정하면 소스, 루트 파일시스템, 바이너리, 펌웨어 스캔이 jar, war, ear에서 클래스로 찾은 라이브러리를 나열한다. 버전은 후보이며 취약점 대조에 쓰지 않는다([Java (Maven)](../guides/java-maven.ko.md#메타데이터가-없는-jar의-라이브러리도-찾을-수-있나요)) |
| `ENRICH_INTERPRETER_CPE` | — | `true` | 소수의 손검증된 인터프리터 컴포넌트(예: conda나 NuGet 패키지로 배포된 Python)에 NVD 매칭용 `cpe:2.3`을 부여해 CPE 기반 엔진이 NVD 전용 CVE를 찾게 함. 큐레이션 목록에 없으면 CPE를 붙이지 않음 (AI SBOM은 건너뜀) |
| `SECURITY_NVD_VERIFY` | — | `false` | `--deep-cve` 사용 시: grype `nvd:cpe` 결과를 실시간 NVD 버전 범위로 검증해 범위 밖 오탐을 제거 (`NVD_API_KEY`·네트워크 필요, 수 분 추가). 기본 off — 결과는 유지하되 버전 미검증으로 표시 |
| `NVD_API_KEY` | `SECURITY_NVD_VERIFY`에 필요 | — | deep-cve 버전 필터가 쓰는 NVD API 키. 컨테이너에 이름으로만 전달(값은 인라인하지 않음) |
| `BOMLENS_OS_LICENSES` | — | `true` | `IMAGE`와 `ROOTFS` 모드: Debian 패키지의 라이선스를 Trivy로 읽음. syft가 해시로 남기는 copyright 파일에서 Trivy가 라이선스 이름, common-licenses 참조, 라이선스 본문을 읽음. 이미지를 한 번 더 읽으며, `false`로 끔(해시는 그대로 지움) |
| `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES` | — | — | `ROOTFS`, `FIRMWARE` 모드: `1`(또는 `true`, `yes`)이면 루트 아래의 컨테이너 저장소를 루트의 일부로 읽음. 펌웨어 스캔은 이미지 안의 루트 파일시스템마다, 즉 rootfs와 그 옆에서 자체 패키지 데이터베이스를 가진 파일시스템마다(`FW_EXTRA_ROOTS`로 식별 대상에서 뺀 경우에도) 이를 적용하고, 두 번째 파일시스템의 저장소는 이미지 안에서 그 파일시스템의 경로를 붙여 적음. rootfs 옆에 놓인 Docker 데이터 디렉터리는 루트 아래에 있지 않으므로 전처럼 읽음. 설정하지 않으면 이미지, 컨테이너, 게스트, 빌드 스냅숏이 든 저장소를 제외하고 경고와 `bomlens:excluded-container-stores` 속성에 적으며, 완전성 등급을 `partial`(사유 `container-stores-excluded`)로 둠. 단, 펌웨어 스캔은 루트 아래의 Docker 데이터 디렉터리(Docker의 이미지 색인 `image/<driver>/repositories.json`이 있는 것)를 제외하지 않고 rootfs 옆의 것처럼 따로 읽음(`FW_EXTRA_ROOTS=false`이면 제외). 대상 저장소는 Docker(`/var/lib/docker`, snap의 `/var/snap/docker/common/var-lib-docker`, `/etc/docker/daemon.json`의 `data-root`), containerd(`/var/lib/containerd`, k3s의 `/var/lib/rancher/k3s/agent/containerd`, RKE2의 `/var/lib/rancher/rke2/agent/containerd`, MicroK8s의 `/var/snap/microk8s/common/var/lib/containerd`), Podman과 CRI-O(`/var/lib/containers`, `/etc/containers/storage.conf`의 `graphroot`, root 계정의 `/root/.config/containers/storage.conf`, 시스템 전체의 `rootless_storage_path`, 사용자 `~/.config/containers/storage.conf`의 `graphroot`나 `rootless_storage_path`. `$HOME`, `$USER`, `$UID`는 `/etc/passwd`에서 읽음), kubelet 파드 볼륨(`/var/lib/kubelet/pods`), LXC(`/var/lib/lxc`), LXD와 Incus(`/var/lib/lxd`, `/var/snap/lxd/common/lxd`, `/var/lib/incus`), systemd-nspawn(`/var/lib/machines`), BuildKit(`/var/lib/buildkit`), `/home/*/.local/share` 아래의 rootless 저장소(`containers`, `docker`, `containerd`)임. 심볼릭 링크로 이어진 저장소는 실제 경로로 제외하되(루트 위로 올라가는 상대 링크는 `/`에서처럼 루트에서 멈춤), 홈 폴더의 저장소(rootless 저장소, `/home/<이름>` 아래로 설정한 경로, `$HOME`으로 만든 경로, 사용자 자신의 `storage.conf`에 적힌 경로)는 실제 경로가 그 홈 안에 있을 때만 제외하고, `$USER`나 `$UID`로 만든 경로는 도중에 링크를 거치지 않을 때만 제외함. 저장소 안의 링크가 가리키는 폴더는 제외하는 다른 저장소 안에 있을 때만 제외하고, 그렇지 않으면 경고로 알림. 링크가 순환하거나, 루트 자체이거나 최상위 폴더이거나 루트의 패키지 데이터베이스를 품은 저장소는 경고와 함께 그대로 읽음 |
| `BOMLENS_TRIVY_DB_MAX_AGE_DAYS` | — | `7` | `/trivy-db`에 Trivy 데이터베이스를 마운트했을 때(갱신 없이 오프라인으로 읽음), 보안 단계를 열화로 기록하는 경과 일수 |
| `BOMLENS_GRYPE_DB_MAX_AGE_DAYS` | — | `7` | `--deep-cve` 사용 시 grype 데이터베이스를 대조 전에 `grype db update`로 갱신하는 기준 경과 일수. 이미지의 캐시에 쓸 수 없으면 임시 폴더에 받고, `TRIVY_OFFLINE_SCAN`이나 `TRIVY_SKIP_DB_UPDATE`가 `true`이면 갱신하지 않는다. 갱신하지 못한 데이터베이스도 그대로 읽고, `deep-cve` 단계를 경과 일수와 함께 `degraded`로 기록한다. 갱신한 데이터베이스는 컨테이너가 끝나면 사라지므로, 이미지의 데이터베이스가 오래된 동안에는 스캔할 때마다 다시 내려받는다. `/trivy-db`에 Trivy 데이터베이스를 마운트하면 오프라인 스캔이 되어 grype도 갱신하지 않는다 |
| `GRYPE_DB_UPDATE_URL` | — | grype 기본값 | `--deep-cve` 사용 시 `grype db update`가 grype 데이터베이스를 받는 주소. 미러를 쓸 때 지정한다 |
| `BOMLENS_GO_VULNDB` | — | `true` | `--security`를 켰을 때 Go 모듈을 이미지에 든 Go 취약점 데이터베이스 스냅숏과도 대조. `false`면 건너뜀 |
| `BOMLENS_GO_VULNDB_PATH` | — | 이미지에 든 스냅숏 | 스냅숏 대신 읽을 컨테이너 안의 Go 취약점 데이터베이스 내보내기 파일(https://vuln.go.dev/vulndb.zip 의 `vulndb.zip` 또는 그 압축을 푼 폴더). 내려받은 데이터베이스로 바꾸지 않으며, 오래됐으면 열화로만 기록 |
| `BOMLENS_GO_VULNDB_MAX_AGE_DAYS` | — | `7` | Go 취약점 데이터베이스를 오래된 것으로 보는 경과 일수. 내보내기 파일을 출처에서 받은 시각부터 셈(이미지 빌드와 내려받기 때 기록, 기록이 없으면 파일 수정 시각). `index/db.json`의 데이터베이스 자체 날짜는 그보다 늦을 때만 씀. vuln.go.dev는 이 날짜가 그대로여도 내보내기 파일을 매일 새로 냄. 이미지에 든 스냅숏이 오래됐으면 그 스캔에서는 임시 폴더에 내려받은 데이터베이스(약 3.6 MB, 제한 60초)를 대신 읽고, 스캔이 끝나면 지움. 오프라인 스캔이거나(`TRIVY_OFFLINE_SCAN` 또는 `TRIVY_SKIP_DB_UPDATE`가 `true`, `/trivy-db` 마운트일 때처럼) 내려받기에 실패하면 오래된 스냅숏을 읽고 `go-vulndb` 단계를 열화로 기록 |
| `BOMLENS_GO_VULNDB_URL` | — | `https://vuln.go.dev/vulndb.zip` | 그 내려받기의 주소. `vulndb.zip`의 미러를 지정(`http`, `https`, `file` URL). 읽기 전에 이미지 빌드 때와 같은 방법으로 검사 |
| `BOMLENS_EXTRA_CA_CERTS` | - | - | TLS를 검사하는 프록시를 쓸 때 신뢰할 CA 번들(PEM)의 컨테이너 안 경로. 이미지를 직접 실행할 때는 번들을 마운트하고(읽기 전용이면 충분) 이 변수에 그 경로를 지정. 엔트리포인트가 시스템 번들의 사본(`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO`, `PIP_CERT`), `NODE_EXTRA_CA_CERTS`, `JAVA_TOOL_OPTIONS`로 지정한 JDK 트러스트 스토어 사본에 추가한다. 이 파일들은 `/tmp` 아래에만 쓰므로 `/tmp`만 쓸 수 있으면 루트 파일시스템이 읽기 전용이어도 된다. 읽을 수 없거나 PEM 인증서가 없는 경로면 `[WARN]`을 출력하고 추가 CA 없이 계속 진행. CLI는 `SBOM_EXTRA_CA_CERTS`로 이 값을 대신 설정 |
| `ENRICH_EOL` | — | `true` | 번들된 오프라인 스냅샷으로 upstream end-of-life가 지난 컴포넌트를 표시 (AI SBOM은 건너뜀) |
| `ENRICH_MALICIOUS` | — | `true` | 번들된 오프라인 OSV 스냅샷으로 악성 패키지(오타 도용, 계정 탈취 배포본)를 표시. 취약점과 별개 신호이며, 대응도 업그레이드가 아니라 제거와 자격 증명 교체다 |
| `ENRICH_OS_CONTEXT` | — | `true` | 배포판 패키지 PURL(rpm·deb·apk)에서 `operating-system` 컴포넌트를 합성. Trivy가 이 컴포넌트를 보고 배포판 취약점 피드를 고르므로, 없으면 공급사 SBOM이나 rootfs 스캔의 OS 패키지는 OS CVE 매칭이 전혀 안 됨. 인식 가능한 배포판 패키지가 없으면 아무 동작도 하지 않음. Trivy가 피드를 제공하지 않는 배포판(예: OpenWRT)도 대상에서 제외 (AI SBOM은 건너뜀) |
| `ENRICH_DISTRO_SUPPLIER` | — | `true` | rpm·deb·apk 컴포넌트의 `supplier`를 배포판 프로젝트 이름으로 채움. `ENRICH_OS_CONTEXT`가 합성한 `operating-system` 컴포넌트에서 배포판을 읽는다. 확인된 공급자 이름이 없는 배포판, 배포판이 섞인 SBOM, 이미 supplier가 있는 컴포넌트는 그대로 둠 (AI SBOM은 건너뜀) |
| `STALENESS_ENRICH` | — | `false` | deps.dev 버전 최신성(최신 대비 몇 릴리스 뒤처졌는지) 추가. 네트워크 접근 필요 |
| `ENRICH_HF_SECURITY` | — | `true` | AIBOM 모드에서 HuggingFace의 파일별 보안 스캔 결과(ClamAV·picklescan)를 ML-BOM에 기록. 메타데이터만 읽고 파일은 내려받지 않음 |
| `API_KEY`, `API_URL` | 업로드 시 | — | 업로드 자격과 서버 주소. DT는 `X-Api-Key`, TRUSCA는 Bearer 토큰으로 쓰입니다 |
| `UPLOAD_TARGET` | — | `dependency-track` | 업로드 대상. `dependency-track`(DT 호환) 또는 `trusca`(네이티브 ingest, DT 비호환) |
| `TRUSCA_PROJECT_ID` | `trusca`일 때 | — | 업로드할 TRUSCA 프로젝트 id(UUID). 사전에 존재해야 합니다(자동 생성 없음) |
| `TRUSCA_REF` | — | `main` | ingest ref 라벨 |
| `TRUSCA_RELEASE` | — | `PROJECT_VERSION` | ingest release 라벨 |
| `BOMLENS_MAVEN_FULL_GRAPH` | — | — | Maven 소스 스캔: `1`로 설정하면 compile/runtime 스코프로 거르지 않고 전체 해석 그래프를 유지 |
| `BOMLENS_MAVEN_INCLUDE_PROVIDED` | - | - | Maven 소스 스캔: `1`로 설정하면 `provided`, `system` 의존성과 그것이 끌어오는 의존성을 남기고 `bomlens:mavenScope` 속성(`provided` 또는 `system`)으로 표시. `test`와 optional 의존성은 계속 제외 |
| `BOMLENS_NODE_FULL_GRAPH` | - | - | Node.js 소스 스캔: `1`로 설정하면 production 전용 집합 대신 dev와 production을 합친 전체 그래프를 유지. `BOMLENS_INCLUDE_DEV_DEPENDENCIES` 중 Node.js 부분에 해당하며, 그 변수는 Node.js에서 같은 일을 하고 다른 생태계의 개발 의존성도 그대로 둠 |
| `BOMLENS_NODE_INSTALLED_LOCK` | - | 켜짐 | Node.js 소스 스캔: `false`(또는 `0`)로 두면 npm이나 pnpm이 설치할 때 써 둔 lock 파일(`node_modules/.package-lock.json`, `node_modules/.pnpm/lock.yaml`)을 읽지 않음. 그 밖에는 `package.json`이 있고 그 폴더와 상위 폴더에 커밋한 lock 파일이 없는 폴더를 이 lock으로 스캔하며, lock 파일은 스캔하는 동안만 두었다가 지움([Node.js](ecosystems.ko.md#nodejs)) |
| `BOMLENS_ANDROID_FULL_GRAPH` | - | - | Android 소스 스캔(Android SDK 이미지): `1`로 설정하면 release 런타임 클래스패스로 거르지 않고 빌드와 테스트 도구까지 포함한 전체 그래프를 유지 |
| `BOMLENS_ANDROID_R8` | - | - | Android 소스 스캔(Android SDK 이미지): `1`로 설정하면 축소를 켠 release 변형을 R8로 빌드하고, R8이 클래스를 하나도 남기지 않은 release 클래스패스의 라이브러리를 빼서 `bomlens:excluded-components`에 기록함. 축소를 끈 변형이거나 빌드가 실패하거나 시간 안에 끝나지 않으면(`BOMLENS_PREP_TIMEOUT`, 실패 단계 `android-r8-build`로 기록) 모든 컴포넌트를 그대로 둠([Android](ecosystems.ko.md#android)) |
| `BOMLENS_GRADLE_FULL_GRAPH` | - | - | Java Gradle 소스 스캔: `1`로 설정하면 각 프로젝트의 런타임 클래스패스로 거르지 않고 테스트와 compileOnly 의존성까지 포함한 전체 그래프를 유지. 필터용 Gradle 실행은 루트만 해석하던 기존 준비 실행과 달리 모든 프로젝트를 해석하므로, 하위 프로젝트가 많은 빌드에서는 이 단계가 더 오래 걸림 |
| `BOMLENS_MAVEN_USER_REPOSITORY` | - | 켜짐 | Maven 소스 스캔: `false`(또는 `0`)로 두면 `/bomlens-settings/m2/repository`에 붙인 사용자의 Maven 로컬 저장소를 쓰지 않음. 그 밖에는 Maven이 이 폴더를 스캔 자체 저장소 다음에 읽되 쓰지 않고(`-Dmaven.repo.local.tail`, Maven 3.9 이상), cdxgen이 여기서 POM, 라이선스, jar 해시를 읽으며(`MAVEN_CACHE_DIR`), 내려받을 저장소가 응답하지 않을 때만 Maven을 오프라인(`-o`)으로 실행함([Java (Maven)](ecosystems.ko.md#java-maven)) |
| `BOMLENS_MAVEN_PROBE_TIMEOUT` | - | `5` | 사용자의 Maven 로컬 저장소를 붙인 Maven 소스 스캔: Maven이 내려받을 저장소(`settings.xml`의 첫 `<mirror>`, 없으면 Maven Central)의 응답을 기다리는 시간(초). 이 안에 응답하지 않으면 Maven을 오프라인(`-o`)으로 실행함 |
| `BOMLENS_GRADLE_USER_CACHE` | - | 켜짐 | Gradle 소스 스캔: `false`(또는 `0`)로 두면 `/bomlens-user-cache/gradle`과 `/bomlens-user-cache/gradle-wrapper`에 붙인 사용자의 Gradle 캐시와 래퍼 배포본을 쓰지 않음. 그 밖에는 캐시를 Gradle의 읽기 전용 의존성 캐시(`GRADLE_RO_DEP_CACHE`)로 쓰고, 빌드의 저장소가 하나도 응답하지 않을 때만 Gradle을 `--offline`으로 실행함([Java (Gradle)](ecosystems.ko.md#java-gradle)) |
| `BOMLENS_PYTHON_VENV` | - | 켜짐 | Python 소스 스캔: `false`(또는 `0`)로 두면 프로젝트에 설치된 가상 환경을 읽지 않음. 그 밖에는 소스에 `.venv/`, `venv/`, 또는 `pyvenv.cfg`가 든 다른 최상위 폴더 하나가 있고 pip이 쓸 패키지 저장소가 짧은 확인 요청에 응답하지 않거나 `pip install`이 실패하면, SBOM의 Python 부분을 그 환경의 `*.dist-info` 메타데이터에서 읽기 전용으로 가져오고 SBOM에 `bomlens:python-environment`를 기록함. 어느 쪽이든 환경 폴더는 cdxgen의 탐색, syft 폴백, 정적 읽기에서 빠짐([Python](ecosystems.ko.md#python)) |
| `BOMLENS_MAVEN_ARGS` | - | - | Maven 소스 스캔: 추가 Maven 인자(프로파일, `-D` 속성, `-pl`, `-am`, `-o`, `-U`). build-prep이 Maven에 주는 인자에 더해지고 cdxgen의 Maven에도 전달됨. 셸 문자, 목표, `-s`, `-f`, 로컬 저장소를 옮기거나 스캔의 Maven 목표 출력과 건너뛰기를 정하는(`mdep.*`, `cyclonedx.*`, `outputFile` 등) `-D` 이름이 든 값은 거부함. 로그에는 `-D` 속성을 값 없이 이름만 남김. CLI에서는 `--maven-args`로 지정한다 |
| `BOMLENS_BUILD_TOOL` | - | `auto` | 최상위 폴더에 `pom.xml`과 `build.gradle`이 함께 있는 Java 소스 스캔. `maven` 또는 `gradle`이면 그 도구의 파일만 읽고, `auto`는 Gradle을 유지한다. CLI에서는 `--build-tool`로 지정한다 |
| `BOMLENS_PHP_FULL_GRAPH` | - | - | PHP(Composer) 소스 스캔: `1`로 설정하면 required 대상으로 거르지 않고 require와 require-dev를 합친 전체 그래프를 유지. `BOMLENS_INCLUDE_DEV_DEPENDENCIES` 중 PHP 부분에 해당 |
| `BOMLENS_KEEP_BUILD_OUTPUT` | - | - | 소스 스캔: `1`로 설정하면 의존성 해석 결과를 그대로 남김. 기본값에서는 해석 과정이 고쳐 쓴 파일(`go.mod`, `go.sum`, `Cargo.lock`, `Gemfile.lock`, `Package.resolved`)을 되돌리고 새로 생긴 빌드 디렉터리를 지워 스캔한 프로젝트를 원래 상태로 돌려줌. git 작업 트리에서는 스캔 전에 없던 경로 가운데 git이 무시하는 경로도 지움. git이 무시하지 않는 새 미추적 경로는 남기고 경고에 이름을 적음 |
| `BOMLENS_PREP_TIMEOUT` | - | `900`(Gradle/Android 단계는 `1800`) | 의존성 해석 단계(Cargo, Go, Bundler, pip, npm, pnpm, PHP Composer, Swift, Gradle/Android) 하나가 실행될 수 있는 최대 시간(초). 넘으면 그 단계를 멈추고 스캔은 그 단계 없이 계속됨. 값을 주면 모든 단계의 두 기본값을 함께 덮어씀. 실패하거나 시간을 넘긴 단계는 자신의 출력과 함께 로그에 남고 SBOM에 `bomlens:pipeline-step-failed`로 기록되며, 스캔 자체는 끝까지 완료됨 |
| `BOMLENS_LICENSE_PROBE_TIMEOUT` | - | `6` | `FETCH_LICENSE`가 켜진 소스 스캔: cdxgen 실행 전에 발견한 생태계의 패키지 저장소마다 요청 한 번에 응답을 기다리는 시간(초). 응답하지 않는 저장소가 있으면 그 스캔의 라이선스 조회를 끄고 SBOM에 `bomlens:pipeline-step-failed` `license-fetch`로 기록함. 이때 라이선스는 lock 파일과 패키지 메타데이터에서 가져오며, 빠진 의존성은 없고 완전성 판정에도 반영하지 않음(CLI는 `[INFO]` 한 줄, 웹 UI는 안내 메모로 알림) |
| `BOMLENS_LICENSE_FETCH_TIMEOUT` | - | `1800` | `FETCH_LICENSE`가 켜진 소스 스캔: cdxgen 실행이 걸릴 수 있는 최대 시간(초). 넘으면 멈추고 라이선스 조회를 끈 채 다시 실행함(`license-fetch`로 기록). `0`이면 제한하지 않음 |
| `BOMLENS_CANCEL_GRACE` | — | `30` | 스캔을 취소했을 때(CLI Ctrl+C 또는 웹 UI의 취소 버튼) 깔끔하게 멈출 수 있도록 주는 유예 시간(초). 이 시간이 지나도 안 멈추면 강제로 정지시킴. CLI와 `--ui`에 적용되고, 데스크톱 앱은 항상 기본값을 쓴다 |
| `BOMLENS_GUARD_RESTORE_WAIT` | — | `600` | 웹 UI 스캔이 그 폴더의 이전 스캔이 남긴 변경을 되돌리는 중에 취소되면, 그 정리가 끝나기를 기다렸다가 다음 스캔에 폴더를 넘기는 최대 시간(초, 1~3600). 정리가 아직 돌고 있으면 다음 스캔은 어느 쪽이든 그 정리를 기다림. `--ui`는 UI 컨테이너에 넘기고, 데스크톱 앱과 `bomlens-ui.bat`은 항상 기본값을 쓰며, `docker run`으로 띄운 UI는 `-e`로 받음 |
| `BOMLENS_ADOPT_DELAY` | — | 없음 | 계약 시험 전용. 웹 UI가 시작할 때 이전 결과의 스캔 모드를 기록하면서 결과 폴더마다 멈추는 시간(초). 설정하지 않음 |
| `BOMLENS_REATTACH_GRACE` | - | `30` | 웹 UI: 어느 브라우저 탭에도 열려 있지 않은 스캔을 취소하기 전까지 계속 실행하는 시간(초, 0~600). 그동안 새로 고친 탭이나 다른 탭에서 다시 열 수 있음. 컨테이너 안의 웹 UI 서버가 읽음 |
| `BOMLENS_INCLUDE_NON_SHIPPED` | - | - | 소스 스캔: `1`로 설정하면 기본으로 제외하는 테스트, 예제, 벤치마크, 데모 폴더의 매니페스트, `.github/workflows`의 GitHub Actions 워크플로, `gradle/wrapper`의 Gradle 래퍼를 포함 |
| `BOMLENS_INCLUDE_DEV_DEPENDENCIES` | - | - | 소스 스캔: `1`로 설정하면 기본으로 빼는 개발 의존성을 모든 생태계에서 그대로 둠. 대상은 npm `devDependencies`와 그것만 필요로 하는 것(`BOMLENS_NODE_FULL_GRAPH=1`처럼 production 필터를 적용하지 않음), cdxgen이 개발 전용으로 표시한 컴포넌트(npm, pnpm, yarn, bun, uv와 Poetry 의존성 그룹, Cargo, sbt, Crystal, Gleam), 루트 `Gemfile`의 `development`, `test` 그룹에만 선언된 gem, Composer `require-dev`(`BOMLENS_PHP_FULL_GRAPH=1`과 같음), 설치된 Python 가상 환경에서 읽는 Poetry 의존성 그룹임. 개발 전용 표시 필터가 뺀 컴포넌트는 `bomlens:excluded-components`에 기록됨. Maven, Gradle, Android 범위 필터는 개발 의존성 말고도 빼는 것이 있어 각자의 스위치(`BOMLENS_MAVEN_FULL_GRAPH`, `BOMLENS_GRADLE_FULL_GRAPH`, `BOMLENS_ANDROID_FULL_GRAPH`)를 따름 |
| `BOMLENS_GO_TARGET_PLATFORM` | - | `linux/amd64` | Go 소스 스캔: 어떤 모듈을 실을지 정하는 빌드 대상 플랫폼을 `<goos>/<goarch>` 형식으로 지정(예: `linux/arm64`, `windows/amd64`). 호스트의 아키텍처와 상관없이 cdxgen과 scope 보정 단계가 이 플랫폼의 빌드 그래프를 읽음. `linux/amd64`, `darwin/amd64`, `windows/amd64` 중 다른 플랫폼에서만 빌드되는 모듈은 scope `excluded`와 `bomlens:go-build-platforms`를 받고, 어느 빌드에도 들어가지 않는 모듈은 빼고 `bomlens:excluded-components`에 기록함(`BOMLENS_INCLUDE_DEV_DEPENDENCIES=1`이면 그대로 둠). 형식이 맞지 않는 값은 경고와 함께 무시 |
| `BOMLENS_NO_COPYRIGHT` | - | - | 소스 스캔: `1`로 설정하면 설치된 패키지의 라이선스 파일에서 npm, Python, Go, Rust 컴포넌트의 `copyright`를 채우는 단계를 건너뜀 |
| `BOMLENS_NO_CARGO_LICENSE` | - | - | 소스 스캔: `1`로 설정하면 `cargo metadata`로 Rust 컴포넌트의 라이선스를 채우는 단계를 건너뜀(명령줄의 `FETCH_LICENSE=false`도 건너뜀) |
| `BOMLENS_NO_AI_USAGE` | - | - | 소스 스캔: `1`로 설정하면 코드가 쓰는 AI(모델, AI 서비스, MCP 서버, 에이전트 지침 파일)를 기록하는 단계를 건너뜀([소스 스캔의 AI 사용 기록](artifacts.ko.md#소스-스캔의-ai-사용-기록) 참고) |
| `BOMLENS_AI_USAGE_TIMEOUT` | - | `300` | 소스 스캔: AI 사용 분석 두 가지가 각각 실행될 수 있는 시간(초). 넘으면 멈추고 그 결과는 넣지 않음 |
| `CYCLONEDX_SPEC_VERSION` | — | `1.6` | 생성하는 SBOM의 CycloneDX 버전. `1.6` 또는 `1.7`(CLI의 `--spec-version`). AI 모델과 데이터셋 SBOM은 항상 1.7. 다른 값이면 실행을 멈춤 |
| `CYCLONEDX_SPEC_VERSIONS` | — | `1.3 1.4 1.5 1.6 1.7` | 적합성 검사가 허용하는 CycloneDX spec 버전(공백 구분). 기본 범위를 덮어씀. `CONFORMANCE_PROFILE=bsi-tr-03183-2`에서는 기본값이 `1.6 1.7`입니다 |
| `AI_CYCLONEDX_SPEC_VERSIONS` | — | `1.3 1.4 1.5 1.6 1.7` | AI SBOM(ML-BOM)이 허용하는 CycloneDX 버전. AIBOM 도구가 내보내는 1.7을 항상 포함 |
| `SPDX_SPEC_VERSIONS` | — | `SPDX-2.2 SPDX-2.3 SPDX-3.0` | 적합성 검사가 허용하는 SPDX spec 버전. `CONFORMANCE_PROFILE=bsi-tr-03183-2`에서는 기본값이 `SPDX-3.0`뿐입니다 |
| `PURL_MIN_PCT` | — | `90`(`skt-submission`에서는 `100`) | 적합성 검사: PURL을 가진 컴포넌트 비율의 최소 기준(필수 검사). CLI든 웹 UI든 `--deep-cve` 스캔에도 적용됨 |
| `LICENSE_MIN_PCT` | — | `80` | 적합성 검사: 라이선스를 가진 컴포넌트 비율의 최소 기준(권장, 경고만 표시). CLI든 웹 UI든 `--deep-cve` 스캔에도 적용됨 |
| `HASH_MIN_PCT` | — | `50` | 적합성 검사: 해시를 가진 컴포넌트 비율의 최소 기준(권장, 경고만 표시). CLI든 웹 UI든 `--deep-cve` 스캔에도 적용됨 |
| `FIELD_MIN_PCT` | — | `80` | 적합성 검사: 규제 대응용 컴포넌트별 필드의 참고 기준 커버리지. CLI든 웹 UI든 `--deep-cve` 스캔에도 적용됨 |
| `PURL_TYPES_FILE` | — | `docker/lib/purl-types.json` | 적합성 검사: 어떤 purl 타입이 있고 그중 어떤 타입이 네임스페이스를 요구하는지 담은 purl-spec 데이터 |
| `OS_DISTROS_FILE` | — | `docker/lib/os-distros.json` | 적합성 검사: rpm, deb, apk 네임스페이스에 올 수 있는 배포판 식별자 목록 |
| `NS_ADVISORY_TYPES` | — | `golang huggingface` | 적합성 검사: 네임스페이스가 없어도 실패로 보지 않고 권고 항목으로만 보고할 타입(공백 구분) |
| `LICENSE_REGISTRY` | — | `false` | 스크립트의 `--license-registry`. 빠진 라이선스를 조회하고, 하나뿐인 강한 카피레프트나 비상업 라이선스를 패키지 레지스트리(deps.dev)와 대조한다. 네트워크를 사용 |
| `LICENSE_REGISTRY_VERIFY` | — | GPL, AGPL, SSPL-1.0, BUSL-1.1, CC-BY-NC 식별자 | 하나뿐일 때 레지스트리와 대조할 SPDX 식별자(공백 또는 쉼표 구분) |
| `LICENSE_REGISTRY_BUDGET` | — | `240` | 조회 전체에 허용하는 시간(초). 시간 안에 조회하지 못한 컴포넌트는 그대로 두고 단계를 degraded로 기록한다 |
| `LICENSE_REGISTRY_API` | — | `https://api.deps.dev/v3` | deps.dev v3 버전 조회에 같은 형식으로 답하는 서버의 기본 URL. 레지스트리에 자체 미러나 프록시로만 닿는 네트워크용. 응답이 없으면 컴포넌트는 그대로 두고 단계를 degraded(`unavailable`)로 기록한다 |
| `LICENSE_REGISTRY_EXCLUDE` | — | (없음) | 레지스트리로 보내지 않을 purl 접두어. 공백이나 쉼표로 구분한다. 사내 패키지(`pkg:maven/com.example pkg:npm/@example`)처럼 이름이 밖으로 나가면 안 되는 것에 쓴다. 대소문자를 가리지 않고, `@`는 `%40`으로 써도 된다. 지정하지 않으면 라이선스가 없는 컴포넌트는 공개 레지스트리에 있는지와 관계없이 모두 이름과 버전으로 조회한다. `excluded`로 센다 |
| `COCOAPODS_CDN_URL` | - | `https://cdn.cocoapods.org` | `FETCH_LICENSE`가 켜진 소스 스캔. pod 라이선스를 읽어 오는 CocoaPods trunk CDN, 또는 같은 `Specs/` 구조를 가진 미러의 기본 URL. 응답이 없으면 pod는 라이선스 없이 남고 로그에 그 사실을 적는다 |
| `COCOAPODS_LICENSE_BUDGET` | - | `120` | CocoaPods podspec 조회에 쓰는 전체 시간(초). 시간 안에 조회하지 못한 pod는 라이선스 없이 남는다 |
| `PURL_RESOLVE` | — | `false` | `--analyze` 전용(스크립트의 `--resolve-purl`). 각 식별자를 패키지 저장소(deps.dev)에 조회해 적합성 검사 보고서에 권고 항목으로 덧붙인다. 네트워크를 사용 |
| `MODEL_RESOLVE` | - | `false` | 소스 스캔 전용(스크립트의 `--resolve-models`). 코드가 참조하는 Hugging Face 모델을 허브에서 읽음. 네트워크를 쓰며, `HF_ENDPOINT`로 미러를 지정하고 `HF_TOKEN`으로 비공개 모델을 읽음 |
| `MODEL_RESOLVE_MAX` | - | `20` | 스캔 한 번에 조회하는 모델 수. 나머지는 `not-attempted`로 표시 |
| `MODEL_RESOLVE_BUDGET` | - | `240` | 스캔 한 번의 전체 조회에 허용하는 시간(초). 기반 모델 조회를 포함하며, 닿지 못한 모델은 `not-attempted`로 표시 |
| `PURL_RESOLVE_IGNORE` | — | — | 조회에서 제외할 네임스페이스 접두사(공백 또는 쉼표 구분). 사내 저장소에만 올리는 네임스페이스에 쓴다. 잘못된 식별자와 구분할 수 없기 때문이다 |
| `PURL_RESOLVE_BUDGET` | — | `240` | 조회 전체에 허용하는 시간(초). 시간 안에 조회하지 못한 식별자는 없음이 아니라 확인 불가로 보고한다 |
| `ANALYZE_CPE_INDEX` | — | `false` | `--analyze` 전용(스크립트의 `--analyze-cpe-index`). `bomlens:purlSource=upstream-map` 속성이 붙은 컴포넌트를 번들 CPE 색인에 대조한다. |

> TRUSCA(구 TrustedOSS Portal)의 네이티브 ingest 엔드포인트(`POST /v1/projects/{id}/sbom-ingest`, Bearer 인증)는 Dependency-Track와 호환되지 않습니다. 일반 Dependency-Track 서버로 올릴 때는 `UPLOAD_TARGET=dependency-track`(기본값)을 그대로 두세요.

CLI 플래그와 환경 변수의 전체 대응은 [아키텍처의 플래그 매핑](../concepts/architecture.ko.md#플래그--단계-매핑)을 참고하세요.

## 이미지 빌드와 배포

이미지를 직접 빌드하거나 멀티 플랫폼으로 발행하는 절차는 기여자용 [docker/README](https://github.com/sktelecom/bomlens/blob/main/docker/README.md)에 있습니다.

관련 문서: [첫 스캔](../start/first-scan.ko.md), [CLI 레퍼런스](../reference/cli.ko.md), [아키텍처](../concepts/architecture.ko.md).
