---
description: GitHub URL, ZIP, 로컬 소스, 컨테이너 이미지, 기존 SBOM, Yocto 빌드 디렉터리, 펌웨어, AI 모델과 데이터셋까지 입력 형태별로 BomLens가 SBOM과 오픈소스 고지문, 오픈소스 위험 보고서를 만드는 방법을 정리합니다.
---

# 입력 시나리오별 처리 가이드

## 개요

여러 팀에서 산출물을 소스, ZIP, 기존 SBOM, 펌웨어 등 서로 다른 형태로 받습니다. 이 가이드는 입력 형태마다 동일한 5종 산출물을 발행하는 방법을 정리합니다. (AI 모델은 약간 다릅니다. ML-BOM이고 보안 보고서가 없습니다. [AI 모델(HuggingFace)](#ai-모델huggingface) 참고.)

### 5종 산출물

| 산출물 | 파일 | 의미 |
|--------|------|------|
| 오픈소스 고지문 | `{Project}_{Version}_NOTICE.{txt,html}` | 라이선스 의무 이행을 위한 고지문 |
| SBOM | `{Project}_{Version}_bom.json` | CycloneDX 1.6 구성요소 명세(`--spec-version 1.7`이면 1.7) |
| 보안 보고서 | `{Project}_{Version}_security.{json,md,html}` | 알려진 취약점(Trivy 결과에 다른 엔진의 결과를 합친 것) |
| 오픈소스 위험 보고서 | `{Project}_{Version}_risk-report.{md,html}` | 라이선스+취약점 위험 집계(대응 기한 포함) |
| 적합성 검사 보고서 | `{Project}_{Version}_conformance.{json,md,html}` | 제출 품질 기준 충족 여부와 누락 항목 |

적합성 검사 보고서 파일은 항상 생성되며, 웹 UI는 공급받은 SBOM과 자체 생성한 SBOM 모두 **적합성 검사**에 보여 주고 어떤 검사 기준으로 판정했는지도 표시합니다(AI 모델 스캔은 G7 결과를 **모델 · 데이터셋**에 보여 줍니다). [적합성 검사 보고서 읽기](supplier-sbom.ko.md#적합성-검사-보고서-읽기)를 참고하세요.

모든 스캔은 위 5종을 기본으로 만듭니다. `--no-report`는 소스, 이미지, 펌웨어 스캔에서는 고지문, 보안 보고서, 위험 보고서를 모두 끄고, `--analyze`로 넘긴 SBOM이나 Yocto 빌드 디렉터리에서는 셋 다 항상 만들어지므로 효과가 없습니다. `--all`이 더하는 것은 SBOM의 SPDX 2.3 사본뿐이며, 아래 명령은 그 사본도 만들도록 `--all`을 씁니다.

## 공통 준비

> **Windows 사용자**: 아래 명령은 macOS/Linux 기준입니다. 다음 중 하나를 고르세요. 설치는 [첫 스캔](../start/first-scan.ko.md)를 참고하세요.
>
> - `./scripts/bomlens.sh`를 `scripts\bomlens.bat`로 바꿔, 압축을 푼 폴더에서 PowerShell이나 명령 프롬프트로 실행합니다. Git for Windows가 설치되어 있어야 하며 Git Bash는 스크립트가 알아서 찾으므로 직접 열지 않습니다.
> - WSL2에서는 명령을 그대로 실행합니다.
> - CLI 없이 쓰려면 `scripts\bomlens-ui.bat`을 더블클릭합니다.

```bash
# Docker 20.10+ 필요. 스캐너 이미지는 첫 스캔이 릴리스에 맞는 것을 받습니다.

# 편의를 위해 스크립트 경로를 변수로 둡니다.
SBOM=/path/to/bomlens/scripts/bomlens.sh
```

## 한눈에 보기

아래 모든 명령의 `$SBOM`은 [공통 준비](#공통-준비)에서 정의한 스크립트 경로 변수입니다. 그 단계를 건너뛰었다면 `$SBOM` 자리에 `bomlens.sh`의 전체 경로를 그대로 넣으면 됩니다. 모드 열은 입력을 읽는 방식의 이름입니다. SOURCE는 소스 코드, ANALYZE는 기존 SBOM이나 빌드 기록, BINARY는 빌드 산출물, IMAGE는 컨테이너 이미지, FIRMWARE는 풀어낸 펌웨어 이미지를 읽고, AI 모드는 모델이나 데이터셋을 설명합니다.

| 입력 형태 | 모드 | 핵심 명령(요약) | 산출물 |
|-----------|------|-----------------|--------|
| GitHub URL | SOURCE | `$SBOM --git <url> --all --generate-only` | 고지문, SBOM, 오픈소스 위험 보고서, 적합성 검사 보고서 |
| 소스 ZIP | SOURCE | `$SBOM --target app.zip --all --generate-only` | 〃 |
| 로컬 디렉터리(C/C++) | SOURCE | `cd dir && $SBOM --all --generate-only` | 〃 |
| 기존 SBOM JSON | ANALYZE | `$SBOM --analyze sbom.json --generate-only` | 〃(단 SBOM은 새로 생성이 아니라 입력을 변환한 것) |
| Yocto 빌드 디렉터리 | ANALYZE | `$SBOM --target ~/poky/build --generate-only` | 〃 |
| 빌드 산출물(`.jar`, `.deb` 등) | BINARY | `$SBOM --target app.jar --all --generate-only` | 〃 |
| 설치 파일(`.exe`, `.msi`, `.dmg`) | FIRMWARE | `$SBOM --target installer.exe --all --generate-only` | 〃 |
| 모바일 앱(`.apk`, `.ipa`) | FIRMWARE | `$SBOM --target app.apk --all --generate-only` | 〃 |
| Docker 이미지 | IMAGE | `$SBOM --target nginx:alpine --all --generate-only` | 〃(비공개 레지스트리는 먼저 `docker login`과 `docker pull`, [Docker 이미지](#docker-이미지)) |
| 펌웨어 `.bin` | FIRMWARE | `$SBOM --target dev.bin --firmware --all --generate-only` | 〃 |
| AI 모델(HuggingFace) | AIBOM | `$SBOM --model owner/name --generate-only` | 고지문, ML-BOM(1.7), 오픈소스 위험 보고서(보안 없음) |
| AI 모델 파일(GGUF, safetensors 등) | MODELFILE | `$SBOM --model-file ./model.gguf --generate-only` | 고지문, ML-BOM(1.7), 오픈소스 위험 보고서(보안 없음) |
| 공개 데이터셋(Figshare, HuggingFace) | DATASET | `$SBOM --model <항목 주소 또는 datasets/owner/name> --generate-only` | 고지문, ML-BOM(1.7), 오픈소스 위험 보고서(보안 없음) |
| 아직 공개하지 않은 모델(선언만 있음) | AIDECLARE | `$SBOM --ai-declare declaration.json --generate-only` | 고지문, ML-BOM(1.7), 오픈소스 위험 보고서(보안 없음), SPDX 3.0.1 AI 문서 |

> 모든 명령에 `--project <이름> --version <버전>`이 필요합니다(아래 예시 참고).
>
> 패키지 매니저(Conan/vcpkg)가 없는 C/C++ 소스라면 `--identify-vendored`를 추가하세요. 소스 트리에 통째로 복사된 오픈소스를 이름 있는 컴포넌트로 탐지합니다. 이 경우 강력히 권장하며, 자세한 내용은 [로컬 C/C++ 소스](#로컬-cc-소스)를 참고하세요.

## GitHub URL에서

개발1팀이 GitHub 저장소 정보를 전달한 경우. 수동 `git clone` 없이 URL을 그대로 전달합니다. (`$SBOM`은 [공통 준비](#공통-준비)에서 정의했습니다.)

<!-- runnable -->
```bash
$SBOM --project team1-app --version 1.0.0 \
  --git "https://github.com/docker/getting-started-app" \
  --all --generate-only
```

- 특정 브랜치/태그: `--branch v1.2.3`
- 비공개 저장소: `GIT_TOKEN=ghp_xxx $SBOM ... --git https://github.com/org/private ...` (토큰은 로그에 남지 않음)
- 얕은 클론(`--depth 1`)으로 임시 디렉터리에 받은 뒤 분석하고, 산출물만 현재 디렉터리 아래 `{Project}_{Version}/` 하위 폴더에 남깁니다.
- 테스트, 예제, 벤치마크, 데모 폴더(`examples/`, `fixtures/`, `tests/` 등) 아래의 매니페스트는 기본으로 제외되며 `bomlens:excluded-paths`에 기록됩니다([생태계](../reference/ecosystems.ko.md)). 모노레포의 다른 앱처럼 그 밖의 폴더를 빼려면 `--exclude <경로>`를 더합니다(여러 번 줄 수 있고, 저장소 루트 기준 경로).

**산출물**: `team1-app_1.0.0_NOTICE.{txt,html}`, `team1-app_1.0.0_bom.json`, `team1-app_1.0.0_security.{json,md,html}`, `team1-app_1.0.0_risk-report.{md,html}`, `team1-app_1.0.0_conformance.{json,md,html}`, `--all`을 주면 SPDX 사본 `team1-app_1.0.0_bom.spdx.json`

## 소스 ZIP에서

개발2팀이 소스 코드를 ZIP으로 전달한 경우. 수동 해제 없이 아카이브를 그대로 전달합니다.

<!-- runnable -->
```bash
$SBOM --project team2-app --version 1.0.0 \
  --target "./team2-app.zip" \
  --all --generate-only
```

- 지원 형식: `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.tar`
- zip-slip(경로 탈출) 검사 후 임시 디렉터리에 해제하며, 최상위 폴더가 하나면 자동으로 그 안으로 진입합니다.

**산출물**: 고지문, SBOM, 보안 보고서, 오픈소스 위험 보고서, 적합성 검사 보고서 (5종)

## 로컬 C/C++ 소스

개발3팀이 공유 폴더로 전달해 로컬(`~/project/c-dev`)에 복사한 경우. 디렉터리 안에서 실행합니다.

```bash
cd ~/project/c-dev
$SBOM --project team3-dev --version 1.0.0 --all --deep-license --identify-vendored --generate-only
```

- Conan의 `conanfile.txt`나 `conan.lock`에 선언된 의존성과 CMake 파일의 패키지 이름(`find_package`)은 SBOM에 들어갑니다. `conanfile.txt`는 Conan Center에 접속할 수 있으면 recipe가 요구하는 패키지까지 추가하고 빌드 도구(`[tool_requires]`)는 뺍니다. 결과를 재현하려면 `conan.lock`을 커밋하세요([C/C++ (Conan)](../reference/ecosystems.ko.md#cc-conan)). vcpkg의 `vcpkg.json`과 Conan의 `conanfile.py`는 읽지 않습니다. 여기에 선언된 의존성이 어느 컴포넌트에도 없으면 결과는 부분(사유 `manifest-not-read`)이 되고, 사유에 해당 매니페스트와 의존성 이름이 나옵니다. 프로젝트 최상위 폴더의 `sbom-declared.cdx.json`에 버전과 함께 적거나([선언 구성요소](declared-components.ko.md)) `conanfile.py` 옆에 `conan.lock`을 커밋한 뒤 다시 스캔하세요.
- 순수 CMake/Make 소스는 매니저 메타데이터가 없어 SBOM이 희소할 수 있습니다. 이때는 `--deep-license`로 자체 개발 소스의 라이선스 헤더를 보강하는데(후처리 단계는 ScanCode가 들어 있는 `ghcr.io/sktelecom/bomlens-deep-license` 이미지에서 실행되며 이 이미지는 자동으로 받습니다. 받을 수 없으면 라이선스 스캔 없이 기본 이미지로 진행하고, 경고를 출력하며 결과 매니페스트에 이 단계를 `skipped`(`fallback`)로 기록합니다), 빌드 산출물(설치된 라이브러리가 있는 staging/rootfs)은 별도로 `$SBOM --target <build-dir> --all --generate-only`(syft)로 분석합니다. OS rootfs와 애플리케이션, 정적 링크 의존성을 층별로 나눠 만드는 서버 SBOM 전체 흐름은 [서버 SBOM 작성 가이드](server-delivery.ko.md)를 참고하세요. 리눅스 배포판 위에 자체 데몬을 올린 네트워크 장비라면 [리눅스 장비 SBOM 가이드](linux-device.ko.md)를 참고하세요. 웹 UI에서는 `--deep-license`가 결과 품질 묶음의 **파일 단위 라이선스 스캔** 토글에 대응하며, UI 자체를 deep-license 이미지로 실행했을 때만 나타납니다(`SBOM_SCANNER_IMAGE=ghcr.io/sktelecom/bomlens-deep-license:<버전> $SBOM --ui`, [정밀 라이선스 탐지](reports.ko.md#정밀-라이선스-탐지---deep-license) 참고). 선언된 의존성이 아니라 내 소스 파일(`/src`)을 스캔하며 느리므로, 파일 단위 라이선스 탐지가 필요할 때만 켜세요.
- 패키지 매니저 없이(순수 Make/CMake) 오픈소스를 소스 트리에 통째로 복사(vendored)해 쓰는 경우(임베디드와 펌웨어 소스에서 흔합니다) `--identify-vendored`를 강력히 권장합니다. 이 옵션이 없으면 SBOM이 희소해 내장 라이브러리를 놓치고, 켜면 이들을 CPE가 붙은 이름 있는 컴포넌트로 탐지해 오픈소스 위험 보고서가 CVE를 연결할 수 있습니다. [복사해 넣은 오픈소스 식별](identify-vendored.ko.md)을 참고하세요. BomLens는 이 상황을 감지하면 자동으로 이 옵션을 안내하기도 합니다.
- 패키지 매니저가 없어도 오픈소스 위험 보고서는 생성되며, 탐지된 컴포넌트의 라이선스와 취약점을 집계합니다.

**산출물**: 고지문, SBOM, 보안 보고서, 오픈소스 위험 보고서, 적합성 검사 보고서 (5종)

## 기존 SBOM

개발4팀이 SBOM(JSON)을 전달한 경우. 소스가 없어도 검증하고 분석합니다.

<!-- runnable -->
```bash
$SBOM --project team4-proj --version 2.0.0 \
  --analyze "./team4-sbom.json" \
  --generate-only
```

- CycloneDX(JSON/XML)와 SPDX(2.x JSON/Tag-Value, 3.0 JSON-LD) 모두 입력 가능하며 내부에서 CycloneDX로 변환합니다. SPDX RDF/XML은 아직 지원하지 않습니다.
- `--analyze`는 고지문과 보안을 자동으로 켜므로 `--all`을 따로 붙일 필요가 없습니다.
- 직접 빌드에서 만든 SBOM(CycloneDX Maven이나 Gradle 플러그인, AOSP `m sbom`)도 같은 방법으로 넣습니다. 각 출력에 무엇이 들어가는지는 [빌드 도구가 만든 SBOM](build-tool-sbom.ko.md)에 있습니다.
- 추가로 적합성 검사 보고서(`_conformance.{json,md,html}`)가 생성됩니다. 받은 SBOM이 필수 항목(이름, 버전, 식별자 등)을 갖췄는지 점검한 결과이며, 오픈소스 위험 보고서 1절에도 요약이 들어갑니다. `fail`과 `warn`을 가르는 기준은 공급사 SBOM 검증 가이드의 [적합성 검사 보고서 읽기](supplier-sbom.ko.md#적합성-검사-보고서-읽기)를 참고하세요.

**산출물**: 고지문, SBOM(변환본), 보안 보고서, 오픈소스 위험 보고서, 적합성 검사 보고서

## Yocto 빌드 디렉터리

Yocto로 임베디드 리눅스 이미지를 빌드하고 그 이미지에 무엇이 들어갔는지 확인하려는 경우. 빌드 디렉터리를 그대로 지정하면 됩니다. 빌드가 이미 기록해 둔 내용을 읽습니다.

```bash
$SBOM --project team5-image --version 1.0.0 \
  --target ~/poky/build \
  --generate-only
```

- `conf/local.conf`에 `INHERIT += "create-spdx-3.0"`과 `INHERIT += "vex"`를 넣고 빌드하면 가장 많은 정보를 얻습니다. 넣지 않아도 BomLens는 빌드가 기본으로 남긴 것을 읽습니다. SPDX 버전별 호환 표와 SPDX가 전혀 없는 빌드의 처리 방식은 [Yocto 빌드 SBOM 가이드](yocto.ko.md)를 참고하세요.
- 분석 대상은 `tmp/deploy/images/<machine>/` 아래의 이미지 SBOM입니다. 빌드 트리 자체는 훑지 않습니다. 이미지에 들어가지 않는 sysroot와 빌드용 도구가 결과에 섞이기 때문입니다.
- 컴포넌트는 이미지에 설치된 패키지이고, 취약점에는 빌드가 내린 판정(레시피가 패치함, 해당 없음, 아직 남음)이 함께 담깁니다. 남은 것만 발견 항목으로 셉니다.
- [펌웨어 가이드](firmware.ko.md#upstream-저장소-purl)에 나온 프로젝트의 컴포넌트에는 upstream 저장소 purl이 붙습니다. SPDX 2.2만 쓴 빌드는 빌드 판정이 없어서 `--security`를 켜면 대신 CPE를 이미지에 들어 있는 NVD CPE 인덱스와 대조합니다. SPDX 2.2는 레시피가 어떤 CVE를 패치했는지 기록하지 않으므로, 이렇게 찾은 CVE에는 레시피가 이미 패치한 것이 섞일 수 있습니다. SPDX 3.0은 이를 기록합니다.
- 머신이나 이미지를 여럿 빌드했다면 가장 최근 SBOM을 분석하고 후보 전체를 로그에 남깁니다. 다른 것을 고르려면 `--analyze <파일>`로 지정합니다.
- 웹 UI에서는 **폴더 선택** 입력으로 그 폴더를 고르면 됩니다(`--ui --mount ~/poky/build`로 마운트하거나 데스크톱 앱의 폴더 추가 사용). 같은 감지가 동작합니다.
- 자세한 동작과 한계는 [Yocto 빌드 SBOM 가이드](yocto.ko.md)를 참고하세요.

**산출물**: 고지문, SBOM, 보안 보고서, 오픈소스 위험 보고서, 적합성 검사 보고서

## 펌웨어 바이너리

개발6팀이 빌드된 펌웨어(`dev.bin`)를 전달한 경우. 언패킹 후 컴포넌트를 식별합니다.

```bash
$SBOM --project team6-fw --version 1.0.0 \
  --target "./dev.bin" --firmware \
  --all --generate-only
```

- 펌웨어 분석은 GPL 도구(unblob/cve-bin-tool 등)를 포함하는 opt-in 펌웨어 이미지가 필요합니다. 스캔이 릴리스 태그의 `ghcr.io/sktelecom/bomlens-firmware`를 받으며, 다른 이미지는 환경변수 `SBOM_FIRMWARE_IMAGE`로 지정합니다.
- 인식 가능한 확장자(`.bin/.img/.squashfs/.ubi/...`)는 `--firmware` 없이도 자동 감지되지만, 명시를 권장합니다.
- 자세한 동작과 한계는 [펌웨어 분석](../guides/firmware.ko.md)을 참고하세요. 펌웨어에 리눅스 배포판과 자체 프로그램이 함께 들어 있다면, 같은 스캔에서 프로그램을 선언하는 방법을 [리눅스 장비 SBOM 가이드](linux-device.ko.md)에서 설명합니다.

**산출물**: 고지문, SBOM, 보안 보고서, 오픈소스 위험 보고서, 적합성 검사 보고서 (5종)

## AI 모델(HuggingFace)

개발팀이 코드 대신 HuggingFace 모델을 가리킨 경우. 모델 id만으로 ML-BOM을 생성합니다. 소스 코드도, 모델 가중치 다운로드도 필요 없습니다.

```bash
$SBOM --project bert-base --version 1.0.0 \
  --model "google-bert/bert-base-uncased" \
  --generate-only
```

- opt-in aibom 이미지(`ghcr.io/sktelecom/bomlens-aibom`)가 필요하며, 스캐너 이미지와 같은 릴리스 태그로 자동으로 받습니다. 다른 태그는 `SBOM_AIBOM_IMAGE`로 지정합니다.
- `--model`은 `--target`/`--analyze`/`--git`/`--merge`와 함께 쓸 수 없습니다.
- CycloneDX 1.7 **ML-BOM**(1.6 아님), 고지문, 오픈소스 위험 보고서와 G7 최소 요소 적합성 검사를 만듭니다. **보안 보고서는 없습니다.** 모델에는 패키지 CVE가 없습니다.
- 다른 AI 입력은 [AI 모델 가이드](ai-model.ko.md)에서 실행 방법을 설명합니다. Figshare나 HuggingFace에 공개된 데이터셋([공개된 데이터셋 스캔](ai-model.ko.md#공개된-데이터셋-스캔)), `.gguf` 같은 모델 파일([모델 파일 스캔](ai-model.ko.md#모델-파일-스캔)), 저장소나 파일이 아직 없어 `--ai-declare`로 기술하는 모델([SPDX 3.0.1 AI 문서](ai-model.ko.md#spdx-301-ai-문서))입니다. 모델 카드, 데이터셋, G7 결과를 읽는 법도 이 가이드에 있습니다.

**산출물**: 고지문, ML-BOM(CycloneDX 1.7), 오픈소스 위험 보고서, G7 적합성

## Docker 이미지

다른 팀이 컨테이너 이미지를 넘겨준 경우입니다. 이미지 이름을 `--target`으로 넘기며, `docker save`로 만든 tar 파일도 같은 방식으로 넘깁니다.

```bash
$SBOM --project team8-image --version 1.0.0 \
  --target nginx:alpine \
  --all --generate-only
```

- 스캐너는 이 컴퓨터의 Docker 엔진을 거쳐 이미지를 읽습니다. 비공개 레지스트리의 이미지는 이 컴퓨터에서 먼저 `docker login`과 `docker pull <이미지>`를 실행합니다. Docker 로그인 정보는 스캔에 전달되지 않기 때문입니다. 엔진에 없는 이미지는 `SYFT_REGISTRY_AUTH_*` 변수로 읽을 수도 있습니다([CLI 레퍼런스](../reference/cli.ko.md#옵션-레퍼런스)).
- 경로처럼 시작하는 이름(`./`, `/`, `~`)이 존재하지 않으면 이미지 이름으로 읽지 않고 스캔을 멈춥니다.

## 산출물 5종 해석

- **고지문(NOTICE)**: 라이선스별로 컴포넌트를 묶어 표기합니다. 배포할 때 동봉하거나 고지하는 의무를 이행하는 데 씁니다.
- **SBOM**: 기본은 CycloneDX 1.6이고, `--spec-version 1.7`을 주면 1.7입니다. 취약점 관리 시스템에 올릴 때 기준이 되는 산출물입니다.
- **보안 보고서**: 알려진 취약점을 컴포넌트와 심각도별로 보여 줍니다. Trivy 결과에 다른 엔진의 결과를 합친 것입니다. 오픈소스 위험 보고서가 이를 바탕으로 합니다.
- **오픈소스 위험 보고서**: 취약점을 심각도별로 집계하고 권고 대응 기한(Critical 7일, High 30일)을 명시합니다. 라이선스 요약과 적합성 검사 결과도 담습니다.
- **적합성 검사 보고서**: SBOM이 제출 품질 기준(필수 항목, PURL 보유율, 전이 의존성 등)을 충족하는지 항목별로 점검한 결과입니다. 파일은 다른 네 산출물과 함께 기본 생성되고, 웹 UI는 **적합성 검사**에 보여 줍니다. 자세한 읽는 법은 공급사 SBOM 검증 가이드의 [적합성 검사 보고서 읽기](supplier-sbom.ko.md#적합성-검사-보고서-읽기)를 참고하세요.

## 웹 UI로 한 번에

CLI에 익숙하지 않다면 웹 UI를 사용합니다.

```bash
$SBOM --ui   # 브라우저에서 http://localhost:8080
```

UI 상단에서 스캔 대상을 고르고 각 형태에 맞게 입력합니다.

| 스캔 대상 | 입력 방법 |
|-----------|-----------|
| 현재 폴더 | UI를 실행한 폴더의 소스를 스캔 |
| 폴더 선택 | 실행 폴더 하위 폴더, `--ui --mount <dir>`로 마운트한 폴더, 데스크톱 앱에서는 "폴더 추가" 버튼으로 고른 폴더 |
| GitHub URL | URL 입력 |
| ZIP 업로드 | `.zip`/tar 파일 업로드 |
| 빌드 산출물 | 빌드 산출물 업로드: `.jar`, `.war`, `.ear`, `.deb`, `.rpm`, `.whl`, 설치 파일 `.exe`, `.msi`, `.dmg` |
| SBOM 업로드 | 기존 SBOM(CycloneDX JSON/XML, SPDX, Yocto `.spdx.tar.zst`) 업로드, 분석(ANALYZE) 모드 |
| 펌웨어 업로드 | `.bin` 등 업로드. Docker 엔진이 켜져 있으면 타일이 자동으로 나타남 |
| Docker 이미지 | 이미지명 입력. 비공개 레지스트리는 이 컴퓨터에서 먼저 `docker login`과 `docker pull <이미지>`를 실행합니다. 스캐너는 받아 둔 이미지를 읽고, Docker 로그인 정보는 스캐너에 전달되지 않기 때문입니다 |
| AI 모델 또는 데이터셋 | HuggingFace 모델 id 입력. Docker 엔진이 켜져 있으면 타일이 자동으로 나타남 |
| 모델 파일 | `.gguf`, `.safetensors`, `.pt` 등 업로드(최대 8GB) |
| AI 모델 또는 데이터셋(공개 데이터셋) | Figshare 아이템(페이지 URL, DOI, 아이템 번호) 또는 HuggingFace 데이터셋(`datasets/<owner>/<name>`이나 `https://huggingface.co/datasets/...` 주소)을 모델 id와 같은 입력란에 입력 |
| 모델 정보 직접 입력 | 저장소나 파일이 아직 없는 모델에 대한 질문(기반 모델, 학습 데이터, 출시일 등)에 답함 |

이 표는 이 가이드가 다루는 시나리오 기준입니다. 전체 12개 스캔 대상은 [웹 UI 레퍼런스](../reference/ui.ko.md#새-스캔)를 참고하세요.

소스 코드 스캔(현재 폴더, GitHub URL, ZIP 업로드)에서는 **결과 품질** 묶음이 어떤 파일을 만들지가 아니라 소스를 어떻게 분석할지를 바꾸는 토글(ScanCode를 쓰는 파일 단위 라이선스 스캔, SCANOSS를 쓰는 복사해 넣은 오픈소스 탐지)을 제공하며, 둘 다 기본은 꺼져 있습니다. 각 토글이 하는 일과 스캔 대상별 제공 여부는 [웹 UI 레퍼런스](../reference/ui.ko.md#새-스캔)의 결과 품질 설명을 참고하세요.

실행하면 진행 로그가 실시간으로 표시되고, 완료 후에는 고지문과 SBOM, 오픈소스 위험 보고서를 화면에서 보거나 내려받을 수 있습니다. 적합성 검사 보고서는 AI 모델 스캔을 뺀 모든 스캔에서 **적합성 검사**에 표시됩니다. AI 모델 스캔의 G7 결과는 **모델 · 데이터셋** 화면에 있습니다.

> 펌웨어 업로드 탭은 Docker 엔진이 켜져 있으면 자동으로 나타납니다. 동작 방식과 이미지 태그를
> 바꾸는 방법은 [펌웨어 분석 가이드](firmware.ko.md)를 참고하세요.

## 트러블슈팅 / 한계

- **GitHub URL**: 비공개 저장소는 CLI에서 `GIT_TOKEN` 환경변수로 인증하고, 웹 UI에서는 URL 입력란 아래에 뜨는 별도 토큰 필드에 입력합니다(둘은 서로 다른 경로입니다). 허용되지 않은 URL 형식(셸 메타문자, `..`, 공백)은 보안상 거부됩니다.
- **ZIP/tar**: 경로 탈출(zip-slip)이 포함된 아카이브는 거부됩니다. Windows Git Bash에 `unzip`이 없으면 `tar`로 처리됩니다.
- **C/C++**: 패키지 매니저가 없는 순수 소스는 SBOM이 희소합니다([로컬 C/C++ 소스](#로컬-cc-소스) 참고).
- **펌웨어**: 정적 링크 라이브러리와 벤더 변형 squashfs는 탐지율이 제한적입니다([펌웨어 분석](../guides/firmware.ko.md) §한계).
- **SBOM 분석**: SPDX를 CycloneDX로 변환할 때 일부 라이선스 표현이 단순화될 수 있습니다.

관련 문서: [첫 스캔](../start/first-scan.ko.md), [CLI 레퍼런스](../reference/cli.ko.md), [고지문·보안·위험 보고서 생성](reports.ko.md).
