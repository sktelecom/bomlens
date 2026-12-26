---
description: BomLens가 어떤 구조로 이루어져 있고, 스캔 파이프라인의 각 단계에서 어떤 도구가 어떤 순서로 실행되는지 설명합니다.
---

# 아키텍처

BomLens의 전체 시스템 구조와, 스캔 파이프라인에서 각 도구가 어느 단계에서 어떤 순서로 호출되는지 설명합니다.

입력 형태별 도구 흐름(ScanCode와 SCANOSS 옵션을 포함한 소스코드, 펌웨어, 받은 SBOM, AI 모델)은 [입력 형태별 파이프라인](pipeline-by-input.ko.md)을 참고하세요.

## 한눈에 보기

BomLens는 두 종류의 Docker 이미지가 협력하는 2단계 파이프라인입니다.

- Stage 1, 생성: 소스 코드는 cdxgen 언어별 공식 이미지가, 컨테이너 이미지, 바이너리, 디렉터리는 syft가 SBOM을 만듭니다. 기본은 CycloneDX 1.6이고, `--spec-version 1.7`을 주면 1.7입니다.
- Stage 2, 후처리: 경량 `bomlens` 이미지가 SBOM을 받아 정규화, (정밀 라이선스), 보안 보고서, 고지문, 오픈소스 위험 보고서, (SPDX 내보내기), 서명, 업로드를 차례로 수행합니다.

![BomLens 2단계 파이프라인: 언어별 cdxgen 이미지 또는 syft가 bom.json을 만들고 bomlens 이미지가 후처리한다](../images/diagrams/architecture-overview.ko.png)

오케스트레이션의 단일 진입점은 `scripts/bomlens.sh`(Windows는 `bomlens.bat`)이며, 사용자는 이 스크립트를 호출합니다.

다른 프로그램은 [엔진 계약](../reference/engine-contract.ko.md)과 Python [엔진 러너](../reference/engine-runner.ko.md)로 같은 두 단계를 Docker나 Kubernetes에서 실행할 수 있습니다.

## 왜 2단계인가

기존에는 모든 언어 런타임과 분석 도구를 하나의 거대한 이미지에 담았습니다. 재설계된 파이프라인은 책임을 둘로 나눕니다.

| | Stage 1 이미지 | Stage 2 이미지 (`bomlens`) |
|---|---|---|
| 역할 | 소스에서 SBOM 생성 | SBOM 후처리(정규화, 보안, 고지문, 위험 보고서, 서명, 업로드)와 syft 스캔 |
| 구성 | cdxgen 공식 언어별 이미지(java, python, node 등) | 언어 도구 모음 없음, `python:3.12-slim` 경량 |
| 획득 | 프로젝트 언어를 감지한 뒤 필요할 때 받음 | 한 번 받아 재사용 |
| 이점 | 언어별 최신 도구 모음을 cdxgen이 직접 관리 | 이미지가 작고, 도구 버전 고정으로 재현성 확보 |

> `build-prep.sh`가 cdxgen 전에 그 생태계의 빌드 도구를 실행합니다(Cargo, Bundler, Composer, Swift는 lock 파일이 커밋돼 있지 않을 때만). 그래야 cdxgen이 매니페스트의 직접 의존성만이 아니라 전체 의존성 그래프를 볼 수 있습니다. 생태계마다 실행하는 것은 [의존성을 해석하는 방식](dependency-resolution.ko.md)에 있습니다. cdxgen 단독 실행과 비교해 보려면 [`tests/compare-cdxgen-vs-docker.sh`](https://github.com/sktelecom/bomlens/blob/main/tests/compare-cdxgen-vs-docker.sh)를 참고하세요.

## 도구 목록

파이프라인에서 호출되는 도구입니다.

| 도구 | 단계 | 역할 | 활성 조건 |
|------|------|------|-----------|
| cdxgen | Stage 1 | 소스 코드 SBOM 생성 (`--spec-version 1.6`, 스캔이 1.7을 요청하면 `1.7`) | `MODE=SOURCE` |
| build-prep.sh | Stage 1 | cdxgen 전에 생태계의 빌드 도구를 실행하고(일부 단계는 lock 파일이 없을 때만), SBOM을 배포되는 구성으로 좁힘 | `MODE=SOURCE` |
| syft | Stage 1 | 이미지, 바이너리, 루트 파일시스템 스캔. 언어 이미지를 띄울 수 없는 소스 스캔(Docker 소켓 없음)의 폴백이기도 함 | `MODE=IMAGE/BINARY/ROOTFS` |
| jq (`normalize-sbom.sh`) | Stage 2 | SBOM 정규화와 정렬 | 항상 |
| ScanCode Toolkit | Stage 2 | 자체 개발 소스의 정밀 라이선스 탐지 | `--deep-license` (opt-in 빌드) |
| SCANOSS | Stage 2 | 패키지 매니저 없는 C/C++ 소스에 복사해 넣은 오픈소스 식별 | `--identify-vendored` |
| jq (`generate-notice.sh`) | Stage 2 | 오픈소스 고지문(NOTICE) 생성 | 기본(`--no-report`면 꺼짐) |
| Trivy | Stage 2 | 취약점(CVE) 보안 보고서 | 기본(`--no-report`면 꺼짐) |
| grype | Stage 2 | Maven 컴포넌트를 NVD에 CPE로 대조 | `--deep-cve`(opt-in 이미지) |
| govulncheck | Stage 2 | 알려진 Go 취약점 중 코드가 실제로 닿는 것을 표시 | `--reachability` |
| Go 취약점 데이터베이스(`scan-go-vulndb.py`) | Stage 2 | 이미지에 들어 있는 Go 취약점 데이터베이스로 Go 모듈을 대조 | Go 모듈은 기본 |
| NVD CPE 인덱스 | Stage 2 | 펌웨어, 루트 파일시스템, 바이너리 컴포넌트를 CPE로 대조 | 해당 스캔(`--deep-cve` 불필요) |
| Cosign | Stage 2 | SBOM 분리형(detached) 서명 | `--sign` |
| curl | Stage 2 | Dependency-Track 업로드 | 기본(=`--generate-only` 아님) |

> 버전은 `docker/Dockerfile`의 `ARG`로 고정되며, [Docker 이미지](../reference/docker-image.ko.md)에 정리돼 있습니다. 이미지 경량화를 위해 ScanCode는 opt-in 빌드 인자입니다(`--build-arg SBOM_DEEP_LICENSE=true`). SCANOSS 클라이언트는 기본 포함이며, 빼려면 `--build-arg SBOM_SCANOSS=false`로 빌드합니다. 펌웨어 언팩·식별(unblob, cve-bin-tool)은 별도 opt-in `bomlens-firmware` 이미지에, AI 모델 SBOM 생성(OWASP AIBOM Generator)은 `bomlens-aibom`에 들어갑니다. 입력 형태별 도구 흐름은 [입력 형태별 파이프라인](pipeline-by-input.ko.md)을 참고하세요.

## 전체 파이프라인 흐름

도구 호출 순서를 한 장으로 본 그림입니다. 점선 박스는 플래그로 켜지는 선택적 단계입니다.

![전체 도구 호출 순서: build-prep과 cdxgen 또는 syft가 bom.json을 만들고, 번호가 매겨진 후처리 단계가 업로드까지 이어진다](../images/diagrams/architecture-full-pipeline.ko.png)

사용자 호출부터 후처리까지의 시퀀스:

```mermaid
sequenceDiagram
    autonumber
    actor U as 사용자
    participant S as bomlens.sh
    participant D as Docker
    participant L as Stage1 언어 이미지
    participant P as bomlens (run-scan)

    U->>S: bomlens.sh --project App --version 1.0 --all
    S->>S: 인자 파싱 · 대상 타입 감지
    rect rgb(227,242,253)
    note over S,L: Stage 1: 생성
    S->>D: (소스) 언어 이미지 docker run
    D->>L: build-prep.sh → cdxgen
    L-->>S: bom.json
    end
    rect rgb(241,248,233)
    note over S,P: Stage 2: 후처리
    S->>D: bomlens docker run (MODE=POSTPROCESS)
    D->>P: run-scan (entrypoint)
    P->>P: normalize → scancode → Trivy → notice → 위험 보고서 → cosign
    P->>P: 산출물 호스트 복사
    P-->>U: (옵션) Dependency-Track 업로드
    end
```

## Stage 1: SBOM 생성

대상 타입에 따라 생성 도구가 갈립니다.

### 소스 코드 (`MODE=SOURCE`): cdxgen 언어 이미지

`bomlens.sh`가 `detect_lang()`으로 프로젝트 언어를 감지하고, `img_for_lang()`으로 해당 cdxgen 공식 언어 이미지를 골라 내려받은 뒤, 그 이미지 안에서 `build-prep.sh`를 실행합니다(`scripts/bomlens.sh`, 언어 감지는 `docker/lib/source-detect.sh`). 후처리 경량 이미지에는 언어 toolchain이 없으므로, 생성은 전적으로 언어 이미지가 담당합니다.

언어별 cdxgen 이미지 매핑은 다음과 같습니다 (`docker/lib/source-detect.sh`의 `img_for_lang()`, 태그는 `CDXGEN_TAG`로 고정). 이 이미지는 cdxgen 프로젝트가 `ghcr.io/cdxgen`에 배포하며, 각 언어를 처음 스캔할 때 내려받습니다. 자세한 내용은 [의존성을 해석하는 방식](dependency-resolution.ko.md#빌드-도구는-어디에-있나)에 있습니다.

| 감지 언어 | 이미지 |
|-----------|--------|
| rust | `cdxgen-debian-rust` |
| go | `cdxgen-debian-golang124` |
| ruby | `cdxgen-debian-ruby34` |
| java | `cdxgen-temurin-java21`. Gradle 툴체인이나 래퍼 버전이 다른 JDK를 요구하면 `cdxgen-temurin-java8`, `cdxgen-java11`, `cdxgen-java17`, `cdxgen-temurin-java24`, `cdxgen-temurin-java25` 중 하나([Java (Gradle)](../reference/ecosystems.ko.md#java-gradle) 참고, `CDXGEN_JAVA_IMAGE`가 우선) |
| python | `cdxgen-python312` |
| node | `cdxgen-alpine-node24` |
| php | `cdxgen-debian-php84` |
| dotnet | `cdxgen-debian-dotnet9` |
| swift | `cdxgen-debian-swift` |
| android | `bomlens-android-sdk<API>`, Android SDK를 재배포할 수 없어 스캔하는 컴퓨터에서 빌드 (compileSdk 자동 추출) |
| mixed / unknown | cdxgen all-in-one (`CDXGEN_ALLINONE`) |

이미지 안에서의 두 단계:

1. `build-prep.sh`(`docker/lib/build-prep.sh`)가 cdxgen 직전에 프로젝트를 준비합니다. 그 생태계의 빌드 도구를 실행하고(일부 단계는 lock 파일이 커밋돼 있지 않을 때만), cdxgen이 끝나면 SBOM을 배포되는 구성으로 좁힙니다. 이 단계가 실패해도 스캔은 멈추지 않습니다. 생태계마다 실행하는 것은 [의존성을 해석하는 방식](dependency-resolution.ko.md)에 있습니다.

2. cdxgen 실행: `build-prep.sh`가 이미지별로 다른 cdxgen 바이너리 경로를 자동 탐지해 `cdxgen -r --spec-version 1.6 -o bom.json`을 실행합니다(`--spec-version 1.7`을 주면 `1.7`). 생성된 SBOM은 이어서 Stage 2(`MODE=POSTPROCESS`) 후처리 이미지로 넘어갑니다.

### 이미지 / 바이너리 / 디렉터리: syft

`bomlens` 이미지에 포함된 syft가 직접 SBOM을 생성합니다. (`docker/entrypoint.sh`)

| MODE | 입력 | syft 호출 |
|------|------|-----------|
| `IMAGE` | Docker 이미지 | `syft <image> -o cyclonedx-json` (docker.sock을 마운트하면 Docker 데몬에서, 아니면 레지스트리나 아카이브에서 읽음) |
| `BINARY` | 단일 파일 | `syft file:<path> -o cyclonedx-json` (실패 시 최소 SBOM 폴백) |
| `ROOTFS` | 디렉터리 | `syft dir:<path> -o cyclonedx-json` |

## Stage 2: 후처리 파이프라인

`bomlens` 이미지의 진입점 `run-scan`(`docker/entrypoint.sh`)이 SBOM을 받아 고정된 순서로 단계를 실행합니다. 각 단계는 환경변수(=CLI 플래그)로 켜지며, 산출물은 `ARTIFACTS` 목록에 누적됩니다.

![2단계 후처리: normalize부터 업로드까지 아홉 단계가 고정 순서로 실행되며 각 단계는 환경 변수로 켜진다](../images/diagrams/architecture-stage2-steps.ko.png)

단계별 상세입니다. 표에는 파일을 쓰거나 플래그로 켜지는 단계만 담았습니다. 기본으로 켜져 있는 보강과 검사(CPE와 SPDX 보강, 지원 종료와 악성 패키지 검사, 적합성 검사, 완전성 등급)는 이 단계들 사이에서 실행되며, `ENRICH_*=false`로 보강을 끌 수 있습니다.

| # | 단계 | 스크립트 / 도구 | 조건 | 산출물 |
|---|------|-----------------|------|--------|
| ① | 정규화 | `normalize-sbom.sh` (jq) | 항상 (`--byte-stable`이면 결정론적 모드) | `bom.json` 갱신 |
| ② | 정밀 라이선스 | `scancode` | `--deep-license` + `/src` 존재 | `_scancode.json` |
| ③ | 보안 보고서 | `scan-security.sh` (Trivy) | 기본 (`--no-report`면 꺼짐) | `_security.{json,md,html}` |
| ④ | 고지문 | `generate-notice.sh` (jq) | 기본 (`--no-report`면 꺼짐) | `_NOTICE.txt`, `_NOTICE.html` |
| ⑤ | 오픈소스 위험 보고서 | `generate-risk-report.sh` | 기본 (`--no-report`로 생략) | `_risk-report.{md,html}` |
| ⑥ | SPDX 내보내기 | `convert-to-spdx.sh`, `convert-to-spdx3.sh` | `--spdx` / `--all`(2.3), `--spdx3`(3.0.1) | `_bom.spdx.json`, `_bom.spdx-3.0.json` |
| ⑦ | 서명 | `cosign sign-blob` | `--sign` + `COSIGN_KEY` | `bom.json.sig`, SPDX 파일마다 서명 파일 |
| ⑧ | 호스트 복사 | `cp` | 항상 | `HOST_OUTPUT_DIR`로 복사 |
| ⑨ | 업로드 | `curl` | 기본 (`--generate-only`이면 생략) | Dependency-Track 서버 또는 TRUSCA 네이티브 ingest로 업로드 (`UPLOAD_TARGET`로 선택) |

> 순서가 고정인 이유: 정규화는 이후 모든 단계의 입력을 안정화하므로 가장 먼저 실행합니다. 위험 보고서는 라이선스와 취약점 결과를 모아 만들므로 보안 보고서와 고지문 뒤에 옵니다. 서명은 최종 `bom.json`과 SPDX 사본을 대상으로 해야 하므로 그 뒤에 실행됩니다. 각 단계는 실패해도 `|| true`나 경고로 처리되어 전체 스캔을 중단시키지 않습니다(서명과 업로드 제외).

## 입력 타입별 분기

`bomlens.sh`는 `--git`/`--analyze`/`--firmware`와 `--target` 값을 보고 모드를 자동 결정합니다. `--merge`와 `--diff`는 스캔 대상 대신 SBOM 파일을 받는 별도 모드입니다.

위에서부터 순차로 판정합니다(먼저 맞는 분기 채택).

```mermaid
flowchart TD
    D1{"--git URL<br/>또는 URL형 target?"} -->|예| R1["clone → MODE=SOURCE"]
    D1 -->|아니오| D2{"--target<br/>아카이브(.zip, .tar*, .tgz)?"}
    D2 -->|예| R2["docker save tar → IMAGE (그대로 읽음)<br/>--firmware → FIRMWARE (해제 안 함)<br/>그 외는 해제 후:<br/>루트 파일시스템 → ROOTFS, 아니면 SOURCE"]
    D2 -->|아니오| D3{"--analyze sbom?"}
    D3 -->|예| R3["MODE=ANALYZE<br/>검증 + CDX 변환"]
    D3 -->|아니오| D4{"target 미지정?"}
    D4 -->|예| R4["MODE=SOURCE<br/>현재 디렉터리 → cdxgen"]
    D4 -->|아니오| D5{"존재하는 파일?"}
    D5 -->|"예 · --firmware/확장자"| R5["MODE=FIRMWARE<br/>opt-in 펌웨어 이미지"]
    D5 -->|"예 · 그 외"| R6["MODE=BINARY → syft"]
    D5 -->|아니오| D6{"존재하는 디렉터리?"}
    D6 -->|예| D7{"루트 파일시스템처럼 보이나?<br/>(etc/와 bin, sbin, usr, lib, var 중 둘 이상)"}
    D7 -->|예| R7["MODE=ROOTFS → syft"]
    D7 -->|아니오| R9["MODE=SOURCE → cdxgen<br/>(Yocto 빌드 디렉터리 → ANALYZE)"]
    D6 -->|아니오| R8["MODE=IMAGE → syft"]
```

> `--ui`는 위 분기와 별개로 `MODE=UI`(웹 서버 `server.py`)를 띄우고, 후속 스캔을 폼/업로드로 실행합니다.

| 모드 | 트리거 | 생성 도구 | 비고 |
|------|--------|-----------|------|
| `SOURCE` | target 미지정, `--git <url>`, `--target <프로젝트 폴더>`, 또는 소스가 담긴 아카이브 | cdxgen | 언어를 감지해 언어별 이미지를 고릅니다. git는 clone하고, 아카이브는 내용으로 분기합니다. `docker save` tar는 해제하기 전에 알아보고 이미지로 읽고, `--firmware` 아카이브는 해제하지 않으며, 그 밖의 아카이브는 해제한 뒤 루트 파일시스템이 들어 있으면 `ROOTFS`, 아니면 소스로 처리합니다. `--detection auto`(기본)에서는 트리 전체를 덮는 lock 파일이 있으면 cdxgen을 실행하지 않고 그 파일을 읽습니다. 웹 UI는 같은 cdxgen 언어 이미지를 형제 컨테이너로 실행하며, Docker 소켓이 없으면 syft로 폴백합니다. |
| `ANALYZE` | `--analyze <sbom>`(별칭 `--sbom`), 또는 `--target`으로 준 Yocto 빌드 디렉터리 | 없음 | 공급사 SBOM(CycloneDX, SPDX)을 검증하고 CycloneDX로 변환해 다시 집계합니다. Yocto 빌드 디렉터리는 빌드가 남긴 이미지 SBOM으로 분석합니다. `_conformance.*`를 만듭니다 |
| `FIRMWARE` | `--target <file> --firmware` 또는 펌웨어 확장자 | unblob + syft + cve-bin-tool | opt-in 이미지 `bomlens-firmware`. 상세 [펌웨어 분석 가이드](../guides/firmware.ko.md) |
| `BINARY` | `--target <파일>` | syft | `file:` 스킴 |
| `ROOTFS` | 루트 파일시스템이 든 `--target <디렉터리>`(etc/와 bin, sbin, usr, lib, var 중 둘 이상) | syft | `dir:` 스킴 |
| `IMAGE` | `--target <이미지명>` | syft | Docker 데몬(docker.sock 마운트) 또는 레지스트리 |
| `AIBOM` | `--model <owner/name>` | OWASP AIBOM Generator | opt-in 이미지 `bomlens-aibom`. HuggingFace 모델 카드로 CycloneDX 1.7 ML-BOM 생성, G7 적합성 검사 추가 |
| `MODELFILE` | `--model-file <경로>` | `identify-model-file.py`(표준 라이브러리) | 기본 이미지, 오프라인. 모델 파일 헤더로 CycloneDX 1.7 ML-BOM 생성(GGUF, safetensors, PyTorch, pickle, npz, npy, ONNX), 같은 G7 검사 추가 |
| `DATASET` | `--model <Figshare 항목>` 또는 `--model datasets/<owner>/<name>` | `scan-figshare.py`, `scan-hf-dataset.py`(표준 라이브러리) | 기본 이미지. 공개 Figshare 항목 조회로 연구 데이터셋을 읽는다(계정 불필요). 라이선스, DOI, 저자, 파일별 MD5 값이 CycloneDX 1.7 `data` 컴포넌트가 된다. HuggingFace 데이터셋(`datasets/<owner>/<name>`, `https://huggingface.co/datasets/<owner>/<name>`, `hf:<owner>/<name>`)도 같은 `data` 컴포넌트가 되어 라이선스, 허브 리비전, 파일별 SHA-256 값을 담고, 카드의 `source_datasets`에 적힌 데이터셋도 함께 읽는다 |
| `AIDECLARE` | `--ai-declare <파일>`만 지정(`--model`, `--model-file`, `--target` 없음) | `declare-ai-model.py`(표준 라이브러리) | 기본 이미지. 허브 저장소나 파일이 아직 없는 모델을 공개자의 선언으로 기술한다. 모델은 프로젝트 이름과 버전을 붙인 `metadata.component`가 되고 `bomlens:origin=declared-input`으로 표시한다. 선언에 적은 기반 모델과 HuggingFace 데이터셋은 모델 스캔과 같은 방식으로 허브에서 id로 읽는다. 선언한 값은 대부분 SPDX 3.0.1 AI 문서에만 들어가며, 선언한 서비스와 모델의 입력과 출력 종류, 학습 연산량, 적대적 시험 여부는 CycloneDX SBOM에도 발행자 선언으로 표시되어 들어간다 |
| `MERGE` | `--merge <a.json> <b.json> [...]` | 없음 | CycloneDX SBOM 둘 이상을 purl 기준으로 중복을 없애 하나로 합칩니다. 계층형 납품에 씁니다. 자세한 내용은 [CLI 레퍼런스](../reference/cli.ko.md)에 있습니다 |
| `DIFF` | `--diff <old.json> <new.json>` | 없음 | AI 모델 SBOM 두 개를 비교해 변화(나빠진 위험 판정, 바뀐 라이선스, 달라진 가중치 파일 해시)를 보고합니다. SBOM은 만들지 않습니다 |
| `UI` | `--ui` | 없음 | 브라우저 UI, 모든 스캔 대상을 폼/업로드로 실행 |

## 플래그 ↔ 단계 매핑

CLI 플래그가 어떤 환경변수로 변환되어 어느 단계를 켜는지 정리합니다 (`bomlens.sh`가 변환해 `entrypoint.sh`로 전달).

| 플래그 | 환경변수 | 켜지는 단계 |
|--------|----------|-------------|
| (기본) | `GENERATE_REPORT=true` (+ notice, security) | normalize + ③ 보안 + ④ 고지문 + ⑤ 오픈소스 위험 보고서 + 업로드 |
| `--no-report` | `GENERATE_REPORT=false` | 오픈소스 위험 보고서, 고지문, 보안 단계를 강제로 켜지 않음 |
| `--notice` | `GENERATE_NOTICE=true` | ④ 고지문 |
| `--security` | `GENERATE_SECURITY=true` | ③ 보안 보고서 |
| `--spdx` | `GENERATE_SPDX=true` | ⑥ SPDX 2.3 내보내기 |
| `--all` | `GENERATE_NOTICE`, `GENERATE_SECURITY`, `GENERATE_SPDX` | ③ + ④ + ⑥ |
| `--git <url>` / `--branch` | (호스트에서 clone) | SOURCE 입력 수집 |
| `--analyze <sbom>` | `MODE=ANALYZE` | 공급사 SBOM 검증, 변환, 보고서 |
| `--firmware` | `MODE=FIRMWARE` (펌웨어 이미지) | 언팩한 뒤 syft + cve-bin-tool |
| `--model <owner/name>` | `MODE=AIBOM` (aibom 이미지) | HuggingFace 모델로 ML-BOM 생성 + G7 검사 |
| `--model-file <경로>` | `MODE=MODELFILE` | 모델 파일 헤더를 오프라인으로 읽어 ML-BOM 생성 + G7 검사 |
| `--model <Figshare 항목>`, `--model datasets/<owner>/<name>` | `MODE=DATASET` | 공개된 데이터셋을 Figshare 항목이나 HuggingFace 데이터셋 페이지에서 기술, 공개 데이터셋은 계정 불필요 |
| `--ai-declare <파일>`만 지정 | `MODE=AIDECLARE` | 아직 공개하지 않은 모델을 선언으로 기술 + G7 검사, SPDX 3.0.1 AI 문서 |
| `--deep-license` | `DEEP_LICENSE=true` | ② scancode |
| `--byte-stable` | `BYTE_STABLE=true` | ① 결정론적 정규화 (웹 UI의 "재현 가능한 출력" 토글도 동일) |
| `--sign` | `SIGN_SBOM=true` (+ `COSIGN_KEY`/`COSIGN_PASSWORD`) | ⑦ 서명 |
| `--generate-only` | `UPLOAD_ENABLED=false` | ⑨ 업로드 생략 |
| `--ui` | `MODE=UI` | 웹 UI |

> 오픈소스 위험 보고서(`_risk-report.{md,html}`)는 모든 모드에서 기본 생성됩니다(라이선스와 취약점을 집계). 이를 위해 고지문·보안 스캔이 자동으로 함께 켜지며, `--no-report`로 끌 수 있습니다.

각 기능의 사용법은 [고지문·보안 보고서 가이드](../guides/reports.ko.md)를 참고하세요.

## 출력 파일

스캔마다 `{Project}_{Version}/` 폴더에 `{Project}_{Version}_...` 이름으로 파일을 만듭니다(프로젝트 이름과 버전의 특수문자는 `_`로 바뀝니다). 입력과 옵션에 따라 어떤 파일이 생기는지는 SBOM을 만드는 모든 스캔에 생기는 적합성 검사 결과를 포함해 [산출물 레퍼런스](../reference/artifacts.ko.md)에 정리되어 있습니다.

## 확장 포인트

### 새 언어 지원 추가
1. 해당 언어의 cdxgen 공식 이미지가 있는지 확인하고, 있으면 라우팅 테이블에 추가.
2. cdxgen이 전이 의존성을 자동 해석하지 못하면 `docker/lib/build-prep.sh`에 보강 로직 추가.
3. `examples/{언어}/`에 예제 프로젝트를 추가하고, `tests/test-scan.sh`에 테스트 블록을 추가.

자세한 절차: [패키지 매니저 추가 가이드](../contribute/package-managers.ko.md).

### 새 후처리 단계 추가
`docker/lib/`에 헬퍼 스크립트를 추가하고, `entrypoint.sh`의 공통 파이프라인 구간(정규화 이후)에서 환경변수 가드와 함께 호출한 뒤 산출물을 `ARTIFACTS`에 추가합니다. 서명 단계보다 앞에 배치해야 산출물이 서명 대상에 포함됩니다.

## 설계 원칙

- 격리성: 모든 분석은 Docker 컨테이너에서 수행, 호스트 환경 무오염.
- 책임 분리: 생성(Stage 1)과 후처리(Stage 2)를 분리해 후처리 이미지를 경량화.
- 재현성: 도구 버전을 `ARG`로 고정, `--byte-stable`로 바이트 동일 출력.
- 표준 준수: CycloneDX 스펙 준수. 기본은 1.6, `--spec-version 1.7`이면 1.7.
- 견고성: 후처리 단계는 실패해도 전체 스캔을 중단시키지 않음.
- 단일 인터페이스: 모든 언어와 모드를 `bomlens.sh` 하나로 호출하며, 다른 프로그램은 엔진 계약을 씁니다.

## 역할 분담 (TRUSCA)

BomLens는 생성(generation) 전문 도구입니다. 전사(全社) 프로젝트 관리, 취약점 분류, 라이선스 정책 게이트 같은 거버넌스는 자매 프로젝트 [TRUSCA](https://github.com/trustedoss/trusca)(구 TrustedOSS Portal)에 위임합니다. 두 도구 모두 cdxgen/Trivy를 공유하므로 출력 파일(CycloneDX)이 그대로 호환됩니다.

```mermaid
flowchart TB
    subgraph dev["개발자 · 단일 프로젝트"]
        direction LR
        A["소스 / 이미지 / 바이너리"] --> B["BomLens"]
        B --> C["SBOM"]
        B --> D["고지문"]
        B --> E["보안 보고서"]
    end
    subgraph org["조직 · 전체 관리"]
        direction LR
        F["TRUSCA"] --> G["취약점 triage"]
        F --> H["라이선스 정책 게이트"]
        F --> I["프로젝트 대시보드"]
    end
    C -. 업로드 .-> F
```

> 관련 문서: [입력 형태별 파이프라인](pipeline-by-input.ko.md) | [첫 스캔](../start/first-scan.ko.md) | [CLI 레퍼런스](../reference/cli.ko.md) | [Docker 이미지 직접 사용](../reference/docker-image.ko.md) | [패키지 매니저 추가](../contribute/package-managers.ko.md)
