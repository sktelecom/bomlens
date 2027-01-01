---
description: BomLens 이미지를 스캔 엔진으로 쓰는 프로그램을 위해 모든 스캔이 남기는 결과 매니페스트(bomlens-result.json)입니다.
---

# 엔진 계약

BomLens 이미지를 스캔 엔진으로 쓰는 프로그램은 모든 스캔이 출력 폴더에 남기는 `bomlens-result.json`을 읽습니다. 이 파일에는 실행이 어떻게 끝났는지, 각 단계가 실행됐는지, 설정으로 꺼졌는지, 실행할 수 없었는지, 실패했는지, 그리고 폴더의 어떤 파일이 어떤 역할인지가 들어 있습니다. 그래서 호출하는 프로그램이 로그를 해석하거나 파일 이름을 추측하지 않아도 됩니다.

형식은 CI의 `tests/test-engine-contract.sh`가 [`schemas/engine-result-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/engine-result-1.json)으로 검사합니다. 이 문서는 v1.19.1이 기록하는 계약 버전 `1.7.0`을 설명합니다. v1.19.0은 `1.6.0`을, 그 이전 릴리스는 더 낮은 버전을 기록하며, 이 문서의 [소스 일치 검토](#소스-일치-검토)(`vendored.raw`, `match-review.*`, `sbom.cyclonedx.reviewed` 출력 역할, 출력의 `sensitive`, `vendored` 단계의 `match_decisions`)와 `match-*` 단계, `no_match` 사유를 쓰는 [검토 모드](#검토-모드)는 아직 없습니다. 호출하는 프로그램은 `contract.version`으로 어느 쪽인지 알 수 있습니다.

## 파일

`bomlens-result.json`은 이름이 고정되어 있으므로 스캔마다 출력 폴더를 따로 두세요. 이전 실행이 남긴 매니페스트는 실행을 시작하자마자 다른 확인보다 먼저 지우고, 새 매니페스트는 실행이 끝날 때 씁니다. 오류로 중간에 멈춘 경우에도 씁니다. 실행 뒤에 매니페스트가 없다면 엔진이 매니페스트를 쓰기 전에 강제 종료된 것입니다.

계약 때문에 스캔의 종료 코드가 바뀌지는 않습니다. SBOM을 만든 실행은 도중에 어떤 단계가 실패해도 0으로 끝나며, 그 실패는 매니페스트로 알립니다. 예외는 두 가지입니다. `--component-versions` 파일을 거부한 경우에는 파일을 모두 쓰지만, 받은 버전을 적용하지 못했으므로 1로 끝납니다. `--components` 파일(또는 `sbom-declared.cdx.json`)을 거부한 경우에는 `--component-versions`와 달리 실행이 그 자리에서 멈춥니다. SBOM을 정규화하거나 서명하거나 업로드하기 전에 1로 끝나는데, 선언한 컴포넌트가 빠진 SBOM은 요청받은 SBOM이 아니기 때문입니다. 그때까지 만든 SBOM은 `{Project}_{Version}_bom.refused.json`으로 이름을 바꿔 두므로, `_bom.json`을 가져가는 CI 단계가 불완전한 SBOM을 쓰는 일은 없습니다.

| 필드 | 뜻 |
|---|---|
| `contract` | `name`은 `bomlens-engine`, `version`은 계약 버전입니다(유의적 버전, BomLens 버전과 별개) |
| `engine` | `version`은 이미지에 들어 있는 BomLens 버전입니다. `image`와 `image_digest`는 호출자가 `BOMLENS_IMAGE_REF`와 `BOMLENS_IMAGE_DIGEST`를 넘기면 그 값을 그대로 적습니다. 이미지는 자기 참조를 알 수 없기 때문입니다 |
| `input` | `kind`(`source`, `image`, `sbom`, `binary`, `rootfs`, `firmware`, `ai-model`, `dataset`, 그 밖의 모드는 `unknown`. [검토](#검토-모드)도 `sbom`), 실행한 `MODE`, `target`(이미지 스캔의 이미지 참조, 경로는 적지 않음), 이미지 스캔이면 `image`(아래 참조) |
| `run` | `status`, `reason`, `started_at`, `ended_at`(UTC), `exit_code` |
| `steps[]` | 단계마다 하나씩, 기록된 순서대로. 단계는 끝날 때 기록됨(아래 표) |
| `tools` | 도구 이름과 버전입니다. SBOM에 적힌 생성 도구, syft, 취약점 스캔이 돌았다면 Trivy가 들어갑니다 |
| `engines` | 이번 실행에서 결과를 낸 취약점 엔진(`trivy`, `grype`, `cve-bin-tool`, `yocto`, `go-vulndb`) |
| `data_sources.trivy_db` | 취약점 스캔이 돌았을 때 Trivy 데이터베이스의 스키마 버전, `updated_at`, `downloaded_at` |
| `data_sources.go_vulndb` | Go 취약점 데이터베이스를 읽었을 때 그 데이터베이스의 `updated_at` |
| `outputs[]` | 실행이 쓴 파일마다 `role`, `path`(출력 폴더 기준 상대 경로), `sha256`, `bytes`. 스캔한 소스를 인용하거나 사람이 쓴 내용을 담은 [소스 일치 검토](#소스-일치-검토) 파일에는 `sensitive: true`가 붙습니다(다른 출력에는 이 필드가 없습니다) |
| `caller_config` | 실행 계획이나 CLI로 실행한 소스 스캔에서 1단계에 설정 파일을 마운트했을 때, 1단계가 파일마다 어떻게 처리했는지([호출자 설정](#호출자-설정) 참고). 레지스트리 인증 정보를 받은 이미지 스캔이면 그 처리 결과([레지스트리 인증 정보](#레지스트리-인증-정보)). 마운트한 설정 파일이 없으면 이 필드가 없습니다 |

## 실행 상태

| `run.status` | 조건 |
|---|---|
| `succeeded` | 종료 코드 0이고, 기록된 모든 단계가 `ok`, `disabled`, 또는 읽을 것이 없어 건너뛴 `skipped`(`no_input`) 중 하나 |
| `succeeded_degraded` | 종료 코드 0이고, `failed`나 `degraded`인 단계, 또는 다른 사유로 `skipped`된 단계(요청했지만 실행할 수 없었던 단계: 도구 미설치, 입력 한도 초과, 이미지 사용 불가)가 하나 이상 있음. SBOM은 유효하며, 실패한 단계가 중요한지는 `steps[]`를 보고 판단합니다 |
| `failed` | 0이 아닌 종료 코드로 끝남(`reason`은 `exit_code`) |
| `cancelled` | 시그널로 중단됨(종료 코드 130 또는 143) |

`run.reason`은 `succeeded`이면 `null`, `succeeded_degraded`이면 `step_failed_or_degraded`, `failed`이면 `exit_code`, `cancelled`이면 `cancelled`입니다.

취약점 스캔이 실패하면 `succeeded`가 되지 않습니다. Trivy는 데이터베이스를 읽지 못하면 빈 결과에 `ScanError`를 붙여 씁니다. 매니페스트는 이를 `scan-security`의 `failed`로 적고 Trivy의 메시지를 `detail`에 남기므로, "취약점 0건"과 "스캔이 돌지 않음"이 구분됩니다. Trivy가 운영체제 패키지만 대조하지 못하면(데이터베이스에 CPE 항목이 없는 Red Hat 릴리스 등) 그 패키지를 빼고 나머지 컴포넌트를 검사합니다. 이때 `Results`에는 나머지 컴포넌트의 결과가 들어가고, `ScanError`에는 `Scope: "os-packages"`와 검사하지 않은 운영체제 패키지 수가 기록됩니다. 운영체제 패키지를 검사하지 않았으므로 단계는 그대로 `failed`입니다.

## 단계

스캔 모드에 해당하는 단계는 실행되지 않았더라도 모두 기록합니다. 모드에 아예 해당하지 않는 단계(AI 모델의 CPE 보강 등)는 기록하지 않습니다.

| `status` | 뜻 |
|---|---|
| `ok` | 실행되어 끝까지 완료됨 |
| `degraded` | 실행됐지만 필요한 것이 일부 없었음(예: 오프라인 지원 종료 데이터가 없음) |
| `failed` | 실행됐지만 실패함. SBOM은 그대로 씀. 대부분의 후처리 단계는 SBOM의 `bomlens:pipeline-step-failed` 속성에도 이름을 남기지만, 빠짐없는 기록은 매니페스트임 |
| `skipped` | 실행할 수 없었음. 도구가 이미지에 없거나 입력이 없음 |
| `disabled` | 설정으로 꺼짐 |

<!-- reasons:begin -->
| `reason` | 뜻 |
|---|---|
| `failed` | 단계가 오류를 냄 |
| `timeout` | 시간 제한을 넘김 |
| `not_installed` | 필요한 도구가 이 이미지에 없음 |
| `too_large` | 입력이 단계의 크기 제한을 넘음 |
| `fallback` | 더 단순한 방법으로 대신함(매니페스트만 읽는 대체 경로로 SBOM을 만들어 직접 의존성만 있음, 또는 `poetry.lock`이 없는 Poetry 프로젝트를 일부만 풀었음: 범위·테이블 의존성이 빠졌거나 고정 버전의 하위 의존성을 풀지 못함), 또는 필요한 이미지 없이 진행함(scancode 이미지를 내려받지 못한 `--deep-license`, grype 이미지를 내려받지 못한 `--deep-cve`) |
| `unavailable` | 단계가 읽는 데이터를 쓸 수 없었음 |
| `budget_exhausted` | 작업량 제한에서 멈춤 |
| `no_input` | 단계가 읽을 것이 없었음(소스 트리 없음, 서명 키 없음) |
| `no_components` | 소스가 의존성을 선언했는데(매니페스트나 lock 파일에 의존성이 있음) SBOM에 컴포넌트가 없음. `detail`에 해당 매니페스트와, 있으면 실패한 해석 단계를 적음. `generate` 단계에 기록 |
| `not_applied` | 호출자가 1단계에 마운트한 설정 파일이 적용되지 않았고, 호출자가 모두 적용되기를 요구함. `caller-config` 단계에 기록. 소스 일치가 받은 판정 파일을 적용하지 못했을 때는 `vendored` 단계에 기록 |
| `no_match` | 판정 파일의 어떤 판정도 스캔의 항목에 해당하지 않아 적용할 것이 없음. `match-apply` 단계에 기록([검토 모드](#검토-모드)). 실행은 `succeeded_degraded` |
<!-- reasons:end -->

`budget_exhausted`는 아직 어느 단계도 내지 않습니다. 이후 릴리스에서 기록할 작업량 제한 사유로 예약해 둔 값입니다.

각 단계에는 `stage`(이 컨테이너가 시작되기 전에 언어 이미지가 만든 SBOM이면 1, 나머지는 2), `started_at`, `ended_at`, 500자 이하의 선택 항목 `detail`이 있고, 일부 단계에는 `counts`가 있습니다(`generate`는 `components`를 기록하는데, 이 값은 파일을 포함한 생성기의 최상위 항목 수이므로 마무리 요약의 소프트웨어 컴포넌트 수와 다릅니다. 또 생성기가 보았지만 이름을 알 수 없어 뺀 패키지가 있으면 `unresolved`를 기록하며 `detail`에 그 사실을 적음). `generate`를 포함한 모든 단계의 `started_at`과 `ended_at`은 manifest를 쓰는 컨테이너, 곧 2단계 컨테이너가 기록한 시각입니다. 소스 스캔에서 이 시각에는 1단계 컨테이너(언어 이미지)의 실행 시간이 들어 있지 않으므로 1단계에 걸린 시간은 manifest에 없고, 실행기가 결과의 `stages.stage1`(`started_at`, `ended_at`)로 알려 줍니다. `POSTPROCESS` 모드에서는 `generate`에 `input_fingerprint`, `reused`, `reuse_unsafe`가 있고, 실행 계획 뒤에는 `plan_mismatch`도 있습니다([입력 지문](#입력-지문) 참고). 소스 일치에 판정 파일(`SCANOSS_DECISIONS`)을 주었으면 `vendored`에 `match_decisions`가 있습니다. 받은 파일의 `sha256`, 크기(`bytes`), 판정을 적용했는지(`applied`)이며 내용은 들어 있지 않습니다([판정 파일](#판정-파일) 참고). 적용하지 못했으면(`applied: false`) 소스 일치가 돌았더라도 단계는 `degraded`, 사유는 `not_applied`입니다. `detail`은 `decisions not applied`이고, 매칭 서비스를 쓸 수 없었으면 `match service unavailable; decisions not applied`입니다. 판정 파일이 없으면 이 필드도 없습니다. [검토](#검토-모드)는 읽은 판정 파일을 같은 방식으로 자기 `match-*` 단계에 적고, 그 단계가 파일을 썼으면 `applied`가 true입니다. 매니페스트에는 매칭 서비스의 주소를 적지 않습니다. 다만 `BOMLENS_KEEP_MATCHES`로 남긴 `vendored.raw`는 서비스의 응답을 그대로 담으므로 `file_url`에 그 주소가 있을 수 있습니다.

<!-- steps:begin -->
| 단계 | 하는 일 |
|---|---|
| `plan` | 실행 계획 작성(`MODE=PLAN`, 아래 참조) |
| `caller-config` | 1단계에 `BOMLENS_REQUIRE_CALLER_CONFIG`를 준 `POSTPROCESS` 실행에서, 호출자가 마운트한 설정 파일이 모두 적용됐는지([호출자 설정](#호출자-설정) 참고). `stage`는 1입니다. 적용되지 않은 파일이 있으면 `failed`(`not_applied`)이고 `detail`에 그 파일을 적으며, 실행은 1로 끝납니다. 이 설정이 없으면 기록하지 않습니다 |
| `generate` | SBOM 생성(소스 스캔은 언어 이미지가 먼저 돌므로 1단계). 생성 중에 실패한 단계(펌웨어 스캔의 syft 실행, 소스 스캔의 해석 단계)가 SBOM의 `bomlens:pipeline-step-failed`에만 남았으면 `degraded`(`failed`)로 기록하고 그 단계 이름을 `detail`에 적음. 그 단계에 펌웨어 syft 실행이 있고 amd64 이미지가 ARM 호스트에서 에뮬레이션으로 돌았으면 그 사실도 `detail`에 적고, arm64 호스트이면 대신 쓸 `linux/arm64` 이미지를 안내함. 후처리 단계(이 표에 따로 있는 단계)의 이름은 이전 실행이 남긴 SBOM에 있더라도 여기에 세지 않음 |
| `os-licenses` | 이미지·루트 파일시스템 스캔에서 Debian 패키지의 라이선스를 Trivy로 채움. syft가 해시로 남기는 copyright 파일에서 Trivy가 라이선스 이름, common-licenses 참조, 라이선스 본문을 읽음. `counts`에 `replaced`, `hashes_dropped`를 기록하고, Trivy가 대상을 읽지 못하거나 어떤 Debian 패키지에도 라이선스를 주지 못하면 `degraded`(`unavailable`), Trivy가 없으면 `skipped`(`not_installed`), `BOMLENS_OS_LICENSES=false`이면 `disabled` |
| `vendored` | 소스에 복사해 넣은 오픈소스 식별(`--identify-vendored`) |
| `suggest-vendored` | C/C++ 프로젝트 스캔 결과가 거의 비었을 때 위 식별을 권함 |
| `cocoapods` | `Podfile.lock`의 CocoaPods 의존성 추가 |
| `cocoapods-licenses` | `cocoapods`가 pod를 합친 뒤 CocoaPods trunk의 podspec에서 pod 라이선스를 채움. `counts`에 `candidates`, `filled`, `no_answer`, `not_found`, `other_source`, `lookup_failed`, `budget_reached`. trunk가 일부나 전체 조회에 응답하지 않으면 `degraded`(`unavailable`), 조회 시간이 다 되면 `degraded`(`budget_exhausted`)이며 라이선스 없이 남은 pod 수가 `detail`에 들어감. python3가 없으면 `skipped`(`not_installed`), 조회가 멈추면 `failed`, `FETCH_LICENSE=false`나 `--byte-stable`이면 `disabled` |
| `stamp-metadata` | 루트 컴포넌트를 프로젝트 이름과 버전으로 지정. 이미지, 바이너리, 펌웨어 스캔이면 스캔 대상을 루트가 의존하는 `bomlens:scan-target` 컴포넌트로 남김. Yocto 빌드 디렉터리에서 읽은 SBOM이면 이미지에 bom-ref, 빌드가 적지 않은 버전, `--license`, 설치된 모든 패키지로 가는 의존 관계를 넣음. 실패하면 실행이 멈춤 |
| `declared-components` | 소스 스캔에서 `--components` 파일이나 `sbom-declared.cdx.json`에 적은 컴포넌트를 추가. Yocto 빌드에서는 `--components` 파일을 `bomlens:yocto-recipe`에 적은 레시피의 패키지에 적용. 루트 파일시스템, 펌웨어, 컨테이너 이미지 스캔에서는 `--components` 파일에 적은 컴포넌트를 추가하고 `bomlens:artifact`를 납품 파일시스템에서 읽음. 읽을 파일이 있을 때만 기록하며, `bomlens:declared`로 표시된 컴포넌트 수를 `counts`에 적음. 파일을 거부하면 `failed`이고 이유를 `detail`에 적으며, 실행은 1로 끝남 |
| `declared-links` | `--components`를 준 루트 파일시스템, 펌웨어, 컨테이너 이미지 스캔에서 선언한 ELF 프로그램을 그 프로그램이 불러오는 라이브러리를 소유한 패키지에 연결 |
| `delivered-files` | 루트 파일시스템, 펌웨어, 컨테이너 이미지 스캔에서 어느 패키지에도 속하지 않은 ELF 프로그램과 라이브러리를 `{Project}_{Version}_components.template.cdx.json`에 적음 |
| `docmeta` | 문서 작성자, 도구, 수명 주기 단계 기록 |
| `license-registry` | 패키지 레지스트리에서 빠진 라이선스를 조회하고, 하나뿐인 강한 카피레프트나 비상업 라이선스를 확인(`--license-registry`). `counts`에 `candidates`, `filled`, `superseded`, `confirmed`, `no_answer`, `not_found`, `non_standard`, `lookup_failed`, `budget_reached`, `excluded`를 기록 |
| `component-versions` | 펌웨어, 루트 파일시스템, 바이너리 스캔에서 `--component-versions`로 받은 버전을 채우고 사유는 `bomlens:versionReason`으로 기록하며, 버전도 사유도 없는 컴포넌트를 `_component-versions.template.csv`로 씀. 파일을 거부하면 `failed`이고 이유를 `detail`에 적으며, 실행은 1로 끝남 |
| `normalize` | 라이선스, PURL, 중복 정규화 |
| `enrich-cpe` | CPE 식별자 추가 |
| `upstream-purl` | 펌웨어, 루트 파일시스템, 바이너리 스캔이나 Yocto 빌드의 기록에서 변환표로 upstream 소스 저장소 purl을 붙임. `ENRICH_UPSTREAM_PURL=false`이면 `disabled` |
| `java-fingerprint` | `BOMLENS_JAVA_FINGERPRINT_DB`를 지정한 소스, 루트 파일시스템, 바이너리 스캔에서 클래스 지문으로 찾은 라이브러리를 추가함 |
| `vendored-subprojects` | 최상위에 `CMakeLists.txt`가 있는 소스 스캔에서, 복사해 넣은 오픈소스 가운데 cdxgen이 목록에 넣지 않은 것을 추가하고 `bomlens:source=cmake-subproject`로 표시. `ENRICH_UPSTREAM_PURL=false`여도 실행함 |
| `vendored-upstream` | cdxgen이 C/C++ 소스에 복사해 넣은 오픈소스를 찾은 소스 스캔에서, 이름 끝의 버전을 떼고 `upstream-purl`과 같은 표로 상위 저장소 purl을 붙이며, 같은 폴더를 가리키는 CMake 하위 프로젝트 항목과 같은 릴리스를 가리키는 다른 컴포넌트를 하나로 합침. `ENRICH_UPSTREAM_PURL=false`이면 실행하지 않음 |
| `enrich-os-context` | 운영체제 패키지의 배포판 기록 |
| `enrich-distro-supplier` | 배포판을 운영체제 패키지의 공급자로 기록 |
| `enrich-maven-cpe` | Maven 컴포넌트의 CPE 추가 |
| `enrich-github-cpe` | GitHub 저장소로 식별된 컴포넌트의 CPE 추가 |
| `enrich-interpreter-cpe` | 언어 런타임의 CPE 추가 |
| `enrich-eol` | 지원이 끝난 버전 표시(오프라인 데이터) |
| `enrich-malicious` | 알려진 악성 패키지 표시(오프라인 데이터) |
| `enrich-staleness` | 버전이 얼마나 뒤처졌는지 측정(선택, 온라인) |
| `declared-sources` | AI 선언에 적힌 데이터셋 출처 적용 |
| `declared-service` | AI 선언에 적힌 AI 서비스 적용 |
| `assess-ai-risk` | AI 모델 위험 판정 |
| `resolve-models` | 코드가 참조하는 Hugging Face 모델을 허브에서 읽고 모델 SBOM을 연결(`--resolve-models`) |
| `resolve-purl` | 각 PURL을 패키지 저장소에서 조회(`--resolve-purl`) |
| `describe-input` | 공급사 SBOM의 원래 형식과 도구 기록(`--analyze`) |
| `conformance` | 최소 요소 기준으로 SBOM 검사 |
| `deep-license` | scancode로 소스 파일의 라이선스 탐지(`--deep-license`) |
| `source-file-tree` | 스캔한 트리의 파일 목록 기록 |
| `source-snapshot` | 파일 보기 화면용으로 스캔한 파일 내용 보관 |
| `generate-notice` | 오픈소스 고지문 작성 |
| `match-cpe` | `--security`를 켠 펌웨어, 루트 파일시스템, 바이너리 스캔이나 Yocto SPDX 2.2 아카이브에서 패키지 PURL이 없는 컴포넌트의 CPE를 이미지에 들어 있는 NVD CPE 인덱스와 대조. `counts`에 `offered`, `components`, `cves`를 담고, 인덱스가 없는 이미지에서는 `skipped`(`not_installed`), `--security`가 꺼져 있거나 `CVE_BIN_TOOL_MODE=components-only`이면 `disabled` |
| `reachability` | Go 소스나 Go 실행 파일 스캔에서 각 Go 보안 권고의 코드에 도달하는지 govulncheck로 판정(`--reachability`, `REACHABILITY=true`). `counts`는 `exploitable`, `not_affected`, `components`. Go 취약점 데이터베이스를 읽지 못하면 `skipped`(`unavailable`), SBOM에 Go 컴포넌트가 없거나 1단계가 이 실행의 govulncheck 출력을 남기지 않았으면 `skipped`(`no_input`), 소스 트리의 Go 모듈이 20개를 넘으면 `skipped`(`too_large`), Go 모듈이 GOOS linux, darwin, windows 어디에서도 빌드되지 않아 판정하지 못하면 `degraded`(`unavailable`), govulncheck가 없는 이미지면 `skipped`(`not_installed`), 옵션이 없으면 `disabled` |
| `scan-security` | Trivy로 취약점 매칭 |
| `deep-cve` | `--security`를 켰을 때 CPE가 있는 컴포넌트와 `bomlens:cpeAlternates`의 추가 CPE를 grype로 NVD와 대조(`--deep-cve`, deep-cve 이미지). grype가 없는 이미지에서 요청하면 `skipped`(`not_installed`), CLI가 deep-cve 이미지 없이 실행했으면 `skipped`(`fallback`, 이미지를 내려받지 못했거나 스캐너 이미지가 로컬 빌드, 1.13.2보다 낮은 버전, BomLens 이름이 아닌 이미지여서이며 `detail`에 이유를 적음. 그대로 둔 이미지에 grype가 있으면(`SBOM_DEEP_CVE=true`로 빌드) 대조를 실행하고 실제 결과를 기록), 요청하지 않았거나 `--security`가 꺼져 있거나 펌웨어 또는 AI 모델 스캔이면 `disabled`. grype 데이터베이스가 `BOMLENS_GRYPE_DB_MAX_AGE_DAYS`일(7일)보다 오래됐으면 먼저 갱신하고, 갱신하지 못하면 그대로 읽은 뒤 `degraded`(`unavailable`)로 기록하며 `detail`에 경과 일수를 적는다. grype가 실패하면 `detail`에 오류 출력의 마지막 부분을 적는다 |
| `go-vulndb` | `--security`를 켰을 때 `pkg:golang` 컴포넌트를 이미지에 든 Go 취약점 데이터베이스 스냅숏(또는 `BOMLENS_GO_VULNDB_PATH`)과 대조하고, 어느 엔진도 보고하지 않은 결과만 더함(CVE, GHSA, GO 식별자로 비교). `counts`에 `components`, `findings`, `already_reported`를 적음. 읽을 수 있는 버전의 Go 모듈이 없거나 보안 스캔이 대조 전에 멈췄으면 `skipped`(`no_input`)이며 `detail`에 이유를 적음(예: 이미지에 Trivy가 없음). 스냅숏이 없으면 `skipped`(`not_installed`), 데이터베이스를 읽을 수 없거나 보안 스캔이 대조 전에 실패했으면 `failed`, 읽은 데이터베이스가 `BOMLENS_GO_VULNDB_MAX_AGE_DAYS`일(7일)보다 오래됐으면 `degraded`(`unavailable`). 이만큼 오래된 이미지 스냅숏은 오프라인 스캔이 아니면 먼저 내려받은 데이터베이스로 바꾸며, `detail`에 경과 일수와 바꾸지 못한 이유를 적음. `BOMLENS_GO_VULNDB=false`이거나 `--security`가 꺼져 있으면 `disabled` |
| `generate-risk-report` | 위험 보고서 작성 |
| `model-security` | AI 모델 파일의 위험한 내용 검사 |
| `verify-weights` | 공개된 모델 가중치가 해시와 맞는지 확인 |
| `enrich-aibom` | 모델 허브 페이지에서 읽은 정보 추가 |
| `sign` | cosign으로 SBOM 서명(`--sign`) |
| `match-apply` | `MODE=REVIEW`에서 판정을 반영한 스캔의 SBOM과 남은 항목 수를 씀. `counts`는 `decisions`, `matched`, `left_out`, `pending`, `components`. 스캔에 해당하는 판정이 없으면 `skipped`(`no_match`) |
| `match-state` | `MODE=REVIEW`에서 판정 파일에 대한 모든 항목의 상태를 씀. `counts`는 `decide`, `auto`, `reference`, `decided`, `recheck`, `total` |
| `match-validate` | `MODE=REVIEW`에서 판정 파일의 모든 항목을 검사함. `counts`는 `entries`, `invalid`, `file_errors`(파일 자체가 UTF-8이 아니거나 JSON이 아니거나 목록이 아니면 1, 아니면 0). 이때 `detail`에 코드를 적음(`the decisions file is not valid: not_json`) |
| `match-carry` | `MODE=REVIEW`에서 이전 스캔의 판정을 넘겨받음. `counts`는 `usable`, `needs_recheck`, `already_decided`, `carried`, `not_carried` |
<!-- steps:end -->

## 출력 역할

`vendored.raw`, `match-review.*`, `sbom.cyclonedx.reviewed` 역할은 계약 `1.7.0`(v1.19.1)에서 새로 생겼습니다.

| `role` | 파일 |
|---|---|
| `sbom.cyclonedx` | `_bom.json` |
| `sbom.cyclonedx.reviewed` | `_bom.reviewed.json`. [소스 일치 검토](#소스-일치-검토)의 판정을 반영한 SBOM |
| `sbom.spdx` | `_bom.spdx.json` |
| `sbom.spdx3` | `_bom.spdx3.json`, SPDX 3.0.1 AI 문서. `--spdx3`로 만든 사본 `_bom.spdx-3.0.json`은 `other` |
| `vulnerabilities.trivy` | Trivy 자체 결과입니다. 아무것도 고치지 않았으면 `_security.json`이고, 다른 엔진이 결과를 더했거나 항목의 번호를 바꿨거나 `Advisories`로 옮겼으면 따로 남긴 `_security_trivy.json`입니다([보안 보고서](../guides/reports.ko.md) 참고) |
| `vulnerabilities.all` | `_security.json`. Trivy 결과에 다른 엔진의 결과를 병합하고, 배포판 권고 번호로 보고된 항목을 관련 CVE로 바꾸거나 최상위 `Advisories` 목록으로 옮긴 파일 |
| `vulnerabilities.other` | 다른 엔진의 결과(`_security_grype.json`, `_security_cvebintool.json`, `_security_yocto.json`, `_security_govulndb.json`) |
| `license-scan.scancode` | `_scancode.json` |
| `vendored.cyclonedx` | `_vendored.cdx.json` |
| `vendored.raw` | `_vendored_raw.json`. 소스 일치의 원본 결과. 일치가 없는 파일을 포함한 스캔한 모든 경로와 일치한 줄들의 해시가 있고 파일 본문은 없음. 민감 |
| `match-review.queue` | `_vendored_review.json`. 사람이 판정할 항목 목록. 민감 |
| `match-review.page` | `_vendored_review.html`, `_vendored_review.ko.html`. 목록과 파일 본문을 담은 오프라인 검토 페이지. 민감 |
| `match-review.texts` | `_vendored_texts.json`. 목록이 가리키는 스캔 파일의 본문. 민감 |
| `match-review.originals` | `_<md5>_match_originals.json`. 검토를 위해 받은 오픈소스 파일, 내용 해시마다 파일 하나. 민감 |
| `match-review.counts` | `_match_counts.json`. 판정을 반영한 뒤 남은 항목 수 |
| `match-review.state` | `_match_state.json`. 판정 파일에 대한 모든 항목의 상태. 민감 |
| `match-review.validation` | `_match_validation.json`. 판정 파일의 모든 항목을 검사한 결과 |
| `match-review.carry` | `_match_carry.json`. 이전 스캔의 판정이 이번 스캔에서 하는 일. 민감 |
| `vex.reachability` | `_reachability.cdx.json`(`--reachability`) |
| `conformance` | `_conformance.json` |
| `input-description` | `_input.json` |
| `plan` | `bomlens-plan.json`. 실행에 계획을 준 경우의 실행 계획([실행 계획](#실행-계획) 참고) |
| `events` | `bomlens-events.jsonl`(`BOMLENS_EVENTS=file`) |
| `other` | 실행이 쓴 그 밖의 파일(보고서, 보조 파일) |

## 소스 일치 검토

v1.19.1의 계약 `1.7.0`에 들어 있습니다(v1.19.0은 `1.6.0`). v1.19.0도 `IDENTIFY_VENDORED`와 `BOMLENS_KEEP_MATCHES=true`로 소스를 스캔하면 `_vendored_raw.json`과 검토 파일을 쓰지만, 매니페스트는 이 파일들을 이 역할이나 `sensitive` 없이 `other`로 적습니다.

벤더링 코드 일치(`IDENTIFY_VENDORED`)를 켜고 `BOMLENS_KEEP_MATCHES=true`로 소스를 스캔하면 원본 결과를 남기고 검토에 쓰는 파일을 씁니다. 사람이 판정할 항목 목록과 그 목록이 인용하는 파일 본문입니다. 사람이 내린 판정은 세 번째 파일에 담습니다. 이 옵션을 켜지 않으면 실행은 이 파일들을 쓰지 않으며, 결과 매니페스트에는 `match-review` 역할도 `vendored.raw`도 `sensitive` 필드도 없습니다. 예전과 같습니다.

`vendored.raw`, `match-review.queue`, `.texts`, `.originals`, `.page`, `.state`, `.carry` 역할의 파일에는 스캔한 소스의 목록이나 인용(`vendored.raw`는 스캔한 모든 경로와 일치한 줄들의 해시를 담음), 오픈소스 프로젝트의 원본 파일, 또는 사람이 쓴 내용(판정 사유와 검토자)이 들어 있습니다. 이 출력에는 `"sensitive": true`가 붙습니다. 결과를 넘겨받아 다시 내보내는 호출자는 검토하는 사람보다 넓은 대상에게 주는 내려받기나 묶음에서 이 파일을 빼야 합니다. 읽는 쪽은 이 값을 매니페스트에서 읽습니다. 값을 알 수 없는 읽는 쪽은 이 일곱 역할을 민감한 것으로 취급합니다. 실행기는 매니페스트가 어떤 역할을 붙였든 이 이름의 파일도 민감한 것으로 취급하므로(`_vendored_raw.json`, `_vendored_review.json`, `_vendored_texts.json`, `_match_originals.json`, `_vendored_review.html`, `_vendored_review.ko.html`, `_match_state.json`, `_match_carry.json`, `_match_decisions.json`) 이전 엔진의 매니페스트도 포함됩니다. `match-review.counts`와 `match-review.validation`에는 숫자, 위치, 코드만 있습니다. `sbom.cyclonedx.reviewed`는 민감하지 않지만 컴포넌트의 `bomlens:review` 속성에 판정과 사유(`<판정>: <사유>`)를 일부러 남깁니다. 사유는 검토한 SBOM에 그대로 복사되므로 내부 정보를 넣으면 안 됩니다. 웹 UI는 같은 파일을 `GET /file`에서 거부합니다(`docker/web/server.py`의 `REVIEW_PRIVATE_FILES`이며, 테스트가 이 목록과 역할을 대조합니다). 오프라인 검토 페이지 둘은 예외입니다. 웹 UI가 자체 콘텐츠 보안 정책을 붙여 일부러 제공합니다.

### 문서 형식

[`schemas/match-review-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/match-review-1.json)은 역할마다 `$defs`에 정의를 하나씩 둡니다. 문서의 버전은 파일 안의 필드가 아니라 스키마 id와 매니페스트의 역할로 나타냅니다. 파일 안의 `schema`는 그 파일 자체의 형식 버전(`1`)입니다.

| 역할 | 정의 | 내용 |
|---|---|---|
| `match-review.queue` | `queue` | `items`: 소스 컴포넌트마다 하나(`kind: group`), 둘 이상의 소스가 주장하는 파일마다 하나(`kind: contest`). 각 항목에 `key`, `name`, `tier`, `reasons`, `files`가 있고, 문서에 `tree`, `originTrees`, `name`이 있음 |
| `match-review.texts` | `texts` | `texts`: 파일 본문을 24자리 16진수 키로 찾는 객체. 선택 사항이며, 이 파일이 없어도 검토할 수 있습니다. 본문을 뺀 파일은 목록에서 이유를 밝힙니다(`textOmitted`, `originOmitted`: `no_source`, `unreadable`, `file_too_large`, `total_limit`, `no_original`). 파일 전체는 소스 본문 64 MiB, 파일 하나는 4 MiB가 한도입니다 |
| `match-review.counts` | `counts` | `decide`, `auto`, `reference`, `decided`, `total`, `recheck`, `reasons`. 빈 객체는 세지 못했다는 뜻 |
| `match-review.state` | `state` | `counts`, `tabs`, `items`. 항목마다 `id`, `key`, `kind`, `tier`, `state`(`decided`, `recheck`, `decide`, `auto`, `reference`), 그 항목에 유효한 `decision`, 더는 유효하지 않은 `previous` 판정과 바뀐 내용 |
| `match-review.validation` | `validation` | `ok`, `entries`(판정 파일의 모든 항목에 대해 `index`, `ok`, `reason`), `applies`. 파일 자체가 UTF-8이 아니거나(`not_utf8`) JSON이 아니거나(`not_json`) 목록이 아니면(`not_a_list`) `file_error`가 붙고 `entries`는 비어 있습니다 |
| `match-review.carry` | `carry` | `usable`, `needsRecheck`, `alreadyDecided`, `entries`, `notCarried`. `entries`는 이월할 판정이며 각각 `carried_from`이 붙습니다. `notCarried`는 이월하지 못한 이전 파일의 모든 항목을 그 파일에서의 위치와 함께 `{index, reason}`으로 알려 줍니다. 이번 스캔에서 내린 판정에는 `carried_from`이 없으므로, 호출자는 이 필드로 이월한 판정과 이번 스캔의 판정을 구분합니다 |

항목은 세 등급 중 하나입니다. `auto`는 모든 파일이 한 소스의 전체 파일 일치이고 라이선스가 카피레프트 의무를 지우지 않는 경우입니다. `decide`는 11줄 이상이면서 파일의 40% 이상(또는 50줄 이상)을 베낀 부분 일치, 여러 소스가 주장하는 파일, 라이선스를 아무도 찾지 못한 경우, 버전이 서로 맞지 않는 경우, 카피레프트 라이선스인 경우입니다. `reference`는 작은 부분 일치로, 보여 주기만 하고 판정을 요구하지 않습니다.

### 판정 파일

[`schemas/match-decisions-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/match-decisions-1.json)은 판정 파일을 설명합니다. 파일은 판정한 순서대로 항목을 늘어놓은 JSON 배열입니다. 한 대상에 대한 두 항목 중에는 나중 항목이 유효하고, 나중에 온 `later` 항목은 앞선 판정을 취소합니다. 순서가 의미의 일부이므로 판정을 저장하는 쪽은 순서를 지켜야 합니다. 어떤 대상에 대해 이미 마지막으로 유효한 항목과 내용이 같은 항목은 아무것도 더하지 않으므로 생략해도 됩니다. 판정 파일을 받은 소스 스캔은 `vendored` 단계의 `match_decisions`에 그 파일의 sha256과 크기, 적용 여부를 적으므로, 저장하는 쪽은 어떤 결과가 어느 파일을 썼는지 알 수 있습니다.

항목에는 `decision`과 대상이 들어갑니다. 대상은 `component`(purl, 소스에 purl이 없으면 소문자 이름) 또는 `contest`(`contest:` 다음에 그 파일들의 `rkey`를 정렬해 이은 값의 sha256 앞 24자리 16진수)입니다. 판정 종류와 필수 필드는 다음과 같습니다.

| `decision` | 뜻 | 필수 |
|---|---|---|
| `add` | 일치가 맞으며 컴포넌트가 SBOM에 들어가야 함 | `component`, `reason` |
| `ours` | 스캔한 프로젝트 자신의 코드 | `reason`(코드의 출처), 그리고 `component` 또는 `contest` |
| `coincidence` | 우연히 일치함 | `component` 또는 `contest` |
| `declared` | 이미 다른 이름으로 선언한 컴포넌트 | `component`, `declared_as` |
| `version` | 컴포넌트를 지정한 버전으로 SBOM에 넣음 | `component`, `version` |
| `origin` | 여러 소스가 주장하는 파일의 출처 | `contest`, `choice`(소스의 purl 또는 이름), `reason` |
| `later` | 나중에 다시 볼 항목. 항목은 계속 대기함 | `component` 또는 `contest` |

공백만 있는 텍스트는 값을 준 것으로 보지 않습니다. 공백은 정해진 문자 집합이며, 엔진(`docker/lib/snippet-review.py`의 `BLANK_CHARS`)과 스키마(문자 클래스로 풀어 씀)가 같은 집합을 씁니다. 공백, 탭, 줄 바꿈, 캐리지 리턴, 세로 탭, 폼 피드, U+0085, U+00A0, U+1680, U+2000부터 U+200A까지, U+2028, U+2029, U+202F, U+205F, U+3000입니다. 폭 없는 공백이나 U+FEFF 같은 다른 문자는 내용으로 봅니다. 판정의 사유는 검토한 SBOM(`bomlens:review`)에 복사되므로 내부 정보를 넣으면 안 됩니다. 나머지 필드는 선택입니다. `reviewer`, `at`(판정한 시각이며 파일을 저장하는 쪽이 보관), `files`, 그리고 `origin`에서 엔진이 채우는 `others`와 `needs_sample`(불리언이며, 다른 형식이면 항목이 `malformed`가 됩니다)이 있습니다. 길이 한도는 `component`와 `choice` 1000자, `contest` 100자, `reason` 2000자, `declared_as` 500자, `version`, `reviewer`, `carried_from` 200자, `at` 40자이고, `files`와 `others`는 각각 20000개입니다.

스키마에 없는 필드는 거부하지 않고 무시합니다. 그런 필드가 있어도 항목이나 파일은 유효하며, 이후 버전이 필드를 추가할 수 있습니다. 엔진은 그 필드를 읽지 않고, `resolve`와 `carry`는 돌려주는 항목에서 그 필드를 빼고, `merge`는 파일에 이미 있던 항목에는 그 필드를 그대로 두고 새로 더하는 항목에서는 뺍니다. 파일의 사본을 따로 저장하는 쪽은 그 필드를 그대로 보관하면 됩니다. 이미 아는 이름의 필드에 잘못된 형식의 값이 들어 있으면 무시하지 않고 그 항목을 `malformed`로 거부합니다.

`files`는 판정을 내린 파일에 판정을 고정하는 `{key, alt}` 목록입니다. `key`는 스캔할 때 소스가 있었으면 일치한 줄들의 sha256이고, 없었으면 `<파일 해시>:<줄>`입니다. `alt`는 `<source_hash>:<줄>`로, 스캔이 직접 계산한 파일 해시이며 소스 폴더가 없어도 구할 수 있습니다. `files`가 없는 판정은 `component`(또는 `contest`)가 항목을 가리키는 동안 어떤 파일이 일치하든 유효합니다. `files`가 있는 판정은 항목의 파일들에서 나온 `key` 집합이 같거나, 모든 파일에 `alt`가 있고 `alt` 집합이 같을 때만 유효합니다. 그렇지 않으면 항목은 `recheck` 상태가 되고, 상태에 추가된 파일(`newFiles`)과 사라진 파일 수(`missingFiles`)가 나옵니다. 경합(contest)에 대한 판정은 선택한 소스가 여전히 후보이고, 다른 종류의 라이선스 의무를 지닌 후보가 새로 들어오지 않았을 때 유효합니다.

`notCarried`의 사유는 고정된 코드입니다. `invalid`는 완전한 판정이 아닌 항목(아래 코드 참고), `no_match`는 이번 스캔의 어느 항목도 가리키지 않는 항목, `later`는 `later` 표시(이월할 것이 없음), `superseded`는 이전 파일의 더 나중 항목이 그 대상을 대표하는 경우, `needs_recheck`는 대상 항목은 있으나 파일이 바뀌어 더는 유효하지 않은 경우, `already_decided`는 이번 스캔에 그 항목의 판정이 이미 있는 경우, `marked_later`는 이번 스캔이 항목에 `later` 표시만 한 경우(아무것도 세지 않음), `ambiguous`는 두 항목이 키를 공유하고 항목이 다른 쪽에 고정된 경우입니다. 코드는 항목별로 카운터가 세는 것과 맞춥니다. `needsRecheck`는 `needs_recheck`로 나온 항목의 수이고, `alreadyDecided`는 판정이 아직 유효한 `already_decided` 항목의 수이며, `usable`은 이월한 항목의 수입니다. 항목 여러 개를 가리키는 항목은 `needs_recheck`, `already_decided`, `marked_later`, `superseded`, `ambiguous` 순서에서 처음 해당하는 코드를 받습니다. 이전 파일의 모든 항목은 `entries`나 `notCarried` 중 한 곳에 나옵니다. 이월한 항목 하나가 여러 대상을 대표할 수 있습니다.

엔진은 아래 이유 중 하나로 항목을 거부하며, 검증 결과의 `reason`과 명령의 메시지에 이 코드를 씁니다. 모든 항목을 검사하며 첫 오류에서 멈추지 않습니다.

| 코드 | 항목을 거부하는 경우 |
|---|---|
| `malformed` | 객체가 아니거나, 아는 이름의 필드에 잘못된 형식의 값이 있음 |
| `unknown_decision` | `decision`이 일곱 가지 중 하나가 아님 |
| `missing_target` | 대상(`component` 또는 `contest`)이 없거나, `origin`에 `contest`가 없음 |
| `missing_reason` | `add`, `ours`, `origin`에 `reason`이 없음 |
| `missing_version` | `version` 판정에 `version`이 없음 |
| `missing_declared_as` | `declared` 판정에 `declared_as`가 없음 |
| `missing_choice` | `origin`에 `choice`가 없음 |
| `too_long` | 텍스트가 한도를 넘음 |
| `too_many_pins` | `files` 또는 `others`가 20000개를 넘음 |

### 검토 모드

`MODE=REVIEW`는 v1.19.1의 계약 `1.7.0`에 들어 있습니다.

`MODE=REVIEW`는 끝난 스캔의 파일을 대상으로 검토 동작 하나를 실행합니다. 네트워크와 소스 트리 없이 돌며, 엔진 실행기의 `run_match_review`가 이 모드를 실행합니다([엔진 실행기](engine-runner.ko.md#일치-검토-실행)). 자기 SBOM을 만들지 않고 스캔의 단계도 실행하지 않습니다.

| 변수 | 뜻 |
|---|---|
| `BOMLENS_REVIEW_ACTION` | `apply`, `state`, `validate`, `carry` 중 하나 |
| `BOMLENS_REVIEW_PREFIX` | 출력 파일 이름의 접두어. 스캔의 `{Project}_{Version}`입니다(영문자나 숫자 하나 뒤에 영문자, 숫자, `.`, `_`, `-`가 200자 이하) |
| `BOMLENS_REVIEW_INPUT_DIR` | 입력 폴더. `.`이나 `..` 부분이 없는 절대 경로이며 기본값은 `/review-in`입니다. 읽기 전용으로 마운트합니다 |
| `BOMLENS_REVIEW_SOURCE_ID` | `carry`에서 이전 스캔의 id. `carried_from`에 그대로 적습니다(영문자, 숫자, `.`, `_`, `:`, `-` 1~200자) |

엔진은 입력 폴더에서 다음 이름만 읽습니다. `bom.json`(스캔의 `sbom.cyclonedx`), `vendored_raw.json`(`vendored.raw`), `vendored_review.json`(`match-review.queue`), `decisions.json`(판정 파일), `previous-decisions.json`(이전 스캔의 판정 파일)입니다. 폴더 자체가 심볼릭 링크이거나 링크를 거쳐 닿거나 안에 링크가 있으면 거부합니다. 일반 파일이 아닌 입력, 8 MiB를 넘는 판정 파일, 256 MiB를 넘는 다른 입력도 거부합니다. 파일 경로는 환경 변수에서 받지 않습니다.

| 동작 | 읽는 파일 | 쓰는 파일 | 단계 |
|---|---|---|---|
| `apply` | `bom.json`, `vendored_raw.json`, `decisions.json` | `_bom.reviewed.json`(`sbom.cyclonedx.reviewed`), `_match_counts.json`(`match-review.counts`) | `match-apply` |
| `state` | `vendored_review.json`, 있으면 `decisions.json` | `_match_state.json`(`match-review.state`) | `match-state` |
| `validate` | `decisions.json`, 있으면 `vendored_review.json`(`applies`에 사용) | `_match_validation.json`(`match-review.validation`) | `match-validate` |
| `carry` | `vendored_review.json`, `previous-decisions.json`, 있으면 `decisions.json` | `_match_carry.json`(`match-review.carry`) | `match-carry` |

문서는 [문서 형식](#문서-형식)의 문서와 같고, 출력의 `sensitive` 표시도 그 절과 같습니다. 실행된 단계는 `ok`입니다. `validate`는 거부된 항목이 있어도 `ok`이며, 어떤 항목이 왜 거부됐는지는 문서에 적힙니다. `apply`에서 스캔에 해당하는 판정이 하나도 없으면 아무것도 쓰지 않고 단계는 `skipped`(`no_match`)이므로 실행은 `succeeded_degraded`입니다. `validate`는 판정 파일이 UTF-8이 아니거나 JSON이 아니거나 목록이 아니면 문서의 `file_error`로 알리며 단계는 `ok`입니다. 입력이 없거나 거부된 경우, 다른 동작의 판정 파일이 목록이 아닌 경우, 명령이 실패한 경우에는 단계와 실행이 모두 `failed`입니다. 알 수 없는 동작이면 단계 없이 실행이 `failed`입니다. 출력은 모두 모드 `0600`으로 씁니다. 검토한 SBOM에는 판정 사유가, 다른 문서에는 판정이 들어 있기 때문입니다. 로그는 완전하지 않은 판정을 개수로만 알리고 내용은 적지 않으며, 판정으로 빠진 컴포넌트는 판정 종류만 적고 사유나 선언한 이름은 적지 않습니다. 입력 종류는 `sbom`입니다.

## 패키지 식별자

`bom.json`의 운영체제 패키지 PURL은 Trivy와 purl-spec이 쓰는 형식을 따르므로, Trivy 스캔이나 공급사 SBOM의 같은 패키지와 연결됩니다.

- deb: epoch는 버전의 일부가 아니라 `epoch` 한정자입니다(`pkg:deb/debian/bsdutils@2.38.1-5?arch=amd64&distro=debian-12&epoch=1`).
- apk: `distro`는 릴리스 번호입니다(`distro=3.20.10`).
- deb, rpm, apk: `upstream` 한정자는 없습니다. 소스 패키지는 `aquasecurity:trivy:SrcName` 속성(과 `SrcVersion`, `SrcRelease`, `SrcEpoch`)에 있으며, Trivy는 이 값으로 배포판 권고를 매칭합니다.
- 한정자는 이름순으로 정렬합니다.

이 형식을 바꾸는 것은 메이저 버전 변경입니다(아래 참조).

## 이미지 스캔

`IMAGE` 모드에서는 syft가 먼저 이미지를 읽고, Debian 패키지의 라이선스를 읽는 Trivy(`os-licenses`)와 파일 보기가 같은 이미지를 한 번 더 읽습니다. 이 두 번째 읽기는 syft가 읽은 다이제스트로 이미지를 지정하므로(`<저장소>@sha256:...`), 그사이에 태그가 다른 이미지를 가리키게 되어도 같은 이미지를 읽습니다. `input.image`에 그 내용을 적습니다.

```json
"image": {
  "reference": "alpine:3.20",
  "source": "registry",
  "digest": "sha256:45e09956dc667c5eff3583c9d94830261fb1ca0be10a0a7db36266edf5de9e1d",
  "platform": "linux/arm64/v8",
  "index_digest": "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
}
```

| 필드 | 뜻 |
|---|---|
| `reference` | 입력으로 받은 이미지 참조(`TARGET_IMAGE`) |
| `source` | syft가 이미지를 읽은 곳입니다. `registry`(`registry:` 스킴, 또는 Docker 소켓이 없을 때의 일반 이름), `daemon`(`docker:`와 `podman:`), `archive`(`docker-archive:`, `oci-archive:`, `oci-dir:`), `other`(`containerd:`)이며, syft가 이미지를 읽기 전에 실행이 멈췄다면 `null`입니다. 소켓이 있으면 syft는 일반 이름을 데몬에서 읽고, 데몬에서 이미지를 받지 못하면 레지스트리에서 읽습니다. syft의 기록에는 어느 쪽인지 적혀 있지 않으므로 기록 내용으로 판단합니다. Docker Hub 저장소 다이제스트가 전체 이름(`index.docker.io/...`)으로 적혀 있으면 `registry`, 태그가 있으면 `daemon`, 둘 다 아니면 `unknown`입니다 |
| `digest` | `registry`이면 읽은 이미지의 매니페스트 다이제스트(플랫폼 하나), `daemon`과 `unknown`이면 그 저장소에 대해 기록된 저장소 다이제스트입니다. 다중 플랫폼 이미지라면 인덱스의 다이제스트이며, 데몬과 레지스트리에서 같은 내용을 가리킵니다. 아카이브는 파일을 그대로 읽으므로 `null`이고, 다이제스트를 알아낼 수 없을 때도 `null`입니다. 저장소 다이제스트가 없는 경우(로컬에서 빌드하고 푸시하지 않은 이미지), 일반 이미지 이름이 아닌 경우, syft의 소스 기록을 쓰지 못한 경우가 여기에 해당합니다. 이때 두 번째 읽기는 받은 참조를 그대로 쓰고, 로그에 그 사실을 남깁니다 |
| `platform` | 읽은 이미지의 `os/architecture[/variant]`, 알 수 없으면 `null`입니다. variant는 syft의 `architectureVariant`를 쓰고, 없으면 이미지 설정의 `variant`를 씁니다(Docker는 arm64 이미지에 `v8`을 적습니다) |
| `index_digest` | `registry`일 때만, 참조가 가리킨 이미지 인덱스(매니페스트 목록)의 다이제스트가 `digest`와 다르면 적습니다 |
| `read_error` | syft가 이미지를 읽지 못했을 때만 적고, syft의 오류로 판단한 원인입니다. `registry-auth-denied`(레지스트리가 접근을 거부했거나 로그인을 요구함. 인증 정보를 확인합니다), `registry-tls`(레지스트리의 TLS 인증서를 신뢰할 수 없음. TLS를 검사하는 프록시 뒤이거나 자체 CA를 쓰는 레지스트리라면 CA 번들을 `BOMLENS_EXTRA_CA_CERTS`로 줍니다), `registry-unreachable`(레지스트리가 응답하지 않음. 호스트 이름, 네트워크, 프록시를 확인합니다), `image-not-found`(그 이름이나 태그의 이미지가 없음), `archive-unreadable`(아카이브가 없거나 그 형식이 아님), `read-failed`(그 밖의 오류)입니다. 이때 실행은 `failed`입니다 |

로그인이 필요한 레지스트리의 이미지는 Docker 설정 파일로 인증 정보를 받습니다([레지스트리 인증 정보](#레지스트리-인증-정보)).

## 실행 계획

[엔진 실행기](engine-runner.ko.md)는 이 절의 내용을 쿠버네티스에서 대신 실행하는 Python 패키지입니다.

소스 스캔은 컨테이너 두 개로 돕니다. 1단계는 cdxgen 언어 이미지에서 의존성을 해석하고, 2단계는 이 이미지를 `POSTPROCESS` 모드로 실행합니다. 컨테이너를 직접 실행하는 프로그램(Kubernetes Job, 보안 설정을 한 Docker 실행기 등)은 `MODE=PLAN`으로 무엇을 실행할지 BomLens에 묻습니다. 소스를 `/src`에 읽기 전용으로, 출력 폴더를 `/host-output`에 마운트하면 이미지가 그 폴더에 `bomlens-plan.json`을 쓰고 1단계가 마운트할 파일을 `bomlens-plan/`에 복사합니다. 복사하는 파일은 `build-prep.sh`, `identify-conda.py`, `read-python-venv.py`이고, 각각 `plan-file` 마운트로 `/tmp/build-prep.sh`, `/tmp/identify-conda.py`, `/tmp/read-python-venv.py`에 읽기 전용으로 붙습니다. 스캔은 하지 않습니다. 형식은 [`schemas/engine-plan-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/engine-plan-1.json)입니다.

```bash
docker run --rm -v "$PWD/src:/src:ro" -v "$PWD/out:/host-output" \
  -e MODE=PLAN -e PROJECT_NAME=app -e PROJECT_VERSION=1.0 -e HOST_OUTPUT_DIR=/host-output \
  -e BOMLENS_IMAGE_REF=ghcr.io/sktelecom/bomlens:<version> -e BOMLENS_IMAGE_DIGEST=sha256:... \
  ghcr.io/sktelecom/bomlens:<version>
```

| 필드 | 뜻 |
|---|---|
| `status` | `ok`, 또는 `reason`과 `detail`이 붙은 `unsupported`(`android-sdk-image`: Android SDK 이미지는 사용자가 빌드하며 발행하지 않음. `no-pinned-digest`: `docker/lib/cdxgen-images.json`에 1단계 이미지의 다이제스트가 없음). `unsupported`이면 단계가 없음 |
| `input.detected_ecosystem` | 1단계 이미지를 고른 언어 감지 결과 |
| `output_file` | 1단계가 쓰고 2단계가 읽는 SBOM 파일 이름 |
| `input_fingerprint` | 1단계가 읽는 입력을 sha256 값으로 나타낸 것([입력 지문](#입력-지문) 참고). `generate` 단계의 값과 같고, 단계가 없을 때도 여기에 있음 |
| `stages[]` | 순서대로 `generate`(1단계)와 `postprocess`(2단계) |

각 단계에는 `image`와 `image_digest`(1단계는 항상 다이제스트로 고정, 2단계는 `BOMLENS_IMAGE_REF`와 `BOMLENS_IMAGE_DIGEST`를 그대로 적음), `user`, `entrypoint`, `args`, `workdir`, `env`(설정할 이름과 값), `env_passthrough`(값이 있으면 호출자의 환경에서 그대로 넘길 이름), `network`(패키지 레지스트리 접속이 필요한지), `env_from_stage1`(2단계에 있으며, `BOMLENS_STAGE1_EXIT`처럼 1단계가 끝난 결과로 정할 이름과 각각 줄 값), `env_from_caller`(호출자가 자기 설정으로 정할 이름과 각각 줄 값), `on_exit`과 `on_kill`(1단계에 있으며, 끝났을 때와 강제로 멈췄을 때 할 일을 문장으로), `resources`(1단계에 있으며, 필요한 메모리 `memory_min`, `4g`), `mounts`가 있습니다. 마운트에는 `role`(`source`, `output`, 출력 폴더 안 경로를 `source`로 가진 `plan-file`, 선택 항목인 `guard-state`, 캐시(`cache-maven`, `cache-gradle`), 설정 파일(`maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `gradle-init`, `npm-userconfig`), 읽기 전용 선택 항목인 사용자의 Maven 로컬 저장소와 Gradle 폴더(`maven-repository`, `gradle-cache`, `gradle-wrapper`), 선택 항목인 `trivy-db`), `target`, `mode`가 있습니다. 데이터베이스(`db/trivy.db`)가 든 Trivy 캐시 폴더를 `trivy-db`로 읽기 전용 마운트하고 `GENERATE_SECURITY=true`를 주면(2단계 보고서 옵션은 이미지 참조 문서대로 호출자가 정함), 2단계는 그 데이터베이스를 내려받거나 갱신하거나 쓰지 않고 그대로 읽습니다. 그래서 네트워크 없이, 읽기 전용 루트로 실행됩니다. `trivy-db` 마운트에 데이터베이스가 없으면 `scan-security`가 그 사유로 실패하고, 데이터베이스가 `BOMLENS_TRIVY_DB_MAX_AGE_DAYS`일(7일)보다 오래됐으면 `degraded`(`unavailable`)로 기록합니다. 나이는 `db/metadata.json`의 `UpdatedAt`(데이터베이스를 만든 시각)부터 셉니다. 데이터베이스를 갱신하는 주기에 맞는 값을 넘기세요. 소스는 1단계에서만 쓰기 가능합니다. 해석기가 그 안에 lock 파일을 쓰고, 1단계가 끝날 때 트리를 원래대로 되돌립니다. 1단계가 강제 종료되면(메모리 부족, 시간 초과) 되돌리지 못합니다. 호출자의 폴더 하나를 `guard-state`로 마운트하고 스캔마다 고유한 `BOMLENS_GUARD_ID`를 넘겨 두면, 강제 종료 뒤 같은 1단계를 `BOMLENS_GUARD_RESTORE_ONLY=1`로 다시 실행해 소스를 되돌릴 수 있습니다. 두 단계 모두에 `HOST_UID`와 `HOST_GID`를 넘기면 단계가 쓴 파일이 root가 아니라 호출자 사용자 소유가 됩니다. 컨테이너가 uid 0을 다른 호스트 사용자에 대응시키는 사용자 네임스페이스(rootless 엔진이나 userns-remap)에서 실행되면 두 단계는 이 chown을 건너뛰고 소유자를 엔진이 대응시킨 그대로 둡니다. rootless 엔진에서는 엔진을 실행한 사용자가 소유자입니다. 2단계는 임의 사용자(`user`가 `null`이므로 호출자가 정함)와 읽기 전용 루트 파일시스템으로도 실행됩니다. 이때 쓰기 가능한 `$TMPDIR`(기본 `/tmp`, tmpfs)와 그 사용자가 쓸 수 있는 출력 폴더가 필요하며, 쓸 수 없는 홈 폴더는 그 아래에 마운트된 것이 없으면 `$TMPDIR` 안의 폴더로 바꿔 씁니다. `trivy-db` 마운트가 없으면 Trivy가 그곳에 수백 MB의 데이터베이스를 내려받는데, 메모리 기반 tmpfs에서는 이것이 메모리로 잡히므로 `trivy-db`를 마운트하세요. 1단계는 root로 실행합니다. 해석기가 패키지를 설치하고 소스에 파일을 쓰기 때문입니다. 1단계의 `env`는 Go 캐시도 `/tmp/sbomhome` 아래에 둡니다(`GOPATH=/tmp/sbomhome/go`, `GOMODCACHE=/tmp/sbomhome/go/pkg/mod`, `GOCACHE=/tmp/sbomhome/go-build`). 그래서 읽기 전용 루트 파일시스템에 쓰기 가능한 `/tmp`만 있어도, 이미지 기본값인 `/go/pkg`를 만들지 못해 실패하던 `go mod tidy`가 실행됩니다. `go.mod`가 요구하는 Go 툴체인은 `GOMODCACHE`로 내려받으며, `/tmp`가 메모리 기반이면 그 용량이 메모리로 계산됩니다. Go 캐시용 마운트 역할은 없습니다. 모듈 캐시를 스캔 사이에 유지하려면 직접 만든 폴더를 `/tmp/sbomhome/go`에 마운트하세요. `cache-maven`은 `.m2` 모양 폴더입니다(Maven 저장소는 `repository/`에 두고, `maven-settings`를 마운트하지 않으면 그 안의 `settings.xml`을 읽습니다). `cache-gradle`은 Gradle 사용자 홈입니다. 두 곳에는 사용자의 `~/.m2`나 `~/.gradle`이 아니라 엔진 전용 폴더를 마운트하세요. root 소유 파일이 생기면 그 사용자의 빌드가 깨질 수 있습니다. `HOST_UID`와 `HOST_GID`를 넘기면 1단계는 이 두 마운트에 쓴 파일을 그 사용자 소유로 돌려 놓습니다. 컨테이너 안의 chown이 효과를 내지 않는 마운트(예: macOS의 Colima 공유)는 임시 파일로 먼저 확인해 건너뜁니다. 사용자의 설정 파일은 각자의 역할로 읽기 전용 마운트합니다. 이 역할들의 경로는 캐시 폴더 밖이라 캐시 폴더 안에 마운트 지점이 생기지 않습니다. Maven은 `maven-settings`, `maven-settings-security`를 캐시 안의 설정 대신 읽고, Gradle 설정은 마운트된 자리에서 그대로 읽습니다. 1단계는 `$TMPDIR`(`/tmp`) 아래에 스캔 전용 Gradle 사용자 홈을 만들어 Gradle에 넘깁니다. 이 홈의 설정 파일은 마운트된 파일을, 데몬 폴더(`daemon`, 스캔 전용 홈에 둠)를 뺀 나머지 항목은 `cache-gradle`을 링크로 가리킵니다. 그래서 내려받은 파일은 그대로 `cache-gradle`에 쌓이고, 마운트된 파일은 그곳에 복사하지 않습니다. 스캔 전용 홈은 `caches` 폴더와 `caches/<Gradle 버전>` 폴더를 따로 두고, `cache-gradle`의 `caches`와 그 안 버전 폴더의 나머지 항목(`modules-2`, `transforms-*`, `caches/<버전>/transforms` 등, 스캔 시작 시점에 있는 것)은 링크합니다. 일부 항목은 스캔 전용 홈에 남습니다. 빌드 캐시(`caches/build-cache-*`)는 `org.gradle.caching=true`인 빌드에서도 스캔마다 빈 상태로 시작합니다. 설정 캐시 키(`caches/<버전>/cc-keystore`)는 스캔마다 새로 만듭니다. 스캔마다 홈 경로가 달라서 Gradle은 원래 다른 스캔의 설정 캐시 항목을 재사용하지 않습니다. init 스크립트를 마운트하면 Gradle이 컴파일한 빌드 스크립트와 init 스크립트(`caches/<버전>/groovy-dsl`, `caches/<버전>/kotlin-dsl`, `caches/jars-*`)도 스캔 전용 홈에 남으므로 프로젝트 자신의 빌드 스크립트까지 스캔마다 다시 컴파일합니다. `gradle.properties`만 마운트하면 이것들은 링크합니다. 스캔 중에 Gradle이 그 옆에 새로 만든 데이터 폴더는 끝날 때 `cache-gradle`에 같은 이름이 아직 없으면 그곳으로 복사합니다. `cache-gradle`에 이미 있는 설정 파일은 마운트된 파일 대신 쓰고, `init.d`는 양쪽 스크립트를 모두 씁니다. 스캔 전용 홈은 1단계가 끝나면 지웁니다. Gradle 설정 역할은 `cache-gradle`과 함께 쓰세요. CLI는 `${XDG_CACHE_HOME:-~/.cache}/bomlens/m2`와 `.../bomlens/gradle`(Windows는 `%LOCALAPPDATA%\bomlens\cache`)을 캐시로 마운트하고, `~/.m2/settings.xml`, `~/.m2/settings-security.xml`, `~/.gradle/gradle.properties`, `~/.gradle/init.gradle`, `~/.gradle/init.gradle.kts`, `~/.gradle/init.d`가 있으면 읽기 전용으로 마운트합니다. `maven-repository`는 사용자의 Maven 로컬 저장소(`~/.m2/settings.xml`의 `<localRepository>`, 없으면 `~/.m2/repository`)로, `/bomlens-settings/m2/repository`에 읽기 전용으로 마운트하며 CLI도 폴더가 있으면 그렇게 합니다. `pom.xml`이 있는 트리에서 1단계는 이 폴더를 Maven에 `-Dmaven.repo.local.tail`로(Maven 3.9 이상, 여기에는 쓰지 않음), cdxgen에 `MAVEN_CACHE_DIR`로 넘기고, 내려받을 저장소가 응답하지 않을 때만 Maven을 오프라인(`-o`)으로 실행합니다. 빈 마운트는 쓰지 않습니다. `BOMLENS_MAVEN_USER_REPOSITORY=false`를 주면 이 마운트를 쓰지 않습니다. `gradle-cache`는 사용자의 Gradle 의존성 캐시로, `modules-2`가 든 폴더(`$GRADLE_USER_HOME/caches`, 없으면 `~/.gradle/caches`)입니다. `gradle-wrapper`는 그 옆의 래퍼 배포본 폴더(`wrapper/dists`)입니다. 둘 다 읽기 전용으로 마운트하며, CLI도 폴더가 있으면 그렇게 합니다. 1단계는 `gradle-cache`를 Gradle의 읽기 전용 의존성 캐시로 읽고, 빌드의 저장소가 하나도 응답하지 않을 때만 Gradle을 `--offline`으로 실행합니다. 오프라인일 때 `cache-gradle`에 래퍼 배포본이 없으면 `gradle-wrapper`에서 복사합니다. `BOMLENS_GRADLE_USER_CACHE=false`를 주면 두 마운트를 쓰지 않습니다. 쓰기 가능한 `/tmp`(`HOME`이 가리키는 곳)가 있으면 읽기 전용 루트 파일시스템으로도 실행됩니다(계정의 `~/.gradle`에 쓸 수 없으면 Gradle 파일은 그곳에 둡니다).

2단계 이미지는 2단계에 어떤 옵션을 주든 `BOMLENS_IMAGE_REF`에 적은 이미지입니다. `DEEP_CVE=true`에는 grype가, `DEEP_LICENSE=true`에는 scancode가 필요하고 각각 `bomlens-deep-cve`와 `bomlens-deep-license` 이미지에만 들어 있으므로, 2단계를 그 이미지로 실행하고 `BOMLENS_IMAGE_REF`에도 그 이미지를 적습니다. 두 도구를 모두 가진 이미지는 없습니다. 둘 다 쓰려면 먼저 출력 폴더에 남은 이전 `<prefix>_scancode.json`을 지우고, deep-license 이미지에서 `/usr/local/lib/sbom/deep-license.sh /src /host-output/<prefix>_scancode.json`을 실행합니다(엔트리포인트 `bash`, 마운트는 같음, 파일 소유자를 내 사용자로 하려면 `HOST_UID`와 `HOST_GID`도 넘김). 이어서 2단계를 deep-cve 이미지로 `DEEP_LICENSE=true`와 함께 실행하면서 그 스크립트의 종료 코드를 `BOMLENS_DEEP_LICENSE_RC`로 넘기고, 필요하면 시작과 종료 시각을 `BOMLENS_DEEP_LICENSE_STARTED`와 `BOMLENS_DEEP_LICENSE_ENDED`(`YYYY-MM-DDTHH:MM:SSZ`)로 넘깁니다. 출력 폴더가 소스 트리 안에 있으면 `DEEP_LICENSE_EXCLUDE`에 그 폴더 이름을 적어(공백으로 구분한 폴더 이름, 어느 깊이에서든 제외) 라이선스 스캔이 결과 파일을 읽지 않게 합니다. 스크립트는 끝까지 마치지 못하면(종료 코드 0과 6 외) 출력 파일을 지우고, 2단계는 종료 코드가 0이나 6일 때만 그 파일을 남기고 그 밖에는 지운 뒤 종료 코드로 `deep-license` 단계를 기록합니다. CLI는 두 옵션을 함께 켜면 이렇게 실행합니다. 도구가 없는 이미지로 실행하면 결과 매니페스트가 그 단계(`deep-cve` 또는 `deep-license`)를 `skipped`(`not_installed`)로, 실행을 `succeeded_degraded`로 기록합니다. `DEEP_CVE=true`와 함께 `SECURITY_NVD_VERIFY=true`를 주면 2단계가 `NVD_API_KEY`를 읽으며, 계획은 이 이름을 값 없이 `env_passthrough`에 적습니다.

`MODE=PLAN`에 `CDXGEN_IMAGE_PREFIX`를 주면 1단계 이미지 이름을 레지스트리 미러 경로로 씁니다(예: `ghcr.io/cdxgen/` 대신 `registry.example/mirror/cdxgen/`). 다이제스트는 공개 이미지의 것을 그대로 쓰므로, 미러에는 다이제스트까지 같은 이미지가 있어야 합니다. pull-through 캐시이거나 모든 플랫폼을 복사한 미러(`skopeo copy --all`, `crane copy`)여야 합니다. `docker pull`, `docker tag`, `docker push`로 채운 미러는 한 플랫폼만 다른 다이제스트로 담으므로, 계획의 `image@image_digest`를 받으려 하면 "manifest unknown"으로 실패합니다.

CycloneDX 1.7 SBOM을 계획하려면 `MODE=PLAN`에 `CYCLONEDX_SPEC_VERSION`(`1.6`이 기본값, 또는 `1.7`. CLI의 `--spec-version`)을 줍니다. 계획은 이 값을 1단계에는 `build-prep.sh`의 마지막 인자로, 2단계에는 `env`의 `CYCLONEDX_SPEC_VERSION`으로 넘깁니다. 그래서 2단계의 대체 스캔(syft)도 같은 버전으로 쓰고, 2단계는 1.4, 1.5, 1.6으로 쓰인 SBOM을 1.7로 올립니다(1.3 이하는 버전을 그대로 둡니다). 이 값은 입력 지문(`CDX_SPEC_VERSION`)에도 들어갑니다. 다른 값을 주면 `MODE=PLAN`이 0이 아닌 코드로 멈춥니다.

`MODE=PLAN`은 계획을 썼으면 `ok`든 `unsupported`든 0으로 끝납니다. `unsupported` 계획은 결과 매니페스트에 `plan` 단계를 `skipped`로 기록하므로 실행은 `succeeded_degraded`입니다. 빈 소스(대개 컨테이너에 닿지 않은 마운트)는 0이 아닌 종료 코드로 거부합니다. 계획을 쓰기 전에 출력 폴더에서 이전 계획과 이전 실행의 1단계 산출물을 지웁니다. 2단계는 새 SBOM과 남은 SBOM을 구분할 수 없기 때문입니다. 1단계 이미지는 이 BomLens 릴리스가 시험한 cdxgen 태그로 고정되어 있어, `CDXGEN_TAG`를 바꾸면 언어 이미지는 `unsupported`(`no-pinned-digest`)가 됩니다. 고정 목록에 없는 이미지를 `CDXGEN_JAVA_IMAGE`로 지정해도 마찬가지입니다. Java 소스는 Gradle 툴체인과 래퍼 버전에 맞는 고정된 Java 이미지(Java 8, 11, 17, 21, 24, 25)를 받습니다([Java (Gradle)](ecosystems.ko.md#java-gradle) 참고). 툴체인의 JDK가 없어 Gradle이 실패해도 계획을 실행하는 쪽에서는 다른 Java 이미지로 다시 실행하지 않습니다.

계획의 1단계는 govulncheck를 실행하지 않으므로 이 경로에서는 Go 소스 도달성을 판정하지 않습니다. `REACHABILITY=true`를 주면 2단계는 `reachability` 단계를 `skipped`(`no_input`)로 기록합니다.

2단계는 1단계 종료 코드와 관계없이 실행하고, 그 코드를 `BOMLENS_STAGE1_EXIT`로, 1단계 컨테이너가 메모리 부족으로 종료됐으면 `BOMLENS_STAGE1_OOM`에 `true`를, 출력 폴더에 저장한 1단계 로그의 파일 이름을 `BOMLENS_STAGE1_LOG`로 넘깁니다. 1단계가 실패했거나 SBOM을 남기지 않았으면 2단계가 syft로 소스를 대신 스캔하고(직접 의존성만), 사유를 `bomlens:sbom-tool-degraded`(`oom`, `disk-space`, `tls-trust`, `registry-auth`, `npmrc-refused`, `network`, `cdxgen-crash`, `cdxgen-unavailable`)에 적으며, 결과 매니페스트는 `generate`를 `degraded`(`fallback`)로 기록합니다. CLI와 같은 동작입니다. 1단계를 실행하지 않는 `unsupported` 계획에서는 SBOM 없이 `BOMLENS_STAGE1_EXIT=127`(또는 `BOMLENS_STAGE1_REASON=cdxgen-unavailable`)을 넘기면 사유가 `cdxgen-unavailable`이 됩니다. `tls-trust`는 패키지 저장소의 TLS 인증서를 신뢰하지 못했다는 뜻이고, `registry-auth`는 저장소가 로그인을 거부했다(HTTP 401 또는 403)는 뜻입니다. 둘 다 1단계 로그로 판단하며 `network`보다 먼저 확인합니다. `npmrc-refused`는 lock 파일이 없는 폴더에서 프로젝트의 `.npmrc`에 cdxgen이 허용하지 않는 값(프록시, CA, `strict-ssl`, `prefix` 값 등)이 있어 cdxgen이 패키지 설치를 거부했다는 뜻이며, 1단계 로그에서 읽는 다른 사유보다 먼저 확인합니다. 이 사유는 프로젝트 자체의 `.npmrc`에 관한 것이며, 호출자가 넘긴 `npm-userconfig` 파일의 거부는 `caller_config`에 따로 기록됩니다([npm 사용자 설정](#npm-사용자-설정)).

## 호출자 설정

1단계에 설정 파일을 마운트한 호출자(`maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `gradle-init`, `npm-userconfig` 역할)는 결과 매니페스트의 `caller_config`로 1단계가 파일마다 어떻게 처리했는지 알 수 있습니다. 그래서 빠졌거나 쓰이지 않은 파일이 컴포넌트가 적은 SBOM으로만 드러나지 않습니다. 1단계는 이 기록을 출력 폴더의 `bomlens-stage1-config.json`에 쓰고, 2단계가 매니페스트에 옮긴 뒤 파일을 지웁니다. 2단계는 `BOMLENS_STAGE1_EXIT`를 받았고 `BOMLENS_STAGE1_REUSED`는 받지 않았을 때만 이 파일을 읽습니다. 이전 1단계가 남긴 기록은 읽지 않고 지웁니다. `MODE=PLAN`도 출력 폴더에 남은 기록을 지웁니다.

```json
"caller_config": {
  "required": false,
  "entries": [
    {"role": "maven-settings", "status": "applied", "reason": null},
    {"role": "maven-settings-security", "status": "not_found", "reason": null},
    {"role": "gradle-properties", "status": "ignored", "reason": "already-present"},
    {"role": "gradle-init", "path": "init.d/repos.gradle", "status": "applied", "reason": null}
  ]
}
```

두 단계의 `env_from_caller`에 모두 적힌 설정 두 가지를 함께 씁니다. 두 단계에 같은 값을 줍니다.

- `BOMLENS_CALLER_CONFIG_ROLES`: 마운트한 역할을 공백으로 구분해 적습니다. 여기에 적은 역할의 파일을 1단계가 찾지 못하면 `not_found`로 기록합니다. 이 설정이 없으면 1단계가 찾은 파일만 기록합니다.
- `BOMLENS_REQUIRE_CALLER_CONFIG=true`(또는 `1`): 적용되지 않은 파일이 확인되는 즉시 1단계가 종료 코드 78로 멈춥니다. 그때 판단할 수 있으면 해석 도구를 실행하기 전에 멈춥니다. 2단계는 `caller-config` 단계를 `failed`(`not_applied`)로 기록하고, 매니페스트만 읽는 대체 스캔을 하지 않고 1로 끝납니다. 이 설정이 없으면 아무것도 멈추지 않고 `required`는 `false`입니다.

이 기록은 1단계가 스스로 남긴 보고이고 빌드도 같은 폴더에 씁니다. 그래서 2단계는 `required`를 기록뿐 아니라 자기 환경 변수에서도 읽습니다. 2단계에 `BOMLENS_REQUIRE_CALLER_CONFIG`를 주고 `BOMLENS_CALLER_CONFIG_ROLES`에 역할이 있거나 기록이 있으면, 다음 경우에도 실행이 `not_applied`로 실패합니다. 1단계가 이번에 실행되지 않은 경우(`BOMLENS_STAGE1_REUSED`이면 `detail`이 "the record of a reused stage 1 cannot be checked", `BOMLENS_STAGE1_EXIT`가 없거나 `BOMLENS_DETECTION=static`이면 "stage 1 did not run"), 1단계가 기록을 쓰지 않은 경우, 기록이 올바르지 않은 경우, 기록에 `"required": false`가 적힌 경우(이때 기록은 매니페스트에 넣지 않습니다), `BOMLENS_CALLER_CONFIG_ROLES`에 적은 역할이 기록에 없는 경우(단계의 `detail`에 `<역할>: not reported`)입니다. 역할도 기록도 없으면 확인할 것이 없으므로 설정이 없을 때와 똑같이 실행됩니다. 1단계의 복원 전용 실행(`BOMLENS_GUARD_RESTORE_ONLY`)은 기록을 쓰지 않고 아무것도 강제하지 않습니다. 빌드를 실행한 1단계가 다른 값으로 기록을 고쳐 쓸 수는 있습니다. 기록은 빌드가 남긴 내용이지 바깥에서 확인한 결과가 아닙니다.

`entries[]`에는 파일마다 항목이 하나씩, 1단계가 처리한 순서대로 들어갑니다. `role`, `status`, `reason`(`null` 또는 아래 값)이 있고, `gradle-init` 폴더의 파일이면 `path`(`init.d/<이름>`)도 있습니다. Gradle은 그 폴더의 `*.gradle`과 `*.gradle.kts` 파일만 실행하므로 이 파일만 적고, 폴더 안의 폴더는 건너뜁니다. 모르는 상태나 사유는 적용되지 않은 것으로 봅니다.

| `status` | 뜻 | `reason` |
|---|---|---|
| `applied` | 1단계가 사용함. Maven 설정은 1단계가 실행하는 모든 Maven에 넘기고, Gradle 설정은 첫 Gradle 실행 전에 스캔 전용 Gradle 사용자 홈에 링크하고, npm 사용자 설정은 npm과 pnpm에 넘깁니다(`NPM_CONFIG_USERCONFIG`) | |
| `not_used` | 트리에 이 파일을 읽는 빌드가 없음. 실패가 아니며 `BOMLENS_REQUIRE_CALLER_CONFIG`가 있어도 같습니다 | `no-gradle-build`: 최상위 `build.gradle(.kts)`나 `settings.gradle(.kts)`가 없거나 `BOMLENS_BUILD_TOOL=maven`. `no-maven-build`: 트리에 `pom.xml`이 없거나, 둘 다 있는 최상위에서 Maven 대신 Gradle을 고름. `no-npm-build`: 트리(`node_modules` 밖)에 `package.json`이 없음 |
| `not_found` | `BOMLENS_CALLER_CONFIG_ROLES`에 적었는데 역할의 대상 경로에 파일이 없음 | `empty-folder`: `gradle-init` 폴더에 `*.gradle`이나 `*.gradle.kts` 파일이 없음 |
| `unreadable` | 대상 경로에 있지만 1단계가 읽을 수 있는 파일이 아님 | `not-a-file`(`gradle-init`은 `not-a-folder`), `no-read-permission` |
| `ignored` | 찾았고 읽을 수 있지만 쓰지 않음 | `already-present`: Gradle 사용자 홈에 같은 이름의 사용자 파일이 있어 그 파일을 씀, `home-not-writable`, `link-failed`: 스캔 전용 Gradle 홈을 만들지 못했거나 파일을 링크하지 못함, `not-reached`: 1단계가 Gradle 단계 전에 멈춤, `project-npmrc-insecure-registry`, `project-npm-unresolved`, `project-pnpm-tls`, `project-pnpm-unverified`, `no-ca-bundle`: 프로젝트의 npm이나 pnpm 설정, 또는 이미지 때문에 npm 사용자 설정을 쓰지 않음([npm 사용자 설정](#npm-사용자-설정)) |
| `refused` | 내용이 검사에서 거부되어 1단계가 쓰지 않음. 이 상태는 `npm-userconfig`와, 이미지 스캔의 `registry-auth`만 냅니다([npm 사용자 설정](#npm-사용자-설정), [레지스트리 인증 정보](#레지스트리-인증-정보)) | `npmrc-unscoped-token`, `npmrc-strict-ssl-off`, `npmrc-tls-override`, `npmrc-registry-insecure`, `npmrc-proxy`, `npmrc-registry-invalid`, `npmrc-auth-invalid`, `npmrc-unsupported-key`, `registry-auth-*` 사유 |
| `not_mounted` | 1단계에 닿지 않음. 1단계가 시작하지 못했을 때 엔진 실행기가 기록합니다 | `mount-problem`: 볼륨이 준비되지 않아 플랫폼이 1단계를 포기했을 때, 쿠버네티스 Secret에서 마운트한 역할(Secret이나 그 키가 없을 수 있음). `stage1-not-started`: 그 밖의 역할과 다른 시작 오류. `plan-unsupported`(1단계를 실행하지 않음) |

컨테이너를 직접 실행하는 호출자도 1단계가 시작하지 못했으면 2단계 전에 출력 폴더에 기록(`{"version": 1, "required": <bool>, "entries": [...]}`)을 써서 `not_mounted`를 같은 방식으로 남길 수 있습니다. 2단계는 위 표의 필드와 값만 받습니다.

### npm 사용자 설정

`npm-userconfig` 역할은 npm 사용자 설정 파일(사용자가 홈 폴더에 두는 `.npmrc`)이며, `/bomlens-settings/npm/npmrc`에 읽기 전용으로 마운트합니다. 로그인이 필요한 레지스트리에서 패키지를 받는 프로젝트에 씁니다. 1단계는 파일을 검사하고, 받아들이면 `NPM_CONFIG_USERCONFIG`를 그 경로로 설정합니다. npm이 이 값을 읽습니다. build-prep이 직접 실행하는 npm과 cdxgen이 실행하는 npm 설치가 이 변수를 물려받습니다. pnpm은 `PNPM_CONFIG_NPMRC_AUTH_FILE`이 없으면 `NPM_CONFIG_USERCONFIG`가 가리키는 파일에서 인증 정보를 읽는다고 문서에 밝히고 있습니다. 1단계는 Yarn에는 아무것도 지정하지 않으며, 이 문서는 Yarn이 무엇을 읽는지 다루지 않습니다. 파일은 복사하지 않으므로 캐시 마운트에도 소스 트리에도 남지 않습니다.

프로젝트 자체의 `.npmrc`와 `pnpm-workspace.yaml`은 검사하지 않고 npm과 pnpm도 그대로 읽지만, npm 사용자 설정을 적용하는 동안에는 파일 내용과 상관없이 모든 스캔에서 그 안의 TLS 설정과 프록시 설정이 적용되지 않습니다. npm은 환경 변수(`npm_config_*`)를 프로젝트의 `.npmrc`보다 우선하고, pnpm은 `pnpm_config_*`를 프로젝트의 `.npmrc`와 `pnpm-workspace.yaml`보다 우선합니다. 1단계는 두 도구 모두에 환경 변수로 다음 값을 지정합니다. `strict-ssl`은 `true`, `proxy`와 `https-proxy`, (pnpm의) `http-proxy`는 `null`입니다. `null`이면 설정이 없을 때처럼 `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`에서 프록시를 읽습니다. `noproxy`(pnpm의 `noProxy`)는 `NO_PROXY` 값이고, `NO_PROXY`가 비어 있으면 어떤 호스트와도 맞지 않는 `.invalid`입니다. npm에는 `cafile`도 스캔이 신뢰하는 CA 묶음(`BOMLENS_EXTRA_CA_CERTS`를 더한 묶음, 없으면 이미지의 시스템 묶음에 `NODE_EXTRA_CA_CERTS`를 더한 것)의 사본으로 지정하며, npm은 이 값을 프로젝트의 `ca`나 `cafile` 대신 씁니다. pnpm은 `cafile`을 `.npmrc` 파일에서만 읽고 환경 변수에서는 읽지 않으므로, pnpm에는 프로젝트의 `ca`나 `cafile`을 바꿔 줄 수 없습니다.

그 환경을 지정한 상태에서 1단계는 npm에 해석 결과를 묻습니다. 스캔 루트와, 트리에서 `node_modules`와 `.git` 밖에 `.npmrc`가 있는 모든 폴더에서 `npm config list --json`을 실행하면, npm이 그곳에서 읽는 설정(프로젝트의 `.npmrc`, npm 사용자 설정, 이미지 자체 설정, `npm_config_*` 환경 변수)을 npm 자신의 따옴표 처리, 이스케이프 해석, `${VAR}` 치환을 거친 값으로 알려 줍니다. pnpm에는 같은 방법으로 물을 수 없습니다. 이미지의 `pnpm`은 실행 전에 pnpm을 내려받는 corepack 래퍼이기 때문입니다. 그래서 pnpm이 설치할 수 있는 트리(`pnpm-lock.yaml`, `pnpm-workspace.yaml`, `node_modules/.pnpm`이 있거나 `package.json`에 pnpm이 나옴)에서는 1단계가 프로젝트의 `.npmrc`와 `pnpm-workspace.yaml`을 직접 읽되, 가장 단순한 형태만 받아들입니다. `pnpm-workspace.yaml`에는 단순한 항목으로 된 `packages:` 목록만 둘 수 있고, `.npmrc`에는 빈 줄과 주석 말고는 출력 가능한 ASCII로 된 `key=value` 줄만 둘 수 있습니다. 이 줄에는 `\`, `{`, `}`, `?`, `$`를 쓸 수 없고 키에는 따옴표도 쓸 수 없습니다. 다음 중 하나에 해당하면 npm 사용자 설정을 쓰지 않고 `ignored`로 기록합니다.

- `project-npmrc-insecure-registry`: npm이 해석한 `registry`나 `@scope:registry`가 npm 사용자 설정에 인증 정보가 있는 호스트를 `http://`로 가리킴(npm이 인증 정보를 암호화하지 않고 보내게 됨). pnpm이 설치할 수 있는 트리에서는 단순한 줄이나 `pnpm_config_*` 변수가 그런 호스트를 그렇게 가리키는 경우도 포함합니다.
- `project-npm-unresolved`: npm이 해석한 설정을 알려 주지 않음(실패하거나 JSON이 아닌 내용을 출력함).
- `project-pnpm-tls`: pnpm이 설치할 수 있는 트리에서 단순한 줄이 `ca`나 `cafile`을 지정함(`//host/:ca`, `//host/:cafile`처럼 레지스트리 하나에 대한 지정 포함). `pnpm_config_ca`나 `pnpm_config_cafile`이 설정된 경우도 같습니다.
- `project-pnpm-unverified`: pnpm이 설치할 수 있는 트리에서 `.npmrc`나 `pnpm-workspace.yaml`에 위의 단순한 형태가 아닌 내용(플로 매핑, 따옴표나 복합 키, 이스케이프, `${...}`, 그 밖의 설정)이 있음.
- `no-ca-bundle`: 이미지에 npm에 줄 CA 묶음이 없음.

npm이 알려 준 설정은 읽기만 하고 로그에 남기지 않습니다. 로그에는 프로젝트에서 찾은 TLS와 프록시 키 이름만 남기고 값은 남기지 않으며, 파일을 쓰면 `applied`로 기록합니다.

1단계는 Maven과 Gradle 빌드에서처럼 프로젝트 자체의 빌드 코드를 실행할 수 있고, 그 코드는 마운트한 파일을 읽을 수 있습니다. cdxgen은 npm, pnpm, yarn 설치를 `--ignore-scripts`로 실행하고 pnpm에는 `--ignore-pnpmfile`도 붙이지만, Rush 프로젝트의 `rush install`과 같은 트리에 있는 다른 생태계의 빌드 도구는 막지 않습니다. 그 프로젝트의 스캔에 쓸 인증 정보만 마운트합니다.

파일에 넣는 인증 정보는 그 정보를 보낼 레지스트리를 `//host/` 키로 밝혀야 합니다. `//npm.example.com/:_authToken`, `//npm.example.com/:_auth`, `//npm.example.com/:username`, `//npm.example.com/:_password`가 그런 키입니다(`//npm.example.com:8443/repo/:_authToken`처럼 호스트 뒤에 포트와 경로를 붙일 수 있습니다). `email`과 `always-auth`도 같은 방식으로 쓸 수 있습니다. npm은 이런 인증 정보를 프로젝트의 `.npmrc`가 어느 레지스트리를 가리키든 그 호스트에만 보냅니다. 이 밖에 `registry`와 `@scope:registry`(로그인 정보가 없는 `https://` URL), 그리고 npm의 의존성 해석 방식만 바꾸는 설정을 쓸 수 있습니다. 해당 설정은 `always-auth`, `email`, `fetch-retries`, `fetch-retry-factor`, `fetch-retry-mintimeout`, `fetch-retry-maxtimeout`, `fetch-timeout`, `maxsockets`, `prefer-offline`, `prefer-online`, `legacy-peer-deps`, `strict-peer-deps`, `auto-install-peers`, `engine-strict`, `audit`, `fund`, `update-notifier`, `progress`, `loglevel`, `save-exact`, `save-prefix`, `strict-ssl=true`입니다. 줄은 npm이 읽는 방식대로 CR이나 LF에서 끝나며, 빈 줄과 주석(`;`, `#`)은 건너뜁니다. 그 밖의 줄이 하나라도 있으면 파일 전체를 거부합니다. 역할은 파일에 든 내용 가운데 아래 표에서 가장 위에 있는 사유와 함께 `refused`로 기록하고, 파일은 쓰지 않으며, 로그에는 사유만 남기고 키나 값은 남기지 않습니다.

| `reason` | 파일에 든 내용 |
|---|---|
| `npmrc-unscoped-token` | `//host/` 접두어가 없는 `_authToken`, `_auth`, `username`, `_password`. npm이 프로젝트가 지정한 아무 레지스트리에나 보낼 수 있습니다 |
| `npmrc-strict-ssl-off` | `true`가 아닌 `strict-ssl` |
| `npmrc-tls-override` | `ca`, `cafile`, `cert`, `key`. TLS를 검사하는 프록시의 CA 묶음은 대신 `BOMLENS_EXTRA_CA_CERTS`로 줍니다 |
| `npmrc-proxy` | `proxy`, `https-proxy`, `http-proxy`, `noproxy`, `no-proxy`. 프록시는 대신 `HTTPS_PROXY`와 `NO_PROXY`로 줍니다 |
| `npmrc-registry-insecure` | `http://`를 쓰는 `registry`나 `@scope:registry`. 인증 정보를 암호화하지 않고 보내게 됩니다 |
| `npmrc-registry-invalid` | `https://` URL이 아니거나, 로그인 정보가 들었거나, 환경 변수를 가리키는 `registry`나 `@scope:registry` |
| `npmrc-auth-invalid` | `user:password`(양쪽 모두 비어 있지 않음)를 base64로 인코딩한 값이 아닌 `//host/:_auth`. npm과 pnpm이 쓸 수 없습니다 |
| `npmrc-unsupported-key` | 그 밖의 키, `[section]`, 환경 변수(`${...}`)를 가리키는 키, 출력 가능한 ASCII와 탭 밖의 바이트가 든 줄(파일 맨 앞의 바이트 순서 표시는 제외), 위에 없는 `//host/` 키(`certfile` 등) |

`BOMLENS_REQUIRE_CALLER_CONFIG`를 주면, 거부된 파일은 적용되지 않은 다른 파일과 마찬가지로 1단계를 멈추고(종료 코드 78) 실행을 실패로 끝냅니다. 값에는 환경 변수를 쓸 수 있고(`//npm.example.com/:_authToken=${NPM_TOKEN}`), npm이 1단계의 환경에서 값을 채웁니다. 하지만 1단계는 실행 계획에 적힌 변수만 받으므로 토큰은 파일에 직접 넣습니다.

저장하는 1단계 로그는 호출자가 쓰는 파일(`BOMLENS_STAGE1_LOG`)이므로 가리는 일도 호출자 몫입니다. [엔진 실행기](engine-runner.ko.md#1단계-로그)는 파일을 쓰기 전에 가립니다. CLI도 보관하는 사본을 같은 방식으로 가립니다.

### 레지스트리 인증 정보

로그인이 필요한 레지스트리의 이미지를 스캔할 때(`MODE=IMAGE`) 인증 정보는 Docker 설정 파일 `config.json`으로 받고, 그 경로는 `BOMLENS_REGISTRY_AUTH_FILE`에 적습니다. [엔진 실행기](engine-runner.ko.md#이미지-스캔의-레지스트리-인증-정보)는 `registry-auth` 역할을 `/bomlens-settings/registry/config.json`에 읽기 전용으로 마운트하고 이 변수를 정합니다. 인증 정보 자체는 환경 변수에 넣지 않습니다. 엔진은 이미지를 읽기 전에 파일을 검사합니다. 검사를 통과하면 syft의 이미지 읽기와 Trivy의 이미지 읽기(`os-licenses`)를 시작할 때마다 `DOCKER_CONFIG`를 파일이 있는 폴더로 정합니다. 두 도구는 그 폴더의 `config.json`만 읽습니다. 다른 단계는 `DOCKER_CONFIG`를 받지 않으므로 취약점 스캔, 보강 단계의 조회 등 네트워크에 접속하는 다른 작업은 인증 정보를 보내지 않습니다. 컨테이너가 실행되는 동안에는 마운트를 뗄 수 없으므로 파일은 실행이 끝날 때까지 읽기 전용으로 마운트되어 있습니다. 이미지 스캔의 어떤 단계도 이미지 안의 코드를 실행하지 않고, 엔진은 파일을 어디에도 복사하지 않습니다.

결과는 `caller_config`에 역할이 `registry-auth`인 항목 하나로 적습니다.

```json
"caller_config": {
  "required": false,
  "entries": [
    {"role": "registry-auth", "status": "applied", "reason": null, "hosts": ["index.docker.io", "registry.example.com"]}
  ]
}
```

`hosts`는 파일을 적용했을 때만 있고, 파일에 인증 정보가 있는 레지스트리 호스트를 적습니다. `auths`의 키에서 스킴과 경로를 뺀 값을 소문자로 적습니다. syft와 Trivy는 Docker Hub의 인증 정보를 `docker login`이 쓰는 키인 `https://index.docker.io/v1/`에서 찾고, `index.docker.io` 키에서는 찾지 않습니다. 기록에는 둘 다 `index.docker.io`로 적습니다. 사용자 이름과 인증 정보는 매니페스트, 로그, 출력 어디에도 쓰지 않습니다. `applied`는 파일을 syft와 Trivy에 넘겼다는 뜻입니다. 레지스트리가 로그인을 받아들이지 않았다면 `input.image.read_error`가 `registry-auth-denied`로 알려 줍니다. `not_found`는 경로에 파일이 없는 경우이고, `unreadable`은 파일이 아니거나(`not-a-file`) 읽을 수 없는 경우(`no-read-permission`)입니다. 키는 syft와 Trivy가 읽는 대로 대소문자와 상관없이 비교합니다. `auths`의 항목은 `auth`(`user:password`의 base64), `username`과 `password`, `identitytoken`, `registrytoken` 중 하나가 있을 때 인정하고, 빈 항목은 건너뜁니다.

| `reason`(`refused`) | 파일 상태 |
|---|---|
| `registry-auth-file-name` | 이름이 `config.json`이 아님. syft와 Trivy는 `DOCKER_CONFIG`가 가리키는 폴더에서 이 이름만 읽습니다 |
| `registry-auth-too-large` | 1 MiB를 넘음 |
| `registry-auth-not-json` | JSON 객체 하나가 아님 |
| `registry-auth-key-conflict` | 한 객체 안에 대소문자만 다른 키가 둘 있거나 같은 키가 두 번 나옴. syft와 Trivy는 대소문자와 상관없이 키를 필드에 맞추고, 두 키 중 나중 것을 쓰거나 두 객체를 합치므로 검사한 대로 읽히지 않습니다 |
| `registry-auth-key-non-ascii` | 객체 키에 ASCII가 아닌 문자가 있음. Go는 그중 일부(`ſ`, 켈빈 기호 등)를 ASCII 글자로 맞추므로 그런 키가 필드로 읽힐 수 있습니다 |
| `registry-auth-creds-store` | 키의 대소문자와 상관없이 `credsStore`가 있음(`CredsStore`도 해당) |
| `registry-auth-cred-helpers` | 키의 대소문자와 상관없이 `credHelpers`가 있음 |
| `registry-auth-no-auths` | `auths` 객체가 없거나 비어 있음. `kubernetes.io/dockercfg` Secret의 키인 `.dockercfg` 파일은 호스트를 최상위에 두므로 이 사유로 거부됩니다 |
| `registry-auth-host-invalid` | `auths`의 키가 레지스트리 호스트(`[scheme://]host[:port][/path]`)가 아님 |
| `registry-auth-auth-invalid` | `auth`가 두 부분이 모두 비어 있지 않은 `user:password`의 base64가 아님 |
| `registry-auth-no-credentials` | 인증 정보가 있는 `auths` 항목이 없음 |

`credsStore`와 `credHelpers`는 syft와 Trivy가 인증 정보를 얻으려고 실행할 자격 증명 도우미 프로그램(`docker-credential-<이름>`)을 가리킵니다. 이미지에는 그런 프로그램이 없고, 스캔이 파일에 적힌 프로그램을 실행해서도 안 되므로 이런 파일은 일부만 쓰지 않고 통째로 거부합니다. 도우미를 설정하지 않은 `docker login`이 쓰는 방식, 그리고 `kubernetes.io/dockerconfigjson` Secret이 담는 방식대로 인증 정보를 `auths`에 직접 적습니다.

적용되지 않은 파일은 그 사실을 기록하고, 이미지는 인증 정보 없이 읽습니다. 로그인이 필요한 레지스트리는 이 읽기를 거부합니다. `BOMLENS_REQUIRE_CALLER_CONFIG=true`(또는 `1`)를 주면 syft를 실행하기 전에 실행을 멈춥니다. `caller-config` 단계는 `failed`(`not_applied`, `detail`은 `registry-auth: refused (registry-auth-creds-store)` 같은 형태)이고, `required`는 `true`이며, 종료 코드는 1입니다. 이 설정을 주고 파일을 적용했다면 `caller-config`는 `ok`입니다.

Docker 소켓을 마운트한 CLI 스캔에서는 syft가 일반 이미지 이름을 데몬에서 읽고, 데몬은 자기 로그인 정보로 이미지를 받습니다. 이때 파일은 레지스트리에서 직접 읽을 때만 쓰입니다. 엔진 실행기는 소켓을 마운트하지 않으므로 실행기의 이미지 스캔은 항상 레지스트리에서 읽습니다.

## 입력 지문

계획의 `generate` 단계에는 `input_fingerprint`가 있습니다. 소스 트리 전체와 1단계를 실행하는 데 쓰이는 파일과 설정에 대한 sha256입니다. 이 값이 1단계가 종료 코드 0으로 끝난 이전 스캔의 `sha256`과 같으면 1단계를 건너뛰고, 그 스캔의 1단계 산출물을 2단계에 대신 줄 수 있습니다. 출력 폴더에 SBOM(`output_file`, 있었다면 `_conda.cdx.json`도)을 두고, 그 종료 코드를 `BOMLENS_STAGE1_EXIT`로, 로그를 `BOMLENS_STAGE1_LOG`로 넘기며, `BOMLENS_STAGE1_REUSED=1`을 함께 넘깁니다. 종료 코드 0으로 끝난 1단계만 다시 쓰고, 실패한 1단계는 다시 실행합니다. 2단계는 항상 실행합니다. 소스 파일의 라이선스 검사, 레지스트리 조회, 버전 노후도, 취약점은 1단계만이 아니라 파일 내용과 실행 시점에 따라 달라지기 때문입니다. 그래서 `--deep-license`를 켠 채로도 다시 쓸 수 있습니다.

지문은 판단이 어려우면 다시 쓸 수 없다고 봅니다. 1단계가 같은 결과를 낼지 검사로 확인할 수 없으면 `reusable`은 `false`입니다.

```json
{"algorithm": "bomlens-input-1", "sha256": "9e61...", "reusable": true, "reasons": [],
 "components": [{"kind": "file", "name": ".", "sha256": "a729...", "count": 1840}, ...]}
```

| 필드 | 뜻 |
|---|---|
| `algorithm` | `bomlens-input-1`. `sha256`과 함께 비교함. 알고리즘이 다른 두 값은 같은 값으로 보지 않음 |
| `sha256` | 지문. `reusable`이 `false`이면 `null` |
| `reusable` | 이 입력에 대한 1단계 결과를 다시 쓸 수 있는지 |
| `reasons` | `reusable`이 `false`일 때 그 사유(아래). 사유마다 한 항목 |
| `components` | 입력 하나하나를 `kind`(`file`, `engine`, `image`, `setting`), `name`, `sha256`으로 나타냄. 값은 항상 sha256으로만 적음 |

구성 요소는 종류와 이름 순서로 정렬합니다.

- `file`: 소스 트리 전체를 `.`이라는 이름의 구성 요소 하나로 적습니다. 1단계는 종류를 지정하지 않고 트리 전체에서 cdxgen을 실행하며, cdxgen은 여러 종류의 파일(자체 설정 파일 `.cdxgenrc`, 압축 파일, 설치된 패키지의 메타데이터, 여러 도구의 빌드 파일)을 읽습니다. 그래서 이름이 `.git`인 폴더나 파일(워크트리의 `.git` 파일에는 절대 경로가 들어 있음)을 뺀 모든 파일을 넣습니다. 그 밖에는 건너뛰는 폴더가 없어서 `node_modules`, `vendor`, 가상 환경, 숨김 폴더, 배포하지 않는 폴더도 해시에 들어갑니다. `sha256`은 파일마다 한 줄씩 `<경로><탭><모드><탭><내용의 sha256>`을 적고, 소스 기준 상대 경로를 바이트 순서(`LC_ALL=C`)로 정렬해 계산합니다. `<모드>`는 실행할 수 있는 파일이면 `755`, 아니면 `644`이며(모드만 바뀌어도 값이 바뀝니다. build-prep은 `./gradlew`를 실행할 수 없을 때 셸로(첫 줄에 bash가 있으면 `bash`, 아니면 `sh`) 실행하므로 이제 이 모드에 의존하지 않습니다), 링크이면 앞에 `l`이 붙어 링크와 사본이 구분됩니다. `count`는 파일 수입니다. lock 파일뿐 아니라 README나 소스 파일이 바뀌어도 값이 바뀌고, `.git`이 바뀌면 바뀌지 않습니다. 링크는 소스 안의 일반 파일을 가리킬 때만 따라갑니다. 해시를 낼 수 없는 경로(읽을 수 없는 파일이나 폴더, 끊어졌거나 소스 밖을 가리키는 링크, 폴더 링크, FIFO나 소켓이나 장치 파일, 탭이나 줄바꿈이 든 이름)는 `sha256`이 `null`인 `file` 구성 요소로 따로 적고, 그러면 트리의 `sha256`도 `null`이 됩니다. 그래서 설치된 pnpm `node_modules`(폴더 링크로 이루어짐)나 가상 환경(링크가 소스 밖을 가리킴)이 있는 트리는 다시 쓸 수 없습니다. 파일과 폴더를 합쳐 `BOMLENS_FINGERPRINT_MAX_FILES`개(200000) 넘게 보거나 `BOMLENS_FINGERPRINT_TIMEOUT`초(300)가 지나면 순회를 멈추며, 이때 구성 요소에 `truncated: true`가 붙고 `sha256`은 `null`입니다. 아래 검사까지 포함한 계산 전체는 그 한도에서 30초가 더 지나면 멈추며, 이때 지문은 구성 요소 없이 `unhashable-input`인, 다시 쓸 수 없는 값이 됩니다. 검사는 파일을 4 MiB까지만 읽습니다. 그보다 큰 매니페스트, lock 파일, Go 소스는 판단할 수 없으므로 값이 `unhashable-input`이 됩니다(해시는 끝까지 냄). CLI 소스 스캔의 결과 매니페스트에서는 그 실행의 출력 폴더가 소스 안에 있으면(기본값) 그 실행의 결과가 들어 있으므로 순회에서 뺍니다. 다만 이때 값은 다시 쓸 수 없습니다(`unhashable-input`이며, 그 폴더를 `sha256`이 `null`인 구성 요소로 적음). 1단계가 그 폴더를 비우기 전에 실행되어 이전 실행의 파일을 읽었을 수 있기 때문입니다. CLI 경로에서 다시 쓸 수 있는 값을 얻으려면 출력 폴더를 소스 밖에 두세요(`--output-dir`).
- `engine`: 1단계가 BomLens에서 가져와 실행하는 파일의 내용을 sha256으로 적습니다. `build-prep.sh`, `identify-conda.py`, `read-python-venv.py`, 그리고 1단계의 인자와 환경을 정하는 파일로, 계획에서는 `make-plan.sh`입니다. CLI 소스 스캔의 결과 매니페스트에서는 그 파일이 `bomlens.sh`이고, `build-prep.sh`, `identify-conda.py`, `read-python-venv.py`는 CLI가 마운트한 CLI 쪽 사본입니다. 그래서 CLI의 값은 다른 CLI의 값과만 비교할 수 있습니다.
- `image`: 1단계 이미지의 다이제스트인 `stage1`과, `BOMLENS_IMAGE_DIGEST`인 `bomlens`입니다(넘기지 않으면 `null`이며, 이 다이제스트가 대신하던 파일은 이미 `engine` 구성 요소에 있음). CLI 스캔은 1단계 이미지를 받아 온 다이제스트를 기록하며, 로컬에서 빌드한 이미지에는 다이제스트가 없습니다.
- `setting`: `detected_ecosystem`, `PROJECT_NAME`, `PROJECT_VERSION`, `FETCH_LICENSE`, `HOST_GOTOOLCHAIN`, `CDX_SPEC_VERSION`(1단계의 `--spec-version`), 그리고 build-prep 옵션 `BOMLENS_KEEP_BUILD_OUTPUT`, `BOMLENS_MAVEN_FULL_GRAPH`, `BOMLENS_MAVEN_INCLUDE_PROVIDED`, `BOMLENS_ANDROID_FULL_GRAPH`, `BOMLENS_ANDROID_R8`, `BOMLENS_GRADLE_FULL_GRAPH`, `BOMLENS_GRADLE_USER_CACHE`, `BOMLENS_NODE_FULL_GRAPH`, `BOMLENS_NODE_INSTALLED_LOCK`, `BOMLENS_PHP_FULL_GRAPH`, `BOMLENS_INCLUDE_NON_SHIPPED`, `BOMLENS_INCLUDE_DEV_DEPENDENCIES`, `BOMLENS_NO_COPYRIGHT`, `BOMLENS_NO_CARGO_LICENSE`, `BOMLENS_NO_AI_USAGE`, `BOMLENS_AI_USAGE_TIMEOUT`, `BOMLENS_PREP_TIMEOUT`, `BOMLENS_LICENSE_PROBE_TIMEOUT`, `BOMLENS_LICENSE_FETCH_TIMEOUT`, `BOMLENS_BUILD_TOOL`, `BOMLENS_MAVEN_ARGS`, `BOMLENS_MAVEN_USER_REPOSITORY`, `BOMLENS_MAVEN_PROBE_TIMEOUT`, `BOMLENS_PYTHON_VENV`의 값을 sha256으로 적습니다(설정하지 않았으면 빈 값의 sha256). `FETCH_LICENSE`와 `HOST_GOTOOLCHAIN`은 1단계 `env`의 값입니다. build-prep 옵션은 `MODE=PLAN`이 자기 환경에서 읽으므로, 두 단계에 주는 값과 같은 값을 `MODE=PLAN`에도 주세요. 계획의 2단계 `env_passthrough`에도 이 이름들이 있습니다.

구성 요소에 넣지 않는 것은 절대 경로, 실행 시각, 스캔 ID, 프록시 설정(`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`와 소문자 이름), `GOPROXY`, `GOSUMDB`, `TRIVY_*`, `CDXGEN_IMAGE_PREFIX`(미러도 같은 다이제스트를 제공함), `HOST_UID`와 `HOST_GID`, 그리고 2단계만 읽는 `SRC_TREE_EXCLUDE`입니다. 1단계의 고정된 인자와 환경은 그것을 정하는 `engine` 파일로 반영됩니다.

다음 두 가지는 호출자가 책임집니다.

- 소스 말고 1단계에 마운트하는 것은 반영되지 않습니다. `cache-maven`, `cache-gradle` 마운트와 그 안의 Maven `settings.xml`, Gradle `init.d` 스크립트나 `gradle.properties`, 그리고 설정 파일 마운트(`maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `gradle-init`), 사용자의 Maven 로컬 저장소와 Gradle 폴더(`maven-repository`, `gradle-cache`, `gradle-wrapper`)가 해당합니다. 이를 바꾸면 같은 지문이 다른 결과를 가리킬 수 있습니다.
- `FETCH_LICENSE=true`이면 cdxgen이 라이선스를 온라인으로 조회합니다. 지문은 이 설정을 구성 요소로 넣되, 결과는 다시 쓸 수 있다고 봅니다. 게시된 버전의 라이선스 메타데이터는 거의 바뀌지 않는다는 전제입니다.

아래 검사는 트리가 같아도 해석기가 레지스트리에 다시 물어 1단계 결과가 달라질 수 있는지 봅니다. Go, Maven, Gradle은 루트에서 트리 전체를 해석하므로 어디에 있든 검사합니다(Go는 go 도구처럼 `testdata`, `vendor`, `.`이나 `_`로 시작하는 이름을 뺌). 다른 언어는 소스 스캔이 건너뛰는 폴더(`node_modules`, `vendor`, `.venv`, `site-packages`, 그리고 `BOMLENS_INCLUDE_NON_SHIPPED=1`이 아니면 배포하지 않는 폴더)를 해시에는 넣되 검사하지 않습니다.

재사용 여부는 계획만이 아니라 결과 매니페스트로 판단하세요. 결과 매니페스트의 `input_fingerprint`가 `reusable`인 1단계만 재사용할 결과로 보관합니다. 1단계가 종료 코드 0으로 끝났어도 결과가 모자라면 2단계가 그곳에 `stage1-degraded`를 넣습니다.

<!-- fingerprint-reasons:begin -->
| `reasons` | 뜻 |
|---|---|
| `no-lockfile` | 의존성을 선언한 매니페스트의 폴더에 lock 파일이 없음. Node.js `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `bun.lockb`, Python `poetry.lock`, `uv.lock`, `Pipfile.lock`, Rust `Cargo.lock`, Go `go.sum`(`require`가 있는 `go.mod`마다 자기 것이 있어야 함), Ruby `Gemfile.lock`, PHP `composer.lock`, Swift `Package.resolved`, `Podfile.lock`. 위 폴더의 lock 파일은 선언된 워크스페이스 구성원만 덮음. npm, yarn, pnpm, bun의 `workspaces`(또는 `pnpm-workspace.yaml`)와 Cargo의 `[workspace] members`가 해당함. Gradle은 빌드 스크립트마다(루트가 `subprojects {}`나 `allprojects {}`로 의존성을 선언하면 `settings.gradle`이 포함하는 프로젝트마다) `group:artifact:version=` 항목이 하나 이상 있는 자기 `gradle.lockfile`이 있어야 함(`empty=` 줄만 있으면 아무것도 고정하지 않음). 그 파일은 의존성 잠금(`lockAllConfigurations()`이나 `activateDependencyLocking()`, 주석 제외)을 켰을 때만 인정하며, 잠금은 프로젝트 자기 빌드 파일에 있거나, 하위 프로젝트라면 루트의 `subprojects {}`나 `allprojects {}` 블록 안에 있어야 함. 루트 빌드 파일 맨 위의 잠금은 루트 프로젝트만 고정함. .NET은 프로젝트마다 자기 `packages.lock.json`이나 `obj/project.assets.json`, 또는 위 폴더의 `paket.lock`이 있어야 하며, .NET 프로젝트가 있는데 이 중 어느 것도 트리에 없으면 `no-lockfile`임. `requirements*.txt`(또는 `requirements/` 아래의 `.txt`)는 pip의 해시 확인 모드일 때만 lock으로 봄. 모든 요구 사항이 `--hash`가 붙은 `name==version`이고, 포함(`-r`, `-c`), 편집 가능 설치, URL, 경로, `${변수}` 요구 사항이 없어야 함. 1단계가 pip로 레지스트리에서 설치하므로 다른 lock 파일은 이를 덮지 않음 |
| `unpinned-versions` | Maven은 아래의 `registry-resolution`에 더해, 트리 안 pom의 요소에 버전 범위, `-SNAPSHOT`, `LATEST`, `RELEASE`가 그대로 적힌 경우임. 속성은 펼치지 않으므로 속성으로 정한 버전은 여기서 판단하지 않으며, 그 트리는 어느 쪽이든 다시 쓸 수 없음. .NET은 프로젝트, `.props`, `.targets` 파일의 유동 버전이나 범위 버전(`*`, `[1.0,2.0)`, MSBuild `$(속성)`)이 해당함. 의존성 자체의 pom에 있는 버전은 보이지 않으며 검사하지 않음 |
| `registry-resolution` | 트리가 그대로여도 1단계가 레지스트리에서 다시 해석함. Maven은 `pom.xml`이 하나라도 있는 경우로, 전이 의존성을 고정하는 lock 파일이 없고 의존성 자체의 pom에 있는 범위는 볼 수 없기 때문임. Node.js는 루트 `package.json`에 `package-lock.json`이 없고(yarn, pnpm, bun 프로젝트, 또는 `npm-shrinkwrap.json`만 있는 프로젝트) 워크스페이스 루트도 아닌 경우로, 운영 범위 필터가 npm으로 다시 해석하기 때문임(`BOMLENS_INCLUDE_DEV_DEPENDENCIES=1`이나 `BOMLENS_NODE_FULL_GRAPH=1`이면 해당 없음). npm lock 파일이 `package.json`과 맞지 않는 경우(lock 파일에 기록된 그 패키지의 의존성 명세가 다르거나, lockfile 버전 1이면 의존성 이름이 빠짐)도 해당함. Ruby는 `Gemfile.lock`의 `DEPENDENCIES`에 `Gemfile`이 적은 gem이 없는 경우, Swift는 `Package.resolved`가 `Package.swift`가 적은 원격 패키지를 모두 고정하지 않은 경우임. Go는 `.go` 파일이 `go.mod`에 없는 모듈을 import하는 경우로, `go mod tidy`가 그 모듈의 최신 버전을 추가하기 때문임. 요구 모듈 경로가 import 경로의 앞부분이면 덮는 것으로 봄(앞부분 뒤에 `/vN` 주 버전이 오면 덮지 않음). 앞부분이 요구 모듈과 같지만 실제로는 요구하지 않은 별도 모듈에 있는 import는 찾지 못함 |
| `unsupported-ecosystem` | 1단계가 재현 가능하게 해석하지 않는 언어. `unknown`, 트리 어딘가의 Conan이나 vcpkg 매니페스트, Modelica 라이브러리(`package.mo`), Xcode 프로젝트만 있는 Swift 프로젝트 |
| `plan-unsupported` | 계획의 `status`가 `unsupported`임 |
| `stage1-degraded` | 결과 매니페스트에만 나옴. 1단계 SBOM에 실패한 단계(`bomlens:pipeline-step-failed`)나 대체 경로(`bomlens:sbom-tool-degraded`)가 기록됐거나, `generate`가 `degraded`나 `failed`임 |
| `unhashable-input` | 해시를 낼 수 없는 입력이 있음. 읽을 수 없는 파일이나 폴더, 끊어졌거나 소스 밖을 가리키는 링크, 폴더 링크(cdxgen이 따라갈 수 있음), FIFO나 소켓이나 장치 파일, 탭이나 줄바꿈이 든 경로, 파일 수나 시간 한도에서 멈춘 순회, 소스 안에 있는 CLI 출력 폴더(또는 소스에 바로 쓰는 평면 출력), requirements 파일이 포함하는데 없거나 소스 밖에 있는 파일 |
| `unknown-stage1-image` | 결과 매니페스트가 1단계 이미지의 다이제스트를 모름. CLI의 1단계 이미지에 RepoDigest가 없거나(로컬에서 빌드한 이미지), 계획 없이 실행한 2단계가 다이제스트를 받지 못함 |
<!-- fingerprint-reasons:end -->

계획이 `unsupported`이면 단계가 없으므로, 지문은 계획 최상위의 `input_fingerprint`에만 `plan-unsupported`와 함께 들어갑니다.

`POSTPROCESS` 실행의 결과 매니페스트는 `generate` 단계에 2단계가 자기 코드로 소스에서 다시 계산한 지문을 적습니다. 출력 폴더에 있는 파일의 값을 그대로 가져오지 않습니다.

- 실행 계획 뒤(같은 `output_file`로 쓰인 `bomlens-plan.json`이 출력 폴더에 있을 때)에는 1단계 이미지 다이제스트, 설정, `--spec-version`을 계획에서 가져오고(다이제스트는 `BOMLENS_STAGE1_DIGEST`를 넘기면 그 값), `engine` 파일은 `bomlens-plan/`의 사본으로 해시를 냅니다. 그러면 값이 계획의 값과 같고 `plan_mismatch`는 `false`입니다. 값이 다르면(계획 뒤에 소스가 바뀌었거나, 다른 스캔에서 남은 계획이면) 계산한 값과 `plan_mismatch: true`를 적습니다. 2단계가 출력 폴더에 파일을 쓰므로 출력 폴더는 소스 밖에 두세요. 소스 안에 있으면 트리가 바뀝니다.
- CLI 소스 스캔 뒤에는 CLI가 넘긴 1단계 이미지의 RepoDigest(`BOMLENS_STAGE1_DIGEST`), 실행한 파일의 sha256(`BOMLENS_STAGE1_PREP_SHA256`, `BOMLENS_STAGE1_CONDA_SHA256`, `BOMLENS_STAGE1_VENV_SHA256`, `BOMLENS_STAGE1_CLI_SHA256`), 뺄 출력 폴더(`BOMLENS_FINGERPRINT_EXCLUDE`, 소스 기준 상대 경로)를 씁니다.

`reused`는 `BOMLENS_STAGE1_REUSED=1`을 넘겼으면 `true`입니다. 지문이 `reusable`이 아니거나, 없거나, 계획의 값과 다른데도 재사용했다면 `reuse_unsafe`가 `true`입니다. 이때 SBOM은 지금 1단계를 실행했을 때의 결과와 다를 수 있습니다.

`algorithm`은 구성 요소의 종류나 목록이 바뀌거나, 같은 입력에 대한 `sha256`이 달라지는 변경일 때 올립니다. 사유를 새로 추가하는 것으로는 올리지 않습니다. 이미지 입력의 지문은 이 버전에 포함되지 않습니다.

## 제한된 네트워크

스캔이 네트워크로 접속하는 대상과 각 대상의 설정입니다. 실행 계획은 이 이름들을 `env_passthrough`에 담으므로, 호출자는 자기가 설정한 값을 넘기면 됩니다.

| 대상 | 단계 | 설정 |
|------|------|------|
| 프록시 | 1, 2 | `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`(소문자 이름도) |
| TLS를 검사하는 프록시(자체 CA로 HTTPS를 다시 서명함) | 1, 2 | `BOMLENS_EXTRA_CA_CERTS`, 프록시 CA 번들(PEM)의 컨테이너 안 경로. 두 단계의 `env_passthrough`에 모두 들어 있지만 계획에는 이 파일의 마운트가 없으므로, 지정한 경로에 호출자가 직접 읽기 전용으로 마운트함(CLI는 `/bomlens-ca/extra.pem`을 씀). 각 단계는 `/tmp` 아래에서 시스템 번들, Node.js, JDK 트러스트 스토어 사본에 이를 추가함 |
| 패키지 레지스트리(pip, npm, Maven 등) | 1 | 프록시를 거침. 각 패키지 관리자의 미러 설정도 평소대로 쓸 수 있음 |
| cdxgen의 라이선스 조회 | 1 | `FETCH_LICENSE=false`로 끔 |
| CocoaPods trunk podspec(pod 라이선스) | 2 | 계획은 1단계의 `FETCH_LICENSE`를 2단계에도 넘기며, `false`면 꺼짐. 미러는 `COCOAPODS_CDN_URL` |
| Trivy 취약점 데이터베이스 | 2 | `trivy-db` 마운트(네트워크가 전혀 필요 없음). 또는 미러를 `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY`로 지정. 컨테이너에 설정된 그 밖의 `TRIVY_*` 변수도 Trivy가 읽음(CLI는 가진 것을 모두 넘김) |
| EPSS와 CISA KEV | 2 | 계획에서는 꺼져 있음(2단계 `env`가 `SECURITY_ENRICH=false`). CLI와 이미지를 단독으로 쓰면 켜져 있음. 미러는 `EPSS_API`, `KEV_URL` |
| deps.dev(레지스트리 라이선스, 버전 경과 기간) | 2 | 요청할 때만 켜짐(`LICENSE_REGISTRY`, `STALENESS_ENRICH`). 미러는 `LICENSE_REGISTRY_API` |
| PURL 저장소 확인 | 2 | 요청할 때만 켜짐(`PURL_RESOLVE`) |
| Hugging Face 허브(코드가 참조하는 모델) | 2 | 요청할 때만 켜짐(`MODEL_RESOLVE`). `HF_ENDPOINT`로 미러를 지정하고, `HF_TOKEN`으로 비공개 모델을 읽음 |
| SCANOSS(벤더링 코드 식별) | 2 | 요청할 때만 켜짐(`IDENTIFY_VENDORED`). 자체 설치 엔드포인트는 `SCANOSS_API_URL` |
| NVD(심층 CVE 일치 확인) | 2 | 요청할 때만 켜짐(`DEEP_CVE`와 함께 `SECURITY_NVD_VERIFY`) |

지원 종료(end-of-life) 데이터와 악성 패키지 데이터는 이미지에 들어 있어 네트워크가 필요 없습니다.

## 진행 이벤트

`BOMLENS_EVENTS=file`로 두면 실행이 진행되는 동안 출력 폴더의 `bomlens-events.jsonl`에 JSON 객체를 한 줄씩 쓰고, `BOMLENS_EVENTS=stderr`로 두면 표준 오류에 씁니다. 표준 오류에는 경고와 내장 도구의 메시지도 함께 나오므로 `{"v":1`로 시작하는 줄만 읽습니다. 실행 중 진행 상황을 보여 줄 때 씁니다. 최종 기록은 결과 매니페스트이며, 둘이 다르면 매니페스트를 따릅니다. 각 줄은 [`schemas/engine-event-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/engine-event-1.json)을 따릅니다.

```json
{"v":1,"seq":12,"ts":"2026-10-11T03:04:05Z","type":"step.end","step":"normalize","stage":2,"status":"ok","reason":null}
```

| `type` | 시점 |
|---|---|
| `run.start` | 실행 시작 |
| `step.start` | 단계 시작(`step`, `stage`) |
| `step.end` | 단계 종료. `status`, `reason`, `detail`은 매니페스트와 같음. 설정으로 꺼졌거나 실행할 수 없었던 단계는 시작 없이 종료만 있음 |
| `run.end` | 실행 종료. 매니페스트의 `run.status`를 담음. 중단된 실행(`cancelled`)에는 시작만 있고 종료가 없는 단계가 남을 수 있음 |

`seq`는 이벤트마다 1씩 늘어나므로 빠지거나 순서가 바뀐 줄을 알 수 있습니다. 파일은 매니페스트의 `outputs`에 역할 `events`로 올라가며, 매니페스트는 이벤트가 모두 기록된 뒤에 나타납니다. 이전 실행이 폴더에 남긴 이벤트 파일은 실행을 시작할 때 지웁니다.

## 버전 관리

계약 버전은 BomLens 릴리스와 따로 올립니다.

- 메이저: 필드, 단계 이름, 출력 역할, 상태 값을 지우거나 이름을 바꾸거나 뜻을 바꿀 때, 같은 입력에서 다른 패키지 PURL(`pkg:npm`, `pkg:deb`처럼 패키지 생태계 타입이 있는 것)이나 라이선스 식별자가 나오게 바뀔 때, 실패를 성공으로 보고하게 바뀔 때.
- 마이너: 선택 필드, 단계 이름, 사유, 출력 역할을 새로 추가할 때, 그리고 펌웨어, 루트 파일시스템, 바이너리 스캔처럼 패키지 PURL이 없던 컴포넌트(PURL 없음, `pkg:generic`, `pkg:opkg`)에 PURL을 붙이거나 바꿀 때. 읽는 쪽은 모르는 값을 무시합니다.
- 패치: 위 필드에서 읽는 쪽이 알아챌 변화가 없을 때.

SBOM 안의 `bomlens:*` 속성과 사람이 읽는 보고서는 계약에 포함되지 않으며 어느 릴리스에서든 바뀔 수 있습니다.
