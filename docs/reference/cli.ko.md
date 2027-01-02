---
description: BomLens의 전체 CLI 옵션과 환경변수, 산출물 위치, 이미지 고정, 트러블슈팅 레퍼런스입니다.
---

# CLI 레퍼런스

BomLens의 전체 옵션과 분석 모드, CI/CD 통합 방법, 트러블슈팅을 설명합니다.

## 옵션 레퍼런스

```bash
./scripts/bomlens.sh [옵션]
```

옛 이름 `scan-sbom.sh`, `scan-sbom.bat`, `sbom-ui.bat`도 계속 동작합니다. 안내 한 줄을 출력한 뒤 각각 `bomlens.sh`, `bomlens.bat`, `bomlens-ui.bat`를 실행합니다. v1.15.16까지의 릴리스에는 옛 이름만 들어 있습니다.

> **Windows 사용자**: 위 명령은 macOS/Linux 기준입니다. 다음 중 하나를 고르세요. 설치는 [첫 스캔](../start/first-scan.ko.md)을 참고하세요.
>
> - `./scripts/bomlens.sh`를 `scripts\bomlens.bat`로 바꿔 실행합니다. Git for Windows가 설치되어 있어야 하며, PowerShell이나 명령 프롬프트에서 실행하면 Git Bash는 스크립트가 알아서 찾습니다.
> - WSL2에서는 명령을 그대로 실행합니다.
> - CLI 없이 쓰려면 `scripts\bomlens-ui.bat`을 더블클릭하거나 데스크톱 앱을 내려받으세요.

| 옵션 | 기본값 | 설명 |
|------|--------|------|
| `--project <이름>` | — | **(필수)** 프로젝트 이름. `app`과 `src`는 소스나 루트 파일시스템 스캔의 SBOM을 업로드할 때 거부한다. SBOM 가져오기 플랫폼에서 이름이 겹치기 때문이다. 이미지, 바이너리, 펌웨어 스캔과 업로드하지 않는 스캔은 경고하고 그 이름을 쓴다 |
| `--version <버전>` | — | **(필수)** 프로젝트 버전 |
| `--supplier <supplier>` | — | 이 SBOM이 설명하는 제품의 공급자. `"Name <https://...>"`(`url`로 기록) 또는 `"Name <email>"`(연락처 `email`로 기록) 형식으로 쓰며, `metadata.component.supplier`에 기록한다. 이름 없이 `"<https://...>"`만 쓰면 URL만 기록하고, 앞뒤 공백을 지우고 빈 값이면 기록하지 않는다. `metadata.supplier`는 SBOM 작성자로 읽히므로 건드리지 않는다. 이름만 쓰면 기록은 하되 경고한다. `bsi-tr-03183-2` 검사 기준은 공급자의 URL이나 이메일을 요구하기 때문이다. `--analyze`에서는 공급사 SBOM을 그대로 두므로 기록하지 않는다. `--target`으로 준 Yocto 빌드 디렉터리는 같은 경로로 스캔하지만 그 SBOM은 이 스캔이 만든 것이므로 기록한다 |
| `--purl <purl>` | — | 이 SBOM이 설명하는 제품의 purl. `metadata.component.purl`에 기록한다. 스캔은 기본으로 purl을 쓰지 않으며, 스캔 결과를 `--merge`로 합치면 입력 루트마다 생성한 `pkg:generic` purl이 붙고 `skt-submission` 검사 기준은 이를 추적할 수 없는 것으로 읽는다. 적합성 검사가 쓰는 문법을 따라야 하고, purl에 버전이 있으면 `--version`과 같아야 한다(버전이 없는 purl은 받는다). 문법이 틀렸거나 버전이 다르면 컨테이너를 시작하기 전에 중단한다. 실제 유형을 쓴다(예: `pkg:maven/com.example/app@1.2.0`). `--merge`는 입력이 적은 purl을 그대로 유지한다. `--ui`, `--diff`, `--analyze`, `--merge`(뒤의 둘은 받은 루트를 그대로 둔다), AI 모델, 데이터셋, `--ai-declare` 모드, Yocto 빌드 디렉터리(모두 제품 루트를 새로 쓰지 않는다)에서는 컨테이너를 시작하기 전에 거부한다. 줄바꿈을 포함한 제어 문자도 거부한다 |
| `--first-party` | — | 제품을 자체 소프트웨어로 표시한다. `metadata.component`에 `bomlens:origin` = `first-party`를 기록한다. `--supplier`와 SHA-512(`--first-party-hash`)를 함께 주면 병합한 SBOM을 `skt-submission`으로 검사할 때 제품에 purl이 필요 없다. [선언한 자체개발 구성요소](../guides/declared-components.ko.md#자체개발-구성요소에-purl이-필요-없는-경우)와 같은 규칙이다. 애플리케이션이나 펌웨어 루트에는 SHA-512가 필요하고, 자체 파일이 없는 라이브러리나 프레임워크는 대신 이름, 버전, 공급자가 필요하다. `--supplier`나 해시가 없으면 무엇이 빠졌는지 경고한다. `pkg:generic` purl을 가진 제품은 제외되지 않는다 |
| `--first-party-hash <file>` | — | 제품인 납품 파일(일반 파일이어야 하며 링크나 폴더는 안 된다). 이 컴퓨터에서 SHA-512를 계산해 `metadata.component.hashes`에 다른 해시와 함께 기록하고, 경로는 기록하지 않는다. `--first-party`를 함께 적용한다. 역슬래시를 쓴 Windows 경로도 그 파일로 읽는다. `--purl`을 거부하는 곳에서는 함께 거부한다 |
| `--target <대상>` | 현재 디렉터리 | 분석 대상: 디렉터리(소스 트리, 또는 OS rootfs·빌드 산출물 staging), Docker 이미지, 바이너리 파일, `.zip`/`.tar.gz` 아카이브. Yocto 빌드 디렉터리는 그렇게 인식해서, 빌드 트리를 훑는 대신 `tmp/deploy/images/` 아래에 빌드가 만든 이미지 SBOM을 분석합니다([Yocto 빌드 SBOM 가이드](../guides/yocto.ko.md) 참고). 소스 트리가 아닌 폴더(최상위에 매니페스트, lock 파일, 빌드 파일이 없는 폴더)가 루트 파일시스템이나 펌웨어 이미지를 바로 아래에 하나만 담고 있으면(릴리스의 `images/` 폴더 등) 그 루트 파일시스템이나 이미지를 분석하고, 그렇게 했다고 알려 줍니다. 펌웨어 이미지는 시그니처나 `.bix`, `.trx` 같은 펌웨어 확장자로 판단하며, `.bin`과 `.img`는 시그니처가 있어야 합니다. 최상위에 실행 파일, 공유 라이브러리, `node_modules`, 모델 파일이 있거나 최상위 파일이 20개를 넘는 폴더는 소스로 분석합니다. 여러 개를 담고 있으면 스캔을 멈추고 각각에 쓸 `--target`을 보여 줍니다. 경로처럼 시작하는 이름(`./`, `../`, `/`, `~`, 드라이브 문자)이 없으면 종료 코드 1로 끝납니다. 끝만 아카이브처럼 생긴 이름(`.zip`, `.tar`)은 경고하고 이미지 이름으로 읽습니다. `docker save`로 만든 tar는 이미지로 스캔하며, 이미지 컴포넌트 이름은 파일 이름에서 만듭니다 |
| `--git <url>` | — | git/GitHub URL을 얕은 클론(shallow) 후 소스로 분석 (비공개 저장소: `GIT_TOKEN` 환경변수) |
| `--branch <ref>` | 기본 브랜치 | `--git` 대상의 브랜치, 태그, 커밋 (별칭 `--ref`) |
| `--exclude <경로>` | — | 소스 스캔에서 제외할 경로. 여러 번 지정할 수 있다. 경로는 스캔할 폴더 기준 상대 경로이다(예: `--exclude vendor/legacy`). 글롭, 절대 경로, `..`은 거부한다. 제외한 경로를 뺀 사본을 스캔하므로 빌드, 라이선스 검사, 파일 트리가 모두 그 경로를 건너뛴다. 없는 경로는 알리고 무시한다 |
| `--firmware` | false | `--target` 파일, 또는 빌드에서 나온 루트 파일시스템처럼 압축을 푼 이미지가 든 `--target` 폴더를 펌웨어 모드로 강제 (opt-in 펌웨어 이미지). 패키지 데이터베이스가 없는 루트 파일시스템 폴더는 펌웨어 이미지가 있으면 이 옵션 없이도 펌웨어 모드로 바뀐다. Yocto 빌드 디렉터리에는 이 옵션을 쓸 수 없고 거부한다. 옵션을 빼면 스캔이 빌드가 기록한 내용을 읽는다 |
| `--as-source` | false | 디렉터리 `--target`을 있는 그대로 소스 트리로 분석합니다. 폴더 안의 루트 파일시스템이나 펌웨어 이미지로 바꾸지 않고, Yocto 빌드 디렉터리와 루트 파일시스템도 따로 인식하지 않습니다. `--firmware`와 함께 쓸 수 없습니다 |
| `--analyze <sbom>` | — | 공급사 SBOM 검증·분석 (별칭 `--sbom`). CycloneDX/SPDX. `--target`와 배타 |
| `--model <참조>` | — | AI SBOM(CycloneDX 1.7 ML-BOM)을 생성한다. HuggingFace 모델 ID(`조직/모델`)는 OWASP AIBOM Generator로 처리한다(opt-in `bomlens-aibom` 이미지; 모델 카드 메타데이터를 네트워크로 가져옴). Figshare 항목은 페이지 주소나 DOI, 항목 번호로 주면 공개 항목 조회로 데이터셋으로 기술하며 계정도 별도 이미지도 필요 없다. 이름에 "figshare"가 없는 기관 DOI는 다른 DOI와 구분할 수 없으므로 항목 주소를 준다. HuggingFace 데이터셋은 `datasets/<owner>/<name>`, `https://huggingface.co/datasets/<owner>/<name>`(이름 뒤의 `/tree/main` 같은 부분은 무시), `hf:<owner>/<name>` 중 하나로 주면 기본 이미지에서 데이터셋으로 기술하며, 카드의 `source_datasets`에 적힌 데이터셋도 함께 읽는다(`AIBOM_DATASET_DEPTH`, `AIBOM_DATASET_MAX_LOOKUPS`). HuggingFace가 모델과 데이터셋에 같은 형식을 쓰므로 앞에 아무것도 붙이지 않은 `owner/name`은 항상 모델 id로 읽는다. 접근 제한이 있거나 비공개인 데이터셋은 `HF_TOKEN`이 필요하다. `--target`/`--analyze`/`--git`/`--merge`와 배타 |
| `--model-file <경로>` | — | AI 모델 파일 하나를 읽어 그 헤더만으로 기술한다. GGUF, safetensors, PyTorch(`.pt`/`.pth`/`.ckpt`), pickle, npz, npy, ONNX를 인식한다. 오프라인으로 동작하고 HuggingFace 계정이 필요 없어 공개하지 않은 모델도 스캔할 수 있다. 채울 수 있는 정보는 형식마다 다르다. GGUF는 이름과 라이선스, 아키텍처를 담고 있지만 safetensors는 대개 텐서 정보만 있으며, 파일이 선언하지 않은 값은 추측하지 않고 비워 둔다. `--target`에 `.gguf`나 `.safetensors`, `.pt` 같은 경로를 주면 이 방식으로 읽는다. `--target`/`--analyze`/`--git`와 배타 |
| `--license <spdx-id>` | — | 프로젝트를 배포하는 배포 라이선스(예: `Apache-2.0`). SBOM 루트 컴포넌트에 `acknowledgement`를 `concluded`(배포 라이선스)로 기록하고, 조건이 충돌하는 의존성을 표시하는 데 쓴다. 생성 도구가 읽은 루트 라이선스는 이 값으로 바꾼다. 소스 스캔으로는 알아낼 수 없어(cdxgen이 maven과 gradle에서 루트 라이선스를 비워 둔다) 지정하지 않으면 충돌 판정을 내리지 않는다. 대신 프로젝트 매니페스트에서 읽은 라이선스는 루트 라이선스가 비어 있을 때만 `declared`로 채운다. `--analyze`에서 공급사 SBOM이 적은 루트 라이선스는 덮어쓰지 않는다. `--target`으로 준 Yocto 빌드 디렉터리에서는 이미지에 기록한다. SPDX 라이선스 목록의 식별자(대소문자 무관)는 `license.id`로, `LicenseRef-`나 `DocumentRef-...:LicenseRef-` 이름(접두사 대소문자 무관)은 `license.name`으로, 표현식은 `expression`으로 적는다. 표현식은 SPDX 식별자와 `LicenseRef-` 이름을 `AND`나 `OR`로 잇고, `WITH` 뒤에는 SPDX 예외 식별자를 두며, 괄호가 짝을 이뤄야 한다. 연산자는 대소문자를 가리지 않고, 식별자는 SPDX 목록의 표기로 적는다. 그 밖의 값, 예를 들어 `Proprietary` 같은 자유 문구나 `Proprietary or commercial`, `MIT AND` 같은 표현식은 이유와 함께 거부하며, 자유 문구에는 대신 쓸 `LicenseRef-` 이름을 알려 준다. 이 값을 기록하는 스캔(소스 스캔, 루트 파일시스템, Yocto 빌드 디렉터리)에서는 누가 시작했든(CLI, 웹 UI, CI 작업) 스캔을 시작할 때, 아무것도 생성하기 전에 거부한다. CLI는 컨테이너를 시작하기 전에 거부한다. 프로젝트 매니페스트에서 읽은 라이선스가 맞지 않으면 경고와 함께 기록하지 않는다 |
| `--sbom-author <name>` | — | 이 SBOM을 생성한 주체. 스캔을 실행하는 조직이나 사람을 가리키며, 도구도 소프트웨어를 만든 쪽도 아니다. `metadata.authors`에 정식 명칭으로 기록하고 약어는 쓰지 않는다. 스캔으로는 알아낼 수 없는 값이라 지정하지 않으면 BomLens가 자기 자신(`BomLens <버전>`)을 작성자로 기록하고 `bomlens:sbom-author-source`를 `tool`로 표시해 이름을 밝힌 작성자와 구별한다. 이 항목에는 이메일이 없으므로 `bsi-tr-03183-2` 프로파일은 여전히 지정한 작성자를 요구한다. 값은 `~/.config/bomlens/config`(또는 `BOMLENS_CONFIG`가 가리키는 파일)에 `sbom_author=Example Corp <sbom@example.com>` 한 줄로 저장해 둘 수 있고, `--sbom-author`와 `SBOM_AUTHOR`가 이 값보다 우선한다. `Name <email>` 형식(예: `"Example Corp <sbom@example.com>"`)으로 쓰면 `bsi-tr-03183-2` 검사 기준이 SBOM 작성자에게 요구하는 이메일도 함께 기록한다. `--analyze`에서는 기록하지 않지만, `--target`으로 준 Yocto 빌드 디렉터리는 이 스캔이 SBOM을 만들므로 기록한다 |
| `--ai-declare <file>` | — | AI 모델이나 데이터셋 스캔에서, 스캔으로 읽을 수 없는 내용을 모델 공개자가 선언한 파일(JSON). 출시일, 모델과 데이터를 만든 주체, 학습과 평가에 쓴 데이터셋, 기반 모델 리비전, 배포 가중치 범위 같은 값이다. 선언한 값은 대부분 SPDX 3.0.1 AI 문서에만 반영한다. 예외는 모델을 실행하는 서비스(`service`)와 모델의 입력과 출력 종류, 학습 연산량, 적대적 시험 여부이며, 이 값들은 CycloneDX SBOM에도 발행자 선언으로 표시되어 들어간다([아래 예시](#ai-선언-파일) 참고). 모든 AI 스캔이 시작점으로 쓸 빈 양식 `{Project}_{Version}_ai-declaration.template.json`을 만든다. 스캔에 없는 필드, 값, 데이터셋, 기반 모델을 적은 파일은 이유와 함께 거부하고, 문서는 선언 없이 초안으로 만든다. 받아들인 파일은 `{Project}_{Version}_ai-declaration.json`으로 보관하고 같은 버전을 다시 스캔할 때 다시 적용한다. `--model`, `--model-file`, `--target` 없이 이 옵션만 주면 허브 저장소나 파일이 아직 없는 모델을 기술한다(`MODE=AIDECLARE`, 기본 이미지). `model.baseModels[].ref`의 기반 모델과 `datasets[].ref`(`huggingface:<owner>/<name>`)의 데이터셋은 허브에서 id로 읽고, `datasets[].local`에는 허브에 없는 데이터를 적으며, 모델 이름과 버전은 `--project`와 `--version`을 쓴다. 내려받기 주소와 공급자를 선언하지 않으면 SPDX 문서는 초안으로 남는다. `--ui`(모델 · 데이터셋 화면 사용)와 `--diff`에는 쓸 수 없다 |
| `--no-spdx3` | false | AI 모델이나 데이터셋 스캔에서 SPDX 3.0.1 AI 문서와 그 검사 결과, 선언 양식을 만들지 않는다 |
| `--vex <file>` | — | 공급사가 이 제품에 대해 보낸 CycloneDX VEX 문서(JSON). 스캔한 SBOM의 컴포넌트에 해당하는 진술을 `{Project}_{Version}_vex_imported.json`에 보관하며, SBOM과 보안 보고서는 바꾸지 않는다. 진술이 보안 보고서의 발견 항목에 표시되므로 `--deep-cve`처럼 보안 보고서도 함께 켠다. 웹 UI에서 스캔 폴더를 열면 취약점 행에서 볼 수 있다. 제품이나 버전이 다른 문서, 또는 CycloneDX VEX가 아닌 파일은 알리고 건너뛰며 스캔은 끝까지 진행한다. 이미지, 바이너리, 펌웨어 스캔에서는 스캔한 이미지나 파일에 대해 쓴 문서(이전 BomLens가 이미지를 최상위 컴포넌트로 내보낸 문서 등)도 받아들인다. Go 표준 라이브러리는 두 purl 형식(`pkg:golang/stdlib@1.25.5`, `pkg:github/golang/go@go1.25.5`) 어느 쪽으로도 매칭한다. 적용할 진술이 없는 문서는 이전 `_vex_imported.json`을 그대로 둔다. `--ui`(취약점 화면의 "VEX 가져오기" 사용)와 `--diff`에는 쓸 수 없다 |
| `--component-versions <file>` | — | 펌웨어, 루트 파일시스템, 바이너리 스캔에서, 스캔이 찾았지만 버전을 읽지 못한 컴포넌트의 버전을 적은 CSV 파일(`name,version,reason`). 세 번째 열은 넣지 않아도 되며(`name,version` 두 열 파일도 전처럼 읽는다), 버전을 비우고 버전이 없는 사유를 `own-code`, `not-open-source`, `version-unknown` 중 하나로 적으면 컴포넌트에 `bomlens:versionReason`으로 기록한다. 버전과 함께 적은 사유, 스캔이 버전을 읽은 컴포넌트나 찾지 못한 이름에 적은 사유는 경고와 함께 무시한다. 스캔이 배포 파일에서 읽은 버전은 유지하고 두 값을 경고로 보여 준다. 스캔이 찾지 못한 이름은 `bomlens:identifiedBy = supplier-declared` 컴포넌트로 추가한다. 이런 스캔은 아직 버전이 없는 컴포넌트를 같은 형식의 `{Project}_{Version}_component-versions.template.csv`로 쓴다. 256 KiB를 넘거나 형식이 틀린 행이나 정해지지 않은 사유 값이 있는 파일은 거부한다. 이때도 스캔은 그 버전 없이 파일을 모두 쓰고, 이유를 보여 준 뒤 1로 끝난다. 버전도 사유도 비워 둔 행은 건너뛴다. [펌웨어 가이드](../guides/firmware.ko.md#스캔이-읽지-못한-버전-채우기) 참고 |
| `--binary-kb <경로>` | — | 펌웨어, 루트 파일시스템, 바이너리 스캔에서 쓰는 바이너리 지식 베이스(`kb.sqlite3` 파일 또는 그 파일이 든 폴더)이다. 찾으려는 컴포넌트의 릴리스 소스로 만든다. 버전 문자열도 패키지 기록도 남기지 않은 컴포넌트(프로그램에 링크된 라이브러리 등)를 찾는다. 베이스에서 맞는 릴리스가 하나일 때만 버전을 쓰고, 여럿이면 버전 없이 보고하며 `bomlens:versionCandidates`에 후보를 적는다. 맞는 릴리스가 하나이고 그것이 베이스가 가진 가장 새 릴리스이면 버전 없이 보고하며 `bomlens:versionMayBeNewer`가 붙는다. 베이스는 읽기 전용으로 열고, 다른 단계가 이미 읽은 버전을 바꾸지 않는다. 베이스가 없는 경로는 거부한다. `--ui`, `--diff`와는 함께 쓸 수 없다. [펌웨어 가이드](../guides/firmware.ko.md#바이너리-지식-베이스로-컴포넌트-식별하기) 참고 |
| `--kb-decisions <파일>` | — | `--binary-kb`와 함께 쓴다. 베이스의 결과에 대해 사람이 내린 판정을 적은 JSON 목록이다. 항목은 `{"component", "decision", "version", "reason", "reviewer", "evidence_sha256"}`이고 `decision`은 `exclude`, `confirm`, `version` 중 하나다. 사유가 없는 항목은 경고와 함께 무시한다. `evidence_sha256`을 적으면 결과가 나온 파일의 해시가 그대로일 때만 적용한다. 1 MiB를 넘는 파일은 거부한다 |
| `--components <file>` | 스캔 대상 루트의 `sbom-declared.cdx.json`(있을 때) | 소스 스캔, Yocto 빌드, 루트 파일시스템, 펌웨어, 컨테이너 이미지 스캔에서, 스캔이 찾지 못하는 컴포넌트를 적은 CycloneDX 파일(JSON). 직접 만든 빌드 산출물이나 손으로 추가한 서드파티 컴포넌트가 여기에 해당한다. 파일이 여럿이면 옵션을 반복하며, 이 옵션을 쓰면 `sbom-declared.cdx.json`은 읽지 않는다. 컴포넌트마다 `bomlens:origin` 속성(`first-party` 또는 `third-party`)이 있어야 하고, `third-party` 컴포넌트에는 버전이 필요하다. 버전이 없는 `first-party` 컴포넌트는 `--version` 값을 쓴다. `bomlens:artifact`에 빌드 산출물 경로(스캔 대상 루트 기준 상대 경로)를 적으면 그 파일을 읽어 SHA-512, SHA-256 해시와 `bsi:component:filename`, `bsi:component:executable`, `bsi:component:archive`, `bsi:component:structured` 속성을 채운다. `structured`는 BSI TR-03183-2의 정의에 따라 structured 또는 unstructured로 적는다. 선언 파일에 `executable`, `archive`, `structured` 값을 직접 적으면 파일에서 읽은 값 대신 그 값을 쓴다. BSI TR-03183-2 8장처럼 빌드 산출물마다 SHA-512를 담은 `distribution` 유형의 `externalReferences` 항목도 쓴다. 이 항목의 `url`은 `bomlens:distribution-url` 속성이 있으면 그 값(http나 https URL, 또는 `..`가 없는 상대 경로이며 `%`는 `%XX` 형식이어야 함)이고, 없으면 빌드 산출물 경로다. 빌드 산출물이 여럿인 컴포넌트는 파일마다 항목을 하나씩 받으며 `bomlens:distribution-url`을 쓸 수 없다. `acknowledgement` 없이 적은 라이선스는 배포 라이선스인 `concluded`로 기록하고, 선언 파일이 적은 `acknowledgement`는 그대로 둔다. 컴포넌트에는 다음 CycloneDX 필드만 쓸 수 있다. `name`, `version`, `bom-ref`, `group`, `description`, `copyright`, `cpe`, `purl`, `publisher`, `author`, `mime-type`, `type`, `scope`, `tags`, `supplier`, `manufacturer`, `authors`, `hashes`, `licenses`, `externalReferences`, `properties`이며, 하위 `components`를 포함한 그 밖의 필드는 필드 이름을 알리고 거부한다. 라이선스 `id`는 SPDX 라이선스 목록에 있는 식별자여야 하고 목록에 없는 식별자는 거부한다. 목록에 없는 라이선스는 `name`으로 적는다. 이 규칙을 어긴 파일은 거부한다. 4 MiB를 넘는 파일, `bomlens:origin`이 없거나 잘못된 컴포넌트, 없거나 스캔 대상 밖에 있는 파일 경로, 같은 이름과 버전을 두 번 적은 경우가 그 예다. 이때 스캔은 SBOM을 마무리하기 전에 멈추고, 그때까지 만든 SBOM을 `_bom.json` 대신 `{Project}_{Version}_bom.refused.json`으로 남긴 뒤 파일과 컴포넌트를 알리고 1로 끝난다. `--target`으로 준 Yocto 빌드 디렉터리에서는 빌드 산출물 대신 `bomlens:yocto-recipe`에 레시피 이름(PN)을 적고, 기본 파일은 읽지 않는다. 선언은 이미지에 설치된 패키지 중 빌드가 그 PN을 레시피로 기록한 패키지 전부에 적용된다. 빌드가 레시피를 기록하지 않은 패키지는 이름이 같아도 맞추지 않는다. `lib32-<PN>`, `nativesdk-<PN>` 같은 멀티립과 SDK 변형은 별도 레시피이므로 따로 선언하며, 이미지에 설치된 변형이 있으면 경고로 알린다. 각 패키지는 이름, 버전, purl, CPE를 그대로 두고, 선언한 유형, 공급자, 라이선스(concluded), `bomlens:origin`을 받는다. SPDX 문서가 패키지마다 기록한 파일과 해시(SHA-256, Yocto 6.1부터는 SHA-512도)는 `bsi:component:filename`과 함께 `file` 유형 하위 컴포넌트로 들어가며, 패키지 해시를 따로 만들지 않는다. 설치된 패키지가 없는 레시피, 빌드 기록과 다른 버전, `bomlens:yocto-recipe`와 함께 적은 `bomlens:artifact`, 레시피 선언에 적은 `hashes`, `purl`, `cpe`, `bom-ref`, `group`, `mime-type`, 설치된 패키지와 이름이 같은 컴포넌트를 이름으로 추가한 경우(그 패키지는 레시피로 선언함)도 같은 방식으로 거부한다. 어떤 스캔에서든 스캔이 직접 쓰는 속성(`bomlens:identifiedBy`, `bomlens:yocto:recipe`, `bomlens:layer`, `bomlens:yocto:arch`)은 선언 파일에 적을 수 없다. `--analyze`와 함께 쓰면 거부한다. 거기에 준 SBOM은 받은 SBOM이므로 바꾸지 않는다. 루트 파일시스템, 펌웨어 이미지, 컨테이너 이미지 스캔에서는 `bomlens:artifact`가 납품 파일시스템의 루트를 기준으로 한 파일 경로이고, 기본 파일은 읽지 않는다. 선언한 ELF 프로그램은 그 프로그램이 불러오는 라이브러리를 소유한 패키지에 의존한다고 기록하며, 어느 패키지에도 속하지 않은 프로그램은 `{Project}_{Version}_components.template.cdx.json`에 적는다([납품하는 루트 파일시스템](../guides/declared-components.ko.md#납품하는-루트-파일시스템)). `--ui`와 `--diff`에는 쓸 수 없다. 웹 UI는 스캔하는 폴더(소스 트리 또는 Yocto 빌드 디렉터리) 루트의 `sbom-declared.cdx.json`을 읽는다. [자체 구성요소 선언 가이드](../guides/declared-components.ko.md) 참고 |
| `--no-components` | false | 소스 스캔에서 스캔 대상 루트의 `sbom-declared.cdx.json`을 읽지 않는다. 파일에 적힌 빌드 산출물이 아직 없는 상태에서 스캔할 때 쓴다. 그 파일이 빌드 산출물이 없어 거부되면 오류 메시지가 이 옵션을 알려 준다. `--components`와 함께 쓸 수 없고, `--ui`(웹 UI의 sbom-declared.cdx.json 읽기 스위치가 같은 일을 함)와 `--diff`에도 쓸 수 없다 |
| `--usage <scenario>` | — | AI 모델 위험 판정을 사용 형태에 맞춘다(`--model`과 `--model-file`): `internal`, `product`, `redistribute`, `outputs-only`. 그 사용 형태에 적용되는 라이선스 조건만으로 판정하고, 보고서에 어떤 형태 기준인지 명시한다. 지정하지 않으면 전체 조건 기준으로 판정한다 |
| `--merge <a.json> <b.json> …` | — | CycloneDX SBOM 두 개 이상을 하나로 병합하고 purl 기준으로 중복을 제거한 뒤, 최상위 컴포넌트를 `--project`/`--version`으로 기재. 선택 기능으로, 외부 시스템이 제품당 단일 BOM을 요구할 때 씁니다. 그 외에는 층별로 따로 둡니다([서버 SBOM 작성 가이드](../guides/server-delivery.ko.md) 참고). `--target`/`--analyze`/`--git`와 배타 |
| `--merge-type <type>` | `application` | `--merge`와 함께: 제품 루트의 CycloneDX 유형. 장비는 `device`나 `firmware`, 배포판 이미지는 `operating-system`처럼 지정합니다. CycloneDX 컴포넌트 유형이면 모두 받고, 다른 값은 스캔을 시작하기 전에 거부합니다. 제품 루트의 bom-ref는 `bomlens-root:<Project>@<Version>`이며, 각 레이어의 루트 컴포넌트에 의존합니다. 레이어 루트는 `bomlens:layerRoot` 표시와 함께 병합 SBOM에 남습니다 |
| `--merge-root <file>` | — | `--merge`와 함께: `--spec-version` 버전의 새 루트를 만드는 대신 이 입력 파일의 `specVersion`과 최상위 컴포넌트를 유지합니다(예: ML-BOM의 CycloneDX 1.7 루트와 모델 카드). `--merge` 입력 중 하나여야 하며, 유지된 루트의 이름과 버전은 `--project`/`--version`으로 바뀝니다 |
| `--diff <old.json> <new.json>` | — | 이미 생성한 AI 모델 SBOM 두 개(`--model` 또는 `--model-file`이 쓴 SBOM)을 비교해 변동을 찾는다. `bomlens:assessment:*` 판정이 이전보다 나빠졌는지, 선언된 라이선스가 바뀌었는지, 그리고 같은 모델 이름·purl·HuggingFace ID인데 가중치 파일의 SHA-256 해시가 달라졌는지를 본다. 마지막 항목이 가장 중요한 신호로, 이름은 그대로인데 그 뒤의 실제 파일이 조용히 바뀌었다는 뜻이다. `--project`/`--version`도 스캔 대상도 필요 없으며, 두 파일에서 머신러닝 모델 컴포넌트만 비교하고 다른 컴포넌트는 무시한다. 새 쪽 파일 이름을 따서 `<new>_model-diff.json`을 만든다(위치는 현재 디렉터리, `--output-dir` 지정 시 그 아래) |
| `--generate-only` | false | 업로드 없이 로컬에만 저장. 이 옵션이 없어도 `API_KEY`와 `API_URL`이 모두 없고 `--trusca`도 쓰지 않으면 업로드를 건너뛰고, 그 사실을 한 줄로 알린 뒤 종료 코드 0으로 끝납니다 |
| `--upload-target <대상>` | `dependency-track` | 업로드 대상: `dependency-track`(DT 호환) 또는 `trusca`(네이티브 ingest) |
| `--trusca <project_id>` | — | TRUSCA에 업로드(= `--upload-target trusca` + project id). `API_URL`과 Bearer `API_KEY` 필요 |
| `--notice` | 오픈소스 위험 보고서 기본값에 딸려 켜짐 | 오픈소스 고지문(NOTICE, txt+html) 생성. 플래그 자체의 기본값은 꺼짐이며, 기본으로 켜진 오픈소스 위험 보고서가 이를 켠다. 그래서 끄려면 `--notice`를 빼는 게 아니라 `--no-report`를 써야 한다 |
| `--security` | 오픈소스 위험 보고서 기본값에 딸려 켜짐 | Trivy 보안 보고서(json+md+html) 생성. CVSS, EPSS, CISA KEV 우선순위 신호 포함. `--notice`와 같은 구조로, `--no-report`가 꺼야 꺼지고 플래그만 빼서는 꺼지지 않는다 |
| `--spdx` | false | 최종 CycloneDX 결과를 변환한 SPDX 2.3 JSON(`_bom.spdx.json`)을 함께 생성 |
| `--spdx3` | false | SPDX 3.0.1 JSON-LD(`_bom.spdx-3.0.json`)를 함께 생성. AI 모델이나 데이터셋 스캔은 대신 [SPDX 3.0.1 AI 문서](../guides/ai-model.ko.md#spdx-301-ai-문서)를 만든다 |
| `--spec-version <1.6\|1.7>` | `1.6` | SBOM의 CycloneDX 버전. `1.7`을 주면 cdxgen과 syft가 1.7로 쓰고, 1.4, 1.5, 1.6으로 만들어진 SBOM은 내보내기 전에 `$schema`까지 1.7로 표기를 바꾼다. 이 버전들은 1.7까지 필드가 더해지기만 했지만, 1.6부터는 property에 이름이 있어야 하므로 이름 없는 1.4, 1.5 property는 버전을 올릴 때 지운다. 1.3 이하인 SBOM은 버전을 그대로 두고, 기본값 `1.6`에서 1.4 SBOM도 버전을 그대로 두며 이때는 `metadata.lifecycles`(1.5 필드)를 넣지 않는다. NOTICE, 보안 보고서, 적합성 검사, 웹 UI는 두 버전을 모두 읽는다. AI 모델과 데이터셋 SBOM은 이 값과 관계없이 1.7이다. Dependency-Track은 4.14.4와 5.1.0부터 1.7을 읽으며, 이를 거부하는 오래된 서버나 버전을 알 수 없는 서버에는 1.6 사본을 보낸다([업로드](../guides/upload.ko.md#문제-해결) 참고). 다른 값을 주면 스캔이 멈춘다 |
| `--all` | — | `--notice --security --spdx` |
| `--no-report` | false | 오픈소스 위험 보고서(risk-report) 생략 (아래 참고) |
| `--lang <en\|ko>` | `en` | 사람이 읽는 보고서의 언어. 위험 보고서, 적합성·AI 준수 개요 보고서(`.md`/`.html`), 보안 보고서의 HTML이 해당한다. SBOM은 영어로 유지하지만, AI 모델과 데이터셋 위험 평가의 판단 근거(`bomlens:assessment:reasons`)는 이 언어를 따른다. JSON 보고서, 보안 보고서의 Markdown, NOTICE는 영어로 유지한다. 환경변수 `REPORT_LANG=<en\|ko>`도 같은 역할을 한다 |
| `--conformance-profile <default\|skt-submission\|bsi-tr-03183-2>` | `default` | 적합성 검사 엄격도. `skt-submission`은 PURL 포함률 100%를 요구하고 `pkg:generic` 식별자가 하나라도 있으면 실패로 판정한다(SKT 공급사 제출 심사 기준과 동일). 필수 항목 "버전 보충 필요"를 더하는데, 버전도 사유도 없는 컴포넌트(`--component-versions`로 채움)만 실패로 보고 사유가 있는 컴포넌트는 공급사 소명으로 따로 보여 준다. 버전은 있지만 upstream purl이 없는 컴포넌트는 권고 항목 "upstream purl 없음"에 나오며 SK텔레콤이 따로 확인한다. 펌웨어, 루트 파일시스템, 바이너리, Yocto 빌드 디렉터리 스캔과, `--analyze`에서 이런 스캔이 기록한 `bomlens:scanMode`가 있는 SBOM에서는 name/version 포함률, PURL 포함률, `pkg:generic`, 전이 의존성 항목이 두 항목이 이미 다루는 컴포넌트 때문에 실패하지 않고 경고로 바뀐다. 선언한 컴포넌트는 `pkg:generic` purl이 있거나, purl이 없고 버전이나 공급자가 빠지면 그래도 실패한다. purl과 SHA-512(Yocto 빌드에서는 SHA-256도 인정)가 모두 없는 벤더 컴포넌트와 자체개발 애플리케이션, 펌웨어도 실패한다. 자체 파일이 없는 라이브러리와 프레임워크는 예외다. 이런 스캔은 의존성 그래프가 아니라 찾은 패키지를 기록하기 때문이다. 또 `pkg:sourceforge`와 `pkg:gnu`를 받아들이며, 제출할 파일이 `{Project}_{Version}_bom.json` 하나라는 점을 요약에 적는다. 루트 컴포넌트의 이름과 버전이 파일 이름의 `{name}_{version}_` 부분과 같아야 한다는 필수 행도 더한다(`--analyze`에서는 제출된 파일의 이름). 웹 UI의 제출 전 점검 화면은 `skt-submission`이 기본값이지만 CLI는 아니므로, `--analyze`와 함께 명시적으로 지정해야 한다. 어느 검사 기준에서든 그 스캔에서 `--components` 파일로 추가했고 `bomlens:origin`이 `first-party`이며 공급자와 SHA-512가 있는 컴포넌트는 purl이 없어도 된다. 이런 컴포넌트는 PURL 포함률, `pkg:generic`, upstream purl 항목에서 빠지고 권고 항목에 이름이 표시된다. `skt-submission`에서는 `--analyze`로 점검하는 SBOM의 purl 없는 컴포넌트와, 버전까지 갖춘 purl 없는 `third-party` 컴포넌트도 빠진다. 자체 파일이 없는 선언 `library`나 `framework`는 이름, 버전, 공급자가 있으면 SHA-512 없이도 빠지고 별도 권고 항목에 이름이 표시된다. 다른 프로필에서는 어느 것도 빠지지 않는다. `bsi-tr-03183-2`는 BSI TR-03183-2 v2.1.0 기준으로 검사한다. CycloneDX 1.6 이상(SPDX는 3.0 이상), 생성 시각, 이메일이나 URL이 있는 SBOM 작성자(`metadata.manufacturer`, 또는 이메일이 있는 `metadata.authors`로 `--sbom-author "Name <email>"`가 기록한다), 최상위 제품에서 모든 컴포넌트에 닿는 의존성 그래프가 필수다. SBOM이 그래프 완전성(`compositions`)을 밝히지 않으면 그래프 항목은 경고로 표시되고, 자체 `dependencies` 항목이 없는 컴포넌트는 권고 항목에 표시된다. 제품(`metadata.component`)에는 URL이나 이메일이 있는 제작자, 이름, 버전, concluded 배포 라이선스가 필요하고(라이선스는 `--license`가, 제작자는 `--supplier`가 기록한다), 파일을 지정한 경우 파일 이름, SHA-512, 파일 속성도 필요하다. `--components` 파일로 추가한 컴포넌트에는 제작자(URL이나 이메일이 있는 supplier 또는 manufacturer), 이름과 버전, SPDX 식별자나 표현식 또는 `LicenseRef-` 이름으로 적고 `acknowledgement`가 `concluded`인 배포 라이선스가 필수이고, 빌드 산출물을 지정한 컴포넌트에는 파일 이름, SHA-512, 실행, 압축, 구조 속성도 필수다. 자체 파일이 없는 선언 라이브러리와 프레임워크는 권고 항목에 표시하고, 그 밖의 유형은 파일이 없으면 파일 항목에서 실패한다. 스캔이 찾은 컴포넌트는 권고 항목 하나에서 개수와 컴포넌트별 누락 필드로 보고하며 판정에 영향을 주지 않는다. Yocto 빌드 디렉터리에서 스캔이 만든 SBOM이면, 빌드가 기록한 패키지에 SHA-512가 없을 때 이 항목에서 원본 SBOM에 없음으로 보고한다. 그런 패키지를 레시피 이름으로 선언했으면(`bomlens:yocto-recipe`) 빌드가 기록하지 않은 SHA-512, 파일 이름, 파일 속성을 선언 구성요소 항목에서도 같은 방식으로 보고하며, 실패가 아닌 경고로 표시한다. 받은 SBOM(`--analyze`)은 컴포넌트에 어떤 속성이 있든 이렇게 처리하지 않는다. 이 검사 기준에서 PURL 포함률은 권고 항목이다 |
| `--license-registry` | 꺼짐 | 라이선스가 없는 컴포넌트의 라이선스를 패키지 레지스트리(deps.dev)에 조회하고, 하나뿐인 강한 카피레프트나 비상업 라이선스(GPL, AGPL, SSPL, BUSL, CC-BY-NC)를 레지스트리와 대조한다. 레지스트리 답이 다르면 그 답으로 바꾸고 원래 값은 `bomlens:license:superseded`에 남긴다. 이렇게 쓴 라이선스에는 `bomlens:licenseSource` = `registry (deps.dev)`가 붙는다. 본문, URL, concluded 판정이 붙은 라이선스는 대조하지 않고, `--analyze`에서는 빠진 라이선스만 채운다. 네트워크를 사용 |
| `--resolve-models` | 꺼짐 | 소스 스캔 전용. 코드가 참조하는 모델("코드가 쓰는 AI"에 나오는 것)을 Hugging Face 허브에서 조회해 라이선스, 가중치 파일 형식과 해시, 접근 제한(gated) 여부, 기반 모델을 그 항목에 채운다. 허브가 오류로 답한 모델(비공개이거나 없는 저장소이며, 읽을 수 있는 비공개 모델은 `HF_TOKEN` 설정)은 읽지 못함으로 표시하고 값을 추측하지 않는다. 네트워크를 쓴다. 이 요약은 모델 자체의 SBOM이 아니다. 전체 SBOM은 `--model <owner/name>`으로 만든다. [소스 스캔의 AI 사용 기록](artifacts.ko.md#소스-스캔의-ai-사용-기록) 참고 |
| `--model-sbom <파일>` | 없음 | `--resolve-models`와 함께 쓴다. `--model` 스캔이 만든 CycloneDX 파일을 받아, 그 파일이 설명하는 모델을 CycloneDX BOM-Link로 연결한다. 여러 파일은 옵션을 반복한다. 각 옵션은 `--resolve-models`를 함께 켠다. 일련번호가 없거나 참조된 모델과 맞지 않는 파일은 알리고 제외한다. `--ui`에서는 쓸 수 없다 |
| `--resolve-purl` | 꺼짐 | `--analyze` 전용. 제출된 SBOM의 식별자가 실제 있는 패키지를 가리키는지 deps.dev에 조회해 적합성 검사 보고서에 권고 항목으로 덧붙인다. 적합성 검사에서 네트워크를 쓰는 유일한 부분이다. 조회되지 않는 식별자는 보고만 하고 실패로 보지 않는다. 사내 저장소에만 올린 패키지도 같은 결과가 나오기 때문이다. 사내 네임스페이스는 `PURL_RESOLVE_IGNORE`로 제외한다 |
| `--analyze-cpe-index` | 꺼짐 | `--analyze` 전용. BomLens가 생성한 SBOM에서 `bomlens:purlSource=upstream-map` 속성이 붙은 컴포넌트만 번들 CPE 색인에 대조한다(생성 스캔과 같은 방식). 나머지 컴포넌트는 대조하지 않는다. 속성은 파일 안의 평문이라 편집한 SBOM에서는 사라질 수 있고, CPE를 지운 컴포넌트는 찾지 못한다. |
| `--deep-license` | false | scancode로 프로젝트 자체 파일의 라이선스 정밀 탐지 (opt-in `bomlens-deep-license` 이미지, 자동으로 내려받음. 내려받을 수 없으면 라이선스 탐지 없이 기본 이미지로 스캔). `--deep-cve`를 함께 켜면 라이선스 탐지를 먼저 이 이미지에서 실행하고 후처리는 deep-cve 이미지로 실행하므로, `_scancode.json`과 `_security_grype.json`이 모두 만들어진다 |
| `--deep-cve` | false | grype의 NVD CPE 매칭으로 두 번째 대조를 더한다 (opt-in `bomlens-deep-cve` 이미지, 자동으로 내려받음. 소스 스캔은 후처리 단계를 이 이미지로 실행하고, 내려받을 수 없으면 grype 대조 없이 스캔을 이어 간다. `SBOM_SCANNER_IMAGE`가 로컬 빌드, 1.13.2보다 낮은 버전, 다른 이름이고 `SBOM_DEEP_CVE_IMAGE`가 없으면 후처리는 그 이미지에서 실행되며, 그 이미지에 grype가 있을 때만 대조한다. `--deep-license`를 함께 켜도 같다). BomLens는 Maven 컴포넌트에만 NVD 대조가 가능한 CPE를 붙여 주므로, Trivy가 놓치는 NVD 전용 CVE는 대부분 오래된 Maven 라이브러리에서 나온다. `--security`를 자동으로 켠다. NVD 실시간 버전 범위로 확인하지 못한 결과는 보고서에 버전 미검증으로 표시된다. [정밀 CVE 대조 가이드](../guides/reports.ko.md) 참고 |
| `--reachability` | false | Go 소스나 `--target`으로 준 Go 실행 파일에서, 각 Go 보안 권고가 가리키는 코드에 도달하는지 govulncheck로 판정한다. 소스는 호출 그래프로, 실행 파일은 심볼로 본다. 도달하지 않는 권고는 `{Project}_{Version}_reachability.cdx.json`(CycloneDX VEX)에 `not_affected`로 기록하고(영향받는 패키지가 빌드에 없으면 `code_not_present`, 패키지는 있지만 영향받는 함수에 도달하지 않으면 `code_not_reachable`), `_security.json`의 해당 발견 항목에 표시하며, 보안 보고서의 "Not reachable" 절에 따로 싣는다. 이 항목은 보안 보고서와 위험 보고서의 집계, `--fail-on vulnerability=`에서 빠진다. 도달하는 권고는 호출 경로와 함께 `exploitable`로 기록한다. `--security`를 자동으로 켠다. govulncheck는 Go 취약점 데이터베이스(vuln.go.dev)를 네트워크로 읽으며, 닿지 않으면 이 단계를 건너뛰고 보고서는 이 옵션이 없을 때와 같다. 소스 스캔에서는 1단계의 Go 이미지 안에서 트리의 Go 모듈마다(최대 20개) GOOS linux, darwin, windows(GOARCH amd64)와 기본 빌드 태그로 govulncheck를 실행하며, 사용자 정의 빌드 태그로만 빌드되는 코드는 보지 않는다. `--ui`에서는 웹 UI의 결과 품질 묶음에서 스캔마다 고른다. [Go 도달성](../guides/reports.ko.md#go-도달성---reachability) 참고 |
| `--identify-vendored` | false | 패키지 매니저가 없는 C/C++ 소스에 복사돼 들어간(vendored) 오픈소스를 식별. 파일 지문을 `SCANOSS_API_URL`에 지정한 SCANOSS 엔진과 대조하며, 키만 지정하면 SCANOSS 상용 서비스와 대조합니다. 둘 다 지정하지 않으면 설치한 로컬 일치 DB(`--install-match-db`)를 스캔이 띄웠다가 지우는 엔진으로 조회하며, 설치한 DB가 없으면 중단 상태인 공개 OSSKB 서비스에 접속합니다(발행 이미지에 포함; 소스가 아니라 해시 전송). [복사해 넣은 오픈소스 식별 가이드](../guides/identify-vendored.ko.md) 참고 |
| `--install-match-db` | — | `--identify-vendored`가 쓰는 로컬 일치 DB를 Docker 볼륨에 설치한다. 최신 릴리스(파일 단위판)를 내려받아 서명과 해시를 확인하고, 풀고, 일치 엔진을 한 번 띄워 답하는지 확인한다. 확인이 하나라도 실패한 묶음은 설치하지 않는다. 같은 버전의 줄 색인도 함께 설치한다(`--no-match-index`로 뺄 수 있다). Docker 저장소에 약 32GB의 빈 공간이 필요하다(파일 단위판은 압축본 0.8GB에 푼 크기 19.8GB, 줄 색인은 압축본 1.2GB에 푼 크기 8.6GB, 여유 1GiB). 갱신할 때는 새 판이 동작할 때까지 설치된 판을 두므로 그만큼의 빈 공간이 더 필요하다. DB와 일치 엔진 이미지의 릴리스가 아직 공개되지 않았으므로, 나오기 전에는 `--match-db-from`으로 묶음 폴더에서 설치한다. 이 명령만 단독으로 쓴다. 스캔, UI, `--remove-match-db` 옵션과 섞으면 오류이고 `--project`와 `--version`은 필요 없다. rootful Docker 엔진이 필요하다(rootless Docker와 Podman은 거부한다). `SBOM_SCANNER_IMAGE`는 묶음을 확인하는 이미지를 정하고, `SBOM_PULL`은 그 이미지와 엔진 이미지에 적용된다. [일치 DB 설치](../guides/identify-vendored.ko.md#일치-db-설치) 참고 |
| `--match-db-from <folder>` | — | `--install-match-db`와 함께 쓴다. 내려받는 대신 이 기기의 묶음 폴더에서 설치한다. 폴더에는 `SHA256SUMS`, `SHA256SUMS.sigstore.json`, `manifest.json`, 데이터 파일이 있거나, 그런 폴더가 `file`, `full`, `index` 하위 폴더로 들어 있어야 한다. 폴더가 여럿이면 옵션을 반복한다. 내려받지 않는 전체판은 이 옵션으로만 설치한다 |
| `--no-match-index` | 꺼짐 | `--install-match-db`와 함께 쓴다. 줄 색인(약 9GB)을 설치하지 않는다. 이미 설치된 색인은 그대로 둔다. 이 옵션이 없으면 색인을 DB와 함께 설치하고, DB가 이미 있으면 색인만 설치한다. 색인은 DB와 버전이 같아야 한다 |
| `--remove-match-db` | — | 설치한 일치 DB 판 전부와 줄 색인, 중단된 설치의 잔여물을 지운다. 지우지 못한 것(실행 중인 컨테이너가 쓰는 볼륨)은 알려 주고 0이 아닌 코드로 끝난다 |
| `--verify-weights` | false | `--model`과 함께 쓰면 저장소의 pickle 계열 가중치 파일(`.bin`/`.pt`/`.pth`/`.ckpt`, 로드 시 코드를 실행할 수 있는 형식)을 내려받아 `--model-file`이 실행하는 것과 같은 로컬 picklescan 검증을 돌린다. HuggingFace 자체 스캔 결과(`bomlens:hf:scan:*`)만 믿는 대신 독립적으로 확인하는 것이다. safetensors·GGUF·ONNX 가중치는 내려받지 않는다. 로드 시 코드를 실행하지 않는 형식이라 picklescan으로 확인할 대상이 없기 때문이다. 실제 네트워크·디스크 비용이 들고(`AIBOM_VERIFY_MAX_FILES`/`AIBOM_VERIFY_MAX_BYTES`로 상한, 기본 5개 파일 · 각 2GiB) 메타데이터만 읽는 `ENRICH_HF_SECURITY` 조회와 달리 옵트인이다. AI 모델 스캔 전용 |
| `--byte-stable` | false | 결정론적(재현 가능) SBOM 출력 |
| `--detection <how>` | auto | 소스 스캔이 의존성을 찾는 방식. `build`는 cdxgen 언어 이미지에서 의존성을 해석하고, `static`은 lock 파일을 읽을 뿐 빌드하지 않으며(언어 이미지를 받지 않고 5~10초가 줄지만, 완전한 lock 파일이 없는 프로젝트는 결과가 모자라고, 워크스페이스는 멤버의 의존성이 딸려 들어오며, 빌드가 내려받은 패키지에서 읽는 저작권 표기는, 예를 들어 Rust 프로젝트의 크레이트 98개 중 73개는, 채워지지 않는다), `auto`는 `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock`, `gradle.lockfile` 중 하나가 트리 전체를 덮을 때만 정적으로 읽고 그 외에는 빌드한다(npm이나 pnpm이 설치할 때 `node_modules` 아래에 쓴 lock 파일은 여기에 들지 않고, 빌드가 읽는다). 정적 스캔은 lock 파일에 없는 라이선스를 패키지 레지스트리에서 채우므로(`--license-registry`와 같은 조회) `--byte-stable`이나 `FETCH_LICENSE=false`에서는 `auto`가 빌드한다. 환경변수 `DETECTION=<how>`도 같다. SBOM에는 어느 방식으로 만들었는지가 남는다(`bomlens:detection`) |
| `--maven-args <args>` | - | Maven 소스 스캔에 더할 Maven 인자로, 예를 들면 `"-Pprod -Dfoo=bar"`이다. BomLens가 Maven에 주는 인자에 더해지고 cdxgen의 Maven과 프로젝트 안에서 실행하는 Maven 단계에 전달된다. 쓸 수 있는 인자는 `-P`, `-pl`, `-am`, `-amd`, `-N`, `-D<이름>[=<값>]`, `-o`, `-U`, `-nsu`이다. 셸 문자, 목표와 단계, 그 밖의 옵션, `-s`, `-gs`, `-t`, `-f`, `-l`, Maven 로컬 저장소와 설정, 홈을 옮기거나 스캔 목표의 출력과 건너뛰기를 정하는(`mdep.*`, `cyclonedx.*`, `outputFile`, `outputFormat`, `schemaVersion`, 범위와 포함 필터 등. `-DskipTests`, `-Drevision`은 가능) `-D` 이름은 스캔을 시작하기 전에 거부한다. 이 검사는 Docker를 찾기 전에 하며, `-D` 값은 출력하거나 기록하지 않는다([Maven 가이드](../guides/java-maven.ko.md#maven-프로파일이나-그-밖의-인자는-어떻게-넘기나요)). 환경변수 `BOMLENS_MAVEN_ARGS=<args>`도 같다 |
| `--build-tool <tool>` | auto | 최상위 폴더에 `pom.xml`과 `build.gradle`이 함께 있는 Java 프로젝트를 어느 빌드 도구로 읽을지 정한다. `auto`는 Gradle을 유지하고, `maven`은 `pom.xml`만, `gradle`은 Gradle 파일만 읽는다. 두 파일이 최상위 폴더에 함께 있을 때만 적용된다. SBOM에는 고른 도구와 이유가 남는다(`bomlens:build-tool-choice`, `bomlens:build-tool-choice-why`). 환경변수 `BOMLENS_BUILD_TOOL=<tool>`도 같다 |
| `--fail-on-conformance` | false | 이 스캔 자체의 적합성 검사 보고서가 "fail"이면 종료 코드 2로 끝난다(이 스캔에서 적합성 검사 보고서가 아예 안 만들어졌으면 3). `--ui`와는 함께 쓸 수 없다. [종료 코드](#종료-코드) 참고 |
| `--fail-on <condition>` | — | 이 스캔이 조건에 걸리면 종료 코드 4로, 스캔 결과만으로 조건을 판정할 수 없으면 5로 끝난다. 여러 조건은 옵션을 반복해서 준다. 조건은 닫힌 목록이다. `vulnerability=<critical\|high\|medium\|low>`(해당 심각도 이상의 취약점, 보안 보고서를 함께 켬), `malicious-package`(알려진 악성 패키지로 표시된 컴포넌트), `license-conflict`(제품이 배포되는 라이선스와 양립하지 않는 컴포넌트, SBOM의 루트 컴포넌트에 그 라이선스가 기록돼 있어야 한다. 소스와 rootfs 스캔은 `--license`로 기록하고, 소스 스캔에서 `--license`를 주지 않으면 프로젝트 매니페스트에서 읽은 라이선스가 채워지며, 공급사 SBOM은 자체 값을 담고 있다. 루트 컴포넌트에 라이선스가 없으면 판정할 수 없음), `empty-result`(스캔이 소프트웨어를 하나도 식별하지 못함. operating-system과 file 항목을 빼고 남는 컴포넌트가 없으면 해당하므로, 패키지를 하나도 식별하지 못한 rootfs나 이미지 스캔도 비어 있는 것으로 본다), `incomplete-result`(결과가 완전하지 않음. 완전성 판정이 부분 또는 신뢰 불가이며, 요약과 보고서가 말하는 등급과 같다. `incomplete-result=unreliable`은 신뢰 불가일 때만 해당하고, 둘 다 스캔이 완전성 판정을 만들지 못했으면 판정할 수 없음), `license-coverage=<0-100>`(같은 컴포넌트 중 라이선스를 선언한 비율이 그 값(%) 미만. NOASSERTION과 NONE은 선언으로 세지 않고, 백분율은 내림하며, 값은 필수이고 기본값이 없으며 앞자리 0을 붙일 수 없음). 뒤의 두 조건은 이 스캔의 적합성 검사 보고서를 읽으므로, 보고서가 만들어지지 않았거나 보고서가 그 SBOM 형식을 측정하지 못했으면(변환할 수 없던 SPDX 3.0 문서) 판정할 수 없다. 그런 컴포넌트가 없는 스캔에서는 `license-coverage=`도 판정할 수 없다(그 경우는 `empty-result`를 쓴다). 두 조건은 적합성 판정 자체는 바꾸지 않는다. 취약점은 보안 보고서와 같은 기준으로 센다. 패키지와 ID당 한 번이며 커널 권고는 뺀다. `--vex` 진술은 적용하지 않으므로 공급사가 영향 없음으로 선언한 취약점도 센다. `--reachability`가 도달하지 않는다고 판정한 취약점은 세지 않는다. `vulnerability=`는 의존성이 없는 AI 모델과 데이터셋 입력에는 쓸 수 없다. `empty-result`도 마찬가지다. `--ui`, `--diff`와는 함께 쓸 수 없다. [종료 코드](#종료-코드) 참고 |
| `--sign` | false | cosign 서명 (`COSIGN_KEY` 필요) |
| `--output-dir <dir>` | 현재 디렉터리(`--ui`는 `~/sbom-output`) | 산출물 베이스 디렉터리 (별칭 `-o`). 스캔마다 그 아래 `{Project}_{Version}/` 하위 폴더에 묶여 저장되어 소스 트리를 오염시키지 않음 |
| `--timestamp` | false | 실행 하위 폴더 이름에 `_YYYYMMDD-HHMMSS`를 덧붙여, 같은 프로젝트와 버전을 다시 스캔해도 덮어쓰지 않고 나란히 보관. 폴더 이름만 바뀌고 SBOM 내용은 그대로. `SBOM_OUTPUT_FLAT=1`이면 이름을 붙일 하위 폴더가 없어 효과가 없고, 경고로 알려 줍니다 |
| `--verbose` | false | 스캔 컨테이너의 처리 줄을 모두 출력. 환경 변수 `VERBOSE`를 `true`로 지정해도 같습니다. 지정하지 않으면 터미널에는 단계, 경고, 오류, 마지막 요약만 나옵니다. 전체 로그는 항상 출력 폴더의 `{Project}_{Version}_scan.log`에 남고, 파이프나 파일로 보낸 출력은 줄이지 않습니다 |
| `--ui` | — | 로컬 웹 UI 실행 |
| `--mount <dir>` | — | `--ui`와 함께: 호스트 디렉터리를 웹 UI의 **폴더 선택** 입력에서 고를 수 있는 읽기 전용 스캔 대상으로 추가(여러 번 지정 가능). 실행 폴더 밖의 OS 트리를 스캔할 수 있고, `--mount /`로 실행 중인 호스트 OS도 스캔합니다. 결과는 그대로 실행 폴더에 저장됩니다 |
| `--help` | — | 도움말 출력 |

`--analyze` 모드에서는 이 가운데 여섯 옵션이 다르게 동작합니다. `--project`, `--version`, `--license`, `--sbom-author`, `--supplier`는 공급사 SBOM이 이미 적은 이름, 버전, 루트 라이선스, 작성자, 공급자를 덮어쓰지 않습니다. 이 값은 문서에 적힌 사실이며 이번 실행이 바꿀 수 있는 값이 아니기 때문입니다. `--no-report`는 효과가 없습니다. 검토 중인 공급사 SBOM에는 위험 보고서를 항상 만들기 때문입니다. 제출된 SBOM에 이런 필드가 아예 없어도(루트 라이선스, `metadata.authors`, 제품 공급자가 없는 경우) 옵션으로 채우지 않으며, 필드는 빈 채로 두고 적합성 검사가 그 상태로 판정합니다.

환경변수로 동작을 조정할 수 있습니다.

| 환경변수 | 기본값 | 설명 |
|----------|--------|------|
| `SBOM_SCANNER_IMAGE` | CLI 번들 `bomlens-cli-linux.tar.gz`와 `bomlens-cli-windows.zip`에서는 그 릴리스 태그(v1.19.8이면 `ghcr.io/sktelecom/bomlens:1.19.8`). 저장소를 체크아웃해 쓰거나 전체 패키지 `bomlens-<version>.tar.gz`를 쓰면 `main`에서 빌드한 `ghcr.io/sktelecom/bomlens:latest` | 스캐너 이미지를 다른 태그로 재정의. 전체 패키지에서 릴리스 태그로 고정할 때도 이 변수를 쓴다. CLI 번들에서는 아래 행들의 `:latest` 기본값도 릴리스 태그가 된다 |
| `SBOM_FIRMWARE_IMAGE` | `SBOM_SCANNER_IMAGE`가 레지스트리 경로가 있는 BomLens 이미지 이름이고 태그가 1.13.2 이상이거나 버전이 아닌 태그일 때 그것을 따른다(같은 레지스트리 경로와 태그. `.../bomlens:1.13.2`이면 `.../bomlens-firmware:1.13.2`). 그 밖에는 `ghcr.io/sktelecom/bomlens-firmware:latest` | 펌웨어 분석용 이미지 지정 |
| `SBOM_AIBOM_IMAGE` | `SBOM_SCANNER_IMAGE`가 레지스트리 경로가 있는 BomLens 이미지 이름이고 태그가 1.13.2 이상이거나 버전이 아닌 태그일 때 그것을 따른다(같은 레지스트리 경로와 태그. `.../bomlens:1.13.2`이면 `.../bomlens-aibom:1.13.2`). 그 밖에는 `ghcr.io/sktelecom/bomlens-aibom:latest` | AI 모델(ML-BOM) 생성용 이미지 지정 |
| `SBOM_DEEP_CVE_IMAGE` | `SBOM_SCANNER_IMAGE`가 레지스트리 경로가 있는 BomLens 이미지 이름이고 태그가 1.13.2 이상이거나 버전이 아닌 태그일 때 그것을 따른다(같은 레지스트리 경로와 태그. `.../bomlens:1.13.2`이면 `.../bomlens-deep-cve:1.13.2`). 그 밖에는 `ghcr.io/sktelecom/bomlens-deep-cve:latest` | `--deep-cve`(grype CPE 매칭)용 이미지 지정. 웹 UI의 같은 토글도 이 이미지를 쓴다 |
| `SBOM_GO_VULNDB` | — | 이미지에 든 스냅숏 대신 읽을 이 호스트의 Go 취약점 데이터베이스 내보내기 파일(https://vuln.go.dev/vulndb.zip 의 `vulndb.zip` 또는 그 압축을 푼 폴더). 읽기 전용으로 마운트. 내려받은 데이터베이스로 바꾸지 않으며, `BOMLENS_GO_VULNDB_MAX_AGE_DAYS`보다 오래됐으면 열화로 기록 |
| `SBOM_DEEP_LICENSE_IMAGE` | 같은 조건에서 `SBOM_SCANNER_IMAGE`를 따른다. 조건에 맞지 않으면 `SBOM_SCANNER_IMAGE` 자체, 둘 다 없으면 `ghcr.io/sktelecom/bomlens-deep-license:latest` | `--deep-license`(scancode)일 때 소스 스캔의 후처리 단계를 실행할 이미지 |
| `SBOM_OUTPUT_FLAT` | — | `1`로 두면 실행별 하위 폴더 없이 산출물을 베이스에 평면으로 저장(격리 이전 배치, 옛 경로를 기대하는 CI용) |
| `UI_BIND_ADDRESS` | `127.0.0.1` | `--ui`에서 UI를 공개하는 인터페이스. `0.0.0.0`으로 두면 다른 컴퓨터에서도 접속할 수 있다. UI에는 로그인이 없고 엔진 소켓으로 스캔을 실행하므로, 먼저 인증하는 프록시를 앞에 둔다([웹 UI](ui.ko.md)) |
| `UI_PORT` | `8080` | `--ui`에서 이 컴퓨터가 쓰는 포트. 이미 사용 중이면 주소를 출력하기 전에 멈추고 쓸 수 있는 포트를 알려 줍니다. 예: `UI_PORT=8081 ./scripts/bomlens.sh --ui` |
| `BOMLENS_UI_NO_BROWSER` | 미지정 | `--ui`와 `bomlens-ui.bat`에서 `1`, `true`, `yes` 중 하나로(대소문자 무관) 두면 브라우저를 열지 않고 웹 UI를 시작한다. 주소는 그대로 출력한다 |
| `SBOM_OUTPUT_DIR` | `~/sbom-output` | 데스크톱 앱과 Windows 실행 파일 `bomlens-ui.bat`의 산출물 베이스. `bomlens.sh`는 `--ui`를 주든 안 주든 이 값을 읽지 않고 `--output-dir`을 쓴다. 스캔마다 그 아래 `{Project}_{Version}/` 하위 폴더에 저장 |
| `SBOM_UI_MOUNT_DIR` | — | CLI 인자를 받지 않는 Windows 실행 파일 `bomlens-ui.bat`용: 웹 UI의 폴더 선택 입력에 읽기 전용 대상으로 추가할 폴더 하나(`--ui --mount`의 더블클릭 대응). `& ^ | < >` 가 없는 경로를 쓸 것 — 런처는 이런 문자가 있으면 잘못된 마운트를 Docker에 넘기는 대신 거부한다 |
| `SBOM_LANG` | 시스템 로캘 | `bomlens-ui.bat`과 데스크톱 앱의 언어. `en` 또는 `ko`. 한국어가 아니면 영어로 표시된다 |
| `SBOM_BASH` | 자동 감지 | `bomlens.bat`용: Git Bash의 `bash.exe` 경로를 직접 지정(예: `C:\Program Files\Git\bin\bash.exe`). 런처가 PATH의 git으로 자동 감지를 시도했으나 WSL이나 WindowsApps 별칭이 아닌 실제 Git Bash를 못 찾았을 때 쓴다 |
| `CDXGEN_IMAGE_PREFIX` | `ghcr.io/cdxgen/` | 소스 스캔의 cdxgen 이미지(언어 이미지와 올인원 이미지)를 받아 오는 곳으로, 이미지 이름 앞부분 전체다. ghcr.io에 접속할 수 없는 네트워크에서는 같은 이미지를 둔 레지스트리 미러로 지정한다(예: `registry.example/mirror/cdxgen/`). 이미지 이름과 태그는 그대로다. 웹 UI의 소스 스캔(`--ui`, `bomlens-ui.bat`, 데스크톱 앱)에도 전달하고, Android SDK 이미지를 빌드할 때는 `--build-arg`로 넘긴다(이 빌드는 기반 이미지를 다이제스트로 고정하므로, 미러는 pull-through 캐시이거나 모든 플랫폼을 복사한 것이어야 한다) |
| `CDXGEN_JAVA_IMAGE` | - | Java 소스 스캔에 쓸 cdxgen 이미지로, 전체 이미지 참조로 지정한다(예: `registry.example/jdk22/cdxgen-java22:1`). `ghcr.io/cdxgen/` 이름은 다른 cdxgen 이미지처럼 `CDXGEN_IMAGE_PREFIX`를 거쳐 받는다. 지정하지 않으면 Gradle 빌드가 선언한 Java 툴체인과 래퍼의 Gradle 버전(Maven 프로젝트는 최상위 `pom.xml`이 다른 버전을 필요로 하지 않으면 Java 21)에 따라 `cdxgen-temurin-java8`, `cdxgen-java11`, `cdxgen-java17`, `cdxgen-temurin-java21`, `cdxgen-temurin-java24`, `cdxgen-temurin-java25` 중에서 고른다. 둘 다 없으면 `cdxgen-temurin-java21`이고, 둘을 함께 맞추는 이미지가 없으면 경고한다([Java (Gradle)](ecosystems.ko.md#java-gradle)). 지정하면 Gradle이 툴체인의 JDK를 찾지 못해 실패했을 때 그 JDK가 있는 이미지에서 다시 실행하는 동작도 꺼진다. `CDXGEN_IMAGE_PREFIX`처럼 웹 UI에도 전달한다 |
| `SBOM_PULL` | `missing` | 스캐너 이미지 다운로드 정책. `bomlens.sh`와 Windows 런처 모두에 적용된다. 웹 UI 컨테이너에도 전달되어(`--ui`, Windows 런처, 데스크톱 앱) Java 재실행 이미지를 받을지 정한다. `missing`(기본)은 이미지가 없을 때만 받고, 이미 있으면 백그라운드에서 조용히 새 이미지가 있는지 확인한다(시간 상한을 두고 최선을 다하는 방식이라, 확인이 멎거나 오프라인이면 그냥 포기하고 로컬 이미지로 진행한다). 새 이미지가 생기는 것은 `:latest` 같은 이동 태그뿐이고, 릴리스 태그는 바뀌지 않는다. `always`는 매번 멈춰서 다시 받고, 실패하면 실행 자체를 중단한다. `never`는 네트워크를 전혀 쓰지 않고, 이미지가 없으면 실행을 중단한다. `--deep-cve`나 `--deep-license`에 필요한 opt-in 이미지는 없을 때 한 번 받는다(`always`는 실행마다 한 번). 받는 동안 docker 진행 상황을 보여 주고 시간 제한은 두지 않는다. `always`에서 받기에 실패하면 이미 있는 이미지를 쓰고, 오프라인이거나 `never`라서 이미지를 아예 구할 수 없으면 그 사실을 알리고 그 이미지 없이 스캔을 이어 간다 |
| `SBOM_IMAGE_TAR` | — | `docker save`로 만든 이미지 tar 경로. Windows 런처가 pull 대신 이 파일을 불러온다. 스크립트 옆에 `bomlens-image.tar`가 있으면 자동으로 사용한다. `SBOM_PULL=never`와 함께 쓰면 완전 오프라인 설치가 된다 |
| `BOMLENS_SKIP_DISK_CHECK` | 미지정 | `1`로 두면 디스크 여유 공간 점검을 건너뛴다. 처음 스캔할 때 이미지를 내려받기 전에 `bomlens.sh`가 이미지가 디스크에서 차지하는 크기(언어 이미지 2.9~16GB, .NET 14.7GB, 안드로이드 SDK 이미지 6.3GB)를 알리고, Docker 엔진의 여유 공간이 그 크기에 2GB를 더한 값보다 적으면 내려받기 전에 멈춘다. 웹 UI에서는 같은 점검이 경고만 한다. 여유 공간을 읽지 못하면 멈추지 않고 경고만 한다. 크기가 기록되지 않은 이미지는 점검하지 않는다 |
| `BOMLENS_PROGRESS_SECS` | `60` | 오래 걸리는 단계가 `Still running` 줄을 출력하는 간격(초). 조용한 터미널이나 CI 로그를 멈춘 것으로 오해하지 않게 한다 |
| `BOMLENS_MAVEN_USER_REPOSITORY` | 켜짐 | `false`(또는 `0`)로 두면 소스 스캔에 사용자의 Maven 로컬 저장소를 붙이지 않는다. 기본으로는 `~/.m2/settings.xml`의 `<localRepository>`, 없으면 `~/.m2/repository`를, 폴더가 있을 때만 CLI, `--ui`, 데스크톱 앱에 읽기 전용으로 붙인다. Maven 빌드는 이 폴더를 BomLens 자체 저장소 다음에 읽고(`-Dmaven.repo.local.tail`, Maven 3.9 이상) 여기에 쓰지 않으며, 내려받을 저장소가 응답하지 않을 때만 오프라인(`-o`)으로 실행한다([Java (Maven)](ecosystems.ko.md#java-maven)) |
| `BOMLENS_GRADLE_USER_CACHE` | 켜짐 | `false`로 두면 소스 스캔에 사용자의 Gradle 폴더를 붙이지 않는다. 기본으로는 `modules-2`가 든 폴더(`GRADLE_USER_HOME` 아래 `caches`, 없으면 `~/.gradle/caches`)와 그 옆의 래퍼 배포본 폴더(`wrapper/dists`)를, 있을 때만 CLI, `--ui`, 데스크톱 앱에 읽기 전용으로 붙인다. Gradle 빌드는 이 캐시를 Gradle의 읽기 전용 의존성 캐시(`GRADLE_RO_DEP_CACHE`)로 읽고, 빌드의 저장소가 하나도 응답하지 않을 때만 `--offline`으로 실행한다([Java (Gradle)](ecosystems.ko.md#java-gradle)) |
| `BOMLENS_JAVA_FINGERPRINT_DB` | 미지정 | 자바 클래스 지문 데이터베이스 경로. 지정하면 소스, 루트 파일시스템, 바이너리, 펌웨어 스캔이 jar, war, ear에서 클래스로 찾은 라이브러리를 후보로 나열한다. 후보 버전은 취약점 대조에 쓰지 않는다([Java (Maven)](../guides/java-maven.ko.md#메타데이터가-없는-jar의-라이브러리도-찾을-수-있나요)) |
| `BOMLENS_PYTHON_VENV` | 켜짐 | `false`(또는 `0`)로 두면 Python 소스 스캔이 프로젝트에 설치된 가상 환경을 읽지 않는다. 기본으로는 스캔 대상 폴더에 `.venv/`, `venv/`, 또는 `pyvenv.cfg`가 든 다른 최상위 폴더 하나가 있고 패키지 저장소가 응답하지 않거나 `pip install`이 실패하면, SBOM의 Python 부분을 그 환경에 설치된 패키지 메타데이터에서 읽기 전용으로 가져온다. 어느 쪽이든 환경 폴더는 cdxgen의 탐색에서 빠진다([Python](ecosystems.ko.md#python)) |
| `CVE_BIN_TOOL_MODE` | `auto` | 펌웨어, 루트 파일시스템, 바이너리 스캔에서 `components-only`로 두면 이미지에 들어 있는 NVD CPE 인덱스와의 CPE 대조를 끔. 펌웨어 바이너리 식별은 그대로 하며, 다른 값은 대조를 켠 채로 둠. 스캐너 컨테이너가 읽는 값(`docker run -e`)으로, CLI는 넘기지 않음 |
| `CVE_BIN_TOOL_HOME` | `/opt/cve-bin-tool-home` | 이미지가 NVD CPE 인덱스(`cpe_match.sqlite`)와 그 데이터 고지를 두는 위치. 펌웨어 이미지는 cve-bin-tool이 시작하는 데 필요한 `cve.db`도 여기에 두지만, 이 파일에는 CVE 데이터가 없음 |
| `CVE_BIN_TOOL_DISABLE_SOURCES` | `GAD,OSV` | 펌웨어 스캔에서 비활성화할 cve-bin-tool 데이터 출처. GAD(GitLab Advisory)와 OSV는 식별 과정이 네트워크로 나가지 않도록 기본 비활성화 |
| `SCANOSS_API_URL` | 없음 | `--identify-vendored`의 엔드포인트. 이 값, `SCANOSS_API_KEY`, 설치한 일치 DB가 모두 없으면 중단된 공개 OSSKB 서비스에 접속. 자체 호스팅 SCANOSS 엔진을 지정하거나, `SCANOSS_API_KEY`만 지정해 SCANOSS 상용 서비스를 사용 |
| `SCANOSS_API_KEY` | — | `SCANOSS_API_URL`이 요구하는 경우의 자격 증명. 이 값만 지정하면 SCANOSS 상용 서비스를 쓴다 |
| `BOMLENS_MATCH_ENGINE` | — | `--identify-vendored`와 웹 UI, 데스크톱 앱, `--ui`의 복사해 넣은 오픈소스 탐지에서 쓴다. `off`이면 로컬 일치 엔진을 띄우지 않아 설치한 DB가 없을 때와 같게 동작한다. 비워 두면 자동이고, 다른 값은 오류다 |
| `BOMLENS_MATCH_ENGINE_IMAGE` | `ghcr.io/sktelecom/bomlens-match-engine:<버전>` | `--install-match-db`, 로컬 일치 엔진, 웹 UI 스캔이 쓴다. DB를 풀고 확인하고 스캔에 답하는 일치 엔진 이미지. 사내 저장소에 둔 사본을 쓸 때 지정한다 |
| `SCANOSS_MIN_FILES` | `2` | 라이브러리를 보고하기 위해 매칭돼야 하는 최소 파일 수. 단발성 다운스트림 포크 노이즈를 거른다. `1`로 두면 단일 파일 매칭도 모두 유지 |
| `SCANOSS_SNIPPETS` | — | `true`이면 `--identify-vendored`가 부분 일치도 요청합니다. 이때 줄 단위 지문이 서버로 전송됩니다 |
| `SCANOSS_VERSION_INDEX` | — | 파일 전체 일치의 버전을 정하고 부분 일치에 맞는 릴리스를 알려 주는 줄 색인(`snippet-versions.py build`) |
| `SCANOSS_RAW_OUT` | — | 검토 화면에 쓸 원시 일치 결과를 저장할 파일 |
| `SCANOSS_DECISIONS` | — | 검토 화면에서 받은 판정 파일. 결과에 적용합니다 |
| `BOMLENS_REVIEW_BUNDLE` | — | `snippet-review.py page`가 오프라인 검토 페이지에 넣는 스크립트와 스타일시트(`review.js`, `review.css`)가 든 폴더. 이 파일들이 든 스캐너 이미지 밖에서 실행할 때만 필요합니다. 저장소에서 `docker/web/frontend`의 `npm run build`로 만든 결과는 이 값 없이도 찾고, 값을 지정했는데 파일이 모자라면 오류로 처리합니다 |
| `GIT_TOKEN` | — | 비공개 git 저장소 클론에 쓰는 토큰 |
| `HF_TOKEN` | — | `--model`과 AI SBOM 분석의 데이터셋 메타데이터 조회에 쓰는 HuggingFace read 토큰. 비공개·게이트 저장소에 필요하며, 모델을 공개하기 전 검토할 때 쓴다. `HUGGING_FACE_HUB_TOKEN`도 별칭으로 받는다 |
| `ENRICH_HF_SECURITY` | `true` | `--model` 스캔에서 HuggingFace가 자체 실행한 파일 보안 스캔 결과(파일별 ClamAV·picklescan)를 읽어 ML-BOM에 기록한다. 메타데이터만 읽고 파일은 내려받지 않는다. `false`면 조회를 건너뛴다 |
| `AIBOM_VERIFY_MAX_FILES` | `5` | `--verify-weights`에서 모델당 내려받아 스캔할 pickle 계열 가중치 파일의 최대 개수. 상한을 넘는 나머지 파일은 대기열에 넣지 않고 그냥 확인하지 않는다 |
| `AIBOM_VERIFY_MAX_BYTES` | `2147483648`(2GiB) | `--verify-weights`에서 이 크기를 넘는 가중치 파일(저장소가 선언한 크기든 실제로 내려받은 크기든)은 내려받거나 스캔하지 않고 건너뛴다 |
| `AIBOM_DATASET_DEPTH` | `3` | `--model`에서 데이터셋 카드가 적은 원천(`source_datasets`)을 몇 단계 아래까지 읽어 함께 판정할지. `0`이면 예전처럼 모델 카드가 적은 데이터셋만 읽는다 |
| `AIBOM_DATASET_MAX_LOOKUPS` | `40` | `--model`에서 스캔 한 번에 읽는 데이터셋의 최대 개수(원천 포함). 상한을 넘은 데이터셋은 이름만 기록하고 읽지 않았다고 표시한다 |
| `COSIGN_KEY` | — | `--sign`에 쓰는 서명 키 경로 |
| `CYCLONEDX_SPEC_VERSION` | `1.6` | `--spec-version`과 같다. CLI 없이 `docker run`으로 스캐너 이미지를 실행할 때도 이 값을 읽는다 |
| `FETCH_LICENSE` | `true` | 소스 스캔 시 의존성 라이선스를 자동 조회. `false`면 조회를 생략해 속도를 높임. 패키지 저장소가 몇 초 안에 응답하지 않으면(네트워크가 없거나, 스캔이 신뢰하지 않는 인증서를 쓰는 프록시가 있을 때) 스캔이 스스로 조회를 끄고 로그에 알리며 SBOM의 `bomlens:pipeline-step-failed`에 `license-fetch`를 기록함. lock 파일에 든 라이선스는 그대로 읽음. 이때 CLI는 `[INFO] The registry license lookup was skipped; licenses come from lock files and package metadata.`를 출력함. 빠진 의존성은 없으며 완전성 판정에도 반영하지 않음 |
| `GOTOOLCHAIN` | `auto` | Go 소스 스캔에서 모듈을 해석할 Go 툴체인. 기본값에서는 `go.mod`가 스캐너 이미지보다 새 Go를 요구하면 그 버전을 내려받는다. `local`이면 이미지에 든 Go만 쓰고, 이런 프로젝트는 의존성 해석이 실패한다 |
| `GOPROXY` | `https://proxy.golang.org,direct` | Go 소스 스캔에서 모듈과 툴체인을 내려받을 프록시. `proxy.golang.org`에 접근할 수 없는 사내망에서 지정한다. `GOSUMDB`도 같은 방식으로 전달된다 |
| `PROJECT_LICENSE` | — | `--license`와 같다. 프로젝트의 배포 라이선스를 SPDX 식별자로 지정한다. `bomlens:licenseConflict` 판정과 위험 보고서의 충돌 절을 만든다 |
| `SBOM_AUTHOR` | — | `--sbom-author`와 같다. SBOM을 생성한 주체를 `metadata.authors`에 기록한다 |
| `PRODUCT_SUPPLIER` | — | `--supplier`와 같다. 제품의 공급자를 `metadata.component.supplier`에 기록한다 |
| `CONFORMANCE_PROFILE` | `default` | `--conformance-profile`과 같음 |
| `ENRICH_EOL` | `true` | 번들된 오프라인 스냅숏으로 상위 프로젝트의 지원 종료(end-of-life)가 지난 컴포넌트에 표시. `false`로 두면 생략 |
| `ENRICH_MALICIOUS` | `true` | 번들된 오프라인 OSV 스냅숏으로 악성 패키지로 알려진 컴포넌트에 표시. `false`로 두면 생략 |
| `STALENESS_ENRICH` | `false` | 컴포넌트마다 deps.dev의 버전 현황(최신 버전, 뒤처진 릴리스 수, 마지막 릴리스 날짜)을 추가. 패키지마다 네트워크 호출을 하므로 폐쇄망에는 맞지 않는다 |
| `BOMLENS_GO_VULNDB` | `true` | `--security`와 함께: Go 모듈을 이미지에 든 Go 취약점 데이터베이스 스냅숏과도 대조. `BOMLENS_GO_VULNDB_MAX_AGE_DAYS`(기본 7)일보다 오래된 스냅숏은 `BOMLENS_GO_VULNDB_URL`(기본 `https://vuln.go.dev/vulndb.zip`)에서 내려받아 바꾸되, `TRIVY_OFFLINE_SCAN`이나 `TRIVY_SKIP_DB_UPDATE`가 true이면 바꾸지 않는다. `false`로 두면 생략 |
| `SECURITY_ENRICH` | `true` | 보안 보고서에 EPSS와 CISA KEV 신호를 보강. 폐쇄망에서는 `false`로 외부 조회 생략 |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | — | 스캔 컨테이너에 이름으로 전달(소문자 이름도). 이 컴퓨터의 루프백 주소(`127.0.0.1`, `localhost`)에 있는 프록시는 넘기지 않는다. 컨테이너 안에서는 그 주소가 컨테이너 자신이기 때문이다. 이때는 Docker의 프록시 설정이 적용된다 |
| `TRIVY_*` | — | Trivy 설정을 이름으로 그대로 전달. 예: 데이터베이스 미러 `TRIVY_DB_REPOSITORY`, 오프라인 `TRIVY_SKIP_DB_UPDATE=true`. `TRIVY_CACHE_DIR`은 호스트 경로라 전달하지 않으므로 `SBOM_TRIVY_CACHE`를 쓴다 |
| `SBOM_TRIVY_CACHE` | `~/.cache/bomlens/trivy`(Windows는 `%LOCALAPPDATA%\bomlens\cache\trivy`) | Trivy 캐시로 쓸 호스트 폴더. 취약점 데이터베이스(약 1.5GB)를 스캔마다 받지 않고 한 번만 받아 스캔당 15~25초를 줄인다(웹 UI의 스캔도). 빈 값으로 두면 예전처럼 스캔마다 받는다. 스캔을 동시에 돌려도 되며 데이터베이스만 공유한다. 오프라인 호스트에서는 데이터베이스를 여기에 넣고 `TRIVY_SKIP_DB_UPDATE=true`로 둔다. Linux에서는 안의 파일이 root 소유가 된다 |
| `SBOM_EXTRA_CA_CERTS` | - | TLS를 검사하는 프록시(자체 CA로 HTTPS를 다시 서명함)를 쓸 때 신뢰할 CA 번들(PEM). cdxgen, 후처리, 웹 UI 컨테이너의 `/bomlens-ca/extra.pem`에 읽기 전용으로 마운트되고, 컨테이너 안에서 시스템 번들의 사본(`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO`, `PIP_CERT`), `NODE_EXTRA_CA_CERTS`, `JAVA_TOOL_OPTIONS`로 지정한 JDK 트러스트 스토어 사본에 추가된다. 파일이 없거나 PEM 인증서가 없으면 컨테이너를 시작하기 전에 스캔을 멈춘다. 신뢰할 수 없는 인증서 때문에 단계가 실패하면(`x509: certificate signed by unknown authority`, `PKIX path building failed`, `CERTIFICATE_VERIFY_FAILED` 등) 이 옵션을 안내하는 `[WARN]` 한 줄을 출력한다 |
| `EPSS_API`, `KEV_URL` | 공개 엔드포인트 | EPSS와 CISA KEV 조회용 미러 |
| `SECURITY_NVD_VERIFY` | `false` | `--deep-cve`와 함께: grype의 `nvd:cpe` 결과를 NVD 실시간 버전 범위와 대조해 범위 밖 오탐을 걸러낸다 (`NVD_API_KEY`와 네트워크 필요, 수 분 추가). 기본은 꺼짐 — 결과를 버리지 않고 버전 미검증으로 표시한다 |
| `NVD_API_KEY` | — | `SECURITY_NVD_VERIFY`에 쓰는 NVD API 키. 컨테이너에 이름으로만 전달하며 명령줄에 노출하지 않는다 |
| `SYFT_REGISTRY_AUTH_USERNAME`, `SYFT_REGISTRY_AUTH_PASSWORD`, `SYFT_REGISTRY_AUTH_TOKEN`, `SYFT_REGISTRY_AUTH_AUTHORITY` | — | 로컬 Docker 데몬에 없는 이미지를 스캔할 때 쓰는 비공개 레지스트리 자격 증명(`docker pull`로 받을 수 있는 이미지에는 필요 없다). `SYFT_REGISTRY_INSECURE_SKIP_TLS_VERIFY`, `SYFT_REGISTRY_INSECURE_USE_HTTP`, `SYFT_PLATFORM`도 함께 전달한다. 이름으로만 전달한다 |
| `API_URL` | — | 업로드 서버 주소(DT 서버 또는 TRUSCA base) |
| `API_KEY` | — | 업로드 자격. DT는 `X-Api-Key`, TRUSCA는 Bearer 토큰으로 쓰임 |
| `UPLOAD_TARGET` | `dependency-track` | 업로드 대상: `dependency-track` 또는 `trusca` |
| `TRUSCA_PROJECT_ID` | — | TRUSCA 프로젝트 id(UUID). `trusca`일 때 필수 |
| `TRUSCA_REF` | `main` | ingest ref 라벨 |
| `TRUSCA_RELEASE` | `--version` 값 | ingest release 라벨 |
| `EXTERNAL_LOOKUP` | `true` | `--ui`와 함께: 웹 UI의 CVE·패키지 조회 기능을 켠다. 필요할 때 osv.dev로 조회한다. 폐쇄망에서는 `false`로 끈다 |
| `BOMLENS_FETCH_ORIGINALS` | `true` | `--ui`와 함께: 소스 일치 검토에서 우리 파일 옆에 보여 줄 오픈소스 원본 파일을 내려받는다. 항목을 열었을 때만 받는다. 요청은 일치 검색 서비스, 컴포넌트의 릴리스 압축 파일, GitHub 저장소로 가므로 해당 서버와 그 서버가 넘기는(redirect) 서버는 어떤 파일을 보고 있는지 알 수 있다. 우리 코드는 보내지 않는다. 오프라인이나 접속이 제한된 환경에서는 `false`로 끈다. `EXTERNAL_LOOKUP=false`로도 꺼진다 |
| `SBOM_UPLOAD_TTL_HOURS` | `24` | `--ui`와 함께: 스캔을 시작하지 않은 업로드 파일(선택만 하고 방치된 업로드)을 보관하는 시간. 최소 1로 제한된다 |

`sbom-scanner:local`처럼 레지스트리 경로가 없는 짧은 로컬 이름이나 1.13.2보다 낮은 버전 태그이면 이전 기본값을 씁니다. opt-in 이미지는 `ghcr.io/sktelecom/bomlens-<이름>:latest`, `--deep-license`는 `SBOM_SCANNER_IMAGE` 자체입니다.

`SBOM_SCANNER_IMAGE`를 digest로만 지정하면 opt-in 이미지는 CLI와 웹 UI에서 `:latest`를, 데스크톱 앱에서 앱 버전 태그를 씁니다. opt-in 이미지도 고정하려면 각 `SBOM_*_IMAGE`를 지정하세요.

`BOMLENS_MAVEN_FULL_GRAPH` 같은 소스 스캔 의존성 해석 옵션은 [Docker 이미지 환경 변수](docker-image.ko.md#환경-변수)에 정리돼 있습니다. `bomlens.sh`를 실행하는 셸에서 설정하면 같은 방식으로 의존성 해석에 적용됩니다. 개발 의존성을 목록에 넣으려면 `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1`을 설정하세요. 모든 생태계에 적용되므로 `BOMLENS_NODE_FULL_GRAPH`와 `BOMLENS_PHP_FULL_GRAPH`는 한 생태계의 개발 의존성만 넣고 다른 생태계의 것은 뺄 때만 필요합니다.

Windows에서는 명령 프롬프트에서 설정한 환경변수가 더블클릭 실행에는 적용되지 않습니다.
그래서 더블클릭 런처 `bomlens-ui.bat`은 `UI_PORT`, `UI_BIND_ADDRESS`, `SBOM_LANG`, `SBOM_PULL`,
`SBOM_IMAGE_TAR`, `SBOM_SCANNER_IMAGE`, `SBOM_OUTPUT_DIR`, `SBOM_UI_MOUNT_DIR`,
`SBOM_EXTRA_CA_CERTS`, `BOMLENS_FETCH_ORIGINALS`, `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`를 텍스트 파일에서도 읽습니다.
`scripts/bomlens.settings.example.txt`를 스크립트 옆에 `bomlens.settings.txt`로 복사하거나
`%USERPROFILE%\.bomlens\settings.txt`에 두면 됩니다. 실제 환경변수가 있으면 그쪽이 우선합니다. `! & | < > ^`가 든 값은 무시합니다. `bomlens.bat`은 이 파일을 읽지 않습니다.

출력 플래그 상세는 [보고서 생성 가이드](../guides/reports.ko.md)를, 공급사 SBOM 검증은 [공급사 SBOM 검증](../guides/supplier-sbom.ko.md)을 참고하세요.

## AI 선언 파일

`--ai-declare`는 JSON 파일을 받습니다. AI 스캔이 만든 `{Project}_{Version}_ai-declaration.template.json`에서 시작해 해당하는 항목만 채우면 됩니다. 아래 예는 고객 상담 채팅 서비스에서 실행되며 외부 번역 모델을 호출하는 모델을 기술합니다.

```json
{
  "schema": "bomlens-ai-declaration/1",
  "document": {"createdBy": [{"type": "Organization", "name": "Acme AI Lab"}]},
  "model": {
    "releaseTime": "2025-04-15T00:00:00Z",
    "originatedBy": [{"type": "Organization", "name": "Acme AI Lab"}],
    "inputModality": ["text"],
    "outputModality": ["text"],
    "trainingComputeFlops": "3.2e21",
    "trainingComputeBasis": "6 x parameters x training tokens, from the training logs",
    "adversarialTesting": "yes"
  },
  "service": {
    "name": "Acme Support Assistant",
    "packageVersion": "2.3.0",
    "downloadLocation": "https://support.acme.example/assistant",
    "suppliedBy": {"type": "Organization", "name": "Acme Corp"},
    "releaseTime": "2025-06-01T00:00:00Z",
    "autonomyType": "no",
    "dataFlows": [
      {"flow": "outbound", "classification": "personal data",
       "description": "Questions forwarded to the external translation model.",
       "destination": ["https://api.translate.example/v1"]}
    ],
    "externalModels": [
      {"key": "translate", "name": "Example Translate",
       "suppliedBy": {"type": "Organization", "name": "Example Inc"},
       "endpoint": "https://api.translate.example/v1"}
    ]
  }
}
```

```bash
./scripts/bomlens.sh --project support-adapter --version 1.0 \
  --model "acme/support-adapter" --ai-declare declaration.json --generate-only
```

`service`와 모델의 입력과 출력 종류, 학습 연산량, 적대적 시험 여부는 같은 실행에서 CycloneDX SBOM에 들어가고, 나머지 값은 SPDX 3.0.1 문서에만 들어갑니다. 키와 허용 값 전체는 [선언한 AI 서비스](artifacts.ko.md#선언한-ai-서비스)에 있습니다. BomLens v1.13 이하는 `service`나 이 모델 키가 있는 파일을 "unknown key(s)" 오류로 거부합니다. `--ai-declare`만 입력으로 줄 때는 `--no-spdx3`를 함께 쓸 수 없습니다. 선언한 값 대부분이 들어갈 곳이 없어지기 때문입니다.

## 산출물 위치

스캔마다 자체 `{Project}_{Version}/` 하위 폴더에 격리되므로, 한 번 실행에서 나온 파일이 한곳에 모이고 CLI는 스캔하는 폴더에 그 밖의 파일을 쓰지 않습니다. 이 하위 폴더는 베이스 디렉터리 아래에 만들어집니다. 프로젝트 폴더 안에서 CLI를 실행하면 기본 베이스가 그 폴더이므로 하위 폴더가 소스 트리 안에 생깁니다. 결과를 소스 트리 밖에 두려면 `--output-dir`을 주세요.

- **CLI**(`bomlens.sh`): 베이스는 명령을 실행한 디렉터리입니다. `--output-dir <dir>`(별칭 `-o`)로 바꿉니다.
- **데스크톱 앱과 웹 UI**: 베이스는 `~/sbom-output`(Windows는 `C:\Users\<사용자>\sbom-output`)입니다. `bomlens.sh --ui`는 `--output-dir <dir>`로 바꿉니다. 데스크톱 앱과 `bomlens-ui.bat`은 `SBOM_OUTPUT_DIR` 환경변수로 바꿉니다(`bomlens-ui.bat`은 설정 파일에서도 읽습니다).

`--git`이나 아카이브 수집 시에도 클론과 해제는 종료할 때 정리되는 임시 디렉터리에서 이뤄지고, 출력 하위 폴더만 남습니다.

같은 프로젝트와 버전을 다시 스캔하면 기본적으로 그 하위 폴더를 덮어써 최신 결과만 남깁니다. 매번 따로 보관하려면 `--timestamp`를 붙입니다. 폴더 이름에 `_YYYYMMDD-HHMMSS`가 덧붙어, 예를 들어 `MyApp_1.0.0_20260626-143000/`가 됩니다. 이 옵션은 폴더 이름만 바꿀 뿐 SBOM 파일 이름과 내용은 그대로라서 `--byte-stable`과 함께 쓸 수 있습니다. 한 폴더에서는 같은 프로젝트와 버전의 스캔이 한 번에 하나만 돕니다. 앞의 스캔이 도는 중에 같은 이름으로 시작한 스캔은 종료 코드 1로 바로 멈추고 그 이유를 알려 주며, 앞의 스캔이 끝난 뒤에는 정상으로 돕니다. 둘을 함께 돌리려면 다른 `--version`, 다른 `-o` 폴더, `--timestamp` 중 하나를 씁니다. 같은 소스 폴더를 스캔하는 작업도 버전이나 옵션과 관계없이 차례로 돕니다. 나중에 시작한 스캔은 기다린다는 `[INFO]` 줄을 출력하고 앞의 스캔이 끝나면 시작하므로, 한 스캔이 그 폴더에 잠시 만드는 빌드 파일(예: 생성된 `Cargo.lock`)을 다른 스캔이 읽거나 그 파일을 근거로 평가받는 일이 없습니다.

이전의 평면 배치, 즉 하위 폴더 없이 베이스에 파일을 바로 저장하던 방식으로 되돌리려면 `SBOM_OUTPUT_FLAT=1`을 설정합니다. 옛 경로를 기대하는 CI를 위한 옵션입니다.

`--diff`는 프로젝트와 버전이 따로 없으므로 실행별 하위 폴더가 아니라 베이스 디렉터리(현재 디렉터리, 또는 `--output-dir`)에 바로 보고서를 씁니다.

## 스캔이 끝날 때 출력하는 내용

`--generate-only`를 쓰면 CLI가 `Analysis Complete!` 뒤에 만든 파일 목록을 보여 줍니다. 요청한 파일이 만들어지지 않았으면 제목이 `Analysis finished with errors`로 바뀌고 빠진 파일을 알리는 경고가 나옵니다. 종료 코드는 0 그대로이므로, 판정하지 못한 스캔에서 파이프라인을 멈추려면 `--fail-on`을 쓰십시오. 소프트웨어를 측정한 스캔(AI 모델과 데이터셋 스캔은 제외)이면 이어서 결과에 무엇이 들었는지 알려 줍니다.

```
  Components:  176 identified (purl on 100%, license declared on 96% (169 of 176))
```

숫자는 내보낸 SBOM에서 세므로, 변환을 거친 뒤에는 받은 그대로의 문서를 판정한 적합성 검사 보고서와 다를 수 있습니다. purl 비율은 CycloneDX 결과에서만 나옵니다. 이상이 있으면 경고 줄이 뒤따릅니다.

- `No software was identified`: 결과에 컴포넌트가 없습니다. 스캔한 폴더에 지원하는 생태계의 매니페스트나 lock 파일이 있는지 확인합니다.
- `No software was listed`: 프로젝트가 선언한 의존성이 모두 개발 전용이거나 배포 대상이 아니고, 소스 스캔은 이런 의존성을 빼므로 결과에 컴포넌트가 없습니다(사유 `only-excluded-dependencies`, 위 줄 대신 나옵니다). 목록에 넣는 설정은 `Completeness` 줄에 나옵니다.
- `No component declares a license`: 라이선스를 선언한 컴포넌트가 없어서 라이선스 검사가 다룰 것이 없습니다.
- `Completeness`: 결과가 부분 또는 신뢰 불가일 때만 나옵니다. 등급과 사유 코드를 보여 주고, 이어서 사유마다 해결 방법을 한 줄씩 보여 줍니다. 의존성이 선언돼 있는데 컴포넌트를 하나도 찾지 못했을 때의 위 경고도 사유를 따릅니다. lock 파일이 손상됐으면 다시 만들라고 안내하고, 해석 단계가 실패했으면 그 단계 이름을 알려 줍니다.
- `Reduced analysis`: 전체 분석 대신 얕은 대체 분석이 돌아 직접 의존성만 식별했습니다. 원인(디스크 부족, 메모리 부족, 내려받기 실패, 의존성 분석기의 실패 또는 미실행)을 함께 보여 줍니다.
- `Steps that failed`: 끝내지 못한 후처리 단계의 이름입니다. 자세한 내용은 위쪽 로그에 있습니다. 레지스트리 라이선스 조회를 건너뛴 경우(`license-fetch`)는 여기에 넣지 않습니다. 빠지는 의존성이 없으므로 `[INFO]` 줄로 한 번만 알리며, SBOM에는 그대로 기록됩니다.

마지막 두 줄은 이번 실행이 아니라 제출된 문서의 이력을 말하게 되므로 `--analyze`에서는 나오지 않습니다. 이 요약은 종료 코드를 바꾸지 않으며, 불완전한 결과도 기본으로는 종료 코드 0입니다. 이런 조건에서 실행을 실패시키려면 `--fail-on incomplete-result`(신뢰 불가일 때만 실패시키려면 `incomplete-result=unreliable`), `--fail-on empty-result`나 `--fail-on license-coverage=<0-100>`을 씁니다. 요약을 지원하기 전의 스캐너 이미지는 파일 목록만 출력합니다.

## 종료 코드

| 코드 | 의미 |
|------|------|
| 0 | 스캔 성공 |
| 1 | 스캔 실패(잘못된 인자, 없는 `--target` 경로, Docker 미실행 또는 스캔 도중 중지, 필수 입력 누락, Docker가 컨테이너를 실행하지 못한 경우 등) |
| 2 | `--fail-on-conformance`: 스캔은 성공했지만 적합성 검사 보고서가 "fail" |
| 3 | `--fail-on-conformance`: 스캔은 성공했지만 판정할 적합성 검사 보고서가 안 만들어짐 |
| 4 | `--fail-on`: 스캔은 성공했지만 조건 하나 이상에 걸림 |
| 5 | `--fail-on`: 스캔은 성공했지만 조건을 판정할 수 없음(예: 취약점 데이터베이스를 내려받지 못함, SBOM의 루트 컴포넌트에 라이선스가 없을 때의 `license-conflict`, 스캔이 완전성 판정을 만들지 못했을 때의 `incomplete-result`, 적합성 검사 보고서가 없거나 SBOM 형식을 측정하지 못했을 때의 `empty-result`와 `license-coverage=`), 또는 판정할 결과가 안 만들어짐 |
| 130 | Ctrl+C(SIGINT)로 취소함. 스캔 컨테이너도 멈춤 |
| 143 | SIGTERM으로 멈춤(예: CI 작업 시간 초과). 스캔 컨테이너도 멈춤 |

2부터 5까지는 해당 옵션을 줬을 때만 나오며, 둘 다 쓰지 않은 스캔은 0 또는 1로 끝나고, 중단하면 130 또는 143으로 끝납니다. `--fail-on` 조건은 각각 판정 결과와 함께 출력합니다. 둘 이상의 코드가 해당하면 작은 쪽이 우선합니다. 적합성(2, 3)이 4보다, 조건에 걸림(4)이 판정 불가(5)보다 먼저입니다. 판정 불가를 실패로 처리하는 것은 의도한 동작입니다. 살펴보지 못한 스캔은 아무것도 발견하지 못한 스캔과 다르므로, 취약점 데이터베이스가 없는 폐쇄망 실행이 `vulnerability=` 게이트를 우연히 통과하는 일이 없습니다.

웹 UI 실행기(`--ui`와 `bomlens-ui.bat`)는 끝나는 방식이 다릅니다. UI가 뜬 뒤 Ctrl+C나 `docker stop`으로 멈추면 `BomLens has stopped.`를 출력하고 0으로 끝나며, UI가 준비되기 전에 Ctrl+C를 누르면 `BomLens UI start was interrupted.`를 출력하고 130으로 끝납니다. `bomlens.sh --ui` 자체가 SIGTERM이나 SIGHUP을 받으면(`kill`, 프로세스 관리 도구, 터미널 닫기) 컨테이너를 멈추고 `BomLens has stopped.`를 출력한 뒤 143이나 129로 끝납니다. 한국어로 실행한 `bomlens-ui.bat`은 같은 내용을 한국어로 출력합니다.

Docker가 컨테이너를 아예 실행하지 못하면(Docker 자체 종료 코드 125, 126, 127) 스크립트는 Docker의 코드 대신 원인을 출력하고 종료 코드 1로 끝납니다. 1단계가 SBOM을 쓴 뒤에 실패하면 그 파일은 `{Project}_{Version}_bom.unprocessed.json`으로 남습니다. 고지문, 보안, 적합성 단계를 거치지 않은 파일이므로 완성된 SBOM처럼 보이지 않는 이름으로 둡니다. 스캔 도중 Docker 엔진이 멈추면 그 원인을 출력하고 종료 코드 1로 끝나며, 멈춘 컨테이너와 `.scanmeta.json`, `bomlens-result.json`만 든 결과 폴더를 지웁니다. 스캔이 실패했을 때도 그런 폴더를 같은 방식으로 지우고, 이번 실행이 새로 만든 `-o` 폴더에 아무것도 쓰이지 않았으면 그 폴더도 지웁니다. 1단계가 SBOM을 쓴 뒤 스캐너 이미지를 받지 못하거나 찾지 못한 경우에도 그 파일은 `_bom.unprocessed.json`으로 남습니다.

## 출력 스트림

스크립트가 직접 내는 `[WARN]`과 `[ERROR]` 줄은 표준 오류(stderr)로 나갑니다. 표준 출력(stdout)에는 진행 상황, `[INFO]` 줄, 마지막 요약이 나옵니다. 호출하는 쪽은 stdout에서 결과를 읽고 stderr에 나온 내용은 사용자에게 보여 줄 메시지로 다루면 됩니다. stdout만 모으던 로그에는 경고가 더 이상 들어가지 않으므로 `2>&1`처럼 둘을 함께 모으세요. 스캐너 컨테이너가 내는 `[WARN]`과 `[ERROR]` 줄도 stderr로 나가므로 한 가지 실패가 두 스트림으로 나뉘지 않습니다. 오래 걸리는 스캔은 의존성을 해석하거나 이미지를 받아 읽는 동안 1분마다 `Still running` 줄을 한 번 출력합니다(`BOMLENS_PROGRESS_SECS`로 간격을 바꿉니다).

## 특정 버전의 스캐너 이미지 사용

스캐너 이미지는 `SBOM_SCANNER_IMAGE` 환경변수로 재정의합니다.

```bash
SBOM_SCANNER_IMAGE="ghcr.io/sktelecom/bomlens:<version>" \
  ./scripts/bomlens.sh --project "MyApp" --version "1.0.0" --generate-only
```

## 트러블슈팅

`Cannot reach the Docker engine`이 나오는 경우와 스캔이 아무것도 찾지 못하는 경우는 [문제 해결](../start/troubleshooting.ko.md)을 보세요.

### Windows: 산출물이 생기지 않음

스캔이 끝났는데 산출물 파일이 PC에 보이지 않으면, 실행 폴더가 Docker 파일 공유에 포함된 경로인지 확인하세요. 홈 디렉터리(`C:\Users\...`) 아래는 Rancher Desktop과 Docker Desktop 모두 기본 공유되므로 안전합니다. 공유되지 않은 위치에서 실행하면 컨테이너가 결과를 호스트에 쓰지 못합니다.

### Docker 권한 오류 (Linux/WSL2)

```
Got permission denied while trying to connect to the Docker daemon
```

Rancher Desktop이나 Docker Desktop을 쓰는 Windows/macOS에는 해당하지 않습니다. 현재 사용자를 `docker` 그룹에 추가합니다.

```bash
sudo usermod -aG docker $USER
newgrp docker
```

### 디스크 공간 부족

```
no space left on device
```

Docker 캐시를 정리합니다. 터미널이 있다면:

```bash
docker system prune -f
```

Rancher Desktop이나 Docker Desktop을 쓴다면 앱의 설정(Preferences) 화면에서도 같은 정리를 할 수 있습니다.

### 소스 트리에 남은 중단된 빌드 산출물

소스 스캔(`--target <디렉터리>`, 웹 UI의 폴더 스캔, 데스크톱 앱)은 스캔한 트리에 빌드 단계(`cargo generate-lockfile`, `go mod tidy`, `npm install` 등)를 실행한 뒤 원래 상태로 되돌립니다 - 빌드 단계가 바꾸거나 새로 만든 파일은 모두 복원되거나 지워집니다. 그 스캔이 강제 종료, 메모리 부족 종료, 호스트 크래시로 끝나면 이 복원이 실행되지 못해 변경 사항이 그대로 남습니다. 같은 소스 트리를 다시 스캔하면, 이전 스캔의 컨테이너가 더는 실행 중이지 않은 것을 확인한 뒤 다른 무엇보다 먼저 그 복원부터 마칩니다.

### 다시 스캔할 때 출력 폴더에 남은 산출물

같은 `--project`/`--version`으로 다시 스캔하면 이전 스캔이 어떻게 끝났든 같은 출력 폴더를 재사용합니다. 새 스캔은 자신의 산출물을 쓰기 전에, 오늘의 모드나 옵션으로는 만들지 않을 BomLens 자신의 파일을 먼저 지웁니다. 그래서 옵션이 달랐던 이전 실행의 산출물이 이번 실행의 결과로 착각될 일이 없습니다. 직접 폴더에 둔 파일이나 다른 버전의 산출물은 그대로 남습니다.

### 그 밖의 문제

1. 같은 명령을 다시 실행하고 터미널 출력을 읽습니다. `[WARN]`과 `[ERROR]` 줄에 건너뛴 것과 실패한 것이 적혀 있습니다.
2. 최신 릴리스로 올립니다. 새 압축 파일을 받으면 그 스캔이 맞는 이미지를 받습니다. 저장소를 체크아웃해 쓴다면 `git pull`과 `docker pull ghcr.io/sktelecom/bomlens:latest`를 실행합니다.
3. 해결되지 않으면 [GitHub Issues](https://github.com/sktelecom/bomlens/issues/new?template=bug_report.yml)에 실행한 명령과 터미널 출력을 첨부해 제보해 주세요. 이슈 양식에 필요한 항목이 안내되어 있습니다.

모드별 사용법은 [입력 시나리오 가이드](../guides/by-input.ko.md), 산출물 종류는 [산출물 레퍼런스](artifacts.ko.md), 언어 감지는 [지원 생태계](ecosystems.ko.md), 파이프라인에서 실행하는 방법은 [CI/CD 연동](../guides/ci-cd.ko.md)을 참고하세요.
