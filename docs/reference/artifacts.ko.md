---
description: BomLens가 생성하는 산출물 파일 목록과 생성 조건, 파일명 규칙, SBOM 구조 요약입니다.
---

# 산출물 레퍼런스

생성된 SBOM은 CycloneDX 1.6 JSON 형식이고, `--spec-version 1.7`을 주면 1.7입니다. AI 모델과 데이터셋 SBOM은 항상 1.7입니다. 최종 CycloneDX SBOM을 변환한 SPDX 2.3 또는 SPDX 3.0.1 JSON 파일은 CLI 스캔에서 `--spdx`나 `--spdx3`로 만들거나, UI에서는 스캔이 끝난 뒤 결과 화면에서 내보냅니다. 두 경로 모두 같은 변환을 거치므로 결과 파일은 동일합니다. 이때도 정본은 CycloneDX이며, CycloneDX에만 있는 데이터(취약점, `bomlens:*` 속성, [선언한 AI 서비스](#선언한-ai-서비스)가 더하는 `services[]`)는 SPDX 파일로 옮겨지지 않습니다. AI 모델과 데이터셋 스캔은 AI와 Dataset 프로파일을 쓴 SPDX 3.0.1 문서(`_bom.spdx3.json`, 아래 표)를 만듭니다.

두 SPDX 사본에는 같은 스캔 결과가 담깁니다. 문서의 루트인 프로젝트, 컴포넌트와 라이선스, 해시, 의존 관계, 펌웨어의 컨테이너 이미지와 그 안의 구성이 들어갑니다. 이들 사이의 의존 관계는 모두 기록하고, 파일은 해시와 함께 담습니다. SPDX 2.3은 파일에 SHA-1을 요구하므로, SHA-1이 없는 파일은 `primaryPackagePurpose`가 `FILE`인 패키지로 기록합니다. SPDX 2.3은 라이선스를 declared로 기록합니다. SPDX 3.0.1은 CycloneDX가 "concluded"로 표시한 라이선스만 concluded로 기록하고, 나머지에는 판단 결과를 쓰지 않습니다. 선언한 컴포넌트의 빌드 산출물은 SPDX 3.0.1에서 그 패키지가 포함하는 파일이 됩니다.

파일명은 `{Project}_{Version}_bom.json`입니다(예: `MyApp_1.0.0_bom.json`).

## 산출물 파일

| 파일 | 생성 조건 | 설명 |
|------|----------|------|
| `{Project}_{Version}_bom.json` | 항상 | SBOM (CycloneDX 1.6, `--spec-version 1.7`이면 1.7) |
| `{Project}_{Version}_bom.refused.json` | 선언 파일(`--components`, 또는 스캔 대상 루트의 `sbom-declared.cdx.json`)이 거부된 소스 스캔 또는 Yocto 빌드 디렉터리 스캔 | 스캔이 멈춘 시점까지 만든 SBOM으로, 선언 컴포넌트가 빠져 있다. `_bom.json`을 쓰지 않고 이 파일이 그 자리를 대신하므로, `_bom.json`을 가져가는 단계가 불완전한 SBOM을 쓰지 않는다. 스캔은 사유를 출력하고 1로 종료한다. 정규화, 서명, 업로드를 하지 않고 보고서도 만들지 않는다. 웹 UI는 실패한 스캔 화면에서 이 파일을 보거나 내려받게 한다. 같은 프로젝트와 버전을 다음에 스캔하면 지워진다. [무엇을 거부하고, 왜 거부하나?](../guides/declared-components.ko.md#무엇을-거부하고-왜-거부하나) 참고 |
| `{Project}_{Version}_bom.json.incomplete` | 같은 이름의 입력(`--analyze`로 넘긴 `_bom.json` 등)을 덮어쓴 뒤, SBOM을 끝까지 쓰기 전에 오류나 Ctrl+C로 멈춘 스캔 | 스캔이 그 자리에 쓰던 파일. 입력은 원래 이름으로 되돌려 둔다. 결과가 아니므로 보고서를 만들지 않고 웹 UI 목록에도 나오지 않는다. 같은 프로젝트와 버전을 다음에 스캔하면 지워진다. 다른 입력이 같은 일을 겪으면 그 이름 끝에 `.incomplete`를 붙인다. 스캔한 컴퓨터에 `jq`가 있으면 이번 실행의 `bomlens-result.json`도 이 이름으로 적고, 없으면 입력의 이름으로 남는다 |
| `{Project}_{Version}_bom.spdx.json` | `--spdx` / `--all`, 또는 UI의 SPDX 2.3으로 내보내기 | SBOM (SPDX 2.3, CycloneDX 결과를 변환) |
| `{Project}_{Version}_bom.spdx-3.0.json` | `--spdx3`, 또는 UI의 SPDX 3.0.1 형식으로 내보내기. AI 모델과 데이터셋 스캔에는 없음 | SBOM (SPDX 3.0.1 JSON-LD, CycloneDX 결과를 변환) |
| `{Project}_{Version}_bom.spdx3.json` | AI 모델과 데이터셋 스캔(`--model`, `--model-file`, 데이터셋), `--no-spdx3`를 주지 않은 경우 | AI SBOM을 AI와 Dataset 프로파일을 쓴 SPDX 3.0.1 문서(JSON-LD)로 담은 파일. 값은 CycloneDX 결과, 그 결과에 대한 고정 규칙, 모델 공개자의 선언(`--ai-declare`)에서만 가져오며 추정하지 않는다. SPDX에 "알 수 없음" 값이 없는 필수 필드(모델과 데이터의 공급 주체와 제작 주체, 출시일과 생성일, 내려받기 주소, 문서 작성자)는 선언하기 전까지 비어 있고, 그동안 문서에 초안이라고 표시한다. 기반 모델은 id와 라이선스로만 식별한다. 배포 가중치 범위는 CycloneDX 속성 확장의 `bomlens:weights:scope`(`full`, `adapter`, `quantized`, `merged`)로 담는다. `--analyze` 입력으로는 쓸 수 없다 |
| `{Project}_{Version}_spdx3-check.json` / `.md` | SPDX 3.0.1 문서와 함께 | 요소마다 각 필드가 스캔에서 왔는지, 선언에서 왔는지, 비어 있는지와, 채워지지 않은 필수 필드, 모델 공개자가 판단해야 할 항목(개인정보, 안전 위험, 자율성)을 정리한 검사 결과. `service.state`는 선언한 서비스와 모델 값이 CycloneDX SBOM에 들어 있는지를 알린다. `none`(선언도 없고 SBOM에도 없음), `applied`(SBOM이 선언과 같음), `pendingScan`(둘이 다르며 다시 스캔하면 반영됨) 중 하나다. 법적 자문이 아닌 안내 |
| `{Project}_{Version}_ai-declaration.template.json` | SPDX 3.0.1 문서와 함께 | 이 스캔의 빈 선언 양식. 모델과 데이터셋, 스캔이 찾은 기반 모델마다 사람이 채울 필드가 들어 있다. 채워서 `--ai-declare`로 다시 넘긴다 |
| `{Project}_{Version}_ai-declaration.json` | `--ai-declare <file>`(받아들인 파일), 또는 웹 UI에서 저장한 선언 | 모델 공개자가 선언한 내용. `_vex.json`처럼 같은 프로젝트와 버전을 다시 스캔해도 지워지지 않고, 다시 스캔하면 다시 적용된다. 새 스캔에 없는 데이터셋이나 기반 모델을 적은 파일은 거부하며, 그 경우 문서는 초안으로 남는다. 데이터셋 항목에는 `sources[]`를 적을 수 있다. 허브 데이터셋은 `{"ref": "huggingface:<id>", "relation": "extended"}`로 적으며 다음 스캔에서 허브에서 읽어 그 데이터셋과 함께 판정한다. 문장으로만 아는 원천은 `{"name": "...", "license": "<허브 라이선스 태그나 SPDX ID>", "relation": "other"}`로 적으며 SPDX 3.0.1 문서에만 기록되고 확인되지 않은 것으로 표시된다. SPDX ID가 아닌 라이선스는 문장으로만 남는다. 허브에 없는 데이터에는 문장으로 적는 원천만 넣을 수 있다. `model.license`(허브 라이선스 태그나 SPDX ID)는 모델 자체의 라이선스다. 스캔이 라이선스를 읽지 못했거나 `other`만 읽었을 때 SPDX 문서에 들어가고(SPDX 라이선스 하나에 대응하는 허브 태그나 `LicenseRef-`일 때만 SPDX 식으로 기록), 선언만으로 만든 모델은 SBOM에도 이 라이선스가 들어가 이것으로 판정한다. 선언에는 모델을 실행하는 서비스(`service`)와 모델의 입력과 출력 종류, 규제 제출용 값도 적을 수 있다. [선언한 AI 서비스](#선언한-ai-서비스)를 참고한다 |
| `{Project}_{Version}_component-versions.template.csv` | 버전 없는 컴포넌트를 찾은 펌웨어, 루트 파일시스템, 바이너리 스캔 | 그 컴포넌트의 이름을 `--component-versions` 형식(`name,version,reason` 머리글의 CSV)으로 적고 버전은 비워 둔 파일. 세 가지 사유를 설명하는 주석 줄이 함께 들어 있고, 이미 사유가 붙은 컴포넌트는 넣지 않는다. 버전을, 버전이 없으면 사유를 채워 `--component-versions`로 다시 넘긴다 |
| `{Project}_{Version}_components.template.cdx.json` | 어느 패키지에도 속하지 않고, 선언 파일에도 없고, 다른 단계에서도 식별되지 않은 ELF 프로그램이나 라이브러리를 찾은 루트 파일시스템, 펌웨어, 컨테이너 이미지 스캔 | 그 파일들을 컴포넌트 하나씩으로 적은 선언 파일. `bomlens:artifact`에는 파일 경로가 들어 있고 `bomlens:origin`과 공급사는 비어 있다. 각각 `first-party`나 `third-party`로 표시하고 공급사(third-party면 버전도)를 채워 `--components`로 다시 넘긴다([자체 구성요소 선언](../guides/declared-components.ko.md#납품하는-루트-파일시스템)). 채우지 않고 넘기면 거부된다 |
| `{Project}_{Version}_components.remaining.cdx.json` | 채운 `_components.template.cdx.json`을 `--components`로 다시 넘긴 루트 파일시스템, 펌웨어, 컨테이너 이미지 스캔 | 그 파일로도 아직 설명되지 않는 프로그램과 라이브러리 목록(템플릿 상한을 넘었거나 그 뒤에 추가된 파일)이며, 형식은 템플릿과 같다. 이 파일도 채워 `--components`로 넘긴다. 두 파일 중 하나를 다시 넘기면 스캔은 어느 쪽도 지우지 않고, 채운 파일 위에 쓰지 않는다. 새 목록은 넘기지 않은 쪽 파일이 없거나 아직 채우지 않았을 때만(어느 컴포넌트에도 `bomlens:origin` 값이 없을 때) 그 이름으로 쓴다. 그렇지 않으면 새 목록을 쓰지 않고 두 파일 이름을 경고로 알린다. 두 파일을 모두 `--components`로 넘기면 둘 다 적용된다 |
| `{Project}_{Version}_NOTICE.txt` / `.html` | `--notice` / `--all` / 오픈소스 위험 보고서 기본 | 오픈소스 고지문 |
| `{Project}_{Version}_NOTICE.pdf` | 위와 동일한 조건, 이미지에 PDF 렌더러가 포함된 경우(`--build-arg SBOM_PDF=true`) | 고지문을 PDF로 렌더링한 파일. 렌더러가 없으면 로그만 남기고 건너뜀 |
| `{Project}_{Version}_security.json` / `.md` / `.html` | `--security` / `--all` / 오픈소스 위험 보고서 기본 | Trivy 보안보고서 |
| `{Project}_{Version}_risk-report.md` / `.html` | 기본(전 모드). `--no-report`로 생략 | 오픈소스 위험 보고서 |
| `{Project}_{Version}_conformance.json` / `.md` / `.html` | SBOM을 생성하는 모든 스캔에서 만들어지며 `--no-report`를 줘도 생략되지 않는다(`--no-report`는 오픈소스 위험 보고서만 건너뛴다). `--analyze`도 만든다(그것이 검증 대상이므로) | 적합성 검사 보고서. 모든 SBOM에 규제 크로스워크 집계가 함께 담긴다(EU 사이버복원력법은 BSI TR-03183-2로, 2026년판 미국 SBOM 최소 요소. 참고용이며 준수 판정 아님). AI SBOM이면 G7 검사와 함께, 아직 비어 있는 권고 요소마다 이를 충족하는 CycloneDX 조각을 담는다. 다른 도구가 만든 AI BOM에서 그 도구의 속성으로 읽은 G7 요소는 상세에 "also read from ..."으로, 그리고 `via` 필드에 출처를 밝힌다. 스캔 중 best-effort 후처리 단계가 실패하면, 적합성 검사 뒤에 도는 단계(NOTICE, 보안 스캔, 위험 보고서)를 포함해 그 단계 이름을 기록하므로, 통과 판정이 모든 단계가 문제없이 돌았다는 증명은 아니다. 통과/실패 판정이나 개별 검사 항목의 상태에는 영향을 주지 않는다. 예시는 [적합성 검사 보고서](../samples/aether-7b-5attn_conformance.ko.html)를 참고한다 |
| `{Project}_{Version}_ai-profile.json` / `.md` | AI SBOM (`--model`, 또는 모델 컴포넌트가 있는 SBOM에 `--analyze`) | AI 준수 개요: G7 요약, 메울 수 있는 공백과 참고 링크, 라이선스 표시 컴포넌트, 규제 크로스워크, 모델 위험 판정(`riskAssessment`: 모델별 ok/conditional/caution/review 판정과 조건, 근거, 사용 형태. 법적 자문이 아닌 안내). 같은 요약이 적합성 검사 보고서 HTML 맨 위에 나오므로 별도 HTML은 만들지 않는다 |
| `{Project}_{Version}_scancode.json` | `--deep-license` | scancode 원본 결과 |
| `{Project}_{Version}_files.json` | 소스를 갖는 스캔(펌웨어 스캔은 항상, 다른 모드는 `--deep-license`가 아직 `_scancode.json`을 만들지 않은 경우) | 소스 트리 뷰를 뒷받침하는 ScanCode 형식 파일 트리 목록(구조만, 라이선스 없음) |
| `{Project}_{Version}_source.json` | 소스를 갖는 스캔 | 스캔한 트리의 파일 내용 스냅샷, 파일 뷰어를 뒷받침(스캔한 트리 자체는 컨테이너 종료와 함께 사라짐). 파일 내용의 자격 증명(레지스트리 토큰, URL과 설정 파일의 비밀번호 등)은 가려서 저장하며, 값을 가린 파일에는 `"masked": true`가 붙고 `totals.maskedFiles`에 그 수가 들어감 |
| `{Project}_{Version}_input.json` | `--analyze` | CycloneDX 변환이 덮어쓰기 전, 공급사 SBOM 원본의 포맷·스펙 버전·도구·작성 정보를 보존 |
| `{Project}_{Version}_yocto_vex.json` | Yocto 빌드(빌드 디렉터리를 직접 지정하거나 그 위에 `--analyze`) | 빌드가 이미 패치했거나 무관하다고 판정한 CVE 건수. CycloneDX 결과나 보안보고서에는 미해결 항목만 남아 있어 이 수치를 알 수 없다 |
| `{Project}_{Version}_vex.json` | 웹 UI 전용, 취약점 화면에서 CVE에 판단(영향 있음/영향 없음/이미 고침/조사 중, 근거 메모는 선택)을 저장할 때 생긴다 | 이 스캔에 저장된 판단을 컴포넌트와 CVE 기준으로 담는다. CLI는 만들지 않으며, 해당 스캔에 첫 판단을 저장하기 전에는 없다. 다른 파일과 달리 스캔이 다시 만들지 않고, 같은 프로젝트와 버전을 다시 스캔해도 지워지지 않는다. 이전 스캔에 남긴 판단은 다시 스캔한 뒤에도 그대로 남는다 |
| `{Project}_{Version}_vex.cdx.json` | 웹 UI 전용, 취약점 화면에서 **VEX 내보내기**를 누를 때 만들어진다(저장된 판단이 하나 이상 필요) | `_vex.json`의 판단을 다른 도구가 읽을 수 있는 독립된 CycloneDX VEX 문서로 담는다. 스캔의 SBOM이 1.7이면 1.7, 그 밖에는 1.6으로 쓴다. 네 가지 상태는 CycloneDX `analysis.state` 값으로 바뀌어 기록되고(영향 있음은 `exploitable`, 영향 없음은 `not_affected`, 이미 고침은 `resolved`, 조사 중은 `in_triage`), 메모는 `analysis.detail`에 들어간다. 화면이 자유 서술을 받는 반면 CycloneDX는 정해진 목록만 허용하므로 `justification`은 쓰지 않는다. 각 항목은 문서 안에 들어 있는 해당 컴포넌트의 사본(이름, 버전, PURL)을 가리키므로 파일 하나로 완결된다. 컴포넌트가 SBOM에 없는 판단은 제외하고 화면이 그 건수를 알려 주며, 펌웨어 발견 항목은 이름과 버전이 바이너리에서 오므로 대표적인 경우다. 내보낼 때마다 새로 만들고, 같은 프로젝트와 버전을 다시 스캔하면 지워지므로 그 뒤에는 다시 내보낸다 |
| `{Project}_{Version}_vex_imported.json` | CLI의 `--vex <file>`, 또는 웹 UI 취약점 화면의 **VEX 가져오기**에 CycloneDX VEX 문서를 줄 때 생긴다 | 공급사가 보낸 VEX 문서 중 이 스캔 SBOM의 컴포넌트에 해당하는 진술과, 그 문서가 설명하는 제품이다. 직접 남긴 판단(`_vex.json`)과는 따로 보관한다. 받은 진술이 내 판단을 덮어쓰지 않으며 화면도 둘을 다른 이름으로 표시한다. CycloneDX `analysis.state`는 네 가지 상태로 옮긴다(`exploitable`은 영향 있음, `not_affected`와 `false_positive`는 영향 없음, `resolved`와 `resolved_with_pedigree`는 이미 고침, `in_triage`는 조사 중). 그 밖의 상태는 무시한다. 문서의 제품이나 버전이 스캔한 SBOM의 루트와 다르면 거부하고 아무것도 저장하지 않는다. 가져오기에 성공하면 이 파일을 교체하고, 거부되거나 적용할 진술이 없는 가져오기는 이전 파일을 그대로 둔다. 제품 자체를 가리키는 진술은 컴포넌트 없이 한 번만 저장하며, 그 CVE의 발견 항목 중 자기 진술이 없는 것 모두에 적용한다. `_vex.json`처럼 같은 프로젝트와 버전을 다시 스캔해도 지워지지 않는다 |
| `{Project}_{Version}_reachability.cdx.json` | Go 소스나 Go 실행 파일 스캔에 `--reachability`를 주고, govulncheck가 Go 취약점 데이터베이스를 읽었을 때 생긴다 | SBOM의 컴포넌트(같은 모듈과 버전)에 해당하는 Go 보안 권고마다 govulncheck가 내린 판정을 담은 독립 CycloneDX 1.6 VEX 문서다. 영향받는 코드에 도달하지 않으면 `analysis.state`는 `not_affected`이다. 모듈은 필요하지만 영향받는 패키지가 빌드에 없으면 `justification`은 `code_not_present`, 패키지는 있지만 영향받는 함수를 호출하지 않거나 실행 파일에 링크되지 않았으면 `code_not_reachable`이다. 도달하면 `exploitable`이다. `analysis.detail`에 어느 경우인지와 호출 경로나 심볼을 적는다. `id`는 권고에 CVE가 있으면 그 CVE이고, Go 식별자와 다른 식별자는 `references`에 있다. `metadata.properties`에는 `bomlens:reachability:mode`(`source` 또는 `binary`)와, 알 수 있으면 govulncheck가 읽은 취약점 데이터베이스와 그 날짜, Go 버전(`bomlens:reachability:database`, `database-modified`, `go-version`)을 남긴다. 소스 스캔에서는 판정 범위(`bomlens:reachability:goos`, `goarch`, `build-tags`, `modules`)도 남긴다. 취약점마다 `bomlens:reachability:level`(`module`, `package`, `symbol`, govulncheck가 영향받는 코드를 어디까지 추적했는지)과 `bomlens:reachability:mode`가 붙는다. 보안 보고서가 이 문서를 읽어, 해당 발견 항목마다 `_security.json`에 `bomlens:reachability`(`state`, `justification`, `detail`, `level`, `mode`)를 붙이고 문서에 `Reachability` 요약을 둔다 |
| `{Project}_{Version}_vendored.cdx.json` | 소스 스캔에서 `--identify-vendored`, opt-in SCANOSS 이미지 필요 | 소스 트리 안에서 식별한 번들 오픈소스 컴포넌트(SCANOSS) |
| `{Project}_{Version}_vendored_raw.json`, `_vendored_review.html`, `.ko.html` | 웹 UI에서 부분 일치를 켠 소스 스캔 | 일치 결과와 검토 페이지. 스캔한 소스가 담기므로 일괄 내려받기에 들어가지 않음 |
| `{Project}_{Version}_vendored_review.json`, `_vendored_texts.json` | 웹 UI에서 부분 일치를 켠 소스 스캔 | 웹 UI가 읽는 검토 목록과 파일 본문. 목록에 보이지 않고 일괄 내려받기에도 들어가지 않음 |
| `{Project}_{Version}_match_decisions.json`, `_match_applied.json` | 웹 UI에서 소스 일치를 판정한 뒤. `_match_applied.json`은 검토 반영 SBOM을 만든 뒤 | 저장된 판정과, 검토 반영 SBOM이 그 판정의 어느 버전으로 만들어졌는지. 목록에 보이지 않고 일괄 내려받기에도 들어가지 않음 |
| `{Project}_{Version}_{MD5}_match_originals.json` | 웹 UI 검토 화면에서 원본 파일을 내려받은 뒤 | 내려받은 오픈소스 원본. 한 번만 받으려고 보관하며, 목록에 보이지 않고 일괄 내려받기에도 들어가지 않음 |
| `{Project}_{Version}_match_counts.json` | 웹 UI에서 검토 반영 SBOM을 만들 때, 또는 v1.19.1부터 소스 일치 검토를 실행한 엔진 | 판정을 반영한 뒤 결정할 소스가 몇 개 남았는지. 숫자만 담고 인용한 내용은 없음. 빈 객체는 세지 못했다는 뜻 |
| `{Project}_{Version}_match_state.json`, `_match_validation.json`, `_match_carry.json` | 소스 일치 검토를 실행한 엔진(v1.19.1부터) | 판정 파일에 대한 항목별 상태, 판정 항목별 검사 결과, 이전 스캔의 판정이 이번 스캔에서 하는 일. 상태와 이월에는 사람이 쓴 사유가 들어 있어 민감 파일입니다([엔진 계약](engine-contract.ko.md#소스-일치-검토) 참고). 목록에 보이지 않고 일괄 내려받기에도 들어가지 않음 |
| `{Project}_{Version}_bom.reviewed.json` | 웹 UI 검토 화면에서 검토 반영 SBOM을 만든 뒤, 또는 검토 화면이 없는 스캔에 판정 파일을 적용한 뒤 | 소스 일치 판정을 반영한 SBOM 사본. 서명 없음 |
| `{Project}_{Version}_security_trivy.json` | 보안보고서를 생성할 때, 다른 엔진(grype, cve-bin-tool, Yocto)이 결과를 더한 경우 | `_security.json`으로 병합하기 전에 따로 남긴 Trivy 자체 결과 |
| `{Project}_{Version}_cdxgen.log` | CLI 소스 스캔에서 의존성 준비 단계가 실패한 경우(SBOM의 `bomlens:pipeline-step-failed`에 기록됨) | 원인을 찾을 수 있도록 남긴 1단계 로그(준비 단계와 cdxgen 출력). 진단용 파일이므로 배포하지 않습니다. URL에 든 자격 증명(`scheme://user:pass@`는 `scheme://***@`로 바뀜)과 Authorization, 토큰, 비밀번호, 시크릿, API 키 값은 가리지만 내부 호스트 이름은 그대로 남습니다. 같은 프로젝트와 버전을 다시 스캔하기 전에 지웁니다 |
| `{Project}_{Version}_scan.log` | 모든 CLI 스캔 | 스캔 컨테이너가 출력한 모든 줄. `--verbose`나 `VERBOSE=true` 없이 터미널에서 실행하면 숨겨지는 처리 줄도 들어 있습니다. 자격 증명은 cdxgen 로그와 같은 방식으로 가립니다. 진단용 파일이므로 배포하지 않습니다. 같은 프로젝트와 버전을 다시 스캔하기 전에 지웁니다 |
| `{Project}_{Version}_summary.result`, `_gate.result`, `_conformance.result` | `_summary.result`는 AI 모델과 데이터셋 스캔이나 측정한 것이 없는 경우를 뺀 모든 CLI 스캔, `_gate.result`는 `--fail-on`, `_conformance.result`는 적합성 검사를 실행할 때마다 | CLI가 마무리 요약을 출력하고 종료 코드를 정하려고 읽는 결과 파일입니다. 탭으로 구분한 값이거나 한 단어입니다(`_gate.result`는 `--fail-on` 조건마다 한 줄이며 `met`, `ok`, `unjudged` 중 하나이고, `_conformance.result`는 `pass` 또는 `fail`입니다). CI 작업은 보고서를 파싱하지 않고 `_gate.result`를 읽으면 됩니다. 납품 대상이 아니며, 같은 프로젝트와 버전을 다시 스캔하면 이전 파일은 지워집니다 |
| `bomlens-events.jsonl` | `BOMLENS_EVENTS=file` | 진행 이벤트, 한 줄에 JSON 객체 하나. [엔진 계약](engine-contract.ko.md#진행-이벤트) 참고 |
| `bomlens-plan.json`, `bomlens-plan/` | `MODE=PLAN`. 소스 스캔의 두 단계를 직접 실행하는 프로그램용 | 실행 계획과, 1단계가 그 계획에 따라 마운트하는 파일. [엔진 계약](engine-contract.ko.md#실행-계획) 참고 |
| `bomlens-result.json` | 항상 | 실행 결과 매니페스트. 실행이 어떻게 끝났는지, 단계별 결과, 출력 파일별 역할을 담습니다. [엔진 계약](engine-contract.ko.md) 참고 |
| `{Project}_{Version}_security_epss.json` | 보안보고서를 생성할 때마다 | 취약점별 EPSS 점수와 KEV 여부(오프라인 생성 시 null/false), 보안보고서 우선순위 산정에 사용 |
| `{Project}_{Version}_completeness.json` | SBOM 스캔마다 | 결과가 얼마나 완전한지(`complete`, `partial`, `unreliable`)와 완전하지 않은 이유. 개요 화면의 안내와 보고서가 이 파일을 읽습니다. 요청한 보안 스캔이 실행되지 않았거나 실패하면(Trivy 오류, 비어 있는 trivy-db 마운트, Trivy 없음) 결과는 `partial`이 되고 사유 `vulnerability-check-failed`와 SBOM 속성 `bomlens:vulnerability-check-failed`가 붙습니다. Trivy 데이터베이스가 오래되기만 한 경우는 해당하지 않고, 보안 검사를 끈 스캔에는 붙지 않습니다 |
| `{Project}_{Version}_bom.json.sig` | `--sign` | cosign 서명 (`--spdx`와 함께 쓰면 `_bom.spdx.json.sig`도, `--spdx3`와 함께 쓰면 `_bom.spdx-3.0.json.sig`도 생성). AI 스캔에는 `_bom.spdx3.json.sig`도 추가되며, 초안도 서명한다. 서명은 파일의 출처를 보증할 뿐 완성 여부를 뜻하지 않는다 |
| `{new}_model-diff.json` | `--diff <old.json> <new.json>` | 이미 생성한 SBOM 두 개를 비교한 AI 모델 변동 보고서. 매칭된 모델의 판정·라이선스·해시 변화와, 한쪽 파일에만 있는 모델을 담는다. 새 쪽 입력 파일 이름을 따르며(`<new>_bom.json`이면 `<new>_model-diff.json`), `{Project}_{Version}`이 아니다. `--diff`는 프로젝트나 버전을 따로 받지 않는다 |

`{P}`=프로젝트 이름, `{V}`=버전 (특수문자는 `_`로 정규화).

위 표의 생성 조건은 CLI 옵션 기준입니다. 웹 UI와 데스크톱 앱에서는 새 스캔 화면의 생성 옵션(고지문, 보안 보고서)이 같은 역할을 하고, 만들어진 파일은 결과 화면의 산출물 섹션에 모두 표시되어 형식별로 또는 ZIP 하나로 내려받을 수 있습니다. SPDX는 스캔 옵션이 아닙니다. 산출물 섹션의 SBOM 행에 있는 **SPDX 2.3 형식으로 내보내기**나 **SPDX 3.0.1 형식으로 내보내기** 버튼으로 필요할 때 완성된 SBOM을 변환하며, 변환된 파일은 산출물 목록과 ZIP 묶음에 함께 들어갑니다. UI에는 서명 기능이 없어 이렇게 내보낸 SPDX는 서명되지 않으므로, 서명이 필요하면 CLI에서 `--spdx --sign`이나 `--spdx3 --sign`을 쓰세요. [웹 UI와 데스크톱 앱](ui.ko.md)을 참고하세요.

## 선언한 AI 서비스

AI 선언(`--ai-declare`, 또는 웹 UI에서 저장한 선언)에는 최상위 `service` 객체로 모델을 실행하는 서비스를 적을 수 있고, 스캔으로 읽을 수 없는 모델 값 몇 가지도 적을 수 있습니다. `service`는 문서가 데이터셋이 아니라 모델을 기술할 때만 받으며, 값이 하나도 없는 `service`는 선언하지 않은 것으로 봅니다. 이 값들이 무엇을 위한 것인지는 [AI 모델 가이드](../guides/ai-model.ko.md#모델을-실행하는-서비스)에서 설명합니다.

`service` 객체는 다음과 같은 모양입니다.

```json
"service": {
  "name": "Acme Support Assistant",
  "packageVersion": "2.3.0",
  "downloadLocation": "https://support.acme.example/assistant",
  "suppliedBy": {"type": "Organization", "name": "Acme Corp"},
  "releaseTime": "2025-06-01T00:00:00Z",
  "informationAboutApplication": "Answers customer support questions in the web chat.",
  "domain": ["customer support"],
  "autonomyType": "no",
  "inputModality": ["text"],
  "outputModality": ["text"],
  "dataFlows": [
    {"flow": "inbound", "classification": "personal data",
     "description": "Customer questions typed in the chat window.",
     "source": ["https://support.acme.example/chat"]}
  ],
  "standardCompliance": ["ISO/IEC 42001:2023"],
  "disclosureUrl": "https://support.acme.example/ai-disclosure"
}
```

| 키 | 값 |
|----|----|
| `name` | 서비스 이름. 필수 |
| `packageVersion` | 서비스 버전. 필수 |
| `downloadLocation` | 서비스를 제공하는 주소(URI). 필수 |
| `suppliedBy` | 서비스를 제공하는 조직, `{"type": "Organization", "name": "..."}`. 필수 |
| `releaseTime` | 출시일, `YYYY-MM-DDThh:mm:ssZ`. 필수 |
| `informationAboutApplication` | 서비스의 용도를 적은 글 |
| `domain[]` | 서비스가 쓰이는 분야를 적은 글 |
| `autonomyType` | AI의 결정에 사람이 관여하는지. `yes`(사람이 관여하지 않는 완전 자동), `no`(사람이 관여함), `noAssertion`(모름) |
| `inputModality[]`, `outputModality[]` | 입력과 출력의 종류. `text`, `image`, `audio`, `video`, `timeseries`, `structured`, `code`, `other` |
| `dataFlows[]` | 들어오고 나가는 데이터. 항목마다 `{flow, classification, name, description, source[], destination[]}`이다. `flow`는 `inbound`, `outbound`, `bi-directional`, `unknown` 중 하나다. `classification`은 필수(200자 이내)이며 개인정보처럼 어떤 데이터인지 적는다. `name`과 `description`은 선택이며, 설명에는 서비스가 그 데이터를 어떻게 쓰는지 적는다. `source[]`와 `destination[]`은 주소(URI)다 |
| `standardCompliance[]` | 서비스가 따르는 표준의 이름 |
| `disclosureUrl` | 서비스의 AI 사용을 설명하는 공개 페이지(URI) |
| `externalModels[]` | 서비스가 API로 호출하는 AI 모델. 항목마다 `{key, name, suppliedBy, packageVersion, endpoint}`이다. `key`(영문 소문자, 숫자, `.`, `_`, `-`로 64자 이내, 목록 안에서 중복 불가)와 `name`은 필수이고, `endpoint`는 URI다 |

필수 키는 SPDX가 서비스에 요구하는 항목이며, 모두 적을 때까지 문서는 초안으로 남습니다. 선언의 `model`에는 다음 다섯 키를 더 적을 수 있습니다.

| 키 | 값 |
|----|----|
| `inputModality[]`, `outputModality[]` | 모델의 입력과 출력 종류. 값은 서비스와 같다 |
| `trainingComputeFlops` | 모델 학습에 쓴 연산량(부동소수점 연산 횟수). `"3.2e24"`나 `"1500000"`처럼 문자열로 적은 양의 10진수 |
| `trainingComputeBasis` | 그 수치를 산정한 방법을 적은 글 |
| `adversarialTesting` | 적대적 시험을 했는지. `yes`, `no`, `noAssertion` |

SPDX 3.0.1 문서에서 서비스는 `software_primaryPurpose`가 `application`인 `ai_AIPackage`이며, 범위(scope)가 `runtime`인 `dependsOn` 관계로 모델과 이어집니다. 외부 모델은 각각 용도가 `model`인 `software_Package`입니다. 데이터 흐름, 입력과 출력 종류, 모델의 규제 값은 CycloneDX 속성 확장으로 들어갑니다. `bomlens:service:dataFlow`(흐름마다 하나, serviceData를 압축한 JSON 문자열), `bomlens:service:input`과 `:output`, `bomlens:model:input`과 `:output`, `bomlens:regulatory:*`입니다.

스캔은 같은 내용을 CycloneDX SBOM에도 기록합니다. 선언한 데이터셋 원천을 읽은 다음, 위험 판정과 G7 검사보다 먼저 도는 단계입니다.

| 위치 | 내용 |
|------|------|
| `services[]`, bom-ref `service:declared/<이름>` | 서비스. `name`, `version`, `provider.name`, `endpoints[0]`(서비스 주소), `description`(용도), `data[]`(serviceData 형식의 데이터 흐름), 유형이 `documentation`인 `externalReferences` 항목(공개 페이지), 그리고 `bomlens:service:domain`, `:autonomyType`, `:input`, `:output`, `:releaseTime` 속성 |
| `services[]`, bom-ref `service:declared-external/<key>` | 외부 모델마다 하나. `name`, `version`, `provider.name`, `endpoints`, `bomlens:service:declarationKey` |
| `dependencies[]` | 서비스가 모델의 bom-ref와 각 외부 모델에 의존 |
| `declarations.claims[]` | 표준마다 하나. 대상(target)은 서비스, 서술(predicate)은 표준 이름, 근거(reasoning)는 "publisher's declaration, not verified by BomLens" |
| 모델 컴포넌트 | `bomlens:regulatory:trainingComputeFlops`, `:trainingComputeBasis`, `:adversarialTesting` 속성과, `modelCard.modelParameters.inputs[]`와 `outputs[]`에 적은 입력과 출력 종류(`{"format": "text"}`) |

이렇게 기록한 서비스에는 모두 `bomlens:origin=declared-input`과 `bomlens:service:kind`(`application` 또는 `external-model`)가 붙고, 서비스 본체에는 `bomlens:service:declarationDigest`도 붙습니다. 모델 컴포넌트에는 선언에서 채운 위치마다 `bomlens:declared` 속성이 붙습니다. 값은 속성 이름이나 `modelCard` 경로이며, 이 단계가 `modelCard`나 `modelCard.modelParameters`를 새로 만들었다면 그 경로도 적습니다. 스캔이 이미 입력이나 출력을 기록했다면 그 값을 그대로 두고 `bomlens:declared:observedKept` 속성에 그 위치를 적습니다. `bomlens:model:declarationDigest`는 모델 값이 어느 선언에서 왔는지 기록합니다. 선언한 형식을 담으려고 새로 만든 `modelCard.modelParameters`는 G7 검사에서 모델 카드로 세지 않습니다. 이 단계는 같은 SBOM에 여러 번 돌려도 됩니다. 이전 실행이 쓴 내용을 먼저 지우므로, 서비스가 없는 선언을 적용하면 예전 서비스가 지워집니다. SPDX 변환기가 거부한 선언은 아예 적용하지 않습니다.

G7 시스템 속성 요소는 선언한 서비스를 읽고, 이렇게 충족된 요소는 "있음 (발행자 선언, BomLens가 확인하지 않음)"으로 나옵니다. SPDX 2.3 내보내기와 `--diff`는 서비스를 다루지 않습니다. BomLens v1.13 이하는 `service`나 새 모델 키가 있는 선언을 "unknown key(s)" 오류로 거부합니다.

## 소스 스캔의 AI 사용 기록

소스 스캔은 스캔한 코드가 쓰는 AI도 기록합니다. `--model`과는 별개의 기능입니다. 모델 카드를 읽지 않고, 코드가 호출하는 대상과 프로젝트가 AI 도구를 쓰도록 설정된 내용을 목록으로 남깁니다. 기본으로 실행됩니다.

| 항목 | 기록 위치 | 예 |
| --- | --- | --- |
| 코드가 참조하는 모델 | `components[]`, 유형 `machine-learning-model` | `pkg:generic/openai/gpt-4o`인 `gpt-4o`, `pkg:huggingface/...`인 `meta-llama/Llama-3.1-8B-Instruct` |
| 코드가 호출하는 AI 서비스 | `services[]`, 호출에 쓰는 모델은 `dependencies[]` | OpenAI API |
| 설정 파일에 있는 MCP 서버 | `services[]` | `.vscode/mcp.json`이나 `.cursor/mcp.json`의 서버 |
| MCP 설정 파일 | `components[]`, 유형 `file` | `.vscode/mcp.json` |
| 에이전트 지침 파일 | `components[]`, 유형 `file`, SHA-256 포함 | `AGENTS.md`, GitHub Copilot `copilot-instructions.md`, `.cursor/rules/*.mdc` |

각 항목에는 `bomlens:ai:usage`(`model`, `ai-service`, `mcp-server`, `mcp-config`, `instruction-file`)와 `bomlens:ai:scope`가 붙습니다. `bomlens:ai:scope`는 코드가 호출하는 것이면 `runtime`, 편집기와 에이전트 설정이면 `development`입니다.

검토해야 할 MCP 서버에는 `bomlens:ai:reviewReason`이 하나 이상 붙습니다.

- `broad-filesystem-access`: 파일 시스템 루트나 홈 폴더를 넘겨받습니다.
- `unpinned-package`: 버전 없이 `npx`나 `uvx`로 실행되어, 새 릴리스가 검토 없이 실행됩니다.
- `unencrypted-transport`: 다른 호스트에 평문 `http`로 접속합니다.

MCP 서버에 넘기는 환경 변수 값과 헤더(토큰 등), 프롬프트 문구는 복사하지 않습니다. 접속 주소에서는 사용자 정보, 쿼리, 프래그먼트를 지웁니다.

이 항목들은 목록으로만 보여 주고 측정하지 않습니다. 적합성 검사와 NOTICE에서 빠지고, 모델 위험 판정도 허브에서 조회한 모델(아래)이 아니면 빠지며, 코드가 호출만 하는 모델에는 G7 검사를 적용하지 않습니다. 이 스캔에는 그 모델의 카드가 없기 때문입니다. 모델 자체를 점검하려면 `--model`로 스캔합니다.

탐지는 cdxgen의 `ai`, `mcp` 분석을 쓰며, 이 분석은 텍스트를 맞춰 보는 방식입니다. BomLens는 모델 식별자 형태이고 시험 코드나 문서가 아닌 코드에 나온 모델만 남기고, AI 서비스는 그런 모델이 연결된 경우에만 남깁니다. 그래도 프로젝트가 자료 구조에 나열한 모델은 놓칠 수 있고, 모델 식별자처럼 생긴 문자열이 기록될 수 있습니다. 이 단계를 끄려면 `BOMLENS_NO_AI_USAGE=1`을 설정합니다.

### Hugging Face에서 모델 조회

코드가 참조하는 모델은 이름과 purl만 목록에 올라옵니다. `--resolve-models`(또는 새 스캔 화면의 옵션)를 켜면 스캔이 각 `pkg:huggingface/...` 모델을 Hugging Face 허브에 조회해 그 항목에 요약을 덧붙입니다.

- 모델 카드가 밝힌 라이선스. 적힌 그대로(`llama3.1`)이며 SPDX 식별자로 추측하지 않고, 그 라이선스에 대한 모델 위험 판정도 함께 보여 줍니다. 이 판정은 기반 모델의 라이선스도 읽습니다.
- 가중치 파일 형식, 그중 pickle 파일의 수(불러올 때 코드를 실행할 수 있음), 허브가 해시를 가진 파일마다의 SHA-256. 이 값들은 기록만 하고 판정에는 읽지 않습니다.
- 저장소의 접근 제한(gated) 여부(허브는 토큰 없이도 접근 제한 저장소를 설명함), 허브의 현재 리비전과 그 시각(코드가 실제로 불러오는 리비전과 같다고 볼 수는 없음).
- 카드가 밝힌 기반 모델 계보와 각 기반 모델의 라이선스.

허브가 오류로 답한 모델은 HTTP 상태와 함께 `unreadable`로 표시합니다. 비공개 저장소이거나 없는 저장소이며, 허브는 둘 다 같은 방식(401)으로 답합니다. 읽을 수 있는 비공개 모델이면 `HF_TOKEN`을 설정합니다. 허브가 답하지 않았거나 429나 5xx로 답했거나 시간이 모자란 모델은 `unreachable` 또는 `not-attempted`로 표시하고, 이 단계를 실패로 기록합니다(SBOM은 그대로 기록됩니다). 추측해서 채우는 값은 없습니다. 조회하는 모델은 `MODEL_RESOLVE_MAX`(20)개까지이고, 기반 모델 조회를 포함한 전체 조회 시간은 `MODEL_RESOLVE_BUDGET`(240초)까지입니다. 나머지는 `not-attempted`로 표시합니다. `gpt-4o`처럼 허브 페이지가 없는 호스팅 모델은 그대로 둡니다.

이 요약은 모델 자체의 SBOM이 아닙니다. 모델 카드와 `--model`이 실행하는 검사가 필요하기 때문입니다. 전체 SBOM을 만들어 소스 SBOM에 연결하려면 모델을 스캔한 뒤 그 파일을 넘깁니다.

```bash
./scripts/bomlens.sh --project my-llm --version 1.0 --model "meta-llama/Llama-3.1-8B-Instruct"
./scripts/bomlens.sh --project my-app --version 1.0 --target ./my-app \
  --model-sbom my-llm_1.0/my-llm_1.0_bom.json
```

그러면 모델이 CycloneDX BOM-Link(`externalReferences` 유형 `bom`, `urn:cdx:<일련번호>/<버전>#<bom-ref>`)로 그 파일과 연결되어, 소스 SBOM을 읽는 쪽이 전체 SBOM을 찾을 수 있습니다. 링크는 문서를 일련번호로 가리키므로, 소스 SBOM을 전달할 때 모델 SBOM도 함께 전달합니다. 일련번호가 없는 파일이나 코드가 참조하지 않는 모델의 파일은 알리고 제외합니다. 요약의 라이선스와 가중치 파일은 스캔 시점에 허브에서 읽은 값이므로, 완전한 정보는 연결된 SBOM을 기준으로 봅니다.

## SPDX 3.0.1 AI 문서의 항목

AI 스캔이 만드는 SPDX 3.0.1 문서의 세부 내용입니다([AI 모델 SBOM](../guides/ai-model.ko.md#spdx-301-ai-문서)).

스캔이 찾지 못한 데이터셋이나 기반 모델, 필드의 허용 목록에 없는 값, `YYYY-MM-DDThh:mm:ssZ` 형식이 아닌 날짜를 적은 선언은 이유와 함께 거부합니다. 도구가 대신 판단하지 않는 필드도 있습니다. 모델이 민감한 개인정보를 쓰는지, 안전 위험 등급, 자율성입니다. 검사 결과는 이 항목을 판단이 필요한 항목으로 보여 주며, 비워 둬도 됩니다. `model.license`(HuggingFace 라이선스 태그나 SPDX 라이선스 ID)는 스캔이 라이선스를 읽지 못했거나 `other`만 읽었을 때 모델 자체의 라이선스로 들어갑니다. 스캔이 읽은 라이선스와 다르면 스캔한 값을 유지하고 확인 필요로 보여 줍니다. SPDX 식으로 기록하는 것은 SPDX 라이선스 하나에 대응하는 허브 태그와 `LicenseRef-`뿐이고, 그 밖의 값은 문장으로 남기며 식은 `NoAssertionLicense`로 둡니다.

`--ai-declare`만으로 만드는 경우(아직 저장소나 파일이 없는 모델을 선언만으로 기록하는 경우)에는 SBOM 전체가 공개자의 진술이므로 선언 값 두 가지가 SBOM에 들어갑니다. `--sbom-author`를 주지 않으면 `document.createdBy`에 적은 이름이 SBOM 작성자가 되고, `bomlens:sbom-author-source=declaration`으로 표시됩니다. 다른 하나는 모델 자체의 라이선스 `model.license`입니다. 위험 판정은 이 라이선스로 모델을 판정하고, 같은 조건의 상위 모델은 불일치로 표시하지 않습니다. 적지 않으면 모델에 라이선스가 없으므로 판정이 `review`로 나옵니다. 라이선스는 스캔할 때 SBOM에 들어가므로, 나중에 **빈 항목 채우기**로 바꾼 라이선스는 다시 스캔할 때까지 확인 필요로 나옵니다.

데이터셋 카드에 원천이 적혀 있지 않은 경우가 많아, 스캔이 원천을 추적하지 못하기도 합니다. 선언에서 데이터셋마다 원천을 적을 수 있습니다(`sources[]`, 웹 UI 질문의 "이 데이터의 원천" 항목). HuggingFace ID로 적은 원천은 다음 스캔에서 위험 판정 전에 허브에서 읽으므로, 기록된 라이선스가 추적한 원천과 똑같이 그 데이터셋의 판정에 반영됩니다. 이름으로만 아는 원천은 적은 라이선스와 함께 SPDX 3.0.1 문서에 기록되고, 직접 입력했으며 확인되지 않은 것으로 표시되며, 판정은 바꾸지 않습니다. 변환기가 거부한 선언은 이 단계에서도 적용하지 않습니다. 모델 카드에 적힌 데이터셋(또는 스캔 대상인 데이터셋) 가운데 어디에도 원천이 기록되지 않은 것은 검사 결과에 확인 필요로 나옵니다.

두 가지 규칙을 지킵니다. 스캔에 없고 선언하지도 않은 값은 추정하지 않고 비워 두며, 기반 모델은 id와 라이선스로만 기록하므로 모델에 대해 선언한 내용이 기반 모델로 옮겨지지 않습니다.

## 모델 위험 판정 기준

[모델 위험 판정](../guides/ai-model.ko.md#모델-위험-판정)의 판정 근거가 되는 축입니다.

파일 보안 축은 Hugging Face가 모든 저장소에 자체 실행하는 스캔 결과를 읽습니다. 악성코드는 ClamAV로, 로드 시 코드가 실행될 수 있는 pickle import는 picklescan으로 파일마다 검사한 결과입니다. BomLens는 파일을 하나도 내려받지 않고 메타데이터 API로 이 결과를 읽어, 가장 나쁜 상태와 문제 파일 이름을 기록하고, 가중치가 pickle 계열 형식(로드 시 코드 실행 가능)인지 safetensors 같은 안전한 형식인지도 함께 남깁니다. 스캔이 아직 끝나지 않은 모델은 안전이 아니라 검토 필요로 읽습니다. 조회를 건너뛰려면 `ENRICH_HF_SECURITY=false`로 설정합니다.

라이선스 판정은 Hugging Face 라이선스 태그 전체 목록을 담은 등록부(`docker/lib/ai-risk-knowledge.json`)에서 나옵니다. 각 항목은 상업 이용·재배포·파생 허용 여부, 적용되는 조건, 라이선스 원문 링크를 기록하고, 개요 보고서는 판정 옆에 요약과 조건을 함께 인쇄해 근거가 판정과 같이 다니게 합니다. 등록부에 없는 라이선스는 추측하지 않고 검토 필요로 내려갑니다. 모델의 종합 판정은 평가된 축 가운데 가장 나쁜 판정을 따르고, 아무것도 평가하지 않은 축은 안전으로 읽히는 대신 미평가로 표시됩니다.

라이선스 판정을 더 깊게 만드는 검사가 두 가지 있습니다. `other`로 표시된 모델은 저장소의 LICENSE 파일(작은 텍스트 파일 하나로, 가중치는 여전히 내려받지 않습니다)을 읽어 비상업·연구 한정·파생 금지 같은 제한 문구를 찾습니다. 문구가 발견되면 해당 문장을 판정 옆에 그대로 인용하므로, 보고서가 "미분류"라고만 말하는 대신 "이 문장 때문에 검토가 필요하다"고 말합니다. 문구가 발견되지 않아도 판정은 검토 필요로 유지됩니다. 패턴에 안 걸렸다는 것이 제한이 없다는 증거는 아니기 때문입니다. 파인튜닝 모델은 선언된 base_model 체인을 최대 다섯 단계까지 따라가며 라이선스를 비교합니다. 조건이 파생물에 승계되는 라이선스(Llama, Gemma, RAIL 계열, 비상업 CC)를 가진 상위 모델이 있는데 모델 자신은 다른 라이선스를 표시하고 있으면 불일치를 주의로 표시합니다. 허브에서 흔한 오표기이며, 태그만 보는 검사로는 잡을 수 없는 부분입니다.

데이터셋 축은 참조된 데이터셋들을 모델 판정으로 끌어올립니다. 각 데이터셋 항목은 자체 라이선스와 함께, 제작자가 스스로 붙인 위험 표시로 판정됩니다. `pii`(개인식별정보)나 `not-for-all-audiences` 같은 태그, 그리고 접근 제한(gated·비공개 저장소)이 그 대상입니다. 모델은 데이터셋 중 가장 나쁜 판정을 따르고, 해당 데이터셋 이름을 함께 보여 줍니다. 이 표시는 제작자의 자기 신고이므로 없다고 해서 안전하다는 뜻이 아니며, 판정을 올리는 데만 쓰이고 내리는 데는 쓰이지 않습니다.

추적한 원천도 같은 방식으로 판정하고, 그 결과를 원천에서 나온 데이터셋의 판정에 반영합니다. 데이터셋 아래 어디에서든 가장 엄격한 판정이 그 데이터셋의 판정이 되고, 사유에는 원천과 그 라이선스가 나옵니다(예: `source org/nc: cc-by-nc-4.0 (caution)`). 읽을 수 없거나, 라이선스를 밝히지 않았거나, 문장으로만 적힌 원천은 검토 필요입니다. 깊이 상한 아래 원천은 읽지 않았으므로, 그런 원천이 있는 데이터셋도 검토 필요입니다. 이 규칙은 기록된 라이선스만 봅니다. 원천의 권리자가 파생 데이터를 다른 조건으로 다시 허락했는지는 알 수 없습니다.

### 여기서 검사하는 모델 파일

`.npz`는 열어서 실제로 pickle을 담은 항목만 검사합니다. dtype이 object인 numpy 배열은 내용을 pickle로 저장하는데, 숫자 배열처럼 보이는 파일에 페이로드가 숨는 경로가 여기입니다. 그런 항목이 없는 파일은 깨끗함이 아니라 해당 없음으로 보고합니다. 검사한 것이 없기 때문입니다.

검사 자체가 돌지 못하면 판정을 남기지 않고, 위험 판정에 파일 보안 축이 아예 생기지 않습니다. 검사하지 않은 것은 안전으로 읽히지 않습니다.

## SBOM 구조

```
bomFormat          "CycloneDX"
specVersion        "1.6" (--spec-version 1.7이면 "1.7")
metadata
  ├── timestamp    생성 시각 (ISO 8601)
  ├── tools        SBOM을 만든 도구(BomLens 포함)
  ├── authors      SBOM을 만든 사람이나 조직(--sbom-author). 주지 않으면 BomLens 자신(bomlens:sbom-author-source=tool)
  ├── component    프로젝트 정보 (name, version, type)
  └── properties   문서 전체의 bomlens:* 속성 (아래 참고)
components[]
  ├── type         "library" | "framework" | "application" | "file" | "operating-system" | "firmware" | "machine-learning-model" | ...
  ├── name         컴포넌트 이름
  ├── version      버전
  ├── purl         Package URL (고유 식별자)
  ├── supplier     컴포넌트 공급자 (패키지 메타데이터에 있을 때)
  └── licenses[]   라이선스 정보 (SPDX ID)
dependencies[]     의존 관계 (ref, dependsOn)
compositions[]     의존성 그래프 완전성 (아래 참고)
```

언어별 PURL 형식은 [지원 생태계](ecosystems.ko.md)를 참고하세요.

`metadata.component`에는 모든 스캔 모드에서 스캔의 `--project`와 `--version`이 들어갑니다. 예외는 `--analyze`(받은 SBOM의 루트를 그대로 둠)와 `--merge`(자체 루트를 씀)입니다. 이미지, 바이너리, 펌웨어 스캔에서 스캐너가 루트로 적은 것은 스캔한 대상 자체입니다. 이미지, 해시로 이름 붙은 바이너리 파일, 펌웨어 파일이 그렇습니다. 이 컴포넌트는 `bomlens:scan-target` 속성을 `true`로 달고 `components[]`에 남으며, 같은 타입의 루트가 이 컴포넌트에 의존하고, 이 컴포넌트는 스캐너가 찾은 컴포넌트에 의존합니다. 루트는 스캐너가 원래 루트에 기록한 `bomlens:*` 속성(펌웨어 분석 범위 등)을 그대로 가집니다. 이미지에는 purl-spec이 oci 타입에 정한 형식의 purl `pkg:oci/<name>@sha256%3A<digest>?arch=<arch>&repository_url=<repository>&tag=<tag>`를 붙입니다(예: `pkg:oci/alpine@sha256%3A...?arch=amd64&repository_url=docker.io/library/alpine&tag=3.18`). 다이제스트는 스캔이 이미지를 읽은 다이제스트(레지스트리의 매니페스트, 또는 Docker가 알려 주는 저장소 다이제스트)이거나 참조의 `@` 뒤에 적힌 값입니다. `docker save`로 만든 아카이브나 로컬에서 빌드하고 올리지 않은 이미지처럼 다이제스트를 알 수 없으면 버전 없는 purl을 붙이고 로그에 그 사실을 남깁니다. 펌웨어 파일은 전달된 파일이므로 타입 `file`로 남고, 루트는 타입 `firmware`를 유지합니다. 그 스캔과, 입력 루트 아래에 스캔 대상을 남기는 `--merge`에서는 스캔 대상이 SBOM이 설명하는 대상이지 그 안의 부품이 아니므로, 적합성 검사와 고지문, 완전성 집계에서 컴포넌트로 세지 않습니다. 이 표시를 남기지 않은 실행(`--analyze` 등)에서는 다른 컴포넌트와 같이 나열하고 검사하며, 구성요소 개수에서는 [적합성 검사 보고서](#적합성-검사-보고서)의 "스캔 대상" 항목에 적은 경우에만 뺍니다.

Go 표준 라이브러리는 스캐너가 쓰는 `pkg:golang/stdlib@<버전>` 대신 Go 프로젝트 저장소의 릴리스 태그인 `pkg:github/golang/go@go<릴리스>`(예: `pkg:github/golang/go@go1.25.5`)로 적습니다. 컴포넌트 이름은 `stdlib` 그대로이고, 버전도 같은 태그 형식이 됩니다. 스캐너가 쓴 표준 라이브러리 purl(1.15.13 이전 릴리스가 쓰던 purl과 같습니다, 예: `pkg:golang/stdlib@1.25.5`)은 컴포넌트의 `bomlens:purl-alias` 속성에 남기므로, 이 purl로 결과를 연결하는 도구도 그대로 쓸 수 있습니다. 버전 형식은 스캐너를 따르므로(예: `v`가 없거나 `go` 접두사가 붙음) 취약점 도구가 출력하는 형식과 다를 수 있습니다. 이 속성은 CycloneDX 출력에만 있고 SPDX 내보내기에는 없습니다. 취약점 검사는 이 컴포넌트를 여전히 표준 라이브러리로 매칭합니다. Go 바이너리를 빌드한 메인 모듈은 바이너리 안의 부품이 아니라 바이너리 자체이므로 컴포넌트로 싣지 않고, 모듈 경로를 루트의 `bomlens:go-main-module` 속성에 남깁니다. 바이너리 스캔에서는 버전과 관계없이 그렇게 합니다. 이미지, 루트 파일시스템, 펌웨어 스캔에서는 빌드가 버전을 기록하지 않았거나(`(devel)`) 태그가 한 번도 없던 모듈의 의사 버전(`v0.0.0-...`)일 때만 그렇게 하고, 태그 버전으로 빌드한 메인 모듈은 `components[]`에 남습니다. 이미지에는 오픈소스 Go 프로그램도 들어 있기 때문입니다. `--analyze`로 받은 SBOM은 작성된 그대로 둡니다.

컴포넌트의 `supplier.name`은 패키지 메타데이터에 이미 적힌 값으로만 채웁니다. 생성 도구가 읽은 `publisher`(Maven POM의 `<organization>`, npm 게시자), `authors`(PyPI, RubyGems, Composer), 예전 형식의 `author` 필드 순서로 처음 있는 값을 씁니다. 값 안의 꺾쇠괄호 부분은 지우고, 괄호나 대괄호는 안에 이메일 주소나 URL만 있을 때 지웁니다. 그래서 npm 형식 `Name <email> (url)`의 이메일 주소와 URL이 빠지고, `Example (Holdings), Inc.`처럼 다른 내용이 든 괄호는 그대로 남습니다. 괄호 밖에 있는 이메일 주소와 URL(`http://`, `https://`, `ftp://`, `www.`)도 지우며, 그 앞에 닫히지 않은 괄호가 있으면 함께 지웁니다. 그래서 `Alice <a@x.org>, Bob <b@y.org>`는 `Alice, Bob`, `Jane Doe jane@example.org`는 `Jane Doe`, `Bob <b@x.org>; Carol <c@y.org>`는 `Bob; Carol`이 됩니다. 이메일 주소나 URL만 있는 값은 쓰지 않으며, 작성자가 여럿이면 쉼표로 잇습니다. 어느 필드에서 왔는지는 `bomlens:supplierSource` 속성(`publisher`, `authors`, `author`)에 남습니다. 세 필드가 모두 없는 컴포넌트에는 공급자를 넣지 않고, 이미 공급자가 있는 컴포넌트는 그대로 둡니다. 하위 컴포넌트(`components[].components`)에도 같은 규칙을 적용합니다. 배포판과 펌웨어 패키지(`pkg:deb`, `pkg:rpm`, `pkg:apk`, `pkg:alpm`, `pkg:opkg`, `pkg:generic`)와 `operating-system` 컴포넌트에는 공급자를 넣지 않습니다. 생성 도구가 이 패키지에서 읽는 게시자는 패키지 관리자이고 대개 개인 한 명이며, 배포판 이름을 추정해 대신 넣지도 않습니다. `--analyze`로 받은 공급사 SBOM과 `--merge` 결과는 작성된 그대로 둡니다.

소스 스캔은 프로젝트가 버전을 고정했는지도 `metadata.component.properties`에 기록합니다. `bomlens:source:versionPinning` 값이 `pinned`이면 lock 파일이 있거나 `requirements.txt`의 모든 줄에 정확한 버전이 있는 것이고, `unpinned`이면 `requirements.txt`, `package.json`, `pyproject.toml`, `setup.py`, `setup.cfg` 옆에 lock 파일이 없고 모든 버전이 고정되어 있지 않은 것입니다. `unpinned`일 때 SBOM의 버전은 스캔한 날 새로 설치하면 받게 될 버전이어서, 실제로 실행한 버전과 다를 수 있습니다. 웹 UI가 안내를 보이고, 위험 보고서는 취약점 집계 아래에 같은 내용을 적습니다. 버전을 설치된 상태에서 읽었으면 두 곳 모두 이 안내를 하지 않습니다. 설치된 Python 환경(`bomlens:python-environment`)이나, 스캔 루트에서 npm 또는 pnpm이 설치할 때 써 둔 lock 파일(`bomlens:node-lock-source`)을 읽은 경우입니다. 오프라인 npm install이 npm 캐시로 의존성을 모두 해석했으면(`bomlens:prep-step-applied`의 `npm-offline-cache`) 웹 UI 안내는 그 캐시에서 버전을 정했다고 알립니다. 스캔이 판단하지 못했으면 이 속성은 없습니다.

사용자의 Maven 로컬 저장소를 읽은 Maven 소스 스캔은 `metadata.properties`에 속성 두 개를 기록합니다. `bomlens:maven-user-repository`는 `read-only`입니다. `bomlens:maven-offline`은 Maven이 내려받을 저장소가 응답하지 않아 BomLens가 `-o`를 더했으면 `probe`, 사용자의 설정이 이미 Maven을 오프라인으로 실행하게 했으면(`<offline>true</offline>` 또는 `-o`) `settings`, 그 밖에는 `false`입니다. 저장소를 붙이지 않았거나 비어 있었으면, 트리에 `pom.xml`이 없으면, `BOMLENS_MAVEN_USER_REPOSITORY=false`로 두었으면 두 속성 모두 없습니다([Java (Maven)](ecosystems.ko.md#java-maven)).

사용자의 Gradle 캐시를 읽은 Gradle 소스 스캔은 `metadata.properties`에 `bomlens:gradle-user-cache`를 기록합니다. 빌드가 쓰는 저장소가 응답해 Gradle이 평소대로 실행했으면 `online`, 하나도 응답하지 않아 Gradle이 `--offline`으로 캐시에서만 해석했으면 `offline`입니다. 캐시를 붙이지 않았거나, Gradle 빌드가 아니거나, `BOMLENS_GRADLE_USER_CACHE=false`로 두었으면 이 속성은 없습니다([Java (Gradle)](ecosystems.ko.md#java-gradle)).

패키지 저장소가 응답하지 않거나 `pip install`이 실패해 프로젝트에 설치된 가상 환경을 읽은 Python 소스 스캔은 `metadata.properties`에 `bomlens:python-environment`(스캔 루트 기준 환경 폴더, 예: `.venv`)와 `bomlens:python-environment-reason`(`index-unreachable` 또는 `pip-install-failed`)을 기록합니다. `bomlens:python-environment-unsure`는 확정하지 못한 것이 있을 때만 붙고 그 내용을 적습니다(판정하지 못한 환경 마커, 선언했지만 설치되지 않은 패키지, 선언한 고정 버전과 다른 설치 버전 등). 이때 결과는 `installed-environment-unsure` 사유의 부분 결과이고 `compositions[0].aggregate`는 `incomplete`입니다. 환경을 읽지 않았거나 `BOMLENS_PYTHON_VENV=false`로 두었으면 세 속성 모두 없습니다([Python](ecosystems.ko.md#python)). 환경 폴더 자체는 읽었든 아니든 스캔의 탐색에서 빠지고, 그 패턴(`.venv/**`)은 `BOMLENS_INCLUDE_NON_SHIPPED=1`일 때도 `bomlens:excluded-paths`에 들어갑니다.

커밋한 lock 파일 대신 npm이나 pnpm이 설치할 때 써 둔 lock 파일을 읽은 Node.js 소스 스캔은 `metadata.properties`에 `bomlens:node-lock-source`를 기록합니다. 읽은 파일마다 하나씩 남고, 값은 스캔 루트 기준 상대 경로입니다(예: `node_modules/.package-lock.json`, `web/node_modules/.pnpm/lock.yaml`). 이때 `bomlens:prep-step-applied`에는 `npm-installed-lock` 또는 `pnpm-installed-lock`이 들어갑니다. 모든 폴더에 자체 lock 파일이 있었거나, lock을 읽지 않았거나, `BOMLENS_NODE_INSTALLED_LOCK=false`로 두었으면 이 속성은 없습니다([Node.js](ecosystems.ko.md#nodejs)).

의존성 분석이 SBOM을 만들었지만 그동안 패키지 저장소가 일부 다운로드의 로그인을 거부했으면(HTTP 401 또는 403) 소스 스캔은 `metadata.properties`에 `bomlens:registry-refused`를 `registry-auth` 값으로 기록합니다. 일부 의존성이 빠졌을 수 있다는 뜻이므로 `compositions[0].aggregate`는 `incomplete`입니다. 결과 완전성 등급은 이 속성 때문에 바뀌지 않습니다. 로그에서 찾은 거부가 빠진 의존성으로 이어졌는지는 스캔이 확인할 수 없기 때문입니다. 웹 UI는 개요에 안내를 보입니다([사내 네트워크에서 스캔하기](../guides/company-network.ko.md)). 의존성 분석이 아예 실패한 경우는 이 속성 대신 `bomlens:sbom-tool-degraded`의 `registry-auth`로 기록됩니다.

100MB가 넘는 SBOM은 `metadata.properties`에 `bomlens:sbom-oversized`와 그 크기(바이트)를 기록하고, 스캔은 경고를 출력합니다. 파일 자체는 온전하지만 웹 UI는 그만큼 큰 결과를 전제로 만들어지지 않았습니다.

루트 파일시스템 스캔은 스냅(`/snap/<이름>/<리비전>` 또는 `/var/lib/snapd/snap/<이름>/<리비전>`) 안에서 찾은 패키지에 호스트가 아니라 그 스냅의 기반 시스템을 붙입니다. purl의 `distro` 한정자에 그 Ubuntu 릴리스가 들어가므로, Ubuntu 24.04 호스트의 `core22` 패키지는 `ubuntu-22.04`로 기록됩니다. 베이스 스냅의 릴리스는 자체 `os-release`에서 읽고(Ubuntu Core 22는 Ubuntu 22.04), 앱 스냅은 `meta/snap.yaml`에 적힌 베이스의 릴리스를 따릅니다. 베이스가 `bare`이거나 베이스가 없는 스냅(`snapd`)에는 `distro` 한정자를 붙이지 않습니다. 이 컴포넌트에는 `bomlens:snap`(스냅 이름), `bomlens:snap-revision`, 릴리스를 알면 `bomlens:snap-base-distro` 속성도 붙습니다. 보안 스캔은 이 패키지를 그 스냅의 릴리스로 대조하고, 릴리스를 모르는 스냅 패키지는 검사하지 못한 것으로 보고합니다. 디스크에 남은 리비전은 각각 별도 컴포넌트이므로 같은 패키지가 리비전마다 한 번씩 나올 수 있습니다.

## 클래스 지문으로 찾은 라이브러리

`BOMLENS_JAVA_FINGERPRINT_DB`를 지정하면([Java (Maven)](../guides/java-maven.ko.md#메타데이터가-없는-jar의-라이브러리도-찾을-수-있나요)), jar, war, ear에서 클래스로 찾은 라이브러리를 `bomlens:identifiedBy` 값이 `java-class-fingerprint`인 컴포넌트로 추가합니다. 버전은 후보이며 취약점 대조에 쓰지 않습니다. 보안 보고서는 이 컴포넌트를 확인하지 못한 컴포넌트에 올립니다.

`version`과 `purl`의 버전은 (좌표, 버전) 후보가 정확히 하나이고 경고가 없을 때만 씁니다. 그 밖에는 둘 다 빼고 후보를 아래 속성에 적습니다. `evidence.identity`에는 방법(`binary-analysis`)과 신뢰도가, `evidence.occurrences`에는 파일이 들어갑니다.

| 속성 | 뜻 |
|---|---|
| `bomlens:versionCandidates` | 후보 버전 |
| `bomlens:coordinateVersionCandidates` | 같은 후보를 `groupId:artifactId:version` 형식으로 적은 것 |
| `bomlens:coordinateCandidates` | 일치하는 좌표가 둘 이상일 때 그 좌표 전부 |
| `bomlens:versionsHiddenFor` | 릴리스가 데이터베이스에 다 들어 있지 않아 버전을 적지 않은 좌표 |
| `bomlens:declaredVersion` | `pom.properties`나 파일 이름의 버전 가운데 후보에 없는 것 |
| `bomlens:declaredCoordinate` | 후보가 파일이 `pom.properties`나 매니페스트에서 밝힌 좌표가 아닐 때, 그 좌표 |
| `bomlens:javaFingerprintScore` | 가장 잘 맞는 후보에서, 이 라이브러리만 가진 클래스 중 찾은 비율(0에서 1) |
| `bomlens:javaFingerprintDeclaredScore` | 밝힌 라이브러리의 클래스가 다른 라이브러리의 것으로 계산된 경우: 파일에 있는 그 라이브러리의 클래스 가운데 가장 잘 맞는 릴리스가 가진 비율 (0에서 1) |
| `bomlens:javaFingerprintMatchedClasses` | 그 클래스 수 |
| `bomlens:javaFingerprintConflict` | 파일 안의 이 라이브러리 클래스 중 가장 잘 맞는 후보에 없는 것의 비율 |
| `bomlens:javaFingerprintSpec` | 지문 형식의 버전 |
| `bomlens:javaFingerprintWarnings` | `low-name-confidence`, `mixture-possible`, `version-may-be-missing`, `version-hidden`, `declared-version-differs`, `declared-coordinate-differs`, `differs-between-files` 중 해당하는 것 |

파일은 `pom.properties`, 또는 매니페스트의 `Implementation-Vendor-Id`와 `Implementation-Title`로 자기 좌표를 밝힙니다. 아래 규칙은 파일이 좌표를 밝힌 경우에만 적용합니다. 아무 좌표도 밝히지 않은 파일에서는 경고가 없는 단일 후보의 버전을 그대로 씁니다.

- 밝힌 좌표가 아닌 후보에는 `version`을 쓰지 않고 이름 신뢰도를 낮음으로 표시합니다.
- 밝힌 라이브러리가 데이터베이스에 있고 그 클래스가 다른 라이브러리의 것으로 계산된 경우, 밝힌 라이브러리도 보고합니다.
- 다른 라이브러리는 밝힌 라이브러리의 가장 잘 맞는 릴리스 하나가 그것을 찾게 한 클래스를 모두 가질 때만 뺍니다.

경고가 없다고 해서 실제 탑재한 버전이 데이터베이스에 있다는 뜻은 아닙니다.

## BomLens가 쓰는 그 밖의 속성

위 절들은 각 기능의 `bomlens:*` 속성을 설명합니다. 아래 표에는 나머지를 그 속성을 쓰는 스캔이나 옵션별로 모았습니다. 값은 모두 문자열이고, 속성은 조건이 맞을 때만 씁니다. 그래서 속성이 없으면 그 단계가 돌지 않았거나 기록할 것이 없었다는 뜻입니다. 바이너리 지식 베이스의 속성은 [바이너리 지식 베이스](../concepts/pipeline-by-input.ko.md#바이너리-지식-베이스)에 함께 적었습니다.

### 문서 속성

`metadata.properties`에 씁니다. 별도 파일에 쓰는 두 행은 그 파일의 `metadata.properties`에 씁니다.

| 속성 | 쓰는 단계 | 값 |
|---|---|---|
| `bomlens:undeclared-fields` | 스캔이 생성하는 모든 SBOM | `unknown-to-author`. SBOM이 비워 둔 필드는 작성자가 값을 몰라서 비었다는 뜻으로, 2026년 최소 요소가 요구하는 설명이다 |
| `bomlens:sbom-supplied` | 받은 SBOM에 `--analyze` | CycloneDX 사본에 `true`. 나중에 이 사본으로 만든 보고서도 받은 SBOM으로 읽는다 |
| `bomlens:detection-source` | 빌드 없이 lock 파일을 읽은 소스 스캔(`bomlens:detection`이 `static`) | 그렇게 한 이유. `requested`(`--detection static`)이거나 읽은 lock 파일 |
| `bomlens:lockfile-missing` | 소스 스캔 | 의존성을 선언했는데 옆에 lock 파일이 없는 매니페스트. 예: `Podfile: no Podfile.lock`. 여럿이면 `; `로 구분한다. 완전성 결과가 이를 이유로 든다 |
| `bomlens:lockfile-corrupt` | 소스 스캔 | 읽을 수 없는 lock 파일. 예: `Package.resolved cannot be parsed` |
| `bomlens:manifest-not-read` | 소스 스캔 | 스캔이 읽지 않는 C/C++ 매니페스트와, 그 파일이 선언했지만 어떤 컴포넌트도 가리키지 않는 의존성. 예: `vcpkg.json: fmt, curl` |
| `bomlens:sbom-empty-all-excluded` | 선언된 의존성이 모두 개발 전용이거나 배포되지 않아 빠져서 컴포넌트가 없는 소스 스캔 | 해당 매니페스트. 개발 의존성만 선언한 매니페스트는 `<package.json> devDependencies: <이름>`. `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1`을 주면 목록에 넣는다 |
| `bomlens:unnamed-packages-dropped` | Python 소스 스캔 | 지운 `pkg:pypi/unknown@latest` 항목 수. cdxgen은 `pyproject.toml` 프로젝트에서 이름을 알 수 없는 패키지를 이렇게 적는데, 프로젝트의 패키지가 아니다 |
| `bomlens:suggest-identify-vendored` | C/C++ 소스가 있고 패키지 매니페스트가 없으며 컴포넌트가 거의 없는 소스 스캔 | `true`. `--identify-vendored`가 도움이 된다는 뜻이며, 웹 UI도 같은 안내를 보여 준다 |
| `bomlens:scanoss:status` | `--identify-vendored`, `_vendored.cdx.json`에 | `matched`, `no-match`(검색은 했지만 찾은 것이 없음), `unavailable`(검색을 못 했거나 실패함) |
| `bomlens:cocoapods:status` | `Podfile.lock`이 있고 CocoaPods 컴포넌트가 없는 소스 스캔, `_cocoapods.cdx.json`에 | `matched`, `no-match`, `unavailable` |

### 컴포넌트 속성

| 속성 | 쓰는 단계 | 값 |
|---|---|---|
| `bomlens:scanoss:files` | `--identify-vendored`, 또는 소스 일치 검토 화면에서 받아들인 소스 | 그 컴포넌트와 일치한 파일 수 |
| `bomlens:scanoss:match` | 같음 | 일치율. 예: `100%` |
| `bomlens:scanoss:purl` | 같음 | 일치한 프로젝트의 purl(있을 때) |
| `bomlens:scanoss:cpe` | 같음 | 엔진이 준 CPE. 맞는 릴리스가 여럿이라 컴포넌트에 버전을 쓰지 않았을 때 남깁니다 |
| `bomlens:versionBasis` | 바이너리 지식 베이스, 또는 소스 일치 검토 | 베이스의 문자열이 한 릴리스에 맞으면 `kb-release-strings`, 사람의 결정으로 버전을 정했으면 `review` |
| `bomlens:dependencySource` | Conan 프로젝트(루트의 `conanfile.txt`) | `conan graph`. 레시피가 요구해 `conan graph info`로 더한 패키지 |
| `bomlens:bundleIdentifier` | iOS 앱 패키지 | 프레임워크 `Info.plist`의 번들 식별자 |
| `bomlens:appOwnedFramework` | iOS 앱 패키지 | 그 식별자가 앱의 식별자로 시작하면 `true`. 앱 자체 코드일 가능성이 높다는 표시이며, 지우지는 않는다 |
| `bomlens:versionContaminated` | 모든 스캔 | 다른 패키지의 것이라 지운 버전. 예: `pkg:npm` 컴포넌트에 붙은 RPM의 `1:20.19.5-1...`. 그 컴포넌트에는 `bomlens:evidenceGrade` `presence-only`가 붙는다. `--component-versions`로 버전을 채우면 이 속성에 지운 값이 남는다 |
| `bomlens:licenseConflict:why` | 배포 라이선스(`--license`, `PROJECT_LICENSE`, 또는 분석하는 SBOM 루트의 라이선스) | `bomlens:licenseConflict` 판정의 이유(문장) |
| `bomlens:eol` | 지원 종료 검사(기본으로 켜짐, `ENRICH_EOL=false`로 끔), 번들한 endoflife.date 데이터에 대응하는 컴포넌트 | `true`, `false`, `unknown` |
| `bomlens:eol:product`, `bomlens:eol:cycle`, `bomlens:eol:date` | 같음 | endoflife.date의 제품, 버전이 속한 릴리스 주기, 데이터에 있으면 그 주기의 지원 종료일 |
| `bomlens:malicious` | 악성 패키지 검사(`ENRICH_MALICIOUS=false`로 끔) | 권고에 이름이 오른 컴포넌트에 `true`. `bomlens:malicious:id`, `bomlens:malicious:source`와 함께 붙는다 |
| `bomlens:staleness:source` | `STALENESS_ENRICH=true` | `deps.dev@<날짜>`. 다른 `bomlens:staleness:*` 값을 가져온 조회 |
| `bomlens:cpeSource` | CPE 단계 | CPE를 정한 방법. `name-map`(확인한 이름 대응표), `distro-version-strip`(버전에서 배포판 리비전을 뗌), `withheld-kernel-module`(커널 모듈의 CPE를 지움) |
| `bomlens:cpeUnmapped` | 커널 모듈에 대한 CPE 단계(`bomlens:cpeSource`가 `withheld-kernel-module`), 안전한 CPE가 없는 컴포넌트에 대한 버전 문자열 단계, 실행 중인 커널이 아닌 다른 커널용으로 빌드된 커널에 대한 커널 단계(`bomlens:kernelMatch`가 `other-build`), 신뢰도가 낮은 펌웨어 컴포넌트 | `true`. 일부러 CPE를 붙이지 않았다는 뜻이며, 뒤 단계도 붙이지 않는다 |

`bomlens:eol`, `bomlens:malicious`, `bomlens:staleness:*`의 검사 방식은 [보고서 읽는 법](../concepts/reports-explained.ko.md#컴포넌트-지원-종료eol)에 있습니다.

### 펌웨어, 루트 파일시스템, 바이너리 스캔

| 속성 | 쓰는 단계 | 값 |
|---|---|---|
| `bomlens:versionEvidence` | 버전 문자열, 커널, 릴리스 단계 | 버전을 읽은 파일과 문구 |
| `bomlens:toolVersion` | 제품의 도구 하나의 버전으로 식별한 제품 | 같은 설치본의 다른 파일이 밝힌 릴리스 버전으로 바꿨을 때 남기는 그 도구의 버전 |
| `bomlens:confidence` | 시그니처 검사기 하나가 `name/version` 문자열 하나로만 보고했고 루트 파일시스템에 그 제품의 파일이 없는 컴포넌트 | `low`. CPE는 `bomlens:suppressedCpe`로 옮겨 CVE와 대조하지 않는다. `FW_LOW_CONFIDENCE_CVE=true`이면 그대로 둔다 |
| `bomlens:elfSoname` | ELF 존재 확인 단계(`bomlens:identifiedBy`가 `elf-presence`) | 라이브러리 파일의 SONAME |
| `bomlens:elfNeededBy` | 같음 | 그 라이브러리를 NEEDED로 적은 다른 ELF 파일 수 |
| `bomlens:elfSlotMarker` | 같음, `libc`처럼 역할을 가리키는 SONAME | `<파일>: <표지>`. 라이브러리가 자기에 대해 적어 둔 문구로, 이름을 정한 근거 |
| `bomlens:elfSymbols` | 같음 | `<파일>: <심볼>`. 다른 프로그램에 링크된 컴포넌트를 식별한 내보낸 심볼 |
| `bomlens:container:layer` | 컨테이너 이미지 저장소가 든 펌웨어 | 컴포넌트를 읽은 계층(cache-id). 계층마다 속성 하나 |
| `bomlens:container:imageId`, `bomlens:container:layers`, `bomlens:container:evidence` | 같음, 각 이미지의 `container` 컴포넌트 | 이미지 ID, 계층 수, 이미지를 읽은 저장소 `repositories.json`의 경로 |

### AI 모델 스캔

모델 컴포넌트에 씁니다. 다만 `bomlens:ai:path`와 `bomlens:ai:detectedBy`는 소스 스캔의 MCP 설정 파일과 에이전트 지침 파일 컴포넌트에 씁니다. `--model`은 Hugging Face 모델 스캔, `--model-file`은 모델 파일 스캔, `--resolve-models`는 소스 스캔이 찾은 모델의 조회([위](#hugging-face에서-모델-조회))입니다.

| 속성 | 쓰는 단계 | 값 |
|---|---|---|
| `bomlens:ai:path` | 소스 스캔의 AI 사용 기록 단계, MCP 설정 파일이나 에이전트 지침 파일 컴포넌트 | 그 파일의 경로(스캔 루트 기준) |
| `bomlens:ai:detectedBy` | 같음, 지침 파일 컴포넌트 | cdxgen이 아니라 BomLens가 직접 찾은 파일이면 `bomlens` |
| `bomlens:ai:resolved` | `--resolve-models` | `huggingface`, `unreadable`, `unreachable`, `not-attempted` |
| `bomlens:ai:resolvedStatus` | 같음 | `unreadable`과 `unreachable`일 때 허브가 답한 HTTP 상태 |
| `bomlens:ai:modelSbom` | `--model-sbom` | 모델을 연결한 모델 SBOM 파일의 이름 |
| `bomlens:hf:gated` | `--model`, `--resolve-models` | 접근 제한 저장소이면 `auto` 또는 `manual` |
| `bomlens:hf:revision` | `--resolve-models` | 허브의 현재 리비전(커밋 해시). 코드가 불러오는 리비전과 같다고 볼 수는 없다 |
| `bomlens:hf:revisionTime` | `--model`, `--resolve-models` | 저장소가 마지막으로 바뀐 시각. 릴리스 날짜가 아니다 |
| `bomlens:hf:scan:status` | `--model`(`ENRICH_HF_SECURITY=false`로 끔) | 허브 자체 검사의 가장 나쁜 파일 상태. `safe`, `queued`, `suspicious`, `unsafe`, `unavailable` |
| `bomlens:hf:scan:files`, `bomlens:hf:scan:filesFlagged` | 같음 | 읽은 파일 수(1000개까지)와 문제가 표시된 파일 수 |
| `bomlens:hf:scan:issue` | 같음 | 문제가 표시된 파일과 이유, 다섯 개까지. 예: `model.bin: dangerous pickle import` |
| `bomlens:hf:scan:truncated` | 같음 | 저장소의 파일이 1000개를 넘으면 `true` |
| `bomlens:hf:scan:source` | 같음 | `huggingface-api` |
| `bomlens:hf:scan:repoStatus` | `--model` | 허브의 저장소 단위 검사 요약(JSON). 기록만 하고 판정하지 않는다 |
| `bomlens:weights:formats`, `bomlens:weights:pickleFiles` | `--model`, `--resolve-models`. `pickleFiles`는 `--model-file`도 | 가중치 파일 확장자, 그중 불러올 때 코드를 실행할 수 있는 pickle 파일(`.bin`, `.pt`, `.pth`, `.ckpt`) 수 |
| `bomlens:weights:file` | `--model`, `--resolve-models` | 허브가 해시를 가진 가중치 파일마다 `<SHA-256>  <파일>`, 파일당 속성 하나 |
| `bomlens:weights:filesRecorded` | 같음, 한도보다 많을 때 | `<기록한 수> of <전체 수>`. 한도는 `--model`이 256, `--resolve-models`가 64 |
| `bomlens:weights:scopeSignals` | `--model`, `bomlens:weights:scope`의 근거가 서로 다를 때 | 그 근거. 예: `files:adapter, tag:full`. 사람이 판단하도록 남긴다 |
| `bomlens:weights:marshalledCode` | Keras 파일에 `--model-file` | Lambda 계층이 있으면 `1`. 불러올 때 실행되는 Python 코드를 담을 수 있다 |
| `bomlens:license:customName` | `--model`, 카드의 라이선스가 `other`일 때 | 카드가 적은 라이선스 이름 |
| `bomlens:license:customScan` | 같음, 저장소에 LICENSE 파일이 있을 때 | `matched`(제한 문구를 찾음) 또는 `no-known-restriction` |
| `bomlens:license:customScan:verdict`, `bomlens:license:customScan:quote` | 같음, 문구를 찾았을 때 | 찾은 문구 가운데 가장 엄격한 판정과 인용한 문장 |
| `bomlens:license:customScan:file` | 같음 | 읽은 LICENSE 파일 |
| `bomlens:license:replacedGuess` | 같음 | 생성기가 LICENSE 문구로 추측한 라이선스 식별자. 카드가 밝힌 것으로 바꿨다 |
| `bomlens:lineage:chain` | `--model`, `--resolve-models`, `--ai-declare` 단독 | 기반 모델을 가까운 것부터 `<id>:<라이선스>` 형식으로 ` > `로 이은 것. 읽지 못한 조상은 `<id>:unreadable` |
| `bomlens:lineage:rootLicense` | 같음 | 계보의 마지막 조상의 라이선스 |
| `bomlens:lineage:conflict`, `bomlens:lineage:conflictWith` | 같음 | `true`와 `<조상> (<라이선스>)`. 조상의 라이선스 조건이 파생물에 이어지는데 모델은 다른 조건을 밝혔다는 뜻 |
| `bomlens:lineage:otherParents` | `--model`, `--ai-declare` 단독 | 병합 모델의 다른 부모(ID). 따라가지 않는다 |
| `bomlens:lineage:relation` | `--model` | 허브 태그가 밝힌 첫 부모와의 관계. `finetune`, `quantized`, `adapter`, `merge`. 첫 조상에도 붙는다 |
| `bomlens:lineage:source`, `bomlens:lineage:unreadable` | `--model`, `--ai-declare` 단독, `pedigree.ancestors[]`의 각 항목 | `chain`(위 계보로 만든 항목), 조상을 읽지 못했으면 `true` |
| `bomlens:card:datasetNameDropped` | `--model` | 카드 본문에서 뽑혔지만 카드의 frontmatter가 선언하지 않았고 허브에서도 열리지 않아 `modelCard.modelParameters.datasets`에서 지운 데이터셋 이름 |
| `bomlens:modelfile:format` | `--model-file` | 내용으로 판단한 파일 형식. `safetensors`, `gguf`, `onnx`, `pickle`, `pytorch-zip`, `keras-zip`, `keras-h5`, `npz`, `npy`, `unknown` |
| `bomlens:modelfile:fileName`, `bomlens:modelfile:size` | 같음 | 파일 이름과 크기(바이트) |
| `bomlens:modelfile:extensionMismatch`, `bomlens:modelfile:claimedFormat` | 같음, 확장자가 다른 형식을 가리킬 때 | `true`와 확장자가 가리키는 형식 |
| `bomlens:modelfile:<항목>` | 같음, 파일이 밝힐 때 | 파일 헤더가 밝힌 값. `ggufVersion`, `architecture`, `quantization`, `tensors`, `parameters`, `dtypes`, `weightFormat`, `organization`, `basename`, `sizeLabel`, `modelVersion`, `archiveMembers`, `arrays`, `headerTruncated`, `onnxExternalDataEscape`, `ggufTemplateRisk` |
| `bomlens:localscan:status` | `--model-file`, 또는 `--model --verify-weights` | `unsafe`, `suspicious`, `clean`, `not-applicable`(불러올 때 코드를 실행하지 않는 형식), `error`(통과가 아님). 파일이 여럿이면 가장 나쁜 값 |
| `bomlens:localscan:tool` | 같음 | 판정한 도구. 예: `picklescan@<버전>`, Keras 파일은 `bomlens-modelfile-scan` |
| `bomlens:localscan:findings` | 같음 | 찾은 내용 여덟 개까지. `--verify-weights`는 앞에 파일 이름을 붙인다 |
| `bomlens:localscan:filesChecked`, `bomlens:localscan:filesSkipped` | `--model --verify-weights` | 검사한 가중치 파일 수와, 파일 수나 크기 한도 때문에 뺀 파일 수 |

[모델 위험 판정](#모델-위험-판정-기준)은 모델과 데이터셋 컴포넌트마다 판정을 씁니다. 판정은 `ok`, `conditional`, `caution`, `review` 가운데 하나입니다.

| 속성 | 값 |
|---|---|
| `bomlens:assessment:axes` | 판정한 축을 쉼표로 이은 것. 모델은 `license`, `security`, `datasets`, `trainingData`, 데이터셋은 `license`, `signals`, `sources` |
| `bomlens:assessment:overall` | 그 축들 가운데 가장 나쁜 판정 |
| `bomlens:assessment:license`, `bomlens:assessment:license:keys` | 라이선스 판정과 그 근거가 된 등록부 키 |
| `bomlens:assessment:security` | 파일 보안 판정(모델) |
| `bomlens:assessment:datasets` | 모델이 쓴 데이터셋 가운데 가장 나쁜 판정(모델) |
| `bomlens:assessment:trainingData` | 학습 데이터를 공개하지 않았고 데이터셋 축이 없으면 `review`. `--usage`가 `internal`이나 `outputs-only`이면 쓰지 않는다(모델) |
| `bomlens:assessment:signals` | 데이터셋의 위험 태그와 접근 제한으로 내린 판정(데이터셋) |
| `bomlens:assessment:sources` | 데이터셋이 출처로 추적한 데이터 가운데 가장 엄격한 판정(데이터셋) |
| `bomlens:assessment:usageContext` | 판정의 기준이 된 `--usage` 시나리오 |

### 데이터셋

데이터셋 스캔과 모델 카드가 적은 데이터셋의 `data` 컴포넌트에 씁니다([모델 카드가 적은 데이터셋](../concepts/pipeline-by-input.ko.md#모델-카드가-적은-데이터셋)).

| 속성 | 값 |
|---|---|
| `bomlens:dataset:collectedBy` | `huggingface` 또는 `figshare`. 스캔이 쓴 모든 데이터셋 컴포넌트에 붙는다 |
| `bomlens:dataset:fileCount` | 데이터셋의 파일 수 |
| `bomlens:dataset:hashedFiles` | `hashes[]`에 넣은 파일 해시 수 `<기록한 수> of <전체 수>`. 64개까지(Hugging Face) |
| `bomlens:dataset:signal` | 게시자가 붙인 위험 태그. `content-warning`, `pii`, `sensitive-domain`, `copyright-sensitive` |
| `bomlens:dataset:visibility` | Hugging Face는 `private` 또는 `gated`, Figshare는 `embargoed` |
| `bomlens:dataset:unresolved` | 데이터셋을 읽지 못한 이유. `not-readable`, `rate-limited`, `lookup-budget`(`AIBOM_DATASET_MAX_LOOKUPS` 한도에 닿음). 이름과 주소만 알 수 있다 |
| `bomlens:dataset:sourceDataset` | 카드의 `source_datasets` 값, 적힌 그대로 |
| `bomlens:dataset:sourceDataset:unverified` | 카드가 ID가 아니라 말로 적은 출처. 읽지 않았다 |
| `bomlens:dataset:derivedFrom` | 추적한 출처마다 `<관계> <bom-ref>`. 그 출처는 `dependencies[]`에도 있다 |
| `bomlens:dataset:derivedFrom:declared` | 출처를 `--ai-declare`에서 밝혔을 때 같은 값 |
| `bomlens:dataset:depth` | 모델 카드가 적은 데이터셋에서 몇 단계 아래인지(그 데이터셋은 `0`) |
| `bomlens:dataset:canonicalId` | 허브가 답한 ID가 요청한 ID와 다를 때 그 ID |
| `bomlens:dataset:sourceTrace` | 출처가 `AIBOM_DATASET_DEPTH`보다 깊어 읽지 않았으면 `depth-limit`, 출처가 다시 그 데이터셋으로 이어지면 `cycle` |
| `bomlens:dataset:itemId`, `bomlens:dataset:doi`, `bomlens:dataset:itemType` | Figshare 항목 번호, DOI, 등록자가 고른 항목 유형 |
| `bomlens:dataset:reference` | `--model`에 준 Figshare 참조(주소, DOI, 항목 번호) |

### 보안 보고서의 필드

`_security.json`의 발견 항목에는 `bomlens:*` 필드가 두 가지 더 붙을 수 있습니다. `bomlens:cpeVersionUnverified`는 NVD 버전 범위를 확인하지 못한(`SECURITY_NVD_VERIFY`가 꺼져 있거나 NVD에 연결되지 않은) deep-cve CPE 일치에 `true`로 붙으며, 오탐일 수 있다는 뜻입니다. `bomlens:goVulnDB`는 Go 취약점 데이터베이스에서 온 발견 항목에 붙고, `id`, `module`, `match`(레코드가 모듈을 가리키면 `module`, 모듈의 패키지를 가리키면 `package`), `packages`를 담습니다.

## 의존성 그래프 완전성

생성된 SBOM은 의존성 그래프가 얼마나 완전한지 나타내는 `compositions[0].aggregate` 항목을 담습니다.

| 값 | 의미 |
|----|------|
| `complete` | 그래프가 완전히 해석됐다는 적극적인 근거를 찾았습니다. 생태계의 lock/resolve 단계가 성공했거나 lock 파일이 이미 커밋돼 있었고, 의존 엣지가 하나 이상 있는 경우입니다. |
| `incomplete` | 스캔에 알려진 실패가 있었습니다. cdxgen 대신 syft 폴백이 돌았거나, 펌웨어 패키지 목록화 단계가 실패했거나, `poetry.lock`이 없는 Poetry 프로젝트를 일부만 변환했거나 그 의존성을 풀지 못했거나, 설치된 Python 환경을 읽었는데 확정하지 못한 것이 있거나(`bomlens:python-environment-unsure`), 패키지 저장소가 일부 다운로드를 거부한(`bomlens:registry-refused`) 경우입니다. |
| `unknown` | 그래프가 완전하다고 확인해 주는 근거가 SBOM에 없습니다. 어느 쪽으로도 적극적인 근거가 없을 때의 기본값이며, 예를 들면 image/rootfs/firmware/binary 스캔(syft 혼자서는 패키지 사이 의존 관계를 못 봄), AI 모델·데이터셋·병합 SBOM, Maven 소스 스캔(해석이 됐는지 저하됐는지 가릴 신뢰할 수 있는 신호가 없음)이 여기 해당합니다. `unknown`은 결함이 아닙니다. 도구가 판단할 근거를 찾지 못했다는 뜻일 뿐, 뭔가 잘못됐다는 뜻이 아닙니다. |

분석 대상 공급사 SBOM이 자체 `compositions` 선언을 이미 가지고 있다면 절대 덮어쓰지 않습니다.

적합성 검사 보고서의 전이 의존성 검사는 이 값을 detail 문구에 덧붙입니다(예: "12 edge(s), declared complete"). 통과/실패 판정에는 영향을 주지 않습니다.

전처리 단계가 돌았거나 이미 커밋된 lock 파일로 충족된 경우, 성공·실패와 무관하게 `bomlens:prep-step-applied` 속성에 기록됩니다. `bomlens:pipeline-step-failed`는 실패만 기록합니다. 위 `aggregate` 값은 둘을 함께 봐서 정해집니다. `bomlens:pipeline-step-failed`의 `license-fetch`는 패키지 저장소가 응답하지 않아 이번 스캔에서 저장소 라이선스 조회를 껐다는 뜻이며, SBOM에는 lock 파일과 패키지 매니페스트에 든 라이선스만 들어 있습니다. 빠지는 의존성은 없고 완전성 판정도 바뀌지 않습니다. CLI는 이를 `[INFO]` 한 줄로 알리고, 웹 UI는 불완전한 데이터가 아니라 안내 메모로 보여 줍니다. `cocoapods-licenses`는 CocoaPods trunk가 응답하지 않아(또는 조회 시간이 다 되어) 일부 pod가 라이선스 없이 남았다는 뜻입니다. 완전성 판정은 바뀌지 않으며, 마지막 요약의 실패한 단계 목록에 나옵니다.

실패한 단계에는 빌드 도구가 보고한 내용이 `bomlens:pipeline-step-cause`(`<단계>: <문장>`, 예를 들어 Gradle의 `What went wrong` 내용 첫 줄)로 붙고, 해결 방법이 따로 있는 원인은 `bomlens:resolution-hint`로 붙을 수 있습니다. 원인 코드는 `maven-parent-outside-scan`(부모 POM이 있는 폴더 없이 스캔한 Maven 모듈), `android-useandroidx-missing`(`android.useAndroidX=true`가 없는 안드로이드 빌드), `android-release-classpath-unresolved`(안드로이드 빌드가 release 런타임 클래스패스를 읽기 전에 실패해 다른 구성의 빌드 도구를 제외함)입니다. 완전성 결과는 그 원인을 인용하고 일반 안내 대신 해당 원인의 해결 방법을 보여 주며, `android-release-classpath-unresolved`가 있으면 등급이 unreliable이 됩니다. 이 코드의 해결 방법(Gradle 오류를 해결한 뒤 다시 스캔)은 구체적인 해결 방법을 가진 다른 원인이 없을 때만 나옵니다. 그래서 `android-useandroidx-missing`과 함께 붙으면 해결 방법에는 그 속성만 나오고, 두 원인의 설명은 모두 남습니다.

## 적합성 검사 보고서

행 목록과 검사 기준별 판정은 [적합성 검사 보고서 읽기](../guides/supplier-sbom.ko.md#적합성-검사-보고서-읽기)에 요약되어 있습니다. 이 절에는 그 판정의 세부 규칙을 적습니다.

- 네임스페이스. OS 패키지뿐 아니라 purl-spec이 네임스페이스를 필수로 규정한 모든 타입을 봅니다. groupId가 빠진 `pkg:maven` 식별자나 배포판을 `?distro=` 한정자로만 적은 `pkg:rpm` 식별자는 형식은 맞지만 어떤 패키지에도 연결되지 않습니다. `pkg:golang`과 `pkg:huggingface`는 권고 행으로 따로 보고합니다. Go 모듈 경로는 호스트 이름 하나일 수 있고, 조직 없이 공개된 모델에는 소유자 구간이 없기 때문입니다.
- 최상위 컴포넌트 이름. 일부 생성 도구는 제품명 대신 고정값(`.`, `..`, `/`, `/scan`)을 적고, 그러면 서로 다른 제품의 SBOM이 충돌합니다. 다른 제출물과 이름이 겹치는지는 접수 시스템이 판단할 일이라 이 검사로는 알 수 없습니다.
- 최상위 컴포넌트와 파일 이름(`skt-submission`에서만). `metadata.component`의 이름과 버전은 파일 이름 `{name}_{version}_bom.json`의 이름, 버전과 같아야 합니다. BomLens가 파일 이름을 만들 때처럼 영문자, 숫자, `.`, `-` 외의 문자를 `_`로 바꿔 비교하므로 `My App` 1.0은 `My_App_1.0_bom.json`과 일치합니다. 상세 내용에는 파일 이름에서 읽은 기대값과 실제값이 나옵니다. `--analyze`에서는 제출된 파일의 이름으로 비교합니다. 밑줄 사이에 버전으로 보이는 구간이 없는 파일 이름에는 해당하지 않습니다.
- 추이적 의존성. 의존 관계는 패키지 사이의 관계이므로 PURL 포함률과 같은 패키지 컴포넌트만 셉니다. 패키지 컴포넌트가 하나 이하인 SBOM은 이을 관계가 없으므로 의존 관계가 없어도 실패하지 않습니다(예: jar 하나가 든 컨테이너 이미지는 jar 경로를 파일로, 라이브러리를 하나로 싣습니다). 패키지가 둘 이상인데 의존 관계가 없으면 여전히 실패입니다.
- 의존성 그래프(`bsi-tr-03183-2`). `bsi-dependency-graph`는 `metadata.component.bom-ref`에서 출발해 `dependsOn`을 따라갑니다. 앱이 A를 쓰고 A가 B를 쓰면 두 라이브러리 모두에 도달합니다. A에서 B로 이어지는 관계가 빠지고 B에 이르는 다른 경로도 없으면 이 행은 실패합니다. 두 라이브러리에 모두 도달해도 `compositions[0].aggregate`에 완전성을 표시하지 않으면 경고가 뜹니다.
- 컴포넌트별 의존성 항목(`bsi-tr-03183-2`, 권고). `bsi-dependency-entries`는 컴포넌트마다 `dependencies`에 `dependsOn` 배열을 갖춘 항목이 있는지 확인합니다. A의 `dependsOn`에 B가 있으면 A가 B를 쓴다는 뜻입니다. B가 무엇을 쓰는지는 알 수 없습니다. B의 항목이 따로 없으면 의존성 그래프 검사를 통과해도 이 행에 경고가 뜹니다. B에 의존성이 없다고 확인한 경우에만 `{"ref":"B","dependsOn":[]}`로 적습니다.
- 스캔 대상(이 표시를 남긴 이미지, 바이너리, 펌웨어 스캔이나 `--merge` 실행에서만). 이미지, 바이너리, 펌웨어 스캔이 `components[]`에 남기는 스캔 대상(`bomlens:scan-target`)과, 이 대상만 잇는 의존 관계는 그 실행에서 측정하지 않습니다. 이 표시를 남기지 않은 실행(`--analyze` 등)에서는 SBOM이 이 모양이면(이런 컴포넌트가 정확히 하나 `components[]` 최상위에 있고, 루트의 `dependsOn`에 적혀 있고, 다른 컴포넌트가 같은 `bom-ref`를 쓰지 않으면) 이미지 스캔과 같이 그 컴포넌트를 구성요소 개수에서 빼고, 그 컴포넌트가 의존하는 것을 직접 의존성으로 읽습니다. 전이 의존성 항목은 이 컴포넌트만 잇는 의존 관계를 간선 개수에 넣지 않고, 다른 항목은 받은 그대로 의존 관계를 읽습니다. 이 컴포넌트는 그래도 모든 항목에서 검사하고, 고지문과 위험 보고서에 나오며, 라이선스 포함률에도 들어갑니다. 이 표시가 붙은 다른 컴포넌트는 그 안에 든 컴포넌트와 함께 다른 컴포넌트와 같이 측정합니다.
- 문서 구조(`document-shape`). 받은 CycloneDX SBOM에는 CycloneDX가 정한 구조를 따르지 않는 값이 있을 수 있습니다. 객체가 아닌 `metadata`나 `metadata.component`, 객체가 아닌 `components[]` 항목이나 목록이 아닌 `components` 값, 그리고 컴포넌트나 `metadata`, `metadata.component`에서 객체의 목록이 아닌 `properties`, `licenses`, `hashes`, `externalReferences`가 여기에 해당합니다. 객체의 목록이 아닌 `services`(서비스 안의 `services`도 포함), 객체의 목록이거나 `components`와 `services`가 객체의 목록인 객체(명세 버전 1.5 이후 형식)가 아닌 `metadata.tools`, 객체의 목록이 아니거나 `ref`가 문자열이 아닌 `dependencies`, 문자열의 목록이 아닌 `dependsOn`과 `provides`도 같습니다. 이 행은 이런 값의 개수를 세고 위치(`components[0]`, `components[2].components[0]`, `metadata.component`, `components[0].properties`, `dependencies[1].dependsOn`)를 알려 주며, 그 위치는 `missing[]`에도 들어갑니다. 다른 행은 이런 값을 없는 것으로 읽습니다. 그래서 루트가 객체가 아니면 `top-component`가 실패하고, 상세 내용에 "(metadata.component is not an object; see document-shape)"(또는 "(metadata is not an object; see document-shape)")가 붙습니다. `--analyze`에서는 받은 그대로의 문서를 읽습니다. `skt-submission`에서는 필수 행으로 실패하고("문서 구조(CycloneDX 객체와 목록)"), 다른 검사 기준에서는 권고 행으로 경고합니다("문서 구조(CycloneDX 객체와 목록, 권고)"). 구조를 지킨 SBOM은 통과합니다. 고치려면 `metadata`와 `metadata.component`를 객체로, `components[]`의 모든 항목을 컴포넌트 객체로, `properties`, `licenses`, `hashes`, `externalReferences`, `services`를 객체의 목록으로, `metadata.tools`를 객체의 목록 또는 `components`와 `services`가 객체의 목록인 객체로, `dependencies`를 `ref`가 문자열이고 `dependsOn`과 `provides`가 문자열의 목록인 객체의 목록으로 적거나, CycloneDX 생성 도구로 SBOM을 다시 만듭니다. 정규화 단계는 변환한 `_bom.json`에서 이런 값을 뺍니다. 정규화, 적합성 검사, 보안 스캔, 메타데이터 기록 단계는 각각 개수와 종류, 위치를 담은 WARN 한 줄을 로그에 남깁니다.
- PURL 타입. 타입 목록은 `docker/lib/purl-types.json`에 있습니다. 표시용 이름에서 식별자를 되돌려 만드는 생성 도구는 규격에 없는 타입을 만들어 내기도 합니다(`pkg:applications/java@11.0.25`). `skt-submission`은 SourceForge나 GNU 사이트에 공개된 프로젝트의 릴리스를 가리키는 `pkg:sourceforge`와 `pkg:gnu`도 받아들입니다.
- OS 패키지 네임스페이스 값. `rpm`, `deb`, `apk` 식별자의 네임스페이스에는 패키지 저장소가 배포판에 쓰는 식별자(`rhel`, `debian`, `ubuntu`, `alpine`)가 와야 하며, `pkg:rpm/examplevendor/glibc@…`처럼 회사 이름을 쓰면 그런 식별자가 아닙니다. `docker/lib/os-distros.json`에 없는 값은 해당 식별자 수와 함께 알려 줍니다. SBOM의 operating-system 컴포넌트 이름이나 같은 식별자의 `distro=` 한정자에 적힌 배포판 id와 같은 네임스페이스도 받아들이며, 스스로 배포판을 선언한 자체 배포판이 여기에 해당합니다. 네임스페이스가 아예 없는 경우는 네임스페이스 행에서 셉니다.
- 버전 값. 공백이 있는 값, `키: 값` 형태(매니페스트 줄이 버전으로 읽힌 `Specification-Vendor: The Apache Software Foundation` 등), 제어 문자가 있는 값, 128자를 넘는 값을 최대 50개까지 `name@version` 형태로 알려 줍니다.
- 수정 제안. 네임스페이스 행이나 버전 행에 걸린 컴포넌트에는 "수정 제안" 절(JSON의 `suggestions`)이 후보를 보여 줍니다. 후보는 규칙 하나가 답을 하나로 정할 때만 냅니다. `distro=` 한정자나 하나뿐인 operating-system 컴포넌트가 가리키는 배포판, Maven `group` 필드, 앞뒤 공백만 있는 버전이 그 규칙입니다. 배포판은 패키지 유형에 맞아야 하고(`apk`에는 `alpine`, `deb`에는 `debian`), 인식되지 않는 `distro=` 한정자는 후보도 대체 규칙도 없이 처리합니다. `group` 필드는 신뢰도 중간의 참고 값이며, purl 이름에 콜론이 있거나 이름이 group으로 시작하면 쓰지 않습니다. 후보마다 근거와 신뢰도를 적고, 답이 모호하면 후보 대신 기반 배포판처럼 무엇이 필요한지 적습니다. 제안은 파일 내용만으로 만들며 네트워크 조회를 하지 않고, 제출된 파일은 바꾸지 않습니다. 공급사가 SBOM을 직접 고쳐 다시 제출해야 합니다. `.md`와 `.html` 보고서에는 앞의 50개만 보여 줍니다.
- 버전 보충 필요와 upstream purl 없음(`skt-submission`에서만). "버전 보충 필요"는 버전도 사유도 없는 컴포넌트가 있을 때만 실패합니다. 공급사가 버전 대신 사유(`own-code`, `not-open-source`, `version-unknown`)를 적은 컴포넌트는 "공급사 소명" 절(JSON에서는 `explained`)에 나오며, 이 목록이 비어 있지 않아도 행은 통과할 수 있습니다. `--analyze`에서는 SBOM의 `bomlens:versionReason` 속성에서 사유를 읽습니다. "upstream purl 없음"은 버전은 있지만 소스 저장소를 가리키는 purl이 없는 컴포넌트 목록입니다. 경고이고 공급사가 고칠 항목이 아니며, 해당 컴포넌트는 SK텔레콤이 따로 확인합니다. `--analyze`에서는 앞 행이 공급사에 고친 SBOM을 요청하라고, 뒤 행이 최신 BomLens로 다시 스캔해 달라고 요청하라고 안내합니다. 펌웨어, 루트 파일시스템, 바이너리를 스캔한 공급사는 `{Project}_{Version}_component-versions.template.csv`에 버전이나 사유를 적고 `--component-versions`로 다시 스캔합니다([펌웨어 가이드](../guides/firmware.ko.md#스캔이-읽지-못한-버전-채우기)). BomLens가 직접 실행한 스캔이면 제출할 파일이 `{Project}_{Version}_bom.json` 하나라는 점도 요약에 적습니다.
- `skt-submission`에서 펌웨어, 루트 파일시스템, 바이너리, Yocto 빌드 스캔. 찾은 파일에서 값을 가져오므로 네임스페이스 값 행과 버전 행이 실패 대신 경고입니다. 일반 행도 위 두 행이 이미 다루는 컴포넌트 때문에 실패하지 않고, 경고로 바뀐 이유를 상세 내용에 적습니다. name/version 포함률은 버전이 없는 컴포넌트에 모두 사유가 있으면, PURL 포함률은 purl이 없는 컴포넌트가 모두 소명되었거나 버전이 있으면(필요한 정보가 빠진 선언 컴포넌트는 예외, 아래 참고), "추적 가능한 PURL (pkg:generic 없음)"은 `pkg:generic` 컴포넌트가 모두 버전이나 사유를 가지고 공급사가 선언한 것이 없으면 경고입니다. 추이적 의존성 행도 경고입니다. 이런 스캔은 의존성 그래프가 아니라 찾은 패키지를 기록하기 때문입니다. 버전도 사유도 없는 컴포넌트가 하나라도 있거나 SBOM에 패키지가 하나도 없으면 완화하지 않습니다. 이런 스캔은 `metadata.properties`에 `bomlens:scanMode`(`FIRMWARE`, `ROOTFS`, `BINARY`, `YOCTO`)를 기록하고, `--analyze`도 이 값이 있는 SBOM을 같은 방식으로 판정하며 그 사실을 요약에 적습니다. 소스 스캔과 `--analyze`로 점검하는 다른 SBOM은 이 행들을 측정한 그대로 판정합니다. 기본 기준은 달라지지 않습니다.
- 자체개발 컴포넌트. 자체 빌드 산출물은 패키지 저장소에 없으므로 purl이 없습니다. 선언 파일(`--components`, 또는 스캔 루트의 `sbom-declared.cdx.json`)에 `bomlens:origin`을 `first-party`로 적고 공급자와 `bomlens:artifact`의 빌드 산출물(여기서 SHA-512를 얻음)을 함께 적은 컴포넌트는 PURL 포함률, "추적 가능한 PURL (pkg:generic 없음)", "upstream purl 없음" 행에서 빠지고, 권고 행 "purl 대신 공급자와 SHA-512로 식별한 자체개발 구성요소"에 이름이 나옵니다. `skt-submission`이 아닌 프로필에서는 선언 파일을 읽은 그 스캔에서만 적용됩니다. 그 SBOM을 `--analyze`로 점검하면, PURL이 없다고 센 컴포넌트 중 선언된 자체개발 컴포넌트가 무엇인지와 제출할 보고서는 SBOM을 만든 실행의 보고서라는 점을 알려 줍니다. `skt-submission`에서는 `--analyze`로 점검하거나 `--merge`로 합친 SBOM에도 적용되며, 이때 컴포넌트에 purl이 아예 없어야 합니다. `skt-submission`의 펌웨어, 루트 파일시스템, Yocto 빌드 스캔과 그 SBOM의 `--analyze`에서, purl이 없는 자체개발 컴포넌트는 이름, 버전, 공급자 중 하나가 빠지거나 SHA-512가 없는 애플리케이션 또는 펌웨어이면 PURL 포함률이 실패하고, `pkg:generic`이 있어도 실패합니다. Yocto 빌드로 만든 SBOM에서는 SHA-256만 있어도 실패하지 않고, 레시피로 선언한 패키지에는 해시를 요구하지 않습니다. 두 경우 모두 "upstream purl 없음"에 경고로 남습니다. 버전이 없는 사유를 적어도 여기서는 버전을 대신하지 못합니다.
- 벤더 컴포넌트(`skt-submission`에서만). purl이 없는 `third-party` 컴포넌트에 이름, 버전, 공급자, SHA-512가 있으면 같은 행에서 빠지고, 권고 행 "purl 대신 이름, 버전, 공급자, SHA-512로 식별한 벤더 구성요소"에 이름이 나옵니다. 스캔에서는 선언 파일로 추가한 컴포넌트여야 합니다. 이런 컴포넌트는 취약점을 조회할 수 없고, SBOM에 적힌 내용이 사실인지는 검사로 알 수 없으므로 검토자가 두 목록을 확인해야 합니다. `pkg:generic`이 있는 컴포넌트는 계속 실패합니다. Yocto 5.x 빌드는 SHA-256만 기록하므로, Yocto 빌드로 만든 SBOM에서는 SHA-256도 인정하고 이름 뒤에 표시합니다. 이 중 하나라도 빠지면 어떤 스캔에서든 PURL 포함률이 실패합니다. 자체 파일이 없는 라이브러리와 프레임워크는 예외입니다(다음 항목). 위에 적은 펌웨어, 루트 파일시스템, 바이너리, Yocto 스캔의 완화 규칙은 스캔이 직접 찾은 컴포넌트에만 적용되며, 버전이 없는 사유를 적어도 여기서는 버전을 대신하지 못합니다. 빌드가 파일을 기록하지 않은 Yocto 레시피(매니페스트만 있거나 파일이 없는 패키지)는 적을 해시가 없으므로 예외로 "upstream purl 없음"에 경고로 남습니다.
- 자체 파일이 없는 선언 라이브러리와 프레임워크(`skt-submission`에서만). 다른 컴포넌트에 함께 컴파일된 `library`나 `framework`는 `first-party`든 `third-party`든 SHA-512가 없습니다. purl이 없는 이런 컴포넌트는 이름, 버전, 공급자가 있고 SBOM에 그 컴포넌트의 파일을 가리키는 정보(해시, 하위 `file` 컴포넌트, `bomlens:artifact`, `bomlens:yocto-recipe`, `bsi:component:filename`, 해시가 있는 distribution 참조)가 없으면 같은 행에서 빠집니다. 권고 행 "purl과 자체 파일이 없는 선언 라이브러리와 프레임워크"에 이름이 나오고, 공급사는 제출 메일에 사유를 적습니다. 스캔, `--analyze`, `--merge`의 판정은 같습니다. 함께 컴파일된 것인지, 파일로 납품하면서 SBOM에 적지 않은 것인지, upstream purl이 필요한 오픈소스인지는 검사로 구분할 수 없으므로 검토자가 이 목록도 확인해야 합니다.
- 병합본의 층(`skt-submission`의 `--merge` 실행에서만). `--merge`는 합친 SBOM마다 항목을 하나씩 남깁니다(`bomlens:layerRoot`). purl과 버전을 채워 적으므로 다른 컴포넌트처럼 측정하고, 병합이 채운 항목은 "생성한 purl이나 병합 버전을 쓴 층 항목" 행에 나옵니다. purl이 전혀 없는 항목(이전 버전이나 다른 도구가 만든 것)만 패키지가 아니라 층을 나타내므로, 그 실행에서는 PURL 포함률과 "upstream purl 없음"에서 빠지고 권고 행 "패키지가 아닌 병합본의 층 항목"에 이름이 나옵니다. 이 행과 로그는 수신자가 이 항목을 제외하지 않는다는 점을 알립니다. 패키지가 하나도 없는 SBOM을 합친 층은 "병합한 SBOM마다 패키지가 있음" 행에서 실패합니다. `--analyze`에서는 이 항목도 다른 패키지와 같습니다. purl이 없으면 purl이 없는 구성요소로 세고, 수정 제안에 항목마다 병합한 입력의 루트이므로 purl과 버전이 필요하다고 적습니다. 병합 파일을 다시 병합하면 그 파일의 입력 루트는 `bomlens:formerLayerRoot` 표시가 붙은 일반 구성요소가 되고, purl이 없는 항목마다 같은 수정 제안이 붙습니다. SPDX 2.x 문서에는 이런 속성을 적을 수 없어 위의 세 규칙이 적용되지 않습니다.
- 패키지와 파일 컴포넌트. name/version과 PURL 포함률은 패키지 컴포넌트만 셉니다. 바이너리와 펌웨어 SBOM은 전달된 파일도 싣는데, 파일에는 패키지 버전도 PURL 타입도 없으므로 파일 컴포넌트 식별자 행이 해시가 있는 파일의 비율을 잽니다. 패키지 없이 파일만 실린 SBOM은 실패입니다. 취약점 매칭이 패키지 식별자를 키로 삼기 때문입니다.
- 컴포넌트가 없는 SBOM. 스캔으로 만든 SBOM에 컴포넌트가 하나도 없으면, 의존성이 없는 프로젝트일 수 있으므로 기본 프로필에서는 경고만 합니다. `skt-submission`에서는 제출할 내용이 없으므로 실패합니다. 스캔한 폴더가 맞는지 먼저 확인하고, 오픈소스를 쓰지 않는 제품이면 소스, 루트 파일시스템, 이미지 스캔에서 자체 프로그램을 `--components`로 선언합니다(바이너리 파일 하나를 스캔할 때는 쓸 수 없습니다). 받은 CycloneDX나 SPDX 2.x SBOM(`--analyze`)에 컴포넌트가 없으면 모든 프로필에서 실패합니다. 다만 선언한 의존성이 모두 개발용이라 제외했다는 기록이 있는 SBOM은 `skt-submission`에서만 실패합니다.
- 권장 행. 라이선스와 hash 포함률 외에 SHA-512 체크섬 포함률, 컴포넌트 작성 주체, 컴포넌트 파일명, 소스·배포 URI, 전달 파일 속성(스캔으로 확인할 수 없으면 검토 필요), 파일 컴포넌트 식별자 포함률이 있습니다. 2026년 최소 요소 중에는 필드가 비어 있는 이유를 밝히라는 항목이 있습니다. BomLens가 생성한 SBOM은 문서 전체에 대해 그 이유를 적고, 받은 SBOM이 아무 말도 하지 않으면 이 항목을 공백으로 보고합니다.
- `--resolve-purl`을 붙이면 권고 행이 하나 더 붙으며, 적합성 검사에서 네트워크를 쓰는 유일한 부분입니다. 식별자가 실제 있는 패키지를 가리키는지 각 패키지 저장소에 조회해, 형식은 맞지만 저장소에 없는 식별자를 잡습니다. `pkg:maven/org.drools/org.drools.drools-core-dynamic@…`(artifactId 안에 groupId가 한 번 더 들어감)이나 `pkg:maven/The%2BApache%2BSoftware%2BFoundation/poi@…`(groupId 자리에 회사 표시 이름)가 그 예입니다. 사내 저장소에만 올린 패키지도 같은 결과가 나오므로 판정을 바꾸지 않으며, 사내 네임스페이스는 `PURL_RESOLVE_IGNORE`로 제외합니다. 버전이 아니라 좌표만 확인합니다. 벤더가 다시 빌드한 버전은 정상이면서도 공개 저장소에 없기 때문입니다.
- 검사하지 않는 것. 서버 납품에 OS 패키지가 들어 있는지, OS 패키지 purl이 실제 설치된 배포판을 가리키는지(RHEL 서버에 `pkg:deb/debian/...`이 붙어 있어도 통과합니다), 파일 기본 점검(확장자, 크기, JSON 문법)은 보지 않습니다. 이런 항목은 [점검표](https://sktelecom.github.io/guide/supply-chain/for-suppliers/checklist/)로 확인하세요.
- 규제 참고 정보. 규제 기준선과 대응되는 행에는 그 아래에 참고 규정이 붙고, 크로스워크 절이 프레임워크별 충족 현황을 집계합니다. 대상은 BSI TR-03183-2(EU 사이버복원력법을 위한 독일 기술지침)와 미국 SBOM 최소 요소(2026년판)입니다. 크로스워크는 참고 자료이며 준수 판정을 하지 않습니다. 동작 방식은 아래 [규제 크로스워크](#규제-크로스워크)에서 설명합니다. HTML 보고서 상단 카드에는 판정과 누락 항목이 표시됩니다.

### JSON 보고서의 필드

`_conformance.json`에는 `.md`와 `.html` 보고서를 만드는 결과가 들어 있습니다.

| 필드 | 값 |
|---|---|
| `project`, `generatedAt` | 프로젝트 이름과 검사한 시각 |
| `format` | 검사한 파일의 형식. `CycloneDX`, `SPDX-JSON`, `SPDX-3.0`, `SPDX-TagValue`, `unknown` |
| `profile` | 적합성 검사 기준. `default`, `skt-submission`, `bsi-tr-03183-2` |
| `result` | `pass` 또는 `fail`. `_conformance.result`와 같은 값 |
| `checks[]` | 검사마다 한 행(아래) |
| `suggestions[]` | 수정 제안. 컴포넌트의 `ref`, `name`, `version`, 통과하지 못한 `check`와 `field`, 원래 값 `original`, `candidates[]`, `basis`, `confidence`(`high`, `medium`, `none`), 후보가 없을 때의 `note` |
| `softwareComponentCount`, `emptyResult` | 소프트웨어 컴포넌트 수. 스캔이 소프트웨어로 식별한 것만 세며, 파일과 운영체제 항목, 스캔 대상 이미지·바이너리·펌웨어, 병합이 입력마다 남긴 루트, AI 사용 항목은 뺍니다. AI SBOM이 설명하는 모델이나 데이터셋(그 아래 항목 포함)과 병합의 입력 루트가 가진 미수집 데이터는 컴포넌트입니다. 마무리 요약, 보고서 머리글, 웹 UI의 컴포넌트 수가 같은 수를 보여 줍니다. NOTICE의 합계는 NOTICE에 나열한 항목 수라서 다를 수 있습니다. 병합의 입력 루트와 받은 SBOM의 스캔 대상 산출물도 나열하고, 자사 개발 컴포넌트는 뺍니다. 합계가 다르면 `Counted:` 줄이 항상 나오고 차이마다 이유를 밝힙니다. `emptyResult`는 그 수가 0인지 여부입니다. `--fail-on empty-result`가 읽습니다 |
| `licenseCoverage` | `components[]` 항목(문서 자체의 컴포넌트는 제외) 가운데 라이선스가 있는 것의 `declared`, `total`, `pct`. 라이선스 행이 세는 집합과 같습니다. `--fail-on license-coverage`가 읽는다 |
| `untraceableComponents` | purl이 `pkg:generic`인 컴포넌트 수 |
| `pipelineStepsFailed[]`, `pipelineStepsFailedMore` | SBOM이 `bomlens:pipeline-step-failed`에 기록한 단계 20개까지와 나머지 수 |
| `submitFile` | `skt-submission`에서 BomLens가 직접 한 스캔일 때 제출할 파일 하나 |
| `submissionJudgedAs` | `skt-submission`에서 행을 완화해 판정한 스캔 방식(`FIRMWARE`, `ROOTFS`, `BINARY`, `YOCTO`) |
| `declaredFirstPartyNotExempt` | purl이 없는 것으로 센 선언한 자체 개발 컴포넌트 수 |
| `regulatoryCrosswalk` | 크로스워크 요약. `disclaimer`와, 프레임워크마다 `id`, `title`, `source`, 개수 `total`, `present`, `gap`, `review`, `failed`, 그리고 `elements[]` |

`checks[]`의 행에는 `id`, `label`, `required`(충족하지 못하면 경고가 아니라 실패하는 행), `status`(`pass`, `warn`, `fail`), `detail`, 그리고 값의 출처인 `source`가 있습니다. `source`는 `auto`(SBOM에서 읽음), `inferred`, `declared`, `na`(자동으로 읽을 곳이 없어 사람이 검토함) 가운데 하나입니다. `label_ko`와 `detail_ko`는 한국어 문구입니다. 크로스워크를 읽으면 모든 행에 크로스워크 참조 `regulations[]`가 있고, 대응하는 것이 없는 행은 빈 배열입니다. 해당할 때만 붙는 키도 있습니다. `missing[]`(그 행을 통과하지 못한 컴포넌트나 값, 50개까지), `explained[]`(공급사가 버전 사유를 준 컴포넌트마다 이름과 사유), `naKind`, `reviewGuide`(사람이 그 행을 확인하거나 후속 조치하는 방법 `how`와 `docUrl`)입니다. G7이나 미국 최소 요소 목록의 행에는 `cluster`, `role`, `evidence[]`, `via[]`가 있고, `guidance`(`snippet`은 그 항목을 채우는 CycloneDX 조각, `docUrl`)가 붙을 수 있습니다.

### 규제 크로스워크

AI 여부와 관계없이 분석하는 모든 SBOM에는 두 가지 프레임워크가 매핑됩니다.

- EU 사이버복원력법(CRA): CRA 준수를 위해 작성된 독일 기술지침이자 공개된 것 중 가장 상세한 SBOM 필드 명세인 BSI TR-03183-2를 통해 연결합니다(CRA 본문은 데이터 필드를 지정하지 않습니다). TR-03183-2는 국가 지침이며, 구속력 있는 문구를 담을 유럽 조화 표준은 아직 초안 단계입니다.
- 미국 SBOM 최소 요소: 2026년판 최소 요소의 데이터 필드 17개와 운영 원칙 6개. CISA와 NSA, FBI가 15개 해외 기관과 함께 발표했고 2021년 NTIA 문서를 대체합니다. 이후 연방 차원의 SBOM 수집 의무는 기관별 위험 기반 판단으로 축소되었지만, 개별 기관이 요구하는 실무 기준으로는 여전히 유효합니다.

위 크로스워크는 SBOM 데이터 필드만 다룹니다. 이 필드가 속한 CRA 준비 절차 전체(거버넌스, 취약점 대응, 기술문서, 보안 업데이트)는 커뮤니티가 관리하는 [OpenChain CRA Compliance Requirements & Checklist](https://github.com/OpenChain-Project/CRA-Compliance)를 참고하세요.

AI SBOM에는 EU 인공지능법(AI Act)과 한국 AI 기본법도 G7 요소에 매핑됩니다. 대응하는 조항은 [AI 모델 SBOM 가이드](../guides/ai-model.ko.md#규제-크로스워크)에 있습니다.

매핑은 검사 id를 키로 삼아 `docker/lib/regulation-crosswalk.json`에 있습니다. AI 검사는 G7 요소 id, 기본 형식 검사는 일반 CycloneDX 검사 id를 씁니다. 의도적으로 보수적으로 잡아, 근거가 분명한 검사만 매핑합니다. 현재 검사 id 74개가 네 프레임워크에 걸쳐 84건으로 연결되어 있습니다. 검사 하나가 여러 프레임워크에 연결될 수 있어 두 수치가 다릅니다. 검사 이름이 바뀌어도 크로스워크가 조용히 어긋나지 않도록, 매핑된 모든 id를 레지스트리와 대조하는 테스트를 둡니다.

### 다른 도구가 만든 AI BOM

`--analyze`는 다른 도구가 만든 AI BOM도 읽어 같은 G7 점검과 위험 판정을 돌립니다. k8s-aibom의 CycloneDX 출력, AIsbom, Cisco AI BOM, AIBoMGen CLI 네 가지 도구의 시료로 확인했습니다. 어느 도구도 G7 항목 대부분을 채우지 않으므로 보고서에는 없음으로 나오는 항목이 많습니다. 이는 파일에 든 내용이 그렇다는 뜻이며 읽기가 잘못된 것이 아닙니다.

일부 값은 G7 점검이 예전에 보지 않던 자리에 들어 있어서, 이제 그 자리에서도 읽습니다. 이렇게 채워진 항목의 상세 줄에는 `also read from`과 출처가 붙고, 결과의 `via`에도 담깁니다.

| 항목 | 읽는 곳 | 도구 |
|---|---|---|
| 모델 식별자 | `aisbom:hf:repo_id` | AIsbom |
| 모델 라이선스 | `aisbom:hf:license` | AIsbom |
| 모델 버전 | `aisbom:hf:revision`, `k8s-aibom:model:revision` | AIsbom, k8s-aibom |
| SBOM 생성 맥락 | `metadata.lifecycles`(CycloneDX 표준 필드) | k8s-aibom, AIBoMGen CLI |

AIsbom은 라이선스 판정이 저절로 바뀌지 않게 하려고 허브의 라이선스를 `licenses[]`에 넣지 않습니다. BomLens는 이 값을 있는 것으로 세고, `licenses[]`가 비어 있을 때만 위험 판정에 넘깁니다. 둘 다 있으면 `licenses[]`를 씁니다. 이 값은 허브 페이지가 밝힌 내용이며 BomLens가 검증하지는 않습니다.

그 밖에 이 도구들이 적은 내용은 대응하는 G7 항목이 없습니다. Cisco AI BOM은 에이전트와 MCP 서버를 `application` 컴포넌트로, k8s-aibom은 모델을 실행하는 워크로드를 기록합니다. 이 내용은 파일과 컴포넌트 목록에 그대로 남습니다.
