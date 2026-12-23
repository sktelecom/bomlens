# Third-Party Licenses

> **English**: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)

BomLens(Apache-2.0)는 자체 코드를 셸 스크립트로 두고, SBOM 생성과 분석에 쓰는 여러 오픈소스 도구를 Docker 이미지에 번들합니다. 이 문서는 번들 도구의 라이선스 인벤토리와 배포 의무를 정리합니다.

## 컴플라이언스 요지

- BomLens의 셸 스크립트는 번들 도구를 별도 프로세스로 호출(exec)할 뿐 도구 소스를 수정하지 않습니다. 그래서 GPL/AGPL의 copyleft가 BomLens의 Apache-2.0 코드로 전파되지 않습니다(FSF 기준: 파이프/CLI/exec = 별개 프로그램, 컨테이너 번들 = mere aggregation).
- 다만 도구 바이너리를 이미지로 재배포하므로, 라이선스 전문과 (GPL 도구의) 대응 소스 접근 경로를 제공합니다. SPDX 라이선스 전문(Apache-2.0, MIT, GPL-2.0, GPL-3.0 등)은 이미지 안 `/usr/local/lib/sbom/licenses/`에 동봉되며, 각 도구의 소스는 아래 표의 Source URL에서 받습니다.
- BomLens 자신의 이용 조건도 배포물에 함께 나갑니다. 이미지에서는 `/usr/local/lib/sbom/notices/`에 `LICENSE`와 `NOTICE`, 이 문서가 들어 있고, 릴리스 번들에서는 압축을 풀면 최상위에, 데스크톱 설치본에서는 앱 리소스 폴더에 있습니다. 이미지나 번들을 다시 배포하실 때 이 파일들을 함께 전달하시면 Apache-2.0 §4의 요구가 충족됩니다.
- AGPL 라이선스 도구는 포함하지 않습니다. 따라서 웹 UI(`--ui`)를 써도 AGPL §13 네트워크 조항은 트리거되지 않습니다.
- GPL 라이선스 분석 도구는 별도 opt-in 이미지(`bomlens-firmware`)에만 들어갑니다. 기본 이미지(`bomlens`)와 opt-in 이미지 `bomlens-aibom`, `bomlens-deep-cve`에 BomLens가 설치하는 도구는 permissive 라이선스입니다. opt-in 이미지 `bomlens-deep-license`에는 LGPL 구성요소(linux/amd64의 7-Zip, intbitset, chardet)가 더 들어가며, 그 소스는 이미지 안에 있습니다. [해당 절](#deep-license-이미지-ghcriosktelecombomlens-deep-license-lgpl-포함-opt-in)을 보세요.
- 기본 이미지를 포함한 모든 이미지는 `python:3.12-slim` 위에 빌드되므로, GPL과 LGPL을 비롯한 여러 라이선스의 Debian 시스템 패키지도 함께 들어 있습니다. 리눅스 기반 이미지라면 어디나 해당하는 성질이고 GPL이 없는 베이스 이미지는 없습니다. 무엇이 들어 있고 소스는 어디서 받는지는 아래 [모든 이미지의 Debian 패키지](#모든-이미지의-debian-패키지)를 보세요.

## 기본 이미지 — `ghcr.io/sktelecom/bomlens` (BomLens가 설치하는 도구, Debian 베이스는 아래 참조)

| 도구 | 용도 | 라이선스 (SPDX) | Source |
|------|------|------------------|--------|
| cdxgen (공식 언어 이미지) | 소스 SBOM 생성 | Apache-2.0 | https://github.com/CycloneDX/cdxgen |
| syft | 이미지/바이너리/디렉터리 SBOM | Apache-2.0 | https://github.com/anchore/syft |
| Trivy | 보안 취약점 스캔 | Apache-2.0 | https://github.com/aquasecurity/trivy |
| trivy-db | 취약점 DB | Apache-2.0 | https://github.com/aquasecurity/trivy-db |
| cosign | SBOM 서명 | Apache-2.0 | https://github.com/sigstore/cosign |
| govulncheck | Go 보안 권고의 도달성 판정(`--reachability`). `golang.org/x/vuln`으로 빌드한 정적 실행 파일 하나이며 Go 표준 라이브러리가 함께 컴파일되어 있다. Go 취약점 데이터베이스(vuln.go.dev, CC-BY-4.0)는 온라인으로 읽고 이미지에 넣지 않는다 | BSD-3-Clause | https://go.googlesource.com/vuln |
| scancode-toolkit | 정밀 라이선스 검출. 이 이미지에는 없고 opt-in 이미지 `bomlens-deep-license`에만 들어갑니다. 아래 참조 | Apache-2.0 AND CC-BY-4.0 | https://github.com/aboutcode-org/scancode-toolkit |
| scanoss (scanoss.py) | vendored 오픈소스 식별(기본 포함, 끄려면 `SBOM_SCANOSS=false`) | MIT (동봉 데이터셋 `osadl-copyleft.json`은 CC-BY-4.0) | https://github.com/scanoss/scanoss.py |
| owasp-aibom-generator | AI 모델 SBOM 생성(opt-in `SBOM_AIBOM`, 별도 이미지 `bomlens-aibom`; HuggingFace API 호출) | Apache-2.0 | https://github.com/GenAI-Security-Project/aibom-generator |
| jq | SBOM 가공(헬퍼) | MIT (일부 컴포넌트 BSD/ICU/Lucent) | https://github.com/jqlang/jq |
| Conan | C/C++ 소스 스캔에서 Conan 의존성 그래프 해석(`conan graph info`, recipe만 읽음. `/opt/conan`의 별도 환경에 설치, 아래 참조) | MIT | https://github.com/conan-io/conan |

> 데이터: NVD(취약점 출처)는 public domain이며 "NIST/NVD" 출처 표시가 요구됩니다.

### Conan과 함께 설치되는 파이썬 패키지

Conan과 그 의존성은 이미지를 빌드할 때 `docker/conan-requirements.txt`를 기준으로 `/opt/conan`의 별도 가상 환경에 설치됩니다. 이 파일은 모든 버전을 파일 해시와 함께 고정하므로 아래 표가 이미지에 들어 있는 그대로입니다. 각 패키지의 라이선스 원문은 이미지 안 `/opt/conan/lib/python3.12/site-packages/`의 `*.dist-info/` 디렉터리에 남아 있고, SPDX 원문은 `/usr/local/lib/sbom/licenses/`에도 있습니다.

| 패키지 | 버전 | 라이선스 (SPDX) | Source |
|--------|------|------------------|--------|
| conan | 2.34.0 | MIT | https://github.com/conan-io/conan |
| certifi | 2026.11.20 | MPL-2.0 (수정 없이 소스 형태로 포함) | https://github.com/certifi/python-certifi |
| charset-normalizer | 3.5.3 | MIT | https://github.com/jawah/charset_normalizer |
| colorama | 0.4.6 | BSD-3-Clause | https://github.com/tartley/colorama |
| distro | 1.9.0 | Apache-2.0 | https://github.com/python-distro/distro |
| fasteners | 0.20 | Apache-2.0 | https://github.com/harlowja/fasteners |
| idna | 3.20 | BSD-3-Clause | https://github.com/kjd/idna |
| Jinja2 | 3.1.6 | BSD-3-Clause | https://github.com/pallets/jinja |
| MarkupSafe | 3.0.4 | BSD-3-Clause | https://github.com/pallets/markupsafe |
| patch-ng | 1.19.1 | MIT | https://github.com/conan-io/python-patch-ng |
| PyYAML | 6.0.4 | MIT | https://github.com/yaml/pyyaml |
| requests | 2.34.2 | Apache-2.0 | https://github.com/psf/requests |
| truststore | 0.10.5 | MIT | https://github.com/sethmlarson/truststore |
| urllib3 | 2.8.0 | MIT | https://github.com/urllib3/urllib3 |
| pip (이 환경 자체의 설치 도구) | 25.0.1 (베이스 이미지 Python에 포함된 판) | MIT | https://github.com/pypa/pip |

### 동봉된 데이터 스냅샷

세 가지 데이터를 이미지 빌드 시점에 한 번 받아 기본 이미지 안에 함께 넣습니다. 이 데이터를 읽는 검사가 스캔 시점에 네트워크 없이 동작해야 하기 때문입니다. 데이터를 받아 오는 빌드 스크립트는 빌드가 끝나면 이미지에서 지워지므로, 출처는 이 문서에 남깁니다.

| 데이터 | 이미지 내 경로 | 출처 | 라이선스 |
|--------|---------------|------|----------|
| 지원 종료 날짜 | `/usr/local/lib/sbom/eol-data.json`, `eol-purl-map.json` | [endoflife.date](https://endoflife.date)의 공개 API | MIT |
| 악성 패키지 권고문 | `/usr/local/lib/sbom/malicious-index.json` | OSV 벌크 아카이브(`osv-vulnerabilities.storage.googleapis.com`). 그 안의 `MAL-` 레코드는 OpenSSF Package Analysis 프로젝트가 [ossf/malicious-packages](https://github.com/ossf/malicious-packages)에 발행합니다 | Apache-2.0 (원 권고문 저장소) |
| Go 취약점 보고서 | `/usr/local/lib/sbom/go-vulndb.zip` | Go 보안 팀(Google)이 관리하는 Go 취약점 데이터베이스 [vuln.go.dev](https://vuln.go.dev)의 오프라인 내보내기 파일(`vulndb.zip`) | [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/) ([이용 조건](https://go.dev/security/vuln/database#license)) |

Go 취약점 데이터베이스 내보내기 파일은 발행된 그대로 고치지 않고 넣으며, 데이터베이스의 수정 날짜는 `index/db.json`에 들어 있습니다. 보안 보고서는 이 데이터베이스를 읽었을 때 그 이름과 날짜를 적습니다. 이 스냅샷이 `BOMLENS_GO_VULNDB_MAX_AGE_DAYS`일보다 오래됐고 오프라인 스캔이 아니면, 스캔이 최신 내보내기 파일을 임시 폴더에 내려받아 대신 읽습니다.

나머지 두 데이터는 원본을 그대로 복제하지 않습니다. 검사가 실제로 읽는 부분만 남깁니다. 제품별 지원 종료 날짜, 또는 PURL과 그에 대응하는 권고문 식별자입니다. 스냅샷 날짜는 동봉 파일과 검사가 표시한 각 컴포넌트에 함께 기록됩니다(`bomlens:eol:source`, `bomlens:malicious:source`). 세 프로젝트 모두 BomLens를 보증하거나 인증하지 않으며, 동봉 데이터는 있는 그대로 제공됩니다.

CPE 대응 인덱스(`/opt/cve-bin-tool-home/cpe_match.sqlite`, 기본 이미지와 그 이미지에서 만든 이미지에 들어 있음)는 이 셋이 아니라 NVD에서 온 것으로, 출처 표시와 고지는 그 옆에 `CVE-DATA-NOTICE.txt`로 함께 들어갑니다.

### 웹 UI npm 패키지

웹 UI(`--ui`)는 React 단일 페이지 애플리케이션입니다. 빌드 결과에 npm 패키지 코드가 함께 들어가고 그 결과물이 기본 이미지와 데스크톱 설치본으로 배포되므로, MIT와 ISC가 요구하는 저작권·허가 고지가 배포물에 함께 있어야 합니다.

정본은 빌드 시 생성되는 `third-party-licenses.txt`입니다. 번들에 실제로 들어간 패키지만 골라 각 패키지의 라이선스 전문을 그대로 담으며, 웹 UI에서 `/third-party-licenses.txt`로 열 수 있고 이미지 안에서는 `/usr/local/lib/sbom-web/dist/third-party-licenses.txt`에 있습니다. `package.json`의 선언 목록이 아니라 번들 그래프에서 뽑는 이유는 두 목록이 다르기 때문입니다. 선언된 의존성 중 tailwindcss나 typescript처럼 빌드에만 쓰이는 것은 배포물에 들어가지 않고, 반대로 선언되어 설치까지 되었지만 아무 곳에서도 가져다 쓰지 않아 번들에서 빠지는 것도 있습니다.

아래는 현재 번들에 들어가는 27개 패키지입니다. 모두 permissive이며 copyleft는 없습니다.

| 패키지 | 용도 | 라이선스 (SPDX) |
|--------|------|------------------|
| react, react-dom, scheduler | UI 렌더링 | MIT |
| @primer/react, @primer/primitives | Primer 컴포넌트와 디자인 토큰(테마, 크기, 글자) | MIT |
| @radix-ui/react-label, react-progress, react-slot, react-primitive, react-context, react-compose-refs | 접근성 있는 기본 컴포넌트 | MIT |
| cytoscape, cytoscape-dagre, dagre, graphlib, lodash | 의존성 그래프 시각화와 배치 | MIT |
| i18next, react-i18next, i18next-browser-languagedetector | 한국어·영어 전환 | MIT |
| class-variance-authority | 컴포넌트 변형 정의 | Apache-2.0 |
| clsx, tailwind-merge | 클래스 이름 결합 | MIT |
| lucide-react | 아이콘 | ISC |
| highlight.js | 소스 보기 화면의 구문 강조(문법 정의는 필요할 때 불러옴) | BSD-3-Clause |
| @fontsource/inter, @fontsource/jetbrains-mono, pretendard | 글꼴(아래 절 참고) | OFL-1.1 |

`@primer/octicons-react`(아이콘, MIT)도 함께 선언했습니다. `@primer/react`를 설치하면 다음 패키지가 따라 들어옵니다. MIT 라이선스인 @primer/behaviors, @primer/live-region-element, @github/relative-time-element, @github/mini-throttle, @tanstack/react-virtual, @tanstack/virtual-core, color2k, deepmerge, history, hsluv, lodash.isempty, lodash.isobject, react-intersection-observer, react-is가 있고, BSD-3-Clause인 @lit-labs/react, @lit-labs/ssr-dom-shim, @oddbird/popover-polyfill, W3C 라이선스인 focus-visible이 있습니다. 이 패키지들은 화면에서 해당 컴포넌트를 쓰기 시작할 때 생성 파일에 나타납니다. @primer/react, @primer/live-region-element, @lit-labs/ssr-dom-shim은 패키지 안에 라이선스 파일이 없어서, Pretendard처럼 전문을 이 저장소의 `docker/web/frontend/licenses/`에 두었습니다.

목록이 낡지 않도록 `npm run notices:check`가 생성 파일을 검사합니다. 라이선스를 선언하지 않은 패키지, 전문을 찾지 못한 패키지, copyleft 라이선스가 하나라도 있으면 CI가 실패합니다.

### 웹 UI 컴포넌트 (shadcn/ui에서 가져와 고친 코드)

shadcn/ui는 패키지로 설치하는 라이브러리가 아니라 컴포넌트 코드를 프로젝트에 복사해 쓰는 방식입니다. 그래서 npm 의존성 목록에는 나타나지 않지만 코드는 저장소 안에 있습니다. `docker/web/frontend/src/components/ui/`의 다음 7개 파일이 shadcn/ui의 컴포넌트를 가져와 디자인 토큰과 접근성 요구에 맞게 고친 것입니다.

| 파일 | 원본 |
|------|------|
| `badge.tsx`, `button.tsx`, `card.tsx`, `input.tsx`, `label.tsx`, `progress.tsx`, `tabs.tsx` | shadcn/ui (MIT, Copyright (c) 2023 shadcn), https://github.com/shadcn-ui/ui |

일곱 파일에는 원본의 MIT 고지와 우리 수정분의 저작권 표기가 함께 들어 있고, 파일 라이선스는 `SPDX-License-Identifier: Apache-2.0 AND MIT`로 표기했습니다. MIT 전문은 이미지 안 `/usr/local/lib/sbom/licenses/MIT.txt`에 있습니다.

같은 디렉터리의 `barlist.tsx`, `select.tsx`, `state.tsx`, `switch.tsx`는 직접 작성한 것이라 Apache-2.0 단독입니다. `switch.tsx`는 shadcn/ui의 겉모양(트랙과 손잡이 크기)을 참고했을 뿐 구현은 네이티브 체크박스로 따로 작성했습니다.

### 웹 UI 폰트

웹 UI(`--ui`)는 타이포그래피 일관성과 오프라인·데스크톱(Electron) 동작을 위해 두 글꼴을 `@fontsource`로 번들합니다. 글꼴 파일(woff2)은 빌드 시 웹 SPA에 포함되어 기본 이미지로 함께 배포되며, 외부 폰트 CDN을 호출하지 않습니다.

| 글꼴 | 용도 | 라이선스 (SPDX) | Source |
|------|------|------------------|--------|
| Inter | 본문·UI 서체 | OFL-1.1 | https://github.com/rsms/inter |
| JetBrains Mono | 코드·고정폭 서체 | OFL-1.1 | https://github.com/JetBrains/JetBrainsMono |

SIL Open Font License 1.1은 출처(저작권) 표시를 요구하며, 두 글꼴 모두 원본을 수정 없이 그대로 번들합니다.

- Inter: Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter)
- JetBrains Mono: Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono)

OFL-1.1 전문은 위 Source의 각 저장소 `OFL.txt`에서 받을 수 있습니다.

### vendored 오픈소스 식별과 OSSKB API (opt-in)

`--identify-vendored`는 클라이언트 `scanoss.py`(MIT)만 번들합니다. 이 클라이언트는 기본 빌드에 포함되며, 빼려면 `docker build --build-arg SBOM_SCANOSS=false`로 빌드합니다. SBOM 매칭을 수행하는 SCANOSS Engine(GPL-2.0)은 **포함하지 않으며**, 클라이언트가 외부의 SCANOSS 엔진에 지문을 보냅니다. 그래서 firmware 이미지의 GPL 도구와 달리 base 이미지에 둘 수 있습니다(MIT). 지문을 받는 엔진은 이렇게 정해집니다. `SCANOSS_API_URL`을 지정하면 그 엔진, `SCANOSS_API_KEY`만 지정하면 SCANOSS 상용 서비스(`api.scanoss.com`), 둘 다 없으면 공개 OSSKB API(`api.osskb.org`)입니다. 공개 OSSKB API는 Software Transparency Foundation이 재개 시점을 정하지 않고 중단했으므로 이 경우 스캔은 아무것도 찾지 못합니다. 스캔 대상 폴더나 작업 폴더의 `scanoss.json` 설정 파일은 읽지 않으므로, 이 파일로 엔진을 바꿀 수 없습니다. 동봉 데이터셋 `osadl-copyleft.json`은 코드가 아닌 CC-BY-4.0 데이터로, 출처 표기만 요구됩니다.

공개 OSSKB API(운영: Software Transparency Foundation)는 현재 중단되어 있습니다. 재개되어 이용할 경우 다음 약관 제약이 적용됩니다.

- 전송되는 것은 소스 코드가 아니라 **파일 지문(해시)**뿐입니다.
- 반환 데이터는 **소프트웨어 식별 목적으로만** 사용할 수 있고, OSSKB 데이터를 **재배포·별도 DB로 캐싱하는 것은 금지**됩니다. BomLens는 스캔별 SBOM 컴포넌트로만 결과를 내보내므로 이 범위 안입니다.
- 무료로 제공되며 품질을 보장하지 않고, 요청 빈도 제한이 있습니다. 구체적 한도 수치는 공개돼 있지 않고 약관상 재량 사항입니다(원문: "STF may limit the number or frequency of transactions per user through the OSSKB"). 스캔은 파일마다 지문을 조회하므로 큰 소스 트리를 반복해서 스캔하면 제한에 걸립니다. 한 번 식별해 보는 용도로 쓰세요. 대량으로 반복하거나 전사에서 운용할 때는 `SCANOSS_API_KEY`로 SCANOSS 상용 서비스를 쓰고, 외부 통신이 막힌 환경에서는 `SCANOSS_API_URL`로 자체 호스팅 엔진을 지정하세요(엔진이 요구하면 `SCANOSS_API_KEY`도 지정합니다).
- 결과는 "사람 검토가 필요한 식별 힌트"로 제공됩니다(정확도 무보증).
- 약관 원문: https://www.softwaretransparency.org/terms

## 펌웨어 이미지 — `ghcr.io/sktelecom/bomlens-firmware` (GPL 포함, opt-in)

> 무거운 언팩·바이너리 분석 도구와 GPL 컴포넌트를 격리하기 위한 별도 opt-in 이미지입니다.
> 빌드: `docker build --build-arg SBOM_FIRMWARE=true -t bomlens-firmware ./docker`.

아래 버전은 `docker/Dockerfile`의 빌드 ARG 기본값과 일치합니다(공급망 위생을 위한 핀; ARG로 재정의 가능).

| 도구 | 핀 버전 (ARG) | 용도 | 라이선스 (SPDX) | Copyleft | Source |
|------|------|------|------------------|----------|--------|
| unblob | 26.3.30 (`UNBLOB_VERSION`) | 펌웨어 언팩(주) | MIT | permissive | https://github.com/onekey-sec/unblob |
| cve-bin-tool | 3.4 (`CVE_BIN_TOOL_VERSION`) | stripped 바이너리 식별+CVE | **GPL-3.0** | strong | https://github.com/intel/cve-bin-tool |
| ubi_reader | 0.8.14 (`UBI_READER_VERSION`) | UBI/UBIFS 추출 | **GPL-3.0** | strong | https://github.com/onekey-sec/ubi_reader |
| sasquatch | `sasquatch-v4.5.1-6` (`SASQUATCH_VERSION`) | 표준 unsquashfs가 거부하는 벤더 변형 squashfs 추출 | GPL-2.0 | strong | https://github.com/onekey-sec/sasquatch |
| jefferson | 0.4.7 (pip, unblob가 끌어옴) | JFFS2 추출 | MIT | permissive | https://github.com/onekey-sec/jefferson |

그 위에 얹히는 Debian 패키지입니다. 버전은 발행된 이미지에서 실측한 값입니다.

| 패키지 | 버전 | 용도 | 라이선스(SPDX) |
|--------|------|------|----------------|
| squashfs-tools(unsquashfs) | 1:4.6.1-1 | 표준 squashfs 추출 폴백 | GPL-2.0+ |
| binutils | 2.44-3 | ELF 구성요소 식별에 쓰는 `readelf` | GPL-3.0+ |
| e2fsprogs | 1.47.2-3+b11 | ext 파일시스템 추출 | GPL-2.0 |
| cpio | 2.15+dfsg-2 | 아카이브 추출 | GPL-3.0+ |
| cabextract | 1.11-2 | Windows 설치 파일 컨테이너 추출 | GPL-2.0+ |
| lzop, lz4, liblzo2-2 | 1.04-2, 1.10.0-4, 2.10-3+b1 | 언패커가 호출하는 압축 코덱 | GPL-2.0+ |
| p7zip / 7zip, unar | (apt 배포 버전) | 7z와 벤더 컨테이너 형식 | LGPL-2.1+ 및 기타 |

이들의 대응 소스는 Debian 소스 패키지입니다. [모든 이미지의 Debian 패키지](#모든-이미지의-debian-패키지)를 보세요.

`scan-firmware.sh`의 언팩 순서는 unblob, `file`이 squashfs로 판정한 파일에 대한 unsquashfs,
Windows 배포물이 담겨 오는 컨테이너 형식용 7z, 그다음 binwalk입니다. 잘라내기만 되고 열리지 않은
파일시스템 이미지는 2차 패스가 unsquashfs와 sasquatch 순으로 다시 엽니다.

### 이미지에 설치하지 않는 폴백 도구

- binwalk: PyPI `binwalk` 2.x 배포본이 손상(`binwalk.core` 누락)되어 이미지에 설치하지 않습니다. `scan-firmware.sh`는 PATH에 정상 `binwalk`가 있으면 최후 폴백으로 쓰지만, 표준 squashfs는 그 전 단계인 unsquashfs가 처리합니다.

### 펌웨어 도구의 GPL 소스 코드
펌웨어 이미지에 들어가는 GPL 도구는 모두 공개 저장소나 패키지 레지스트리에서 버전을 고정해 받습니다. **GPL 라이선스 전문(GPL-2.0, GPL-3.0)은 이미지 안 `/usr/local/lib/sbom/licenses/`에 함께 배포됩니다.** 이미지에 설치된 것과 같은 버전의 소스 코드는 위 표의 Source URL(해당 버전 태그/릴리스)에서 그대로 받을 수 있고, 펌웨어 이미지에는 이 문서의 위치가 `com.sktelecom.sbom.gpl-source-offer` 라벨로 박혀 있습니다.

상류 릴리스가 아니라 Debian 패키지로 설치되는 도구(squashfs-tools, e2fsprogs, cpio, cabextract 등)는 아래 [모든 이미지의 Debian 패키지](#모든-이미지의-debian-패키지)가 다룹니다. Debian 바이너리의 대응 소스는 상류 태그가 아니라 Debian 소스 패키지이기 때문입니다.

## deep-cve 이미지 — `ghcr.io/sktelecom/bomlens-deep-cve` (permissive, opt-in)

> `--deep-cve`용 별도 opt-in 이미지입니다. grype의 CPE 매처로 Trivy가 놓치는 NVD 전용 Maven CVE를 찾습니다. 취약점 DB가 커서(약 1.8 GB) 기본 이미지에서 분리했으며, 필요할 때 자동으로 내려받습니다.
> 빌드: `docker build --build-arg SBOM_DEEP_CVE=true -t bomlens-deep-cve ./docker`.

아래 버전은 `docker/Dockerfile`의 빌드 ARG 기본값과 일치합니다(핀; ARG로 재정의 가능).

| 도구 | 핀 버전 (ARG) | 용도 | 라이선스 (SPDX) | Copyleft | Source |
|------|------|------|------------------|----------|--------|
| grype | v0.120.1 (`GRYPE_VERSION`) | CPE 기반 NVD CVE 매칭 | Apache-2.0 | permissive | https://github.com/anchore/grype |

> 데이터: 빌드 시 이미지에 굽는 grype 취약점 DB는 Anchore가 공개 취약점 출처를 모아 만든 것입니다 — NVD(public domain), GitHub Security Advisories(CC-BY-4.0), 배포판 보안 DB(각 배포판 조건). 자동 갱신은 꺼져 있습니다(`GRYPE_DB_AUTO_UPDATE=false`). 이미지에 든 DB가 `BOMLENS_GRYPE_DB_MAX_AGE_DAYS`일보다 오래됐고 오프라인 스캔이 아닐 때만 스캔 중에 새 DB를 내려받습니다.

## deep-license 이미지: `ghcr.io/sktelecom/bomlens-deep-license` (LGPL 포함, opt-in)

`--deep-license`용 별도 opt-in 이미지입니다. 프로젝트 자체 파일에서 라이선스와 저작권 표기를 읽는 scancode-toolkit을 더합니다. scancode와 필요한 네이티브 라이브러리가 커서 기본 이미지에서 분리했습니다.
빌드: `docker build --build-arg SBOM_DEEP_LICENSE=true -t bomlens-deep-license ./docker`.

아래 버전은 `docker/Dockerfile`의 빌드 ARG 기본값과 일치합니다(고정, ARG로 바꿀 수 있음).

| 도구 | 고정 버전 (ARG) | 용도 | 라이선스 (SPDX) | Copyleft | Source |
|------|------|------|------------------|----------|--------|
| scancode-toolkit | 32.5.0 (`SCANCODE_VERSION`) | 소스 파일의 라이선스와 저작권 검출 | Apache-2.0(코드) AND CC-BY-4.0(검출 데이터) | permissive | https://github.com/aboutcode-org/scancode-toolkit |
| chardet | 6.0.0.post1 (`CHARDET_VERSION`) | 문자 인코딩 판별(scancode 의존성), 순수 파이썬 | LGPL-2.1-or-later | 약한 copyleft (LGPL) | https://github.com/chardet/chardet |
| intbitset | 4.1.2 (`INTBITSET_VERSION`) | 컴파일된 정수 집합 확장 모듈(scancode 의존성) | LGPL-3.0-or-later | 약한 copyleft (LGPL) | https://github.com/inveniosoftware-contrib/intbitset |
| extractcode-7z | 16.5.210531 (`EXTRACTCODE_7Z_VERSION`, linux/amd64) | scancode가 압축 파일을 풀 때 쓰는 미리 빌드된 7-Zip(p7zip 16.02) | Apache-2.0(패키지). 7-Zip은 LGPL-2.1-or-later이고, RAR 코드에는 unRAR 제한이 더 붙음 | 약한 copyleft (LGPL) | https://github.com/aboutcode-org/scancode-plugins |

데이터: scancode의 라이선스와 저작권 검출 데이터는 CC-BY-4.0(https://creativecommons.org/licenses/by/4.0/legalcode)으로 수정 없이 동봉됩니다. Copyright (c) nexB Inc. and others. All rights reserved. ScanCode is a trademark of nexB Inc.

### scancode-toolkit과 함께 설치되는 파이썬 패키지

scancode-toolkit의 나머지 의존성은 이미지를 빌드할 때 pip이 정하므로 정확한 버전은 빌드에 따라 달라집니다. 아래 표는 작성 시점의 해석 결과입니다. 가지고 있는 이미지의 기록은 그 이미지의 패키지 목록과, 이미지에 첨부된 CycloneDX SBOM입니다.

```bash
docker run --rm --entrypoint python3 ghcr.io/sktelecom/bomlens-deep-license:latest -m pip list
```

각 패키지의 라이선스 원문은 이미지 안 `/usr/local/lib/python3.12/site-packages/`의 `*.dist-info/` 디렉터리에 그대로 남아 있습니다.

| 라이선스 (SPDX) | 패키지 |
|----------------|--------|
| Apache-2.0 | commoncode, container-inspector, cyseq, extractcode, fasteners, ftfy, importlib-metadata, license-expression, parameter-expansion-patched, plugincode, pygmars, pymaven-patch, requests, saneyaml, spdx-tools, typecode |
| Apache-2.0 OR BSD (Apache-2.0으로 사용) | cryptography, packaging, packvers |
| Apache-2.0 AND BSD-3-Clause AND MIT | debian-inspector |
| MIT | attrs, banal, beartype, beautifulsoup4, binaryornot, charset-normalizer, dparse2, fingerprints, html5lib, jaraco.functools, javaproperties, jsonstreams, more-itertools, normality, packageurl-python, pdfminer.six, pefile, pip-requirements-parser, pkginfo2, pluggy, pyparsing, PyYAML, six, soupsieve, toml, uritools, urllib3, urlpy, wcwidth, xmltodict, zipp |
| MIT-0 | cffi |
| BSD-2-Clause | boolean.py, Pygments |
| BSD-3-Clause | click, colorama, dockerfile-parse, idna, Jinja2, lxml, MarkupSafe, multiregex, ply, pycparser, rdflib, semantic-version, webencodings |
| BSD-3-Clause AND public domain | pyahocorasick |
| PSF-2.0 | typing_extensions |
| MPL-2.0 | certifi, publicsuffix2(MIT AND MPL-2.0). 둘 다 수정 없이 소스 형태로 들어 있음 |
| GPL-3.0-or-later OR MIT (MIT로 사용) | gemfileparser2 |
| Artistic-1.0-Perl OR GPL-2.0-or-later (Artistic-1.0-Perl로 사용) | text-unidecode |
| LGPL | chardet, intbitset (위 표 참조) |

linux/amd64에서는 scancode 플러그인 두 개가 미리 빌드된 네이티브 라이브러리를 더 담고 있으며, 각 패키지의 `licenses/` 디렉터리에 라이선스 파일이 있습니다. extractcode-libarchive(libarchive 3.5.1과 bzip2, expat, libb2, lz4, xz, zlib, zstd. BSD-2-Clause 등 permissive 조건이며 zstd는 BSD-3-Clause로 사용)와 typecode-libmagic(file 5.39의 libmagic과 zlib. BSD-2-Clause 등 permissive 조건)입니다. linux/arm64에서는 이 패키지들과 extractcode-7z에 바이너리가 들어 있지 않습니다.

이 이미지는 기본 이미지에 Debian 패키지 libarchive13t64(BSD-2-Clause 등 permissive 조건), libxml2(MIT), libicu(Unicode-3.0)를 더합니다. 소스는 Debian 소스 패키지입니다. [모든 이미지의 Debian 패키지](#모든-이미지의-debian-패키지)를 보세요.

### LGPL 구성요소와 그 소스

7-Zip(linux/amd64), intbitset, chardet은 수정 없이 재배포됩니다. chardet은 파이썬 소스 형태로 들어 있습니다. 7-Zip 실행 파일은 별도 프로세스로 실행되고 intbitset은 실행 중에 불러오는 확장 모듈이므로, 어느 쪽이든 직접 빌드한 것으로 바꿀 수 있습니다. 라이선스 원문은 이미지 안 `/usr/local/lib/sbom/licenses/`에 있습니다.

7-Zip과 intbitset의 소스는 이미지 안 `/usr/share/bomlens/sources/`에 있습니다.

- `p7zip-16.02/`: p7zip 16.02 원본 소스, Homebrew p7zip 16.02 포뮬러(플러그인 자신의 `INSTALL_RECEIPT.json`이 가리키는 빌드)가 적용하는 Debian 보안 패치와 AES 패치, 빌드 절차를 적은 README.
- `intbitset-4.1.2/`: 설치된 intbitset 버전의 PyPI 소스 배포본.

각 파일은 이미지를 빌드할 때 고정된 sha256으로 확인하며, 설치된 7-Zip이나 intbitset의 버전이 동봉한 소스와 다르면 빌드가 실패합니다.

## Android SDK 이미지 — 사용자가 직접 빌드, 배포하지 않음

cdxgen은 Android SDK를 담은 이미지를 제공하지 않고 Android를 전이 의존성 미지원으로 표시하므로, Android 프로젝트는 cdxgen에 그대로 넘길 수 없습니다. 그래서 `docker/android/Dockerfile`이 cdxgen java 이미지 위에 Android SDK 플랫폼을 얹습니다. `compileSdk`별로 이미지 하나입니다.

**이 이미지는 배포하지 않습니다.** Android SDK는 오픈소스가 아니고, 약관이 백업 목적의 복제만 허용하며 제3자 라이선스가 요구하는 경우를 빼고 재배포를 금지합니다([3.4절](https://developer.android.com/studio/terms). 3.5절의 예외는 SDK 안의 오픈소스 구성요소에만 적용됩니다). 이미지를 공개 레지스트리에 올리면 받는 사람 모두에게 SDK를 건네는 셈이고, 그 조항이 지목하는 것이 바로 그것입니다. 그래서 사용자가 한 번 빌드하면서 Android Studio를 설치할 때와 같이 Google 약관을 직접 수락하는 방식으로 둡니다.

```bash
docker build --build-arg ANDROID_API=35 -t bomlens-android-sdk35 docker/android
```

`bomlens.sh`는 프로젝트의 `compileSdk`를 찾고, 맞는 이미지가 없으면 위 명령을 안내합니다. 다른 곳에서 빌드한 이미지를 쓰려면 `ANDROID_IMAGE_PREFIX`로 지정합니다. 이 방침을 정하기 전인 v1.9.0까지 발행된 `ghcr.io/sktelecom/bomlens-android-sdk<API>` 이미지도 여기에 지정해 쓸 수 있습니다. 이미 나간 릴리스에서 스캔이 깨지지 않도록 그대로 두었을 뿐, 새로 올리지는 않습니다.

이 이미지에는 BomLens 코드가 들어 있지 않아 우리 Apache-2.0 허락의 대상이 아닙니다. 들어 있는 것은 다음과 같습니다.

| 구성요소 | 출처 | 조건 |
|----------|------|------|
| cdxgen java 이미지(`cdxgen-temurin-java21`, 다이제스트 고정) | https://github.com/CycloneDX/cdxgen | Apache-2.0 |
| Android SDK 명령줄 도구, platform-tools, `platforms;android-<API>`, `build-tools;<API>.0.0` | `sdkmanager`가 https://dl.google.com/android/repository/ 에서 설치 | Android Software Development Kit License Agreement, https://developer.android.com/studio/terms |

약관은 Android 애플리케이션 개발 목적의 사용을 재실시권 없이 허락합니다(3.1절). 이미지를 넘겨줄 수 없는 또 하나의 이유인데, 재실시권이 없으니 넘겨줄 권리 자체가 없기 때문입니다.

SDK 각 구성요소의 `NOTICE.txt`는 이미지 안 `/opt/android-sdk/` 아래에 그대로 들어 있고, SDK 내용물의 제3자 고지는 거기에 있습니다. `/opt/android-sdk/licenses/`의 파일들은 라이선스 전문이 아니라 `sdkmanager`가 남긴 수락 표시입니다.

## 데스크톱 설치본 — Electron과 Chromium

데스크톱 설치본(`BomLens-Setup.exe`, `BomLens-Setup.dmg`)은 앱을 Electron 런타임과 함께 묶으므로, 그 안의 Electron과 Chromium 빌드도 함께 재배포합니다.

| 구성요소 | 라이선스(SPDX) | 고지 파일 |
|----------|----------------|-----------|
| Electron | MIT | `LICENSE.electron` |
| Chromium과 그 안의 제3자 코드 | BSD-3-Clause 외 다수 | `LICENSES.chromium.html` |

Chromium의 제3자 구성요소에는 FFmpeg를 비롯한 LGPL-2.1+ 코드가 있습니다. Electron은 FFmpeg를 정적 링크하지 않고 별도 공유 라이브러리(Windows `libffmpeg.dll`, macOS `libffmpeg.dylib`)로 배포하는데, 이것이 LGPL의 재링크 요건이 요구하는 형태입니다.

BomLens 자신의 이용 조건도 설치본과 함께 나갑니다. `LICENSE`, `NOTICE`, 그리고 이 문서가 앱 리소스 폴더에 들어갑니다(`electron/electron-builder.yml`).

## 웹 UI: 라이선스 의무 데이터

웹 UI의 라이선스 화면은 주요 라이선스가 재배포자에게 요구하는 사항(고지 유지, 소스 공개, 동일 조건 배포)을 보여 줍니다. 이 목록은 choosealicense.com(`github/choosealicense.com`)이 MIT 라이선스로 공개한 라이선스 데이터의 `conditions` 필드에서 가져왔습니다. 문서 작성 보조이며 법률 자문이 아닙니다.

```
Copyright (c) GitHub, Inc. and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## 모든 이미지의 Debian 패키지

BomLens의 모든 이미지는 Debian 기반인 `python:3.12-slim` 위에 빌드됩니다. 그래서 위에 적은 도구들 외에 Debian 시스템 패키지도 함께 들어 있고, 그 대부분이 카피레프트입니다. 기본 이미지의 패키지 128개 가운데 백 개 넘는 수가 GPL이나 LGPL 조건을 답니다. bash, coreutils, grep, sed, gzip, findutils, wget, tar가 GPL-3.0+이고 git과 mawk가 GPL-2.0, GNU C 라이브러리가 LGPL-2.1+입니다. GPL이 없는 리눅스 베이스 이미지는 없습니다. Alpine은 BusyBox가 GPL-2.0이고 glibc 계열 이미지는 모두 LGPL을 담습니다. 이 프로젝트의 선택이 아니라 컨테이너 이미지 일반의 성질입니다.

BomLens는 이 패키지들에 어떤 패치도 하지 않습니다. `apt-get`으로 설치해 별도 프로세스로 호출할 뿐이므로, 대응 소스는 수정되지 않은 Debian 소스 패키지입니다.

가지고 계신 이미지의 패키지와 정확한 버전을 모두 뽑으려면 이렇게 합니다.

```bash
docker run --rm --entrypoint dpkg-query ghcr.io/sktelecom/bomlens:latest \
  -W -f='${Package} ${Version} ${Architecture}\n'
```

각 패키지의 라이선스와 저작권 표시는 이미지 안 `/usr/share/doc/<패키지>/copyright`에 그대로 보존돼 있습니다.

### Debian 패키지의 소스

위에서 확인한 버전의 대응 소스는 Debian 소스 아카이브에서 받습니다.

```
https://snapshot.debian.org/
```

`deb.debian.org`가 아니라 `snapshot.debian.org`를 쓰는 이유는, 정확한 버전으로 주소를 지정할 수 있고 지난 버전을 계속 보관하기 때문입니다. 그래서 언제 빌드된 이미지에 대해서도 이 안내가 유효합니다. 이미지 안에서라면 다음도 같습니다.

```bash
apt-get source <패키지>=<버전>
```

### 서면 제공 의사표시 (GPL-2.0 구성요소)

이 이미지들에 들어 있는 GNU General Public License 버전 2 구성요소에 대해, SK Telecom Co., Ltd.는 이미지를 받으신 날로부터 3년간, 누구에게나 대응 소스 코드의 완전한 기계 판독 가능 사본을 배포 실비를 넘지 않는 비용으로 제공합니다. https://github.com/sktelecom/bomlens/issues 에 이슈를 열어 요청해 주세요.

---

*이 문서는 일반적 컴플라이언스 정리이며 법률 자문이 아닙니다. 라이선스는 각 프로젝트의 최신 LICENSE 파일을 기준으로 합니다.*
