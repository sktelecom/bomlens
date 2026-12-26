---
description: BomLens에 새 프로그래밍 언어나 패키지 매니저 지원을 단계별로 추가하는 방법을 설명합니다.
---

# 패키지 매니저 추가 가이드

새로운 프로그래밍 언어 또는 패키지 매니저 지원을 추가하는 방법을 단계별로 설명합니다.

## 사전 확인

새로운 언어나 패키지 매니저를 추가하기 전에 다음을 먼저 확인하세요.

- cdxgen 지원 여부: [cdxgen 지원 언어 목록](https://github.com/CycloneDX/cdxgen#supported-project-types)을 확인합니다. cdxgen 공식 언어 이미지가 있다면 라우팅 테이블에 추가하는 것으로 충분합니다.
- syft 지원 여부: 바이너리나 이미지 분석이 필요한 경우 [syft 지원 형식](https://github.com/anchore/syft#supported-ecosystems)을 확인합니다.
- 커스텀 분석기 필요 여부: 두 도구 모두 지원하지 않는 경우에만 커스텀 분석 스크립트를 검토합니다.

소스 스캔은 단일 이미지가 아니라 언어별 cdxgen 공식 이미지를 라우팅하는 2단계 구조입니다. 전체 그림은 [아키텍처](../concepts/architecture.ko.md)를 참고하세요.

## 추가 절차

### 1. 언어 감지와 이미지 라우팅 추가

`docker/lib/source-detect.sh`가 CLI와 웹 UI 양쪽에서 쓰는 공용 감지 로직입니다. 두 함수를 수정합니다.

- `detect_lang()`은 프로젝트의 매니페스트 파일로 언어를 감지하는 규칙을 추가합니다. 예를 들어 Kotlin은 `build.gradle.kts`로 감지하지만 이미 `java` 분기에 포함되어 있습니다.
- `img_for_lang()`은 감지된 언어에 대응하는 cdxgen 공식 이미지를 추가합니다.

```bash
# img_for_lang() 예시: 새 언어 항목 추가
newlang) echo "${p}cdxgen-debian-newlang:$CDXGEN_TAG" ;;
```

그다음 이미지를 파일 두 곳에 기록합니다.

- `docker/lib/cdxgen-images.json`에는 `img_for_lang()`이 돌려줄 수 있는 모든 이미지의 digest가 들어 있습니다. 실행 계획(`MODE=PLAN`)은 1단계 이미지를 이 digest로 지정하며, 항목이 없는 언어는 지원 불가(`no-pinned-digest`)로 보고합니다. `digests`에 이미지 이름을 아무 임시 값과 함께 추가한 뒤 `scripts/update-cdxgen-digests.sh`를 실행하면 `CDXGEN_TAG`의 태그에 해당하는 실제 digest를 ghcr.io에서 읽어 채웁니다. `tests/test-engine-contract.sh`는 `img_for_lang()`에서 언어 이름을 직접 읽어, 새 언어의 이미지에 digest가 없으면 실패합니다.
- `docker/lib/image-sizes.json`에는 이미지별 압축을 푼 크기(MB)가 들어 있습니다. 디스크 검사와 크기 안내가 이 값을 읽으며, 목록에 없는 이미지는 둘 다 받지 못합니다. CI가 요구하지는 않지만, 사용자가 경고를 받도록 추가하세요.

### 2. 의존성 보강이 필요하면 build-prep.sh 수정

cdxgen이 lock 파일 없이 전이 의존성을 해석하지 못하는 생태계라면, cdxgen 실행 직전에 lock 파일을 만들어 주는 `docker/lib/build-prep.sh`에 보강 로직을 추가합니다. Rust(`cargo generate-lockfile`)와 Go(`go mod tidy`, 실패하면 `go mod download`)가 선례입니다. 보강은 실패하더라도 스캔을 중단시키지 않도록 작성해야 합니다.

명령은 `prep_step <label> <timeout> <command>`로 실행합니다. 라벨은 SBOM 속성 `bomlens:prep-step-applied`에 남고, 단계가 실패하면 `bomlens:pipeline-step-failed`에도 남습니다. 라벨은 두 곳에 더 필요합니다.

- `docker/web/frontend/src/lib/pipelineSteps.ts`와 두 로케일 파일(`src/locales/en/common.json`, `src/locales/ko/common.json`)에 화면 이름을 답니다. `pipelineSteps.test.ts`가 `build-prep.sh`의 모든 `prep_step` 라벨을 읽어, 화면 이름이 없는 라벨이 있으면 실패합니다.
- 의존성을 해석하는 단계라면 `docker/lib/completeness-reasons.json`의 `resolutionSteps`에 라벨을 넣어, 결과 완전성 등급이 그 실패를 반영하게 합니다.

### 3. 예제 프로젝트 추가

`examples/` 디렉터리에 예제 프로젝트를 추가합니다.

```
examples/<language>/
├── README.md              # 예제 설명
├── build.gradle.kts       # 빌드 파일
├── gradle.lockfile        # lock 파일 (권장)
└── src/main/kotlin/
    └── Main.kt
```

cdxgen은 lock 파일에서 정확한 버전 정보를 읽으므로 lock 파일이 있는 예제는 완전한 결과를 냅니다. 없으면 의존성이 불완전하게 탐지됩니다. `tests/check-examples-sync.sh`는 Node.js, Go, Rust, PHP 예제에 lock 파일을 요구합니다.

예제는 두 곳에 더 등록합니다. 둘 중 하나라도 빠지면 CI의 `tests/check-examples-sync.sh`가 실패합니다.

- `examples/test-all.sh`의 예제-매니페스트 대응표. 예제마다 `"<디렉터리>:<매니페스트>"` 항목이 하나씩 있습니다.
- [지원 생태계](../reference/ecosystems.ko.md)의 "예제 디렉터리 구조" 블록.

### 4. 테스트 추가

언어마다 따로 만들 테스트 파일은 없습니다. `tests/test-scan.sh`에 기존 블록의 형식을 따라 새 번호의 블록을 추가하세요(Java Maven 블록인 Test 3이 참고하기 좋은 예입니다). 픽스처 프로젝트를 만들고, `run_scan_with_logs`로 스캔을 실행하고, `find_bom_file`로 BOM을 찾은 뒤, `jq` 또는 `assert_bom_sane` / `assert_spdx_sane` / `assert_root_has_direct_deps`로 검증합니다. 각 블록의 `print_test` 레이블은 "Test N/15"처럼 번호가 손으로 적혀 있으므로, 블록을 추가한 뒤에는 레이블 번호를 다시 매기세요. `--help` 문구에는 개수가 없고, 요약은 결과를 직접 세어 출력합니다.

소스 스캔 패턴에 맞지 않는 경우라면 대신 독립된 `tests/test-<name>.sh` 스크립트를 새로 만들어 `ci.yml`(PR마다 실행)이나 `nightly.yml`(느리거나 네트워크에 의존하는 검사)에 연결하세요. 두 경로에 대한 자세한 설명과 예시는 [테스트 가이드](testing.ko.md#테스트-작성)를 참고하세요.

### 5. 문서 업데이트

새로운 언어를 추가하면 아래 문서를 업데이트해야 합니다.

- `README.md`: 지원 언어 목록에 추가합니다.
- [지원 생태계](../reference/ecosystems.ko.md): 새 언어 섹션을 추가하고(다른 언어의 형식을 따릅니다), [감지에 필요한 파일](../reference/ecosystems.ko.md#감지에-필요한-파일) 표에 행을 추가합니다.

```markdown
| Kotlin | `build.gradle.kts` | `gradle.lockfile` |
```

- [Docker 이미지 레퍼런스](../reference/docker-image.ko.md): 언어별 이미지 크기 표에 새 이미지를 추가합니다.

한국어 페이지(`*.ko.md`)는 영어 페이지를 그대로 옮기므로 둘 다 갱신하세요.

### 6. PR 제출

[기여 가이드](https://github.com/sktelecom/bomlens/blob/main/CONTRIBUTING.ko.md)에 따라 PR을 제출합니다. PR 본문에 다음을 포함하세요.

- 추가한 언어/패키지 매니저 이름
- 테스트 실행 결과 (스크린샷 또는 로그)
- 예제 SBOM 출력 샘플

## 예제: Java 분기가 이미 다루는 언어(Kotlin)

Kotlin은 감지와 라우팅을 고칠 필요가 없고, 예제와 테스트와 문서만 추가하면 됩니다. Kotlin은 Gradle 빌드 시스템을 사용하며 JVM 기반이므로, `detect_lang()`의 `java` 분기(`*.gradle.kts` 감지)와 Java 이미지 선택 방식(`jvmToolchain(N)`과 래퍼 버전 기준, [Java (Gradle)](../reference/ecosystems.ko.md#java-gradle) 참고)을 그대로 재활용합니다. 위 단계를 모두 거쳐야 하는 언어는 Swift나 Modelica를 추가한 방식을 참고하세요.

### Gradle lock 파일 생성 방법

```bash
cd examples/<language>

# build.gradle.kts에 의존성 잠금 설정 추가
cat >> build.gradle.kts << 'EOF'
dependencyLocking {
    lockAllConfigurations()
}
EOF

# lock 파일 생성
./gradlew dependencies --write-locks
```

### 예상 SBOM 출력 (components 일부)

```json
{
  "components": [
    {
      "type": "library",
      "name": "kotlin-stdlib",
      "version": "1.9.21",
      "purl": "pkg:maven/org.jetbrains.kotlin/kotlin-stdlib@1.9.21"
    }
  ]
}
```

Kotlin은 Maven 생태계를 공유하므로 PURL은 `pkg:maven/` 접두사를 사용합니다.

## 체크리스트

새로운 언어 지원 PR을 제출하기 전에 모든 항목을 확인하세요.

- [ ] `docker/lib/source-detect.sh`에 감지 규칙과 이미지 라우팅이 추가되었습니다.
- [ ] 새 이미지의 digest가 `docker/lib/cdxgen-images.json`(`scripts/update-cdxgen-digests.sh`)에, 크기가 `docker/lib/image-sizes.json`에 있습니다.
- [ ] 전이 의존성 보강이 필요하면 `docker/lib/build-prep.sh`에 `prep_step`으로 반영되었고, `pipelineSteps.ts`와 두 로케일 파일에 화면 이름이 있으며, 의존성을 해석하는 단계라면 `resolutionSteps`에 들어 있습니다.
- [ ] `examples/<언어>/` 예제 프로젝트가 있고, 생태계에 lock 파일이 있으면 포함되어 있습니다.
- [ ] 예제가 `examples/test-all.sh`의 대응표와 지원 생태계의 디렉터리 목록에 있습니다(`tests/check-examples-sync.sh` 통과).
- [ ] `tests/test-scan.sh`에 테스트 블록이 추가되었습니다(소스 스캔 패턴에 맞지 않으면 독립된 `tests/test-<name>.sh`).
- [ ] `./tests/test-engine-contract.sh`(새 이미지에 digest가 없으면 실패)와 `./tests/test-scan.sh` 전체가 통과합니다.
- [ ] `README.md` 지원 언어 목록이 업데이트되었습니다.
- [ ] 지원 생태계에 섹션과 감지 표의 행이 있고, Docker 이미지 레퍼런스에 새 이미지가 있습니다.
- [ ] 한국어 페이지도 영어 페이지에 맞춰 갱신되었습니다.

## 관련 문서

- [기여 가이드](https://github.com/sktelecom/bomlens/blob/main/CONTRIBUTING.ko.md)
- [아키텍처](../concepts/architecture.ko.md)
- [테스트 가이드](testing.ko.md)
