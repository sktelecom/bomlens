---
description: 다른 프로그램이 BomLens 스캔 엔진을 쿠버네티스나 Docker에서 엔진 계약대로 실행하게 해 주는 Python 패키지입니다.
---

# 엔진 실행기

BomLens를 스캔 엔진으로 쓰는 프로그램은 [엔진 계약](engine-contract.ko.md)대로 엔진 컨테이너를 직접 실행할 수도 있고, 엔진 실행기를 호출할 수도 있습니다. 실행기는 Python 패키지(`bomlens-runner`, 표준 라이브러리만 사용, Python 3.10 이상)이며, 그런 프로그램마다 작성해야 했던 다음 일을 맡습니다.

- `MODE=PLAN`을 실행하고, 실행 계획을 읽어 허용 범위에 맞는지 검사합니다.
- 1단계와 2단계를 쿠버네티스 Job이나 Docker 컨테이너로 실행하고, 1단계의 종료 코드, 메모리 부족 여부, 로그를 2단계에 넘기며, 1단계가 강제 종료되면 소스 복구 실행을 합니다.
- 결과 매니페스트와 거기 적힌 출력 파일을 검사합니다.
- 반환하기 전에 모든 Job과 Pod를 지웁니다.

각 릴리스의 실행기는 그 릴리스의 실행 계획과 매니페스트를 알고 있습니다. 그래서 실행기 버전만 올리면 프로그램 코드를 고치지 않아도 그 릴리스의 엔진 변경이 반영됩니다.

## 설치

v1.15.1부터 정식 릴리스(`MAJOR.MINOR.PATCH`, 사전 릴리스 태그 제외)마다 패키지가 릴리스 버전 그대로 PyPI에 올라갑니다.

```bash
pip install bomlens-runner==<version>
```

릴리스 노트마다 발행된 파일의 SHA-256과 패키지에 담긴 이미지 digest를 적어 두므로, 프로그램은 둘 다 고정할 수 있습니다. PyPI는 한 버전의 첫 업로드를 그대로 보관하므로, 릴리스의 이미지를 다시 올렸을 때는 패키지를 `MAJOR.MINOR.PATCH.postN` 버전으로 새 digest와 함께 다시 발행하고, 릴리스 노트에 그 버전을 적습니다. 아직 릴리스되지 않은 변경을 시험하려면 `main`의 커밋에서 설치합니다.

```bash
pip install "git+https://github.com/sktelecom/bomlens@<commit>#subdirectory=runner"
```

커밋에서 설치한 패키지에는 릴리스 이미지가 없습니다. 명령에는 `images`를, `RunnerPolicy`에는 `Images.parse(...)`를 넘깁니다.

`bomlens-runner` 명령은 JSON 정책 파일로 스캔 하나를 실행합니다([명령줄에서 실행](#명령줄에서-실행)). 프로그램에서는 패키지를 직접 호출합니다.

## 소스 스캔 실행

```python
from pathlib import Path
from bomlens_runner import Images, RunnerPolicy, Volume, run_source_scan
from bomlens_runner.kubernetes import KubeApi, KubernetesBackend, KubernetesOptions

policy = RunnerPolicy(
    images=Images.parse("ghcr.io/sktelecom/bomlens:1.19.0@sha256:f17caddea4b8fc755b4ba766d624e0a386e49ddf2d5a370bf743e7de1c7de79e"),
    workspace=Volume("pvc-workspace", Path("/workspace")),   # 클레임 이름과 이 프로세스에서 보이는 위치
    trivy_db=Volume("pvc-trivy", Path("/trivy")),
    uid=1000, gid=1000,
    labels={"example.com/app": "scanner"},
)
backend = KubernetesBackend(KubeApi.in_cluster(),
                            KubernetesOptions(namespace="scan", workspace_claim="pvc-workspace",
                                              trivy_db_claim="pvc-trivy"))
result = run_source_scan(policy, backend, scan_id="a1b2c3", project="app", version="1.0",
                         scan_dir=Path("/workspace/a1b2c3"), source=Path("/workspace/a1b2c3/src"),
                         on_log=lambda stage, line: print(stage, line))
print(result.manifest.run_status, result.output_dir)
```

`run_image_scan`은 이미지를 레지스트리에서 읽어 컨테이너 하나로 스캔합니다(`MODE=IMAGE`). root가 아닌 `uid`가 필요합니다. 두 함수 모두 `RunResult`를 돌려줍니다. 여기에는 출력 폴더, 검사를 마친 매니페스트(`EngineResult`), 실행 계획의 상태와 사유, 감지한 생태계, 컨테이너별 종료 코드와 시간 초과 및 메모리 부족 여부, 그리고 `caller_mounts`의 설정 파일을 1단계가 어떻게 처리했는지 나타내는 `caller_config`가 들어 있습니다(`as_metadata()`는 이를 사전으로 줍니다). `caller_config`는 매니페스트의 [`caller_config`](engine-contract.ko.md#호출자-설정)를 담은 `CallerConfig`(`required`, `entries`, 그리고 `applied`도 `not_used`도 아닌 항목인 `not_applied`)이며, 마운트한 설정 파일이 없으면 `None`입니다. 이미지 스캔에서는 `registry-auth`의 처리 결과를 담고, `image_read_error`는 이미지를 읽지 못한 원인(`registry-auth-denied`, `image-not-found` 등 [`input.image.read_error`](engine-contract.ko.md#이미지-스캔)의 값)을 알려 줍니다. 읽었다면 `None`입니다. 출력 파일은 `read_output`으로 읽습니다. 파일마다 크기와 sha256을 매니페스트와 대조하고 한 번만 읽습니다.

| 인자 | 뜻 |
|---|---|
| `scan_id` | 영문 소문자, 숫자, `-`로 된 1~32자. Job 이름과 라벨에 쓰이므로, 같은 id로 다시 호출하면 중단된 이전 실행이 남긴 것을 지웁니다 |
| `scan_dir` | 이 스캔에 쓸 작업 공간 아래 폴더. 실행기는 `scan_dir/bomlens/`에 파일을 두고 그 폴더를 새로 만듭니다 |
| `source` | 작업 공간 아래의 소스 트리 |
| `project`, `version` | SBOM에 기록할 프로젝트 이름과 버전 |
| `fetch_license` | 소스 스캔 전용. `False`이면 cdxgen의 온라인 라이선스 조회를 끕니다(`FETCH_LICENSE=false`). 기본값은 `True`입니다 |
| `match_decisions` | 소스 스캔 전용. [소스 일치](#소스-일치-검토)에 쓸 앞선 검토의 판정 파일로, 작업 공간 루트 아래 경로나 파일의 바이트로 줍니다(다음 릴리스). 기본값은 `None`입니다 |
| `target` | 이미지 스캔 전용. 레지스트리에서 읽을 이미지 참조 |
| `on_stage` | 소스 스캔 전용. 각 단계 전에 `prep`, `cdxgen`, `postprocess`로 호출됩니다. 여기서 `ScanCancelled`를 던지면 스캔이 멈춥니다 |
| `on_log` | 컨테이너가 출력한 줄마다 `(stage, line)`으로 호출됩니다(64 KiB를 넘는 줄은 잘리고, 컨테이너당 16 MiB까지). 컨테이너 출력이 나가는 곳은 여기뿐이며, 예외 메시지에는 출력 줄이나 경로가 들어가지 않습니다 |
| `cancel` | 실행기가 주기적으로 확인하는 함수. 참을 돌려주면 실행 중인 컨테이너를 멈추고 지운 뒤 `ScanCancelled`를 던집니다 |

### 실행 결과에는 무엇이 들어 있나

`RunResult`의 필드는 다음과 같습니다. `as_metadata()`는 `mode`, `contract_version`, `run_status`, 실행 계획 필드, `detected_ecosystem`, `source_restored`, `stages`, `caller_config`, `image_read_error`, 그리고 다음 릴리스부터 `match_decisions_sha256`, `review_action`, `previous_decisions_sha256`을 사전으로 돌려줍니다.

| 필드 | 뜻 |
|---|---|
| `mode` | `source`, `image`, `review`([일치 검토](#일치-검토-실행), 다음 릴리스) 중 하나 |
| `output_dir` | 출력 파일이 있는 폴더 |
| `manifest` | 검사를 마친 결과 매니페스트(`EngineResult`). 엔진이 쓰지 않았으면 `None` |
| `plan_status`, `plan_reason` | 실행 계획의 상태와, `ok`가 아닐 때의 사유 |
| `detected_ecosystem` | 실행 계획이 감지한 생태계 |
| `source_restored` | 1단계가 강제 종료된 뒤 소스 복원이 실행되었는지(실행하지 않았으면 `None`) |
| `stages` | 실행기가 실행했거나 시작을 시도한 단계마다 `StageRecord` 하나(Job을 만들지 못한 1단계는 `container`가 비고 `start_error`가 있는 기록을 받고, 소유권 복구 컨테이너는 기록이 없습니다). 키는 `plan`, `stage1`, `restore`, `stage2`(소스 스캔), `image`(이미지 스캔), `review`(일치 검토, 다음 릴리스) |
| `dropped_plan_env` | 실행 계획에 있었지만 실행기가 버린 환경변수 이름 |
| `match_decisions_sha256` | 다음 릴리스. 2단계에 넘긴 판정 파일(`match_decisions`)이나 일치 검토가 읽은 판정 파일의 sha256. 없으면 `None` |
| `review_action`, `previous_decisions_sha256` | 다음 릴리스. 일치 검토의 동작과, `carry`가 읽은 이전 판정 파일의 sha256. 그 밖에는 `None` |
| `caller_config`, `image_read_error` | 위에서 설명했습니다 |
| `contract_version`, `timed_out`, `oom_killed` | 읽기 전용 속성. 매니페스트의 계약 버전, 그리고 어느 단계가 시간 초과 또는 메모리 부족으로 멈췄는지 |

`StageRecord`에는 `container`, `image`, `started_at`과 `ended_at`(UTC), `exit_code`, `oom_killed`, `timed_out`, `cancelled`, `start_error`(컨테이너를 시작하지 못한 이유), `evicted`(플랫폼이 퇴출했을 때의 사유)가 있습니다.

## 명령줄에서 실행

`bomlens-runner`는 하위 명령 `source`, `image`, `review`(다음 릴리스) 중 하나를 받고, 나머지 설정은 JSON 정책 파일에서 읽습니다. 모든 하위 명령에 `--policy`, `--scan-id`, `--scan-dir`이 필수이고, `source`와 `image`에는 `--project`와 `--version`도 필수입니다. 여기서 `--version`은 프로젝트의 버전이며, 패키지의 버전은 `bomlens-runner --version`이 출력합니다.

```bash
bomlens-runner source --policy policy.json --scan-id s1 --scan-dir /workspace/s1 \
    --source /workspace/s1/src --project app --version 1.0
bomlens-runner image --policy policy.json --scan-id s2 --scan-dir /workspace/s2 \
    --target alpine:3.20 --project alpine --version 3.20
bomlens-runner review --policy policy.json --scan-id s3 --scan-dir /workspace/s1 \
    --result-dir /workspace/s1/bomlens/out --action apply --decisions /workspace/s1/decisions.json
```

| 옵션 | 뜻 |
|---|---|
| `--source` | `source` 전용, 필수. 작업 공간 아래의 소스 트리 |
| `--no-fetch-license` | `source` 전용. Python 호출의 `fetch_license=False`와 같습니다 |
| `--match-decisions` | 다음 릴리스, `source` 전용. 작업 공간 루트 아래의 판정 파일. Python 호출의 `match_decisions`와 같습니다 |
| `--target` | `image` 전용, 필수. 이미지 참조 |
| `--result-dir`, `--action` | 다음 릴리스, `review` 전용, 필수. [`run_match_review`](#일치-검토-실행)의 `result_dir`와 `action`입니다 |
| `--decisions`, `--previous-decisions`, `--source-id` | 다음 릴리스, `review` 전용. `run_match_review`의 `decisions`, `previous_decisions`, `carry_source_id`이며, 두 파일은 작업 공간 경로로 줍니다 |
| `--api`, `--token-file`, `--ca-file` | Kubernetes 전용. 클러스터 안 주소가 아닌 API 주소(예: `http://127.0.0.1:8001`의 `kubectl proxy`), 베어러 토큰 파일, CA 파일입니다. 토큰 파일과 CA 파일은 `--api`와 함께 줄 때만 읽습니다. 정책이 Docker를 가리키면 셋 모두 거부합니다 |

명령은 표준 출력에 JSON 객체 하나를 출력합니다. `output_dir`과 `RunResult.as_metadata()`의 필드이며, 실행이 오류로 끝나면 `{"error": "<예외 이름>", "message": "..."}`입니다. 컨테이너 출력은 `[stage] line` 형식으로 표준 오류에 나갑니다. `SIGTERM`과 `SIGINT`는 `cancel` 함수처럼 스캔을 취소합니다. 종료 코드는 실행이 `succeeded` 또는 `succeeded_degraded`로 끝나면 0이고, 그 밖의 상태이거나 실행기나 정책 파일이 오류를 내면(읽을 수 없는 정책 파일, 실행기가 모르는 키, 읽을 수 없는 토큰 파일) 1입니다. 필수 옵션이 빠진 것 같은 명령줄 사용 오류는 2입니다.

정책 파일에는 [정책](#정책)의 모든 필드를 JSON으로 적고, 백엔드 옵션은 `kubernetes` 객체(또는 Docker를 고르는 `docker` 객체)에 적습니다. 오타처럼 실행기가 모르는 키가 있으면 `PolicyError`로 거부하고 스캔을 시작하지 않습니다. `workspace`와 `trivy_db`는 `{"name": ..., "local_root": ...}` 형식이며, `kubernetes` 객체에 클레임 이름이 없으면 이 이름을 복사해 씁니다. 릴리스에서 받은 패키지라면 `images`를 생략할 수 있고, 그 릴리스의 이미지를 씁니다. Kubernetes용 최소 정책은 다음과 같습니다.

```json
{
  "workspace": {"name": "pvc-workspace", "local_root": "/workspace"},
  "trivy_db": {"name": "pvc-trivy", "local_root": "/trivy"},
  "uid": 1000, "gid": 1000,
  "kubernetes": {"namespace": "scan", "fs_group": 1000},
  "caller_mounts": {
    "maven-settings": {"secret": {"name": "scan-maven", "key": "settings.xml"}},
    "cache-maven": "/workspace/cache/m2"
  }
}
```

## 정책

실행기는 컨테이너에 넘길 값을 자기 프로세스 환경에서 읽지 않습니다. 컨테이너가 받는 값은 실행기가 정한 값, 검사한 실행 계획이 정한 값, 정책에 적혀 있고 그 컨테이너에 허용된 값 중 하나입니다.

| 필드 | 뜻 |
|---|---|
| `images` | 엔진 이미지와, 쓸 때는 `deep_license`, `deep_cve` 이미지. 각각 `repository:tag@sha256:...` 형식. `latest`와 다이제스트 없는 이미지는 거부합니다 |
| `workspace`, `trivy_db` | 클레임 이름과 이 프로세스에서 보이는 위치. 실행기가 마운트하는 경로는 모두 `workspace.local_root` 아래에 있어야 하고 심볼릭 링크를 거치면 안 됩니다 |
| `grype_db` | 선택 사항이며 `deep_cve`와 함께 씁니다. grype DB가 든 볼륨을 2단계에 읽기 전용으로 마운트해 이미지의 DB 대신 읽습니다. DB를 내려받을 수 없는 망에서 씁니다. `grype db update`가 만드는 폴더(`GRYPE_DB_CACHE_DIR`)이고 `uid`가 읽을 수 있어야 합니다(grype는 소유자 전용으로 만들므로 `chmod -R a+rX`). `grype_db_subpath`로 그 안의 폴더를 지정합니다 |
| `trivy_db_subpath` | 선택 사항. `trivy_db` 볼륨 안에서 DB가 든 폴더 |
| `stage1_repositories`, `stage1_image_prefix` | 1단계 이미지를 받을 수 있는 곳(기본값 `ghcr.io/cdxgen/`). 미러 접두어를 주면 기본값 대신 그 접두어만 허용하고, `MODE=PLAN`에 `CDXGEN_IMAGE_PREFIX`로 넘깁니다 |
| `limits`, `timeouts` | 컨테이너별 메모리, CPU, `/tmp` 크기와, 컨테이너별 시간 제한 및 이미지 pull 시간 제한. 1단계는 Python 의존성을 `/tmp` 아래에 설치하므로, 큰 휠(CUDA 라이브러리를 포함한 torch 등)을 받는 프로젝트는 기본값 8 GiB인 `tmp_bytes`보다 훨씬 큰 공간이 필요할 수 있습니다. 이를 넘으면 Kubernetes가 1단계를 축출하고 SBOM에는 `disk-space`가 기록됩니다. `mount`(기본 120초)는 `caller_mounts`에 Secret이 있는 1단계가 쿠버네티스에서 볼륨을 기다리는 시간입니다([Secret에서 받는 설정 파일](#secret에서-받는-설정-파일)). `review`(기본 300초)는 [일치 검토](#일치-검토-실행)의 제한 시간입니다. 다른 제한 시간과 같이 10~21600초 범위입니다 |
| `uid`, `gid` | 실행 계획, 2단계, 이미지 스캔 컨테이너를 실행할 사용자이자, 1단계가 쓴 파일의 소유자(`HOST_UID`/`HOST_GID`). 실행기 자신의 사용자를 주세요. 실행기가 컨테이너용으로 쓰는 파일은 소유자만 읽을 수 있습니다 |
| `read_only_root`, `stage1_read_only_root` | 컨테이너(뒤의 것은 1단계)를 읽기 전용 루트 파일시스템으로 실행할지. 둘 다 기본값은 `True`입니다 |
| `root_capabilities` | root로 실행하는 컨테이너가 나머지를 모두 버린 뒤에도 유지하는 capability. 기본값은 `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`입니다 |
| `stage1_env`, `stage2_env`, `image_env` | 컨테이너별로 넘길 값. 실행기가 직접 정하는 이름이나 그 컨테이너가 받지 않는 이름은 거부합니다. 값으로 쿠버네티스 Secret 키를 가리키는 `SecretRef`를 주면 값이 Job에 적히지 않습니다. `NVD_API_KEY`, `TRIVY_USERNAME`, `TRIVY_PASSWORD`, `TRIVY_REGISTRY_TOKEN`, `SCANOSS_API_KEY`, `SCANOSS_API_URL`, 사용자 이름이나 비밀번호가 들어간 프록시 주소는 이 방법으로만 받습니다. `stage2_env`는 [소스 일치](#소스-일치-검토)를 켜는 값도 받습니다 |
| `stage1_env`의 저장소 설정 | 패키지 미러에만 닿는 네트워크를 위해 1단계는 `GOPROXY`, `GOSUMDB` 외에 `MVNW_REPOURL`(프로젝트의 Maven 래퍼가 Maven을 내려받는 저장소), `NPM_CONFIG_REGISTRY`(또는 `npm_config_registry`), `YARN_NPM_REGISTRY_SERVER`, `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_TRUSTED_HOST`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX`, `CARGO_REGISTRY_DEFAULT`, `CARGO_REGISTRIES_<이름>_INDEX`와 `_PROTOCOL`, `BUNDLE_MIRROR__RUBYGEMS__ORG`, `GONOSUMDB`, `GOPRIVATE`, `GONOPROXY`, `GOINSECURE`도 받습니다. 레지스트리 라이선스 조회가 라이선스를 묻는 주소인 `NPM_URL`, `PYPI_URL`, `MAVEN_CENTRAL_URL`, `RUST_CRATES_URL`, `RUBYGEMS_V1_URL`, `NUGET_URL`, `GO_PKG_URL`, `PUB_DEV_URL`, `GITHUB_API_URL`도 받습니다. 1단계는 트리에 있는 모든 생태계의 주소를 먼저 한 번씩 묻고, 하나라도 HTTP 응답이 전혀 없으면 모든 생태계의 조회를 끕니다. 404 같은 오류 상태도 응답으로 칩니다. 그래서 공개 레지스트리에 닿지 않는 곳에서 npm과 Python 패키지가 함께 있는 트리를 스캔하려면 `NPM_URL`과 함께 `PYPI_URL`도 줘야 합니다. cdxgen은 자체 제한이 없는 레지스트리 주소(사내 저장소 관리 서버 등)에 조회를 간격 없이 한 번에 최대 16개까지 보냅니다. 그래서 여러 스캔을 함께 돌리면 그 서버의 요청 한도에 걸릴 수 있으며, 그때는 동시에 돌리는 스캔 수를 줄입니다. 실행 계획에 없어도 실행기가 넘깁니다. 사용자 이름이나 비밀번호가 든 값은 `SecretRef`로만 받습니다. Maven과 Gradle 미러는 `caller_mounts`의 `maven-settings`와 `gradle-*` 역할로, npm과 pnpm의 레지스트리 로그인은 `npm-userconfig` 역할로 지정합니다 |
| `extra_ca_file` | TLS를 가로채는 프록시를 위한 추가 CA 인증서 PEM 파일로, 작업 공간 볼륨 안에 있어야 합니다. 이미지 스캔과 소스 스캔의 1단계, 2단계가 읽기 전용으로 마운트하고 `BOMLENS_EXTRA_CA_CERTS`를 그 파일로 정합니다. 이미지 스캔은 `image_env`에서 `BOMLENS_TRIVY_DB_MAX_AGE_DAYS`도 받으므로, 오래된 Trivy 데이터베이스만 닿는 네트워크에서 쓸 수 있습니다 |
| `caller_mounts` | 실행 계획의 호출자 역할(`cache-maven`, `cache-gradle`, `maven-settings`와 그 밖의 설정 역할)에 마운트할 작업 공간 볼륨 아래의 폴더나 파일. `npm-userconfig`는 로그인이 필요한 레지스트리용 npm 사용자 설정(`.npmrc`)입니다. 1단계는 파일 안의 모든 인증 정보가 `//host/` 키로 레지스트리를 밝힐 때만 이 파일을 받아들이고, 그렇지 않으면 `refused`로 기록하고 쓰지 않습니다([npm 사용자 설정](engine-contract.ko.md#npm-사용자-설정)). `maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `npm-userconfig`는 그 대신 쿠버네티스 Secret의 키를 지정할 수 있습니다([Secret에서 받는 설정 파일](#secret에서-받는-설정-파일)). 다른 스캔과 동시에 실행될 수 있는 스캔에는 `cache-gradle`을 따로 줍니다. Gradle은 컨테이너 사이에서 잠금을 넘기지 못해, 한 폴더를 공유한 스캔은 컴포넌트가 거의 없거나 하나도 없이 끝났습니다. 내려받은 파일은 `gradle-cache`(`modules-2`가 있는 폴더이며 읽기 전용입니다. 다른 스캔이 읽는 동안에는 어느 스캔도 쓰지 않아야 합니다)로, Gradle 배포판은 `gradle-wrapper`(사용자의 `wrapper/dists`)로 공유합니다. `registry-auth`는 이미지 스캔이 이미지를 읽는 레지스트리의 인증 정보를 담은 Docker 설정 파일이며, 작업 공간 경로나 쿠버네티스 Secret 키로 줍니다([이미지 스캔의 레지스트리 인증 정보](#이미지-스캔의-레지스트리-인증-정보)). `scanoss-version-index`는 [소스 일치](#소스-일치-검토)에 쓰는 스니펫 버전 색인이며, 작업 공간 경로로만 줍니다 |
| `require_caller_config` | `True`면 `caller_mounts`의 설정 파일이 적용되지 않았을 때 1단계를 멈추고, `caller-config` 단계를 `failed`로 기록해 실행을 실패시킵니다. 1단계가 시작하지 못한 경우(`not_mounted`)도 같습니다. 실행기는 이 설정과 역할 목록을 2단계에도 넘기며, 2단계는 1단계 기록이 없거나 모든 역할을 다루지 않으면 실행을 실패시킵니다([엔진 계약](engine-contract.ko.md#호출자-설정)). 엔진이 실행을 실패시키지 않았는데 `caller_config`에 마운트한 모든 역할이 `applied`나 `not_used`로 나오지 않으면(계약 1.5.0보다 오래된 엔진 등) `ContractError`를 냅니다. `caller_mounts`에 설정 파일이 없으면 확인할 것이 없으므로 두 단계 모두 이 설정을 받지 않고, 설정이 없을 때와 똑같이 실행됩니다. 강제 종료된 1단계 뒤의 복원 실행은 이 설정을 받지 않습니다. `registry-auth`를 준 이미지 스캔도 이 설정을 받으며, 파일이 적용되지 않으면 이미지를 읽기 전에 스캔을 멈춥니다. 기본값은 꺼짐이며, 이때 실행은 예전처럼 계속되고 `caller_config`에 결과만 남습니다 |
| `log_mask_values` | `bomlens-stage1.log`와 `on_log`가 받는 줄에서 어디에 나오든 가릴 값. 자체 로그에서 가리는 저장소 주소 등을 넣습니다([1단계 로그](#1단계-로그) 참고). 값마다 4~4096자, 최대 256개입니다. 실행기 프로세스 안에만 두고 어느 컨테이너에도 넘기지 않으며, 정책의 `repr`에도 나오지 않습니다 |
| `labels` | 모든 Job과 Pod에 붙일 라벨 |
| `stage2_network` | 2단계에 `egress` 라벨을 붙입니다. 네트워크가 필요한 조회를 켤 때 씁니다(기본값은 네트워크 없음). [소스 일치](#소스-일치-검토)에는 이 설정이 필요합니다 |
| `deep_license`, `deep_cve` | 2단계를 deep-license 또는 deep-cve 이미지로 실행합니다(둘을 함께 쓸 수는 없음) |

### Secret에서 받는 설정 파일

설정 파일 역할인 `maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `npm-userconfig`는 작업 공간 경로 대신 `SecretRef`를 원본으로 받습니다. 이때 파일은 Secret에서 마운트되며 작업 공간 볼륨에 복사되지 않습니다. Maven, npm, pnpm은 마운트된 자리에서 파일을 읽고, Gradle은 마운트를 링크하는 `/tmp` 아래의 스캔 전용 Gradle 사용자 홈을 통해 읽습니다([엔진 계약](engine-contract.ko.md)). 정책 파일에서는 두 형식을 다음과 같이 씁니다.

```json
"caller_mounts": {
  "maven-settings": {"secret": {"name": "scan-maven", "key": "settings.xml"}},
  "gradle-properties": {"secret": {"name": "scan-gradle", "key": "gradle.properties"}},
  "gradle-init-script": "/workspace/config/init.gradle",
  "npm-userconfig": {"secret": {"name": "scan-npm", "key": ".npmrc"}},
  "cache-maven": "/workspace/cache/m2"
}
```

Python에서는 값으로 `SecretRef("scan-maven", "settings.xml")`을 줍니다. 역할마다 원본은 하나입니다. 폴더 역할(`cache-maven`, `cache-gradle`, `maven-repository`, `gradle-init`, `gradle-cache`, `gradle-wrapper`)은 Secret을 거부합니다. 이름은 쿠버네티스 Secret 이름 규칙(영문 소문자, 숫자, `-`, `.`로 253자 이하)을, 키는 Secret 데이터 키 규칙(영문자, 숫자, `-`, `_`, `.`이며 `.`, `..`이거나 `..`로 시작하면 안 됨)을 따라야 합니다. Secret은 이름과 키로만 지정하며 언제나 Job과 같은 네임스페이스에서 읽습니다.

1단계에는 그 키 하나만 든 `secret` 볼륨이 붙습니다. 파일은 root 소유에 모드 `0400`이고(1단계는 root로 실행됩니다), 역할의 대상 경로에 `subPath`로 읽기 전용 마운트됩니다. `fs_group`을 주면 kubelet이 파일을 그 그룹의 `0440`으로 바꿉니다. 볼륨이 선택 사항이 아니므로 Secret이나 키가 없으면 Pod가 시작되지 않습니다. kubelet은 Pod 샌드박스를 만들고 이미지를 받기 전에 볼륨을 마운트하며, 볼륨과 샌드박스 준비가 끝날 때까지 Pod의 `PodReadyToStartContainers` 조건을 `False`로 보고합니다. Secret 마운트가 있는 1단계에서 실행기는 조건이 `False`인 것을 처음 본 때부터 `timeouts.mount`(기본 120초)를 셉니다. 조건의 `lastTransitionTime`은 API 서버의 시계 기준이므로 쓰지 않습니다. 스케줄을 기다리는 Pod에는 아직 이 조건이 없으므로 그 대기 시간은 세지 않습니다. `timeouts.mount`가 지나도 조건이 `False`이면 실행기는 1단계를 `start_error`(`RunResult.stages["stage1"].start_error`)로 포기합니다. 메시지는 `Kubernetes: the Pod did not start in time (mount problem:`으로 시작하며, Secret이나 그 키가 없을 수도 있고 작업 공간 클레임 같은 다른 볼륨이나 Pod 샌드박스가 느릴 수도 있다고 알립니다. 역할 이름만 나오고 Secret 이름이나 키는 나오지 않으며, 역할은 원인이 아니라 확인할 후보로 적습니다. 그 뒤 2단계는 1단계가 시작되지 못한 다른 경우와 똑같이 실행됩니다. 작업 공간 클레임을 연결하거나 마운트하는 동안과 네트워크 샌드박스를 만드는 동안에도 이 조건은 `False`이므로, `ReadWriteOnce` 클레임이 붙은 노드와 다른 노드에 1단계가 배치되면 Secret에 문제가 없어도 120초를 넘길 수 있습니다. 그런 클러스터에서는 정책의 `timeouts.mount`를 늘립니다. 조건이 `True`가 된 뒤의 이미지 받기에는 별도 제한인 `timeouts.pull`이 적용되고, 이때의 시작 오류는 `(image problem)`으로 끝납니다. 이 조건을 보고하지 않는 클러스터(1.29보다 앞선 Kubernetes(1.29부터 기본으로 켜짐), 또는 `PodReadyToStartContainersCondition` 기능 게이트를 끈 경우)에서는 시작하지 못한 다른 Pod와 마찬가지로 `timeouts.pull`까지 기다립니다. 실행 계획, 소스 복원, 2단계는 이 볼륨을 마운트하지 않습니다. Secret은 실행기가 아니라 kubelet이 마운트하고 실행기는 Secret을 읽지 않으므로, [쿠버네티스 준비](#쿠버네티스-준비)의 Role에 `secrets` 권한을 더할 필요가 없습니다. Pod에는 서비스 계정 토큰도 없습니다. Job에는 환경변수의 `SecretRef`와 마찬가지로 Secret 이름과 키가 적힙니다. 값은 실행기를 거치지 않으며, 오류 메시지에는 역할 이름만 나옵니다.

Docker에서는 호출자 마운트에 Secret을 지정한 정책을 컨테이너를 시작하기 전에 `PolicyError`로 거부합니다. Docker에는 마운트할 Secret 저장소가 없어서, 실행기가 값을 데몬이 읽을 수 있는 파일에 써야 합니다. 그것이 Secret 원본으로 피하려는 복사입니다. Docker에서는 작업 공간 경로를 줍니다.

### 이미지 스캔의 레지스트리 인증 정보

`run_image_scan`은 엔진 컨테이너 안에서 레지스트리의 이미지를 읽습니다. 두 백엔드 모두 syft와 Trivy가 직접 이미지를 받으며, Docker 소켓은 마운트하지 않습니다. 로그인이 필요한 레지스트리라면 `caller_mounts`의 `registry-auth` 역할에 Docker 설정 파일(`auths` 객체가 있는 `config.json`)을 작업 공간 경로나 `SecretRef`로 줍니다. 실행기는 이 파일을 이미지 컨테이너에만 `/bomlens-settings/registry/config.json`으로 읽기 전용 마운트하고(소스 스캔에는 마운트하지 않습니다), `BOMLENS_REGISTRY_AUTH_FILE`을 그 경로로 정합니다. 인증 정보는 환경 변수, Job, 컨테이너 설정 어디에도 값으로 들어가지 않습니다. 엔진은 파일을 검사한 뒤 이미지를 읽는 작업에만 그 폴더를 `DOCKER_CONFIG`로 넘기고, 매니페스트의 `caller_config`에 적용 여부와 호스트를 적습니다([레지스트리 인증 정보](engine-contract.ko.md#레지스트리-인증-정보)). `credsStore`나 `credHelpers`가 있는 파일은 거부합니다. 이미지에는 실행할 자격 증명 도우미가 없기 때문입니다.

기존 이미지 풀 Secret(유형 `kubernetes.io/dockerconfigjson`)은 이 파일을 `.dockerconfigjson` 키에 담고 있으므로, 그 키를 지정합니다.

```json
"caller_mounts": {
  "registry-auth": {"secret": {"name": "registry-pull", "key": ".dockerconfigjson"}}
}
```

Python에서는 `SecretRef("registry-pull", ".dockerconfigjson")`입니다. 파일을 다른 키에 둔 Secret이라면 그 키를 지정해도 됩니다. `kubernetes.io/dockercfg` Secret(`.dockercfg` 키, `auths` 객체가 없는 옛 형식)은 `registry-auth-no-auths`로 거부합니다. 이미지 스캔은 `uid`로 실행되는데, kubelet은 Secret 파일을 root용으로 만들고 Pod에 `fsGroup`이 있을 때만 그룹에도 읽기 권한을 줍니다. 그래서 `registry-auth`를 `SecretRef`로 주려면 정책의 `kubernetes` 객체에 `fs_group`을 정해야 하며, 없으면 Job을 만들기 전에 이미지 스캔을 `PolicyError`로 거부합니다. Pod의 컨테이너는 이 그룹을 보조 그룹으로 받으므로 어떤 그룹이든 되지만, 스캔의 `gid`를 그대로 쓰는 것이 간단합니다.

```json
{
  "uid": 1000, "gid": 1000,
  "kubernetes": {"namespace": "scan", "fs_group": 1000},
  "caller_mounts": {
    "registry-auth": {"secret": {"name": "registry-pull", "key": ".dockerconfigjson"}}
  }
}
```

이때 파일은 그 그룹의 `0440`이 됩니다. `fs_group`은 실행기가 만드는 모든 Pod에 적용되며 소스 스캔의 Pod도 같습니다. kubelet은 그룹 변경을 지원하는 볼륨에서만 볼륨의 그룹을 바꾸고, `hostPath` 작업 공간은 그대로 둡니다. 작업 공간 경로로 준 파일에는 `fs_group`이 필요 없습니다. 마운트 방식은 [Secret에서 받는 설정 파일](#secret에서-받는-설정-파일)과 같습니다. Secret이나 키가 없으면 Pod가 시작하지 못하고, `timeouts.mount`가 지나면 `registry-auth`를 밝힌 `mount problem` 시작 오류와 함께 `EngineWroteNoResult`를 냅니다. Docker에서는 Secret을 거부하며, 작업 공간 경로의 파일은 `uid`가 읽을 수 있어야 합니다.

실행기는 작업 공간 경로로 준 파일의 인증 정보를 `on_log`로 넘기는 줄에서 가립니다([1단계 로그](#1단계-로그) 참고). Secret은 실행기가 읽지 않으므로, 엔진 자체 규칙 외에도 가리고 싶은 값은 `log_mask_values`에 적습니다. `require_caller_config`를 켜면 적용되지 않은 파일은 스캔을 실패시키고, 엔진이 실행을 실패시키지 않았는데 파일을 적용했다고 보고하지 않으면(계약 1.6.0보다 오래된 엔진) `ContractError`를 냅니다.

### 소스 일치 검토

아직 릴리스되지 않았습니다. 소스 일치, `match_decisions`, `--match-decisions`는 다음 릴리스에 들어가며, 그 엔진 이미지는 계약 `1.7.0`을 씁니다. v1.19.0의 실행기에는 없습니다.

소스 스캔의 2단계는 CLI의 `--identify-vendored`처럼 트리 안에 복사해 넣은 오픈소스를 SCANOSS로 찾을 수 있습니다([엔진 계약](engine-contract.ko.md#소스-일치-검토)). `stage2_env`에서 `IDENTIFY_VENDORED`를 `true`로 정합니다. `SCANOSS_SNIPPETS`를 켜면 스니펫 매칭도 하고, `BOMLENS_KEEP_MATCHES`를 켜면 검토 파일을 남깁니다. 매니페스트는 검토 파일 출력에 `sensitive`를 붙입니다. 소스 일치는 소스 파일의 지문을 매칭 서비스에 보내므로 정책에 `stage2_network`가 있어야 하며, 없으면 정책을 `PolicyError`로 거부합니다. 이미지 스캔은 이 값들을 받지 않습니다.

자체 설치한 매칭 서비스의 키와 주소인 `SCANOSS_API_KEY`, `SCANOSS_API_URL`은 `SecretRef`로만 받으므로 두 값 모두 Job에 적히지 않습니다. 쿠버네티스에서는 Job이 `secretKeyRef`로 Secret 키를 가리키고, Docker에서는 다른 `SecretRef`와 같이 컨테이너를 만들 때 실행기가 `BOMLENS_SECRET_<N>_<K>`에서 값을 읽습니다.

```json
"stage2_network": true,
"stage2_env": {
  "IDENTIFY_VENDORED": "true",
  "SCANOSS_SNIPPETS": "true",
  "BOMLENS_KEEP_MATCHES": "true",
  "SCANOSS_API_KEY": {"secret": {"name": "scan-scanoss", "key": "api-key"}},
  "SCANOSS_API_URL": {"secret": {"name": "scan-scanoss", "key": "api-url"}}
},
"caller_mounts": {
  "scanoss-version-index": "/workspace/review/versions.sqlite3"
}
```

앞선 검토는 파일 두 개로 2단계에 넘깁니다.

- 판정 파일([`schemas/match-decisions-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/match-decisions-1.json))은 스캔마다 넘기는 인자입니다. `run_source_scan`의 `match_decisions`나 `bomlens-runner source`의 `--match-decisions`로 줍니다. 작업 공간 루트 아래 경로나 파일의 바이트를 받으며, `IDENTIFY_VENDORED` 없이 주거나 정책에 `uid`가 없으면 거부합니다. 실행기는 이미지 자체 사용자를 알 수 없기 때문입니다. 실행기는 컨테이너를 하나도 띄우기 전에 이 값을 검사합니다. 일반 파일이 아니거나 경로에 심볼릭 링크가 있거나 다른 이름(하드 링크)이 있는 파일, 8 MiB를 넘거나 UTF-8이 아니거나 객체로 된 JSON 배열이 아닌 파일이나 바이트는 `PolicyError`로 거부합니다. 판정 하나하나의 뜻은 엔진이 검사합니다. 실행기는 검사한 바이트를 `scan_dir/bomlens/inputs/match-decisions.json`에 모드 `0600`으로 쓰고, 2단계를 실행하는 사용자인 `uid`(와 `gid`)에게 소유권을 넘깁니다. 소유자를 바꾸려면 실행기가 root로 실행되어야 합니다. Docker의 사용자 네임스페이스 재매핑이나 rootless Docker에서는 컨테이너 안의 `uid`가 호스트의 같은 사용자가 아니어서 2단계가 복사본을 읽지 못합니다. 이때 엔진은 판정을 적용하지 못했다고 보고하고 실행기는 `ContractError`를 냅니다. 실행기가 `uid`와 다른 사용자로 실행되면서 소유자를 바꿀 수 없으면, 컨테이너를 띄우기 전에 `PolicyError`로 거부합니다. 실행기는 그 사본을 `/vendored-in/decisions.json`에 읽기 전용으로 마운트하므로, 스캔 도중 원래 파일이 바뀌어도 어느 컨테이너에도 닿지 않습니다. `RunResult.match_decisions_sha256`은 사본의 sha256입니다. 엔진은 파일의 sha256, 크기, 적용 여부를 매니페스트의 `vendored` 단계에 적고([단계](engine-contract.ko.md#단계)), 적용하지 못한 파일이 있으면 그 단계를 `degraded`와 `not_applied`로 남깁니다. 엔진이 적은 sha256이 실행기의 값과 다르거나, 계약 1.7.0 이상의 엔진이 `vendored` 단계를 `ok`로 두면서 파일을 적용했다고 적지 않으면 실행기는 `ContractError`를 냅니다.
- 스니펫 버전 색인(SQLite 파일)은 `SCANOSS_SNIPPETS`와 함께 쓰며, `caller_mounts`의 `scanoss-version-index` 역할에 작업 공간 경로로만 줍니다(`SecretRef`를 주거나 `IDENTIFY_VENDORED` 없이 주면 거부합니다). 크기가 클 수 있어 복사하지 않고 `/vendored-in/versions.sqlite3`에 그대로 읽기 전용으로 마운트합니다. 실행기는 다음 조건을 모두 갖춘 파일만 받고, 나머지는 `PolicyError`로 거부합니다. 경로에 심볼릭 링크가 없고 다른 이름(하드 링크)도 없는 일반 파일이어야 합니다. 소스 트리, `scan_dir/bomlens/`, 1단계 역할의 모든 `caller_mounts` 경로 밖에 있어야 합니다(1단계는 root로 실행되어 `cache-maven`, `cache-gradle` 등에 쓸 수 있습니다). 파일 모드로 2단계 사용자가 읽을 수 있어야 합니다. 파일 소유자가 `uid`면 소유자 권한을, 그룹이 `gid`면 그룹 권한을, 그 밖에는 다른 사용자 권한을 봅니다. `uid`가 없으면(이미지 자체 사용자) 누구나 읽을 수 있는 파일만 통과하며, `fs_group` 같은 보조 그룹은 셈하지 않습니다. 실행기는 검사할 때 파일의 장치, inode, 크기, 수정 시각, 변경 시각(ctime)을 적어 두고, 2단계를 만들기 직전에 다시 비교합니다. 그 사이에 파일이 바뀌거나 링크로 바뀌었거나 다른 이름이 생겼거나 내용이 쓰였으면 거부합니다. 크기와 수정 시각을 되돌려도 변경 시각은 되돌릴 수 없으므로 잡힙니다. 마지막 비교와 컨테이너 생성 사이의 짧은 순간에 생긴 변경은 잡지 못하므로, 호출자만 쓸 수 있는 곳에 파일을 둡니다.

`SCANOSS_DECISIONS`와 `SCANOSS_VERSION_INDEX`는 실행기가 위 경로로 정하며, 정책에 이 값을 주면 거부합니다. 이 값들을 하나도 켜지 않으면 2단계는 위의 어느 것도 받지 않고, 결과와 매니페스트도 예전과 같습니다.

준비할 것은 다음과 같습니다.

- 쿠버네티스에서는 `stage2_network`를 켠 2단계에 `egress` 라벨이 붙습니다. 이 라벨의 NetworkPolicy가 매칭 서비스에 닿아야 합니다. 사내 서비스라면 클러스터의 사설 대역 전체가 아니라 그 서비스의 주소만 허용합니다.
- 쿠버네티스에서는 실행기가 Secret 값을 볼 수 없으므로 `on_log`로 넘기는 줄에서 키와 주소를 가리지 못합니다. 두 값과 주소의 호스트를 `log_mask_values`에 적습니다. 엔진은 매칭 서비스에 관한 경고에 호스트를 찍습니다.
- Docker에서는 실행기가 얻은 값과 주소의 호스트를 가리며, 호스트는 IDNA(퓨니코드) 형태도 가립니다([1단계 로그](#1단계-로그) 참고). 컨테이너가 있는 동안에는 값이 컨테이너 설정에 들어 있어, 데몬에서 `docker inspect`를 실행할 수 있는 사람은 값을 읽을 수 있습니다. `NVD_API_KEY`와 같습니다.
- 매니페스트에는 매칭 서비스의 주소를 적지 않습니다. 다만 `BOMLENS_KEEP_MATCHES`가 남기는 원본 결과(`_vendored_raw.json`, 역할 `vendored.raw`, `sensitive` 표시)는 서비스의 응답을 그대로 담으므로 `file_url` 값에 서비스 주소가 들어 있을 수 있습니다. 주소를 보여도 되는 곳에만 넘깁니다.

## 일치 검토 실행

아직 릴리스되지 않았습니다. `run_match_review`, 동작별 함수, `bomlens-runner review`, `RunResult`의 `review` 모드는 다음 릴리스에 들어가며 그 엔진 이미지(계약 `1.7.0`)가 필요합니다. v1.19.0의 실행기에는 없습니다.

`run_match_review`는 일치 파일을 남긴 소스 스캔(`IDENTIFY_VENDORED`와 `BOMLENS_KEEP_MATCHES`, [소스 일치 검토](#소스-일치-검토))이 끝난 뒤, 그 결과를 대상으로 소스 일치 검토 동작 하나를 실행합니다. 엔진 이미지의 컨테이너 하나(`MODE=REVIEW`, [엔진 계약](engine-contract.ko.md#검토-모드))를 `engine-review` 레이블로 실행합니다. 네트워크가 없고 루트 파일시스템은 읽기 전용이며, 정책의 `uid`로 최대 `timeouts.review`초(기본 300초) 동안 돕니다. 호출할 때마다 컨테이너 하나를 쓰므로, 판정할 때마다 상태가 필요한 프로그램은 매번 판정 파일 전체를 주고 `state`를 호출합니다. `run_apply_decisions`, `run_review_state`, `run_validate_decisions`, `run_carry_decisions`는 동작이 각각 `apply`, `state`, `validate`, `carry`인 `run_match_review`이며, 해당 동작이 쓰는 인자만 받습니다. `run_apply_decisions`와 `run_validate_decisions`는 `decisions`가 필요하고, `run_review_state`는 `decisions`를 선택으로 받으며, `run_carry_decisions`는 `previous_decisions`와 `carry_source_id`가 필요하고 `decisions`를 선택으로 받습니다. 네 함수 모두 `run_match_review`와 같이 `scan_id`, `scan_dir`, `result_dir`, `on_log`, `cancel`을 받습니다.

```python
from bomlens_runner import read_output, run_match_review

review = run_match_review(policy, backend, action="state", scan_id="a1b2c3-r1",
                          scan_dir=Path("/workspace/a1b2c3"), result_dir=result.output_dir,
                          decisions=Path("/workspace/a1b2c3/decisions.json"))
state = read_output(review.output_dir, review.manifest.output("match-review.state")).document
```

| 동작 | 받는 값 | 돌려주는 것(역할) |
|---|---|---|
| `apply` | `decisions` 필수 | 판정을 반영한 스캔의 SBOM(`sbom.cyclonedx.reviewed`)과 남은 항목 수(`match-review.counts`) |
| `state` | `decisions` 선택(없으면 아무 판정도 하기 전의 상태) | 모든 항목의 상태(`match-review.state`) |
| `validate` | `decisions` 필수 | 첫 오류에서 멈추지 않고 모든 항목을 위치와 고정 코드로 검사한 결과(`match-review.validation`) |
| `carry` | `previous_decisions`(이전 스캔의 판정)와 `carry_source_id` 필수, `decisions`(이번 스캔의 판정) 선택 | `carried_from`이 붙은 넘겨받은 항목과, 넘겨받지 못한 모든 항목과 사유 코드(`match-review.carry`) |

| 인수 | 뜻 |
|---|---|
| `action` | `apply`, `state`, `validate`, `carry` 중 하나(`REVIEW_ACTIONS`) |
| `scan_id` | 스캔과 같습니다. 실행기는 같은 id로 이전에 호출했다가 남은 것을 지우므로, 검토마다 따로 id를 줍니다. id가 다른 검토는 동시에 실행할 수 있습니다 |
| `scan_dir` | 작업 공간 루트 아래의 폴더. 실행기는 검토 파일을 `scan_dir/bomlens-review/<scan_id>/`에 두고 그 폴더를 새로 만들므로, id가 다른 검토는 서로의 파일을 건드리지 않습니다. 스캔의 `scan_dir`를 그대로 써도 되며, 그 안의 `bomlens/`는 건드리지 않습니다 |
| `result_dir` | 스캔의 출력 폴더(`run_source_scan`이 돌려준 `RunResult.output_dir`). 작업 공간 루트 아래에 있고 경로에 심볼릭 링크가 없어야 합니다. `scan_dir/bomlens-review/` 안에 있거나 그 폴더를 담고 있으면 거부합니다 |
| `decisions`, `previous_decisions` | 작업 공간 경로나 바이트. `match_decisions`와 같은 방식으로 검사합니다. `validate`에서는 파일만 검사합니다(작업 공간 아래의 일반 파일, 링크 없음, 8 MiB 이하). UTF-8이 아니거나 JSON이 아니거나 목록이 아닌 파일은 엔진이 검증 문서의 `file_error`로 알립니다 |
| `carry_source_id` | `carry` 전용. 영문자, 숫자, `.`, `_`, `:`, `-` 1~200자이며 `carried_from`에 적힙니다 |
| `on_log`, `cancel` | 스캔과 같습니다 |

실행기는 스캔의 매니페스트를 읽고, 다음 경우에 `ContractError`로 거부합니다. 계약 1.7.0보다 이전인 경우, 소스 스캔의 결과가 아닌 경우(`input.kind`가 `source`가 아님), 검토 입력을 하나의 접두어로 된 `<prefix>_bom.json`, `<prefix>_vendored_raw.json`, `<prefix>_vendored_review.json`이 아닌 다른 파일로 적은 경우입니다. 동작에 필요한 출력은 `read_output`으로 읽으므로, 크기나 sha256이 매니페스트와 다르거나 링크인 파일은 컨테이너를 시작하기 전에 거부됩니다. 정책에 `uid`가 없거나 `uid`가 0이면 `PolicyError`로 거부합니다. `vendored.raw`가 없는 스캔(`apply`)이나 `match-review.queue`가 없는 스캔(`state`, `carry`)은 `PolicyError`로 거부합니다. `validate`는 목록이 있으면 `applies`를 위해 함께 받습니다. 실행기는 검사한 바이트와 판정 파일을 `scan_dir/bomlens-review/<scan_id>/inputs/`에 정해진 이름과 모드 `0600`으로 쓰고, 스캔의 판정 파일 사본처럼 `uid`에게 넘깁니다(실행기는 root나 `uid`로 실행합니다). 그 폴더는 읽기 전용으로 마운트하며 엔진은 다른 경로를 읽지 않습니다. 출력은 `RunResult.output_dir`(`scan_dir/bomlens-review/<scan_id>/out/`)에 모드 `0600`으로 있으며 `read_output`으로 읽습니다. `match-review.state`와 `match-review.carry`에는 `sensitive` 표시가 붙습니다.

실행기는 검토의 매니페스트가 다음 중 하나이면 `ContractError`를 냅니다. 계약 1.7.0보다 이전인 엔진(`MODE=REVIEW`가 없는 이미지)이 쓴 경우, `MODE=REVIEW`로 쓰지 않은 경우, `match-<action>` 단계가 없는 경우(실행이 실패했을 때는 제외), 그 단계에 실행기가 준 것과 다른 판정 파일이 적힌 경우, 단계가 `ok`인데 동작의 출력이 없는 경우입니다. 스캔에 해당하는 판정이 하나도 없는 `apply`는 단계가 `skipped`(`no_match`), 실행이 `succeeded_degraded`이며 검토한 SBOM을 쓰지 않습니다. 검토는 스캔 자신의 결과를 바꾸지 않습니다.

## 1단계 로그

실행기는 1단계 출력의 끝부분을 출력 폴더의 `bomlens-stage1.log`에 씁니다. 마지막 2 MiB를 그 안의 첫 온전한 줄부터 씁니다. 2단계는 이 파일로 실패 사유를 판단하고, 파일은 결과와 함께 보관됩니다. 실행기는 줄마다 보관하기 전, 그리고 `on_log`에 넘기기 전에 가리므로, 가리지 않은 사본은 어디에도 쓰지 않습니다. 2 MiB로 자르는 일은 가린 뒤에 하므로 값의 일부나 `***`의 일부가 남지 않습니다. 단계의 `start_error`와 "stage 1 did not start" 줄도 같습니다. 백엔드는 출력을 64 KiB씩 읽고, 더 긴 줄은 가리기 전에 1 MiB 안팎까지 이어 붙입니다. 그보다 긴 줄은 1 MiB 안팎의 조각으로 넘기며, 자르는 자리 근처에 공백이나 탭이 있으면 그 뒤에서 자릅니다. 이렇게 잘린 자리에 걸친 값과 두 줄에 걸쳐 나뉜 값은 찾지 못합니다. 다음을 `***`로 바꿉니다.

- `log_mask_values`의 값. 줄 안 어디에 있든, 대소문자가 섞여 있어도 찾습니다. URL 값이면 다음 형태도 가립니다. `sparse+` 접두가 붙은 것과 없는 것, 끝의 `/`가 있는 것과 없는 것, 스킴의 기본 포트(`https`는 `:443`, `http`는 `:80`)가 붙은 것과 없는 것(다른 포트는 다른 주소로 봅니다), 사용자 이름과 비밀번호가 있는 것과 없는 것, 그리고 `user:password` 부분과 비밀번호만입니다. 다른 저장소와 로컬 폴더(`node_modules/npm`)에도 같은 경로가 있으므로 호스트 없이 경로만 가리지는 않습니다. 값은 줄바꿈 없이 4~4096자여야 하고 최대 256개입니다. 이를 어긴 정책은 `PolicyError`로 거부하며, 오류 메시지에 값을 보여 주지 않습니다. 먼저 이 형태들이 일치하는 자리를 모두 찾고, 겹치거나 맞닿은 자리를 하나로 합친 뒤 합친 자리마다 `***` 하나로 바꿉니다. 그래서 값이 겹쳐도 뒷부분이 남지 않습니다(`abcd-1234`와 `1234-secretvalue`가 있으면 `abcd-1234-secretvalue`는 `***`이 됩니다). 경로에 토큰이 들어 있으면(`https://host/t/TOKEN/npm/`) 경로나 토큰도 따로 값으로 넣습니다. 그렇지 않으면 경로만 찍힌 곳은 가려지지 않습니다. `PIP_EXTRA_INDEX_URL`처럼 공백으로 구분한 여러 URL을 담은 설정은 URL마다 값 하나로 나눠 넣습니다. 문자열 전체를 한 값으로 넣으면 전체가 그대로 찍힌 곳만 가려집니다.
- 작업 공간 경로로 준 `caller_mounts` 설정 파일 안의 자격 증명 값. 실행기가 직접 읽으며, 1 MiB가 넘는 파일과 링크는 읽지 않고, `gradle-init` 폴더는 이름순으로 처음 64개 파일만 읽습니다. `settings.xml`과 `settings-security.xml`에서는 `<password>`, `<passphrase>`, `<master>`, `<token>`, `<secret>` 요소의 내용과, 이름이 자격 증명을 뜻하는(`Authorization`, `Private-Token`, `X-Api-Key`, `X-JFrog-Art-Api`) `<httpHeaders>` 속성의 `<value>`를 읽습니다. `gradle.properties`와 init 스크립트에서는 키 이름이 자격 증명을 뜻하는 속성이나 대입의 값을 읽습니다. 키 어디에든 `Password`, `Passwd`, `Pwd`, `Token`, `Secret`, `Credential`, `Auth`가 든 경우(`keystorePassword`), 키가 `Pass`나 `Pw`로 끝나는 경우(`repoPass`, `nexusPw`), 키가 `Api`, `Access`, `Secret`, `Private`, `Auth` 뒤의 `Key`로 끝나는 경우(`artifactoryApiKey`, `signing.secretKey`, `AWS_ACCESS_KEY`)입니다. `sonar.projectKey`, `signing.keyId`, `signing.key`, 키스토어 경로는 읽지 않습니다. 이름 끝만 자격 증명과 같은 설정(true나 false가 아닌 값을 가진 `bypass` 등)도 가려지지만, 로그에서 그 값이 가려질 뿐 다른 영향은 없습니다. npm 사용자 설정(`npm-userconfig`)에서는 `//host/` 접두어가 있든 없든 `_authToken`, `_auth`, `_password`의 값을 읽고, `_auth`와 `_password` 값을 base64로 풀어 낸 값(`user:password`와 비밀번호만)도 읽습니다. 이미지 스캔의 Docker 설정 파일(`registry-auth`)에서는 `auths` 항목마다 `auth` 값과 그것을 풀어 낸 값(`user:password`와 비밀번호만), `password`, `identitytoken`, `registrytoken`을 읽습니다. 키는 대소문자와 상관없이 맞추고, 같은 키가 두 번 나오면 두 값을 모두 읽습니다. 다른 곳에서 읽어 오는 값(`System.getenv(...)`, `${...}`), 예/아니요 값, 4자보다 짧은 값은 쓰지 않습니다.
- 위 값들의 URL 인코딩 형태(`%40`, 공백 대신 `+`)와 JSON 이스케이프 형태. base64 같은 다른 인코딩으로 찍힌 값은 찾지 못합니다.
- Docker에서는 `SecretRef`로 준 `stage1_env`, `stage2_env`, `image_env` 값. 백엔드의 `secrets` 함수로 값을 얻습니다. `SCANOSS_API_URL`은 엔진이 찍는 형태의 호스트도 가립니다(소문자, 스킴의 기본 포트가 아니면 포트를 붙인 것과 포트를 뺀 것, ASCII가 아닌 호스트는 IDNA(퓨니코드) 형태까지). 호스트가 4자 이상일 때만 가립니다.
- 그다음 엔진 자체 로그 가리기 규칙이 바꾸는 것. URL의 사용자 이름과 비밀번호(`https://***@host/`), `Authorization` 헤더 값과 `Bearer`, `Basic` 자격 증명, 이름에 `token`, `password`, `passwd`, `secret`, `api-key`, `_auth`가 든 항목의 값(npm `_authToken`, `mavenPassword=`), `<password>`, `<passphrase>`, `<token>`, `<secret>` 요소의 내용입니다.

실행기는 값의 각 형태에서 가장 긴 ASCII 영문자와 숫자의 연속 부분(URL 형태 대부분은 호스트)이 줄에 있을 때만 그 형태를 찾습니다. 그래서 줄 하나를 처리하는 시간은 전체 값 개수가 아니라 그 줄과 글자가 겹치는 값의 개수에 따라 늘어납니다. 같은 호스트의 URL 값 256개로 잰 결과, 보통 길이의 줄은 0.1 ms 안팎, 그 호스트가 든 1 MiB 줄은 1초 안팎이 걸렸습니다. 한 값이 계속 되풀이되는 1 MiB 줄도 비슷합니다.

쿠버네티스에서는 실행기가 Secret 값을 볼 수 없습니다(kubelet이 마운트하거나 환경 변수로 넣습니다). 그래서 환경 변수의 `SecretRef` 값과 Secret에서 마운트한 설정 파일의 내용은 `log_mask_values`에도 넣어 주지 않으면 값으로 가려지지 않고, 위의 엔진 자체 규칙만 적용됩니다. Secret을 직접 읽을 수 없는 호출자는 이 값을 넘길 수 없습니다. 이 값은 실행기 프로세스에만 있고 1단계에 넘기거나 Job에 적지 않습니다. 정책 파일에서는 `log_mask_values` 항목을 `{"env": "NAME"}`으로 써서 실행기의 환경 변수 `NAME`에서 읽게 할 수 있으므로, 파일에 값을 적지 않아도 됩니다. `NAME`이 설정되어 있지 않으면 `PolicyError`로 거부합니다.

## 무엇을 검사하나

실행 계획에서는 다음을 거부합니다.

- 다른 계약 이름이나 주 버전
- `generate`, `postprocess` 순서가 아닌 단계
- 다이제스트로 고정되지 않았거나 허용 저장소 밖에 있는 1단계 이미지, 설정과 다른 2단계 이미지
- 모르는 마운트 역할이나 그 단계에 맞지 않는 역할
- 시스템 폴더, `/`, `/tmp`나 `/trivy-db` 아래(문서에 적은 예외 제외), `/vendored-in` 아래, `..`가 들어간 마운트 대상
- `bomlens-plan/` 밖의 계획 파일, 필수로 표시된 호출자 역할
- 숫자가 아닌 사용자, 셸이 아닌 진입점, 필수 값이 빠진 2단계 환경변수

허용 목록에 없는 환경변수 이름은 버리고 `RunResult.dropped_plan_env`에 남깁니다.

결과 매니페스트에서는 다음을 거부합니다.

- 심볼릭 링크이거나 4 MiB를 넘는 파일
- 다른 계약 이름이나 주 버전
- 모르는 실행 상태나 단계 상태
- 성공으로 기록됐는데 종료 코드가 0이 아닌 실행
- `required`나 `entries`가 없는 `caller_config`, `role`이나 `status`가 없는 항목

출력 파일은 경로가 단순한 파일 이름이 아니거나, 256 MiB를 넘거나, 크기나 sha256이 매니페스트와 다르면 거부합니다. 모르는 단계 id, 사유, 역할, `caller_config` 상태는 그대로 둡니다.

## 쿠버네티스 준비

실행기는 Job만 만듭니다. 클러스터 쪽에서 준비할 것은 다음과 같습니다.

- 1단계를 허용하는 Pod Security 수준의 네임스페이스. 1단계는 의존성 해석기가 패키지를 설치하고 lock 파일을 쓰기 때문에 root(`0:0`)로 실행되며, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`를 가집니다. `baseline`은 이를 허용하고 `restricted`는 허용하지 않습니다. 나머지 컨테이너는 정책의 비root 사용자로 실행되고 capability를 모두 뺍니다.
- 실행기 서비스 계정의 Role: `jobs`(create, get, list, delete), `pods`(get, list, delete), `pods/log`(get). `SecretRef`로 준 Secret은 실행기가 아니라 kubelet이 읽으므로 `secrets` 권한은 필요 없습니다.
- 작업 공간 클레임(실행기와 Job이 다른 노드에 놓일 수 있으면 `ReadWriteMany`)과 Trivy 데이터베이스 클레임
- 클러스터가 요구하는 Pod 설정은 정책의 `kubernetes` 객체에 둡니다: `service_account`, `image_pull_secrets`, `node_selector`, `tolerations`, `priority_class`, `fs_group`, `host_aliases`(`{"ip": ..., "hostnames": [...]}` 목록이며 모든 Pod에 들어갑니다).
- 아래 라벨로 Pod를 고르는 NetworkPolicy. 실행기는 NetworkPolicy를 만들지 않으므로 그 권한이 필요 없습니다.

`KubernetesOptions`에는 위의 Pod 설정과 `namespace`, `workspace_claim`, `trivy_db_claim`, `grype_db_claim` 외에 다음 옵션이 있습니다(정책 파일은 클레임을 `workspace`, `trivy_db`, `grype_db`에서 채웁니다).

| 옵션 | 뜻 |
|---|---|
| `request_cpu`, `request_memory` | 모든 컨테이너의 리소스 요청(기본값 `100m`, `512Mi`). 한도는 정책의 `limits`에서 옵니다 |
| `ttl_after_finished` | 끝난 Job을 Kubernetes가 지우기까지의 초(600) |
| `poll_interval` | 상태 확인 간격 초(1) |
| `delete_grace` | Job을 지울 때 Pod가 멈추도록 주는 초(30) |
| `log_grace` | 끝난 컨테이너의 마지막 로그 줄을 실행기가 기다리는 초(60) |
| `api_patience` | Kubernetes API가 답하지 않을 때 실행기가 계속 물어보는 초. 넘으면 `BackendUnavailable`로 포기합니다(120) |
| `reset_ownership` | `True`(기본값)이면 소스 스캔이 끝날 때 한 번, 실패하거나 취소된 경우에도, 짧은 컨테이너를 실행해 출력과 소스 파일을 `uid`:`gid` 소유로 되돌립니다. 정책에 `uid`가 없으면 실행하지 않습니다 |

| 라벨 | 값 |
|---|---|
| `app.kubernetes.io/part-of` | `bomlens-engine` |
| `app.kubernetes.io/component` | `engine-plan`, `engine-stage1`, `engine-restore`, `engine-stage2`, `engine-image`, `engine-chown`, `engine-review` |
| `bomlens.engine/network` | 1단계와 이미지 스캔(그리고 `stage2_network`를 켠 2단계)은 `egress`, 나머지는 `none` |
| `bomlens.engine/scan` | 스캔 id |

`bomlens.engine/network: none`에는 모든 통신을 막는 정책을, `egress`에는 DNS와 클러스터 사설 대역을 뺀 인터넷만 허용하는 정책을 걸면 CLI와 같은 네트워크 조건이 됩니다. NetworkPolicy를 실제로 적용하는 CNI가 필요합니다. 모든 Pod는 seccomp 프로필 `RuntimeDefault`, 서비스 계정 토큰 없음, 서비스 링크 없음, 읽기 전용 루트 파일시스템, `/tmp`의 `emptyDir`로 실행됩니다. 쿠버네티스에는 Pod 단위 프로세스 수 제한이 없으므로 `limits.pids`는 노드에 `podPidsLimit`이 설정된 경우에만 적용됩니다.

CI는 커밋에서 빌드한 이미지로 [kind](https://kind.sigs.k8s.io/) 클러스터에서 실행기를 돌립니다(`tests/test-engine-runner-kind.sh`). 소스 스캔, `maven-settings`, `gradle-properties`, `npm-userconfig`는 Secret에서, `gradle-init-script`는 작업 공간 경로에서 받는 소스 스캔, Secret 키가 없어 마운트 문제로 끝나는 소스 스캔, 취소한 스캔, 이미지 스캔, 다른 호스트용 인증 정보를 담은 이미지 풀 Secret에서 `registry-auth`를 받는 이미지 스캔(로그인이 필요한 레지스트리는 확인하지 않습니다), 그리고 위 두 정책 아래에서 네트워크 라벨이 동작하는지를 확인합니다.

## Docker 준비

`DockerBackend`는 같은 컨테이너를 `docker` CLI로, `DOCKER_HOST`가 가리키는 데몬에서 실행합니다. 컨테이너와 이미지 엔드포인트만 허용하는 소켓 프록시로 충분합니다. 실행기가 쓰는 명령은 `version`, `image inspect`, `pull`, `create`, `inspect`, `start`, `logs`, `kill`, `rm`, `ps`입니다.

`read_secret`은 Secret 값을 돌려주는 프로그램 자체 함수를 뜻합니다.

```python
from bomlens_runner.docker import DockerBackend, DockerOptions

backend = DockerBackend(DockerOptions(
    workspace="scan-workspace",         # subpath로 마운트하는 named volume
    trivy_db="scan-trivy",
    egress_network="scan-egress",       # 1단계와 이미지 스캔이 붙는 네트워크
    refuse_networks=("app-internal",),  # 옵션과 관계없이 붙지 않는 네트워크
    instance_labels={"example.com/instance": "prod"},
    secrets=lambda ref: read_secret(ref.name, ref.key),
))
```

| 옵션 | 뜻 |
|---|---|
| `volume_strategy` | `named`(기본값): 작업 공간과 Trivy 볼륨이 subpath로 마운트하는 Docker 볼륨이며, Docker API 1.45 이상이 필요합니다. `bind`: 호스트 폴더입니다(API 1.41 이상) |
| `workspace`, `trivy_db`, `grype_db` | 볼륨 이름, `bind`이면 절대 경로의 호스트 폴더. 정책의 `workspace.local_root`는 실행기가 같은 파일을 보는 위치입니다 |
| `egress_network` | `egress` 라벨이 붙은 컨테이너가 붙는 네트워크의 이름(id는 거부). `host`, `none`, `bridge`, `refuse_networks`, 워커 자신의 컨테이너가 붙은 네트워크는 거부합니다 |
| `worker_container` | 네트워크를 확인할 워커 자신의 컨테이너. 지정하지 않으면 컨테이너 안에서 돌 때 `HOSTNAME`으로 찾습니다 |
| `instance_labels` | 모든 컨테이너에 붙이고, 이전 시도가 남긴 컨테이너를 지울 범위를 이 설치로 좁히는 라벨 |
| `secrets` | 컨테이너를 만들 때 `SecretRef`를 값으로 바꾸는 함수 |
| `exit_grace` | 실행기가 컨테이너가 멈추기를 기다리는 초. 강제 종료 전과 후에 각각 적용합니다(30) |
| `reset_ownership` | `True`(기본값)이면 소스 스캔이 끝날 때 한 번, 실패하거나 취소된 경우에도, 짧은 컨테이너를 실행해 출력과 소스 파일을 `uid`:`gid` 소유로 되돌립니다. 정책에 `uid`가 없으면 실행하지 않습니다 |
| `docker` | 실행할 docker CLI(기본값 `docker`) |

컨테이너에 넘길 값은 명령줄에도, docker CLI의 환경에도 들어가지 않습니다. 소유자만 읽을 수 있는 env 파일에 적고, 컨테이너를 만든 직후 지웁니다. 컨테이너를 만든 뒤에는 데몬이 기록한 마운트와 설정을 요청한 것과 대조하고, 다르면 시작하지 않고 지웁니다. 모든 컨테이너에는 다음이 적용됩니다.

- `--security-opt no-new-privileges`
- `--cap-drop ALL`(root 컨테이너는 root용 capability만 추가)
- 추가 스왑 없는 메모리 제한, CPU 제한, 프로세스 수 제한
- 읽기 전용 루트(1단계는 `stage1_read_only_root`를 끄지 않은 경우)
- `egress` 라벨이 없으면 `--network none`
- 지워도 되는 시각을 담은 `bomlens.engine/deadline` 라벨

named volume은 `volume-nocopy`로 마운트하고, `/tmp`는 새로 만든 작업 공간 폴더입니다. `run`이 반환하면 컨테이너는 지워진 상태이고, 지우지 못하면 `ContainerStillRunning`을 던집니다.

`bomlens-runner` 명령은 정책 파일에 `docker` 객체가 있으면 Docker를 씁니다. 객체에는 위 옵션(`secrets` 제외)을 적습니다. `SecretRef` `{"secret": {"name": "proxy", "key": "url"}}`는 실행기 환경변수 `BOMLENS_SECRET_PROXY_URL`에서 읽습니다(이름과 키를 대문자로, 그 밖의 문자는 `_`로 바꿈). 이 변수들은 `docker` 명령에 넘기지 않습니다. Secret을 지정한 호출자 마운트는 Docker에서 거부합니다.

CI는 러너의 데몬에서 Docker 백엔드를 돌립니다(`tests/test-engine-runner-docker.sh`). 호스트 폴더와 named volume 각각으로 한 소스 스캔, 취소한 스캔, 1단계 도중 강제 종료한 실행기의 컨테이너를 나열하고 제거하는 경우, 이미지 스캔을 확인합니다.

## 강제 종료된 워커가 남긴 컨테이너 정리

실행기를 호출한 프로세스가 강제 종료되면(`SIGKILL`, 강제 시간 제한) 실행기의 제거 코드가 돌지 않아, 따라가던 컨테이너가 남습니다. 같은 `scan_id`로 다시 호출하면 그 컨테이너를 제거합니다. 나머지는 프로그램이 주기적으로 정리할 수 있습니다.

`scan_has_ended`는 스캔 id가 끝났는지 알려 주는 프로그램 자체 함수를 뜻합니다. 예제에는 `import time`이 필요합니다.

```python
import time

for c in backend.list_engine_containers():
    if c.deadline is None or c.deadline < time.time() or scan_has_ended(c.scan_id):
        backend.remove_engine_container(c.name)
```

`list_engine_containers(labels=None)`는 백엔드 범위 안의 엔진 컨테이너마다 `EngineContainer`를 돌려줍니다. 실행 중인지와 상관없이 모두 나열하며, 항목은 `name`, `scan_id`, `component`, `deadline`(유닉스 시각), `running`입니다. 플랫폼이 기록하지 않았거나 실행기가 쓰지 않는 형태로 기록된 값은 `None`입니다. Docker는 `instance_labels`가 붙은 컨테이너를, 쿠버네티스는 네임스페이스의 Job을 나열하고, 쿠버네티스의 deadline은 Job 시작 시각에 `activeDeadlineSeconds`를 더한 값입니다. `labels`로 범위를 더 좁힐 수 있습니다. 어느 컨테이너를 지울지는 프로그램이 판단합니다.

`remove_engine_container(name)`는 컨테이너 하나(Docker) 또는 Job과 그 Pod(쿠버네티스)를 제거하고, 사라진 것을 확인한 뒤 돌아오거나 `ContainerStillRunning`을 냅니다. 범위 안에 그 이름의 엔진 컨테이너가 없으면 아무것도 지우지 않고 `False`를 돌려줍니다. 쿠버네티스의 Job은 이 함수가 없어도 `activeDeadlineSeconds`에 끝나고, 그 뒤 `ttl_after_finished`초가 지나면 삭제됩니다.

## 버전

패키지 버전은 함께 나온 BomLens 릴리스의 버전과 같고, 그 릴리스의 이미지를 담고 있습니다. 명령에 `images`를 주지 않으면 이 이미지를 쓰고, 프로그램에서는 `release_images()`로 가져옵니다. 실행기는 자신이 만들어진 계약 주 버전(1)만 읽고 다른 주 버전은 거부합니다.
