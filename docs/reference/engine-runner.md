---
description: The Python package that runs the BomLens scan engine on Kubernetes or Docker for another program, following the engine contract.
---

# Engine runner

A program that uses BomLens as its scan engine can run the engine's containers itself, following the [engine contract](engine-contract.md), or call the engine runner. The runner is a Python package (`bomlens-runner`, standard library only, Python 3.10 or later) that does the part every such program would otherwise write:

- it runs `MODE=PLAN`, reads the execution plan and checks it against what it allows;
- it runs stage 1 and stage 2 as Kubernetes Jobs or Docker containers, passes stage 1's exit code, out-of-memory state and log to stage 2, and runs the source restore after a killed stage 1;
- it checks the result manifest and the output files it lists;
- it removes every Job and Pod before it returns.

The runner of a release knows that release's plan and manifest, so a program that moves to a new runner version gets the engine changes of that release without changing its own code.

## Installing

Since v1.15.1, each final release (`MAJOR.MINOR.PATCH`, not a pre-release tag) puts the package on PyPI with the release's version:

```bash
pip install bomlens-runner==<version>
```

Each release's notes list the SHA-256 of the published files and the image digests the package names, so a program can pin both. PyPI keeps the first upload of a version, so when a release's images are pushed again the package is published again as `MAJOR.MINOR.PATCH.postN`, with the new digests; the release notes name that version. To try a change that is not released yet, install it from a commit on `main`:

```bash
pip install "git+https://github.com/sktelecom/bomlens@<commit>#subdirectory=runner"
```

A package installed from a commit has no release images: give `images` to the command, or `Images.parse(...)` to `RunnerPolicy`.

The command `bomlens-runner` runs one scan from a JSON policy file ([Running from the command line](#running-from-the-command-line)). A program calls the package instead.

## Running a source scan

```python
from pathlib import Path
from bomlens_runner import Images, RunnerPolicy, Volume, run_source_scan
from bomlens_runner.kubernetes import KubeApi, KubernetesBackend, KubernetesOptions

policy = RunnerPolicy(
    images=Images.parse("ghcr.io/sktelecom/bomlens:1.19.0@sha256:f17caddea4b8fc755b4ba766d624e0a386e49ddf2d5a370bf743e7de1c7de79e"),
    workspace=Volume("pvc-workspace", Path("/workspace")),   # the claim, and where this process sees it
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

`run_image_scan` scans an image from its registry in one container (`MODE=IMAGE`); it needs a non-root `uid`. Both return a `RunResult`: the output folder, the checked manifest (`EngineResult`), the plan's status and reason, the detected ecosystem, each container's exit code, time-out and out-of-memory state, and `caller_config`, what stage 1 did with each settings file in `caller_mounts` (`as_metadata()` gives them as a dictionary). `caller_config` is the manifest's [`caller_config`](engine-contract.md#caller-configuration) as a `CallerConfig` (`required`, `entries`, and `not_applied`, the entries that are neither `applied` nor `not_used`), or `None` when no settings file was mounted. For an image scan it reports `registry-auth`, and `image_read_error` says why the image could not be read (`registry-auth-denied`, `image-not-found` and the other values of [`input.image.read_error`](engine-contract.md#image-scans)), or is `None`. Read the outputs with `read_output`, which checks each file's size and sha256 against the manifest and reads it once.

| Argument | Meaning |
|---|---|
| `scan_id` | 1 to 32 lower-case letters, digits or `-`. Names the Jobs and labels them, so a later call with the same id removes what an interrupted one left |
| `scan_dir` | a folder under the workspace root for this scan. The runner keeps its files in `scan_dir/bomlens/` and replaces that folder |
| `source` | the source tree, under the workspace root |
| `project`, `version` | the project name and version written into the SBOM |
| `fetch_license` | source scan only: `False` turns cdxgen's online licence lookup off (`FETCH_LICENSE=false`). `True` by default |
| `match_decisions` | source scan only: the decisions file of an earlier match review, as a path under the workspace root or as its bytes, for the [source match](#source-match-review), next release. `None` by default |
| `target` | image scan only: the image reference to read from its registry |
| `on_stage` | source scan only: called with `prep`, `cdxgen` and `postprocess` before each step. Raising `ScanCancelled` from it stops the scan |
| `on_log` | called with `(stage, line)` for every line a container prints (lines over 64 KiB are cut, at most 16 MiB per container). This is the only place container output goes: no exception message holds a line of it, or a path |
| `cancel` | a function the runner polls; when it returns true, the running container is stopped and removed and `ScanCancelled` is raised |

### What a run returns

`RunResult` has these fields. `as_metadata()` returns `mode`, `contract_version`, `run_status`, the plan fields, `detected_ecosystem`, `source_restored`, `stages`, `caller_config`, `image_read_error`, and from the next release `match_decisions_sha256`, `review_action` and `previous_decisions_sha256`, as a dictionary.

| Field | Meaning |
|---|---|
| `mode` | `source`, `image` or `review` ([a match review](#running-a-match-review), next release) |
| `output_dir` | the folder that holds the output files |
| `manifest` | the checked result manifest (`EngineResult`), or `None` when the engine wrote none |
| `plan_status`, `plan_reason` | the execution plan's status and, when it is not `ok`, the reason |
| `detected_ecosystem` | the ecosystem the plan detected |
| `source_restored` | whether the source restore ran after a killed stage 1 (`None` when it did not) |
| `stages` | one `StageRecord` per stage the runner ran or tried to start (a stage 1 whose Job could not be created gets one with an empty `container` and a `start_error`; the ownership reset container gets none), under the keys `plan`, `stage1`, `restore`, `stage2` (a source scan), `image` (an image scan) or `review` (a match review, next release) |
| `dropped_plan_env` | the env names the plan listed that the runner dropped |
| `match_decisions_sha256` | next release: the sha256 of the decisions file stage 2 was given (`match_decisions`), or of the one a match review read; `None` when there was none |
| `review_action`, `previous_decisions_sha256` | next release, a match review: its action, and the sha256 of the earlier decisions a `carry` read; `None` otherwise |
| `caller_config`, `image_read_error` | described above |
| `contract_version`, `timed_out`, `oom_killed` | read-only properties: the manifest's contract version, and whether any stage timed out or was killed for memory |

A `StageRecord` has `container`, `image`, `started_at` and `ended_at` (UTC), `exit_code`, `oom_killed`, `timed_out`, `cancelled`, `start_error` (why the container could not start) and `evicted` (the reason, when the platform evicted it).

## Running from the command line

`bomlens-runner` takes a subcommand, `source`, `image` or `review` (next release), and reads the rest of the setup from a JSON policy file. Each subcommand takes `--policy`, `--scan-id` and `--scan-dir`, all required, and `source` and `image` also `--project` and `--version`, required; `--version` here is the project's version, and `bomlens-runner --version` prints the package's.

```bash
bomlens-runner source --policy policy.json --scan-id s1 --scan-dir /workspace/s1 \
    --source /workspace/s1/src --project app --version 1.0
bomlens-runner image --policy policy.json --scan-id s2 --scan-dir /workspace/s2 \
    --target alpine:3.20 --project alpine --version 3.20
bomlens-runner review --policy policy.json --scan-id s3 --scan-dir /workspace/s1 \
    --result-dir /workspace/s1/bomlens/out --action apply --decisions /workspace/s1/decisions.json
```

| Option | Meaning |
|---|---|
| `--source` | `source` only, required: the source tree, under the workspace root |
| `--no-fetch-license` | `source` only: the `fetch_license=False` of the Python call |
| `--match-decisions` | next release, `source` only: a decisions file under the workspace root, the `match_decisions` of the Python call |
| `--target` | `image` only, required: the image reference |
| `--result-dir`, `--action` | next release, `review` only, required: the `result_dir` and `action` of [`run_match_review`](#running-a-match-review) |
| `--decisions`, `--previous-decisions`, `--source-id` | next release, `review` only: the `decisions`, `previous_decisions` and `carry_source_id` of `run_match_review`, the two files as workspace paths |
| `--api`, `--token-file`, `--ca-file` | Kubernetes only: the API address when it is not the in-cluster one (a `kubectl proxy` at `http://127.0.0.1:8001`, for one), a file with a bearer token, and a CA file. The token and CA files are read only together with `--api`. All three are refused when the policy names Docker |

The command prints one JSON object to the standard output: `output_dir` and the fields of `RunResult.as_metadata()`, or `{"error": "<exception name>", "message": "..."}` when the run raised an error. Container output goes to the standard error as `[stage] line`. `SIGTERM` and `SIGINT` cancel the scan like the `cancel` function does. The exit code is 0 when the run succeeded or succeeded degraded, 1 for any other status or when the runner or the policy file raised an error (a policy file that cannot be read, a key the runner does not know, an unreadable token file), and 2 for a command-line usage error such as a missing required option.

The policy file holds every field of [the policy](#the-policy) as JSON, plus the backend options in a `kubernetes` object (or a `docker` object, which selects Docker). A key the runner does not know, such as a misspelled field, is refused with `PolicyError` and does not start a scan. `workspace` and `trivy_db` are `{"name": ..., "local_root": ...}`; the claim names are copied into the `kubernetes` object when it does not name them. `images` can be left out when the package comes from a release: it then names the release's images. A minimal policy for Kubernetes:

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

## The policy

The runner never reads its own environment for a container. Each value a container gets is fixed by the runner, fixed by the checked plan, or set in the policy and allowed for that container.

| Field | Meaning |
|---|---|
| `images` | the engine image and, when used, the `deep_license` and `deep_cve` images, each as `repository:tag@sha256:...`. `latest` and an image without a digest are refused |
| `workspace`, `trivy_db` | the claim name and where this process sees it. Every path the runner mounts must be under `workspace.local_root` with no symbolic link in it |
| `grype_db` | optional, with `deep_cve`: a volume holding a grype database, mounted read-only in stage 2 in place of the image's own, for a network that cannot download one. It is the folder `grype db update` writes (`GRYPE_DB_CACHE_DIR`), and must be readable by `uid` (`chmod -R a+rX`, since grype creates it for its owner only). `grype_db_subpath` names a folder inside it |
| `trivy_db_subpath` | optional: a folder inside the `trivy_db` volume that holds the database |
| `stage1_repositories`, `stage1_image_prefix` | where the stage 1 image may come from (`ghcr.io/cdxgen/` by default). A mirror prefix replaces the default and is passed to `MODE=PLAN` as `CDXGEN_IMAGE_PREFIX` |
| `limits`, `timeouts` | memory, CPU and `/tmp` size per container; the time limit of each container and of an image pull. Stage 1 installs Python requirements under `/tmp`, so a project that pulls large wheels (torch with its CUDA libraries) can need far more than the 8 GiB default `tmp_bytes`; past it, Kubernetes evicts stage 1 and the SBOM records `disk-space`. `mount` (120 seconds by default) is how long a stage 1 with a Secret in `caller_mounts` waits on Kubernetes for its volumes ([settings files from a Secret](#settings-files-from-a-secret)); `review` (300 seconds by default) is the limit of a [match review](#running-a-match-review); like the other limits it takes 10 to 21600 seconds |
| `uid`, `gid` | the user the plan, stage 2 and image containers run as, and `HOST_UID`/`HOST_GID` for the files stage 1 writes. Give the runner's own user: the files it writes for the containers are readable by their owner only |
| `read_only_root`, `stage1_read_only_root` | whether the containers (stage 1 for the second) run with a read-only root file system. Both are `True` by default |
| `root_capabilities` | the capabilities the containers that run as root keep after every other one is dropped: `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID` and `SETUID` by default |
| `stage1_env`, `stage2_env`, `image_env` | values for each container, by name. A name the runner sets itself, or one the container does not take, is refused. A value can be a `SecretRef` to a Kubernetes Secret key, so it is never written into a Job; `NVD_API_KEY`, `TRIVY_USERNAME`, `TRIVY_PASSWORD`, `TRIVY_REGISTRY_TOKEN`, `SCANOSS_API_KEY`, `SCANOSS_API_URL` and a proxy address with a user name or password are taken only that way. `stage2_env` also takes the switches of the [source match](#source-match-review) |
| `stage1_env` registry settings | for a network that reaches only a package mirror, stage 1 also takes `MVNW_REPOURL` (the repository a project's Maven wrapper downloads Maven from), `NPM_CONFIG_REGISTRY` (or `npm_config_registry`), `YARN_NPM_REGISTRY_SERVER`, `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_TRUSTED_HOST`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX`, `CARGO_REGISTRY_DEFAULT`, `CARGO_REGISTRIES_<name>_INDEX` and `_PROTOCOL`, `BUNDLE_MIRROR__RUBYGEMS__ORG`, `GONOSUMDB`, `GOPRIVATE`, `GONOPROXY`, `GOINSECURE`, besides `GOPROXY` and `GOSUMDB`. It also takes the addresses where the registry licence lookup asks for licences: `NPM_URL`, `PYPI_URL`, `MAVEN_CENTRAL_URL`, `RUST_CRATES_URL`, `RUBYGEMS_V1_URL`, `NUGET_URL`, `GO_PKG_URL`, `PUB_DEV_URL` and `GITHUB_API_URL`. Stage 1 first asks the address of every ecosystem in the tree once, and turns the lookup off for all of them when one gives no HTTP answer at all; an error status such as 404 counts as an answer. So a tree with npm and Python packages needs `PYPI_URL` as well as `NPM_URL` when the public registries cannot be reached. cdxgen sends up to 16 lookups at a time, with no gap, to a registry address it has no built-in limit for, such as an in-house repository manager, so several scans at once can reach that server's request limit; lower the number of scans that run at the same time when it does. The runner passes them whether or not the execution plan lists them. A value with a user name or password is taken only as a `SecretRef`. Maven and Gradle mirrors are set with the `maven-settings` and `gradle-*` roles of `caller_mounts`, and a registry login for npm and pnpm with `npm-userconfig` |
| `extra_ca_file` | a PEM file of extra CA certificates under the workspace volume, for a proxy that inspects TLS. An image scan, and stage 1 and stage 2 of a source scan, mount it read-only and set `BOMLENS_EXTRA_CA_CERTS` to it. An image scan also takes `BOMLENS_TRIVY_DB_MAX_AGE_DAYS` in `image_env`, for a network that only reaches an old copy of the Trivy database |
| `caller_mounts` | folders or files for the plan's caller roles (`cache-maven`, `cache-gradle`, `maven-settings` and the other settings roles), under the workspace volume. `npm-userconfig` is an npm user config (`.npmrc`) for a registry that needs a login: stage 1 accepts it only when every credential in it names its registry as a `//host/` key, and otherwise records it as `refused` and does not use it ([npm user config](engine-contract.md#npm-user-config)). `maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts` and `npm-userconfig` can instead name a key of a Kubernetes Secret ([settings files from a Secret](#settings-files-from-a-secret)). Give each scan that can run at the same time as another its own `cache-gradle`: Gradle cannot pass its locks between containers, and scans sharing one folder ended with few or no components. Share downloads through `gradle-cache` (a folder that holds `modules-2`, read-only, which no scan writes while others read it) and Gradle distributions through `gradle-wrapper` (your `wrapper/dists`). `registry-auth` is a Docker config file with the credentials of the registry an image scan reads from, a workspace path or a Kubernetes Secret key ([registry credentials for an image scan](#registry-credentials-for-an-image-scan)). `scanoss-version-index` is the snippet version index of the [source match](#source-match-review), a workspace path only |
| `require_caller_config` | `True` has stage 1 stop, and the run fail with the `caller-config` step `failed`, when a settings file in `caller_mounts` is not applied, also when stage 1 could not start (`not_mounted`). The runner gives the setting and the roles to stage 2 as well, which fails the run when stage 1's record is missing or does not cover every role ([engine contract](engine-contract.md#caller-configuration)). A run the engine did not fail although `caller_config` does not show every role mounted as `applied` or `not_used` (an engine before contract 1.5.0, for one) raises `ContractError`. With no settings file in `caller_mounts` there is nothing to check: neither stage is given the setting, and the run is as without it. The restore after a killed stage 1 is never given it. An image scan with `registry-auth` is given it as well: a file that is not applied stops the scan before the image is read. Off by default: the run goes on as before, and `caller_config` says what happened |
| `log_mask_values` | values masked wherever they appear in `bomlens-stage1.log` and in the lines `on_log` gets, such as registry addresses you mask in your own logs (see [the stage 1 log](#the-stage-1-log)). 4 to 4096 characters each, at most 256. The runner keeps them in its own process and gives them to no container; they are not in the policy's `repr` |
| `labels` | added to every Job and Pod |
| `stage2_network` | gives stage 2 the `egress` label, for lookups that need the network (stage 2 has none by default). The [source match](#source-match-review) needs it |
| `deep_license`, `deep_cve` | run stage 2 in the deep-license or deep-cve image (not both) |

### Settings files from a Secret

The settings file roles, `maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts` and `npm-userconfig`, take a `SecretRef` as their source in place of a workspace path. The file is then mounted from the Secret and not copied onto the workspace volume. Maven, npm and pnpm read it where it is mounted, and Gradle reads it through the scan's own Gradle user home under `/tmp`, which links to the mount ([engine contract](engine-contract.md)). In a policy file the two forms look like this:

```json
"caller_mounts": {
  "maven-settings": {"secret": {"name": "scan-maven", "key": "settings.xml"}},
  "gradle-properties": {"secret": {"name": "scan-gradle", "key": "gradle.properties"}},
  "gradle-init-script": "/workspace/config/init.gradle",
  "npm-userconfig": {"secret": {"name": "scan-npm", "key": ".npmrc"}},
  "cache-maven": "/workspace/cache/m2"
}
```

In Python, give `SecretRef("scan-maven", "settings.xml")` as the value. Each role has one source. A folder role (`cache-maven`, `cache-gradle`, `maven-repository`, `gradle-init`, `gradle-cache`, `gradle-wrapper`) refuses a Secret. The name must be a Kubernetes Secret name (lower-case letters, digits, `-` and `.`, up to 253 characters) and the key a Secret data key (letters, digits, `-`, `_` and `.`, not `.`, `..` or starting with `..`). A Secret is named by its name and key only, and always comes from the Jobs' own namespace.

Stage 1 gets a `secret` volume that holds only that key, as a file of mode `0400` owned by root (stage 1 runs as root), mounted read-only at the role's target by `subPath`. With `fs_group`, the kubelet makes the file `0440` with that group. The volume is not optional, so a missing Secret or key keeps the Pod from starting. The kubelet mounts a Pod's volumes before it creates the Pod sandbox and pulls the image, and reports the Pod's `PodReadyToStartContainers` condition as `False` until the volumes and the sandbox are set up. For a stage 1 with a Secret mount, the runner counts `timeouts.mount` (120 seconds by default) from the first time the runner sees the condition `False`. The condition's `lastTransitionTime` is not used, since it is on the API server's clock. A Pod that waits to be scheduled has no such condition yet, so that wait does not count. When the condition is still `False` after `timeouts.mount`, the runner gives stage 1 up with a `start_error` (`RunResult.stages["stage1"].start_error`) that starts with `Kubernetes: the Pod did not start in time (mount problem:` and says that the Secret or its key may be missing, or that another volume, such as the workspace claim, or the Pod sandbox is slow. It names the roles, never the Secret or its key, as the ones to check rather than as the cause. Stage 2 then runs as for any stage 1 that could not start. The condition also stays `False` while the workspace claim is attached or mounted and while the network sandbox is created, so a stage 1 placed on another node than the one holding a `ReadWriteOnce` claim can pass 120 seconds with a Secret that is fine; on such a cluster raise `timeouts.mount` in the policy. Once the condition is `True`, the image pull has its own limit, `timeouts.pull`, and a start error then ends in `(image problem)`. A cluster that does not report the condition (Kubernetes before 1.29 (it is on by default from 1.29), or with the `PodReadyToStartContainersCondition` feature gate off) waits for `timeouts.pull` as for any Pod that does not start. The plan, the source restore and stage 2 do not mount it. The kubelet mounts the Secret, and the runner never reads it, so the Role in [Kubernetes setup](#kubernetes-setup) needs no permission on `secrets`; the Pod has no service account token. The Job holds the Secret's name and key, as it does for a `SecretRef` value in the env. The value never passes through the runner, and errors name the role only.

On Docker, a policy whose caller mounts name a Secret is refused with `PolicyError` before any container starts. Docker has no secret store to mount from: the runner would have to write the value into a file the daemon can reach, which is the copy a Secret source avoids. Give a workspace path there.

### Registry credentials for an image scan

`run_image_scan` reads the image from its registry inside the engine container: syft and Trivy pull it themselves, on both backends, and no Docker socket is mounted. For a registry that needs a login, give the `registry-auth` role of `caller_mounts` a Docker config file (`config.json` with an `auths` object), as a workspace path or as a `SecretRef`. The runner mounts it read-only at `/bomlens-settings/registry/config.json` in the image container only, never in a source scan, and sets `BOMLENS_REGISTRY_AUTH_FILE` to that path. The credentials are never a value in the env, the Job or the container's settings. The engine checks the file and gives its folder as `DOCKER_CONFIG` to the reads of the image alone, and the manifest's `caller_config` says whether it was applied and for which hosts ([registry credentials](engine-contract.md#registry-credentials)). A file with `credsStore` or `credHelpers` is refused: the image has no credential helper to run.

An existing image pull secret (type `kubernetes.io/dockerconfigjson`) holds such a file under the key `.dockerconfigjson`, so name it with that key:

```json
"caller_mounts": {
  "registry-auth": {"secret": {"name": "registry-pull", "key": ".dockerconfigjson"}}
}
```

In Python, `SecretRef("registry-pull", ".dockerconfigjson")`. Any key can be named, for a Secret that keeps the file under another one. A `kubernetes.io/dockercfg` Secret (the key `.dockercfg`, the older format with no `auths` object) is refused as `registry-auth-no-auths`. The image scan runs as `uid`, and the kubelet writes a Secret file for root, with read access for the group as well when the Pod has an `fsGroup`. So a `SecretRef` for `registry-auth` needs `fs_group` in the policy's `kubernetes` object; without it the image scan is refused with `PolicyError` before any Job is made. Any group works, as the Pod's containers get it as a supplementary group; the scan's own `gid` is the plain choice:

```json
{
  "uid": 1000, "gid": 1000,
  "kubernetes": {"namespace": "scan", "fs_group": 1000},
  "caller_mounts": {
    "registry-auth": {"secret": {"name": "registry-pull", "key": ".dockerconfigjson"}}
  }
}
```

The file is then `0440` with that group. `fs_group` applies to every Pod the runner makes, also those of source scans; the kubelet changes the group of a volume only where the volume supports it, and a `hostPath` workspace is left as it is. A workspace path source needs no `fs_group`. The mount follows [settings files from a Secret](#settings-files-from-a-secret): a missing Secret or key keeps the Pod from starting, and after `timeouts.mount` the scan raises `EngineWroteNoResult` with a `mount problem` start error naming `registry-auth`. On Docker a Secret is refused, and a workspace path must be a file `uid` can read.

The runner masks the credentials of a workspace path file in what `on_log` gets (see [the stage 1 log](#the-stage-1-log)); a Secret it never reads, so list those values in `log_mask_values` if you want them masked beyond the engine's own rules. With `require_caller_config`, a file that is not applied fails the scan, and a run the engine did not fail without reporting the file as applied (an engine before contract 1.6.0) raises `ContractError`.

### Source match review

Not in a release yet: the source match, `match_decisions` and `--match-decisions` come with the next release, whose engine image writes contract `1.7.0`. The runner of v1.19.0 does not have them.

Stage 2 of a source scan can identify open source copied into the tree with SCANOSS, as `--identify-vendored` does in the CLI ([engine contract](engine-contract.md#source-match-review)). Set `IDENTIFY_VENDORED` to `true` in `stage2_env`; `SCANOSS_SNIPPETS` adds snippet matches, and `BOMLENS_KEEP_MATCHES` keeps the match review files, whose outputs the manifest marks `sensitive`. The match sends fingerprints of the source files to the match service, so the policy needs `stage2_network`; without it the policy is refused with `PolicyError`. An image scan does not take these switches.

The key and the address of a self-hosted match service, `SCANOSS_API_KEY` and `SCANOSS_API_URL`, are taken only as a `SecretRef`, so neither value is written into a Job. On Kubernetes the Job names the Secret key in a `secretKeyRef`; on Docker the runner reads it from `BOMLENS_SECRET_<N>_<K>` when the container is created, as for any `SecretRef`.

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

An earlier review reaches stage 2 in two files:

- The decisions file ([`schemas/match-decisions-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/match-decisions-1.json)) is an argument of each scan: `match_decisions` of `run_source_scan`, or `--match-decisions` of `bomlens-runner source`. It is a path under the workspace root, or the file's bytes. It is refused without `IDENTIFY_VENDORED`, and without `uid` in the policy: the runner does not know the image's own user. The runner checks it before any container starts and refuses, with `PolicyError`, a file that is not a regular file, has a symbolic link in its path or has another name (a hard link), and a file or bytes that are over 8 MiB, not UTF-8, or not a JSON array of objects. What each decision means the engine checks. The runner writes the bytes it checked to `scan_dir/bomlens/inputs/match-decisions.json` with mode `0600` and gives it to `uid` (and `gid`), the user stage 2 runs as. Changing the owner needs the runner to run as root; a runner that runs as another user than `uid` and may not change the owner is refused with `PolicyError` before any container starts. With Docker user namespace remapping or rootless Docker, `uid` inside the container is not the same host user, so stage 2 cannot read the copy; the engine then reports the decisions as not applied and the runner raises `ContractError`. The runner then mounts that copy read-only at `/vendored-in/decisions.json`; a change to the file during the scan reaches no container. `RunResult.match_decisions_sha256` is the sha256 of the copy. The engine records the sha256, the size and whether it applied the file on the `vendored` step of the manifest ([steps](engine-contract.md#steps)), and a file it could not apply leaves the step `degraded` with `not_applied`. The runner raises `ContractError` when the engine records another sha256 than the runner's, and, for an engine of contract 1.7.0 or later, when the `vendored` step is `ok` and does not record the file as applied.
- The snippet version index (an SQLite file), used with `SCANOSS_SNIPPETS`, is the `scanoss-version-index` role of `caller_mounts`, a workspace path only (a `SecretRef` is refused, and so is the role without `IDENTIFY_VENDORED`). It is mounted read-only at `/vendored-in/versions.sqlite3` as it is, as it can be large. The runner refuses it with `PolicyError` unless it is a regular file with no symbolic link in its path and no other name (a hard link), outside the source tree, `scan_dir/bomlens/` and every `caller_mounts` path of a stage 1 role (stage 1 runs as root and can write in `cache-maven`, `cache-gradle` and the others), and its mode lets stage 2's user read it: the owner's bits when the file belongs to `uid`, the group's when its group is `gid`, otherwise the bits for others. Without `uid` (the image's own user) only a file anyone can read passes, and supplementary groups such as `fs_group` are not counted. The runner notes the file's device, inode, size, modification time and change time when it checks it and compares them again just before stage 2 is created: a file that was replaced, turned into a link, given another name or written in between is refused, also when its size and modification time were set back, as the change time cannot be. A change in the moment between that last check and the container's creation is not caught: keep the file where only the caller can write.

The runner sets `SCANOSS_DECISIONS` and `SCANOSS_VERSION_INDEX` to those paths; a value for either in the policy is refused. With no switch set, stage 2 gets nothing of the above, and the results and the manifest are as before.

What to set up for it:

- On Kubernetes, stage 2 carries the `egress` label with `stage2_network`. The NetworkPolicy for that label must reach the match service; when the service is in house, allow its address rather than the cluster's private ranges as a whole.
- On Kubernetes the runner never sees a Secret's value, so it cannot mask the key or the address in what `on_log` gets. List them in `log_mask_values`, and the address's host as well, which the engine prints in its warnings about the match service.
- On Docker the runner masks the resolved values and the address's host, also in its IDNA (punycode) form (see [the stage 1 log](#the-stage-1-log)). The values are in the container's settings while it exists, so anyone who can run `docker inspect` on the daemon can read them, as for `NVD_API_KEY`.
- The manifest does not record the match service's address. The raw result that `BOMLENS_KEEP_MATCHES` keeps (`_vendored_raw.json`, role `vendored.raw`, marked `sensitive`) is the service's answer as it came, and its `file_url` values can name the service's address. Hand it on only where the address may be seen.

## Running a match review

Not in a release yet: `run_match_review`, the functions for each action, `bomlens-runner review` and the `review` mode of `RunResult` come with the next release and need its engine image (contract `1.7.0`). The runner of v1.19.0 does not have them.

`run_match_review` runs one action of a source match review on the result of a finished source scan that kept its match files (`IDENTIFY_VENDORED` and `BOMLENS_KEEP_MATCHES`, [source match review](#source-match-review)). It runs one container of the engine image (`MODE=REVIEW`, [engine contract](engine-contract.md#review-mode)), labelled `engine-review`, with no network, a read-only root file system and the policy's `uid`, for at most `timeouts.review` seconds (300 by default). Each call is one container, so a program that wants the state after each decision calls `state` with the whole decisions file each time. `run_apply_decisions`, `run_review_state`, `run_validate_decisions` and `run_carry_decisions` are `run_match_review` with the action `apply`, `state`, `validate` and `carry`, each taking only the arguments its action uses: `run_apply_decisions` and `run_validate_decisions` need `decisions`, `run_review_state` takes `decisions` as an option, and `run_carry_decisions` needs `previous_decisions` and `carry_source_id` and takes `decisions` as an option. All four take `scan_id`, `scan_dir`, `result_dir`, `on_log` and `cancel` as `run_match_review` does.

```python
from bomlens_runner import read_output, run_match_review

review = run_match_review(policy, backend, action="state", scan_id="a1b2c3-r1",
                          scan_dir=Path("/workspace/a1b2c3"), result_dir=result.output_dir,
                          decisions=Path("/workspace/a1b2c3/decisions.json"))
state = read_output(review.output_dir, review.manifest.output("match-review.state")).document
```

| Action | Takes | Returns (role) |
|---|---|---|
| `apply` | `decisions`, required | the scan's SBOM with the decisions applied (`sbom.cyclonedx.reviewed`) and the items left (`match-review.counts`) |
| `state` | `decisions`, optional (none is the state before any decision) | the state of every item (`match-review.state`) |
| `validate` | `decisions`, required | every entry checked, with its index and a fixed code, not only the first error (`match-review.validation`) |
| `carry` | `previous_decisions` (an earlier scan's decisions) and `carry_source_id`, required; `decisions` (this scan's), optional | the entries carried, each with `carried_from`, and every entry not carried with a reason code (`match-review.carry`) |

| Argument | Meaning |
|---|---|
| `action` | `apply`, `state`, `validate` or `carry` (`REVIEW_ACTIONS`) |
| `scan_id` | as for a scan. The runner removes what an earlier call with the same id left, so give each review an id of its own; reviews with different ids can run at the same time |
| `scan_dir` | a folder under the workspace root. The runner keeps the review's files in `scan_dir/bomlens-review/<scan_id>/` and replaces that folder, so reviews with different ids do not touch each other's files; it can be the scan's own `scan_dir`, whose `bomlens/` it does not touch |
| `result_dir` | the scan's output folder (`RunResult.output_dir` of `run_source_scan`), under the workspace root with no symbolic link in its path; refused when it is in `scan_dir/bomlens-review/` or holds it |
| `decisions`, `previous_decisions` | a workspace path or bytes, checked as `match_decisions` is. For `validate` the runner checks only the file (a regular file under the workspace with no link, at most 8 MiB): the engine reports a file that is not UTF-8, not JSON or not a list in the validation document (`file_error`) |
| `carry_source_id` | `carry` only: 1 to 200 letters, digits, `.`, `_`, `:` or `-`, written as `carried_from` |
| `on_log`, `cancel` | as for a scan |

The runner reads the scan's manifest and refuses with `ContractError` one before contract 1.7.0, one that is not of a source scan (`input.kind` is not `source`), and one that names an input of the review other than `<prefix>_bom.json`, `<prefix>_vendored_raw.json` and `<prefix>_vendored_review.json` with one prefix. It reads the outputs the action needs with `read_output`, so a file whose size or sha256 differs from the manifest, or that is a link, is refused before any container starts. A policy with no `uid`, or with `uid` 0, is refused with `PolicyError`. A scan with no `vendored.raw` (`apply`) or `match-review.queue` (`state`, `carry`) is refused with `PolicyError`; `validate` takes the queue when there is one, for `applies`. The runner writes the bytes it checked, and the decisions files, under fixed names in `scan_dir/bomlens-review/<scan_id>/inputs/` with mode `0600`, gives them to `uid` as it does the decisions copy of a scan (the runner runs as root or as `uid`), and mounts that folder read-only; the engine reads no other path. The outputs are in `RunResult.output_dir` (`scan_dir/bomlens-review/<scan_id>/out/`), each with mode `0600`; read them with `read_output`. `match-review.state` and `match-review.carry` are marked `sensitive`.

The runner raises `ContractError` when the review's manifest is of an engine before contract 1.7.0 (an image without `MODE=REVIEW`), was not written in `MODE=REVIEW`, has no `match-<action>` step (unless the run failed), names another decisions file than the runner's on that step, or has the step `ok` without the action's output. An `apply` with no decision that holds for the scan has the step `skipped` (`no_match`) and the run `succeeded_degraded`, and writes no reviewed SBOM. A review never changes the scan's own result.

## The stage 1 log

The runner writes the end of stage 1's output to `bomlens-stage1.log` in the output folder, where stage 2 reads it for the failure reason and where it is kept with the results: the last 2 MiB, from the first whole line in them. Each line is masked before it is kept and before `on_log` gets it, so no unmasked copy is written, and the 2 MiB cut, made after masking, never leaves part of a value or of a `***`. The same goes for a stage's `start_error` and the "stage 1 did not start" line. The backends read the output 64 KiB at a time and join the pieces of a longer line before it is masked, up to about 1 MiB; a longer line is passed on in pieces of about 1 MiB, cut after a space or tab where there is one near the cut, and a value that straddles such a cut, or is split across two lines, is not found. The runner replaces with `***`:

- each value in `log_mask_values`, wherever it appears in a line and in any mix of upper and lower case. For a URL value also: the URL without a `sparse+` prefix and with one, with and without a trailing `/`, with and without the scheme's default port (`:443` for `https`, `:80` for `http`; another port is another address), with and without its user and password, and the `user:password` part and the password alone. The path is never masked without the host, as other registries and local folders (`node_modules/npm`) have the same path. A value must be 4 to 4096 characters long with no line break, and there can be at most 256; a policy that breaks this is refused with `PolicyError`, whose message does not show the value. The places where any of these forms match are found first and joined where they overlap or touch, and each joined place becomes one `***`, so values that overlap leave no tail (`abcd-1234` and `1234-secretvalue` turn `abcd-1234-secretvalue` into `***`). When a path carries a token (`https://host/t/TOKEN/npm/`), pass the path, or the token, as a value of its own too, as the path alone is not masked otherwise. A setting that holds several URLs separated by spaces, such as `PIP_EXTRA_INDEX_URL`, is passed as one value per URL: the whole string is masked only where it is printed whole;
- the credential values in the settings files of `caller_mounts` given as workspace paths (the runner reads them; a file over 1 MiB or a link is not read, and of the `gradle-init` folder only the first 64 files by name): the text of a `<password>`, `<passphrase>`, `<master>`, `<token>` or `<secret>` element and the `<value>` of an `<httpHeaders>` property whose name says it is a credential (`Authorization`, `Private-Token`, `X-Api-Key`, `X-JFrog-Art-Api`) in `settings.xml` and `settings-security.xml`, and the value of a property or assignment whose key names a credential in `gradle.properties` and the init scripts: `Password`, `Passwd`, `Pwd`, `Token`, `Secret`, `Credential` or `Auth` anywhere in the key (`keystorePassword`), `Pass` or `Pw` at its end (`repoPass`, `nexusPw`), and `Key` at its end after `Api`, `Access`, `Secret`, `Private` or `Auth` (`artifactoryApiKey`, `signing.secretKey`, `AWS_ACCESS_KEY`). `sonar.projectKey`, `signing.keyId`, `signing.key` and keystore paths are not taken; a setting that only ends like a credential (a `bypass` with a value other than true or false) is masked too, which hides that value in the log and nothing else. In the npm user config (`npm-userconfig`), the value of `_authToken`, `_auth` and `_password`, with or without a `//host/` prefix, and what an `_auth` or `_password` value decodes to from base64 (`user:password`, and the password alone). In the Docker config file of an image scan (`registry-auth`), of each `auths` entry the `auth` value and what it decodes to (`user:password`, and the password alone), `password`, `identitytoken` and `registrytoken`, with the keys matched whatever their case and every value of a key given twice. A value read from elsewhere (`System.getenv(...)`, `${...}`), a yes or no value, and one shorter than 4 characters are not taken;
- each of the values above also in its URL-encoded (`%40`, `+` for a space) and JSON-escaped forms. A value printed in another encoding, such as base64, is not found;
- on Docker, the values of `stage1_env`, `stage2_env` and `image_env` given as `SecretRef`, which the backend's `secrets` function resolves, and for `SCANOSS_API_URL` also its host as the engine prints it (in lower case, with the port when it is not the scheme's default, and without the port, and in its IDNA (punycode) form for a host outside ASCII), when the host is 4 characters or more;
- then what the engine's own log masker replaces: the user and password of a URL (`https://***@host/`), the value of an `Authorization` header and a `Bearer` or `Basic` credential, the value after a name that contains `token`, `password`, `passwd`, `secret`, `api-key` or `_auth` (npm `_authToken`, `mavenPassword=`), and the text of a `<password>`, `<passphrase>`, `<token>` or `<secret>` element.

A line is searched for a value's forms only when it holds that form's longest run of ASCII letters and digits (the host, for most URL forms), so the cost of a line grows with the values that share text with it, not with all of them. Measured with 256 URL values on the same host, a line of normal length takes about 0.1 ms and a line of 1 MiB that holds the host about a second; a 1 MiB line that repeats a value over and over takes about as long.

On Kubernetes the runner never sees a Secret's value (the kubelet mounts it or puts it in the environment). The value of a `SecretRef` in the env, and the content of a settings file mounted from a Secret, are therefore not masked as values unless you also pass them in `log_mask_values`; only the engine's own rules above apply to them. A caller that cannot read the Secret itself cannot pass them. The values stay in the runner process; they are not passed to stage 1 or written into a Job. In a policy file, an entry of `log_mask_values` can be `{"env": "NAME"}`, read from the runner's environment variable `NAME`, so the file does not hold the value; a `NAME` that is not set is refused with `PolicyError`.

## What it checks

In the plan, the runner refuses: another contract name or major version; stages other than `generate` then `postprocess`; a stage 1 image that is not pinned or not from an allowed repository; a stage 2 image other than the configured one; an unknown mount role, or one in the wrong stage; a mount target that is a system folder, `/`, under `/tmp` or `/trivy-db` (with the documented exceptions) or `/vendored-in`, or holds `..`; a plan file outside `bomlens-plan/`; a required caller role; a non-numeric user; an entrypoint other than a shell; a stage 2 env without its required values. Env names off its list are dropped and reported in `RunResult.dropped_plan_env`.

In the result manifest, it refuses: a file that is a symbolic link or over 4 MiB; another contract name or major version; an unknown run or step status; a successful run with a non-zero exit code; a `caller_config` without `required` or `entries`, or with an entry that has no `role` or `status`. An output is refused when its path is not a plain file name, it is over 256 MiB, or its size or sha256 differs from the manifest. Unknown step ids, reasons, roles and `caller_config` statuses are kept.

## Kubernetes setup

The runner creates Jobs only. What the cluster provides:

- A namespace whose Pod Security level allows stage 1: it runs as root (`0:0`) with `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID` and `SETUID`, because the dependency resolvers install packages and write lock files. `baseline` allows it; `restricted` does not. The other containers run as the policy's non-root user with every capability dropped.
- A Role for the runner's service account: `jobs` (create, get, list, delete), `pods` (get, list, delete) and `pods/log` (get). A Secret given as a `SecretRef` is read by the kubelet, not the runner, so no permission on `secrets` is needed.
- The workspace claim, `ReadWriteMany` when the runner and the Jobs can be on different nodes, and a claim for the Trivy database.
- Pod settings the cluster needs, in the policy's `kubernetes` object: `service_account`, `image_pull_secrets`, `node_selector`, `tolerations`, `priority_class`, `fs_group` and `host_aliases` (a list of `{"ip": ..., "hostnames": [...]}`, added to every Pod).
- NetworkPolicies selected by the labels below. The runner does not create them, so it needs no permission on them.

`KubernetesOptions` has these fields besides the Pod settings above and `namespace`, `workspace_claim`, `trivy_db_claim` and `grype_db_claim` (the policy file fills the claims from `workspace`, `trivy_db` and `grype_db`):

| Option | Meaning |
|---|---|
| `request_cpu`, `request_memory` | the resource requests of every container (`100m` and `512Mi` by default); the limits come from the policy's `limits` |
| `ttl_after_finished` | seconds before a finished Job is deleted by Kubernetes (600) |
| `poll_interval` | seconds between status checks (1) |
| `delete_grace` | seconds a Pod gets to stop when its Job is deleted (30) |
| `log_grace` | seconds the runner waits for the last log lines of a finished container (60) |
| `api_patience` | seconds the runner keeps asking when the Kubernetes API gives no answer, before it gives up with `BackendUnavailable` (120) |
| `reset_ownership` | `True` (default) runs a short container once at the end of a source scan, also after a failure or a cancel, that hands the output and source files back to `uid`:`gid`. It does not run when the policy has no `uid` |

| Label | Values |
|---|---|
| `app.kubernetes.io/part-of` | `bomlens-engine` |
| `app.kubernetes.io/component` | `engine-plan`, `engine-stage1`, `engine-restore`, `engine-stage2`, `engine-image`, `engine-chown`, `engine-review` |
| `bomlens.engine/network` | `none` for every container but stage 1 and the image scan, which are `egress` (and stage 2 with `stage2_network`) |
| `bomlens.engine/scan` | the scan id |

A policy that denies all traffic to `bomlens.engine/network: none`, and one that allows DNS and the internet, without the cluster's private ranges, to `egress`, give the containers the same network the CLI does. A CNI that enforces NetworkPolicy is needed. Every Pod has a seccomp profile of `RuntimeDefault`, no service account token, no service links, a read-only root file system and an `emptyDir` at `/tmp`. Kubernetes has no per-Pod process limit, so `limits.pids` applies only where the node's `podPidsLimit` is set.

CI runs the runner against a [kind](https://kind.sigs.k8s.io/) cluster with the image built from the commit (`tests/test-engine-runner-kind.sh`): a source scan, a source scan with `maven-settings`, `gradle-properties` and `npm-userconfig` from Secrets and `gradle-init-script` from a workspace path, one whose Secret key is missing and that ends as a mount problem, a cancelled scan, an image scan, an image scan with `registry-auth` from an image pull secret whose credentials are for another host (a registry that needs a login is not part of it), and the network labels under the two policies above.

## Docker setup

`DockerBackend` runs the same containers through the `docker` CLI, on the daemon `DOCKER_HOST` names. A socket proxy that allows only the container and image endpoints is enough: the runner uses `version`, `image inspect`, `pull`, `create`, `inspect`, `start`, `logs`, `kill`, `rm` and `ps`.

`read_secret` stands for your own function that returns a Secret's value.

```python
from bomlens_runner.docker import DockerBackend, DockerOptions

backend = DockerBackend(DockerOptions(
    workspace="scan-workspace",         # a named volume, mounted by subpath
    trivy_db="scan-trivy",
    egress_network="scan-egress",       # the network stage 1 and image scans join
    refuse_networks=("app-internal",),  # never joined, whatever the options say
    instance_labels={"example.com/instance": "prod"},
    secrets=lambda ref: read_secret(ref.name, ref.key),
))
```

| Option | Meaning |
|---|---|
| `volume_strategy` | `named` (default): the workspace and Trivy volumes are Docker volumes mounted by subpath, which needs Docker API 1.45 or later. `bind`: they are host folders (API 1.41 or later) |
| `workspace`, `trivy_db`, `grype_db` | the volume names, or the absolute host folders with `bind`. The policy's `workspace.local_root` is where the runner sees the same files |
| `egress_network` | the network a container with the `egress` label joins, by name (an id is refused). `host`, `none`, `bridge`, `refuse_networks` and the networks of the worker's own container are refused |
| `worker_container` | the worker's container, to read its networks. By default the runner inspects its `HOSTNAME` when it runs in a container |
| `instance_labels` | labels every container gets, and that scope the removal of an earlier attempt's containers to this installation |
| `secrets` | turns a `SecretRef` into its value when a container is created |
| `exit_grace` | seconds the runner waits for a container to stop, before it kills it and again after (30) |
| `reset_ownership` | `True` (default) runs a short container once at the end of a source scan, also after a failure or a cancel, that hands the output and source files back to `uid`:`gid`. It does not run when the policy has no `uid` |
| `docker` | the docker CLI to run (`docker` by default) |

A container's values never reach a command line or the docker CLI's environment: they are written to an env file readable by its owner only, which is removed once the container is created. After a container is created, the mounts and settings the daemon recorded are compared with the ones asked for, and a container that differs is removed without being started. Every container has `--security-opt no-new-privileges`, `--cap-drop ALL` (and the root capabilities for the root containers), memory with no extra swap, a CPU and process limit, a read-only root (stage 1 unless `stage1_read_only_root` is off), `--network none` unless it has the `egress` label, and a `bomlens.engine/deadline` label with the time after which it may be removed. Named volumes are mounted with `volume-nocopy`. `/tmp` is a fresh workspace folder. When `run` returns, the container has been removed, or `ContainerStillRunning` is raised.

The `bomlens-runner` command uses Docker when the policy file has a `docker` object with these options (`secrets` aside). It reads a `SecretRef` `{"secret": {"name": "proxy", "key": "url"}}` from the runner's environment variable `BOMLENS_SECRET_PROXY_URL` (the name and key in upper case, other characters as `_`); those variables are not passed to the `docker` commands. A caller mount that names a Secret is refused on Docker.

CI runs the Docker backend on the runner's daemon (`tests/test-engine-runner-docker.sh`): a source scan with a host folder and with a named volume, a cancelled scan, a runner killed during stage 1 whose container is then listed and removed, and an image scan.

## Removing containers a killed worker left

When the process that calls the runner is killed (`SIGKILL`, a hard time limit), the runner's own removal never runs and the container it was following stays. A later call with the same `scan_id` removes it; for the others, a program can clean up on a schedule:

`scan_has_ended` stands for your own function that tells whether a scan id is finished. The example needs `import time`.

```python
import time

for c in backend.list_engine_containers():
    if c.deadline is None or c.deadline < time.time() or scan_has_ended(c.scan_id):
        backend.remove_engine_container(c.name)
```

`list_engine_containers(labels=None)` returns an `EngineContainer` for each engine container in the backend's scope, running or not: its `name`, `scan_id`, `component`, `deadline` (Unix time) and `running`. A field the platform did not record, or recorded in a form the runner does not write, is `None`. Docker lists the containers with the `instance_labels`; Kubernetes lists the Jobs in the namespace, with a deadline of the Job's start time plus its `activeDeadlineSeconds`. `labels` narrows the list further. Which containers to remove is the program's decision.

`remove_engine_container(name)` removes one container (Docker) or Job and its Pod (Kubernetes) and returns once it is gone, or raises `ContainerStillRunning`. It returns `False` and removes nothing when no engine container in scope has that name. On Kubernetes, Jobs also end at their `activeDeadlineSeconds` and are deleted `ttl_after_finished` seconds later without this.

## Versions

The package has the version of the BomLens release it comes with, and the images of that release. When `images` is not given to the command, it uses them; `release_images()` gives them to a program. A runner reads the contract major version it was made for (1) and refuses another.
