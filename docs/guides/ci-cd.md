---
description: Integrate the scanner into CI so the SBOM refreshes on every build and a policy gate (vulnerability severity, malicious packages, license conflicts, empty results, license coverage) can fail the pipeline.
---

# Use in CI/CD

An SBOM is a point-in-time snapshot of dependencies, so it must be regenerated whenever dependencies change to stay in sync with the code. In CI it refreshes on every build and release, attaches to release artifacts, and becomes the basis for a vulnerability policy gate.

> **Important**: a scan reports vulnerabilities and still exits 0 unless you ask it to gate. Add the options below and the scan itself fails the pipeline, so no separate step that inspects the report files is needed.
>
> - `--fail-on <condition>` exits 4 when the condition is met, or 5 when the scan could not judge it. The conditions are a finding at a severity or worse (`vulnerability=critical`, `high`, `medium` or `low`), a known malicious package (`malicious-package`), a license conflict (`license-conflict`), a scan that found no software (`empty-result`), a result that is partial or unreliable (`incomplete-result`; without it, a scan whose lock file is missing or damaged still exits 0), and license coverage below a percentage you set (`license-coverage=<0-100>`).
> - `--fail-on-conformance` does the same for the conformance check report and exits 2.
>
> See [Exit codes](../reference/cli.md#exit-codes).

To reduce load, split depth by trigger: on PRs generate the SBOM quickly (`--generate-only --no-report`); on `main` and releases generate everything (`--all --generate-only`) and apply the gate.

The examples download the command-line archive of the release named in `BOMLENS_VERSION`, so every run uses the same scripts and the scanner image of that release, which the scan pulls on its first run. Raise the value when you move to a newer [release](https://github.com/sktelecom/bomlens/releases).

The scan reads the current directory, so the `bomlens.sh` examples run it from the repository root after checkout. A GitHub-hosted `ubuntu-latest` runner already has Docker, and a runner you manage needs it too ([What should the runner provide?](#what-should-the-runner-provide)).

Releases up to v1.15.16 name the script `scan-sbom.sh`. While `BOMLENS_VERSION` is one of those, write `scan-sbom.sh` where the examples on this page say `bomlens.sh`.

## GitHub Actions

```yaml
name: SBOM

on:
  pull_request:
  push:
    branches: [main]
  release:
    types: [published]

env:
  BOMLENS_VERSION: v1.19.0   # the BomLens release to use; raise it to take a newer one

jobs:
  # PR: lightweight SBOM only (no report)
  sbom-pr:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install BomLens
        run: |
          mkdir -p /tmp/bomlens
          curl -fsSL "https://github.com/sktelecom/bomlens/releases/download/$BOMLENS_VERSION/bomlens-cli.tar.gz" | tar -xz -C /tmp/bomlens
      - name: Generate SBOM (lightweight)
        run: |
          /tmp/bomlens/scripts/bomlens.sh \
            --project "${{ github.event.repository.name }}" \
            --version "${{ github.sha }}" \
            --generate-only --no-report
      - uses: actions/upload-artifact@v4
        with:
          name: sbom-pr
          path: "*/*_bom.json"

  # main/release: full generation + vulnerability gate
  sbom-full:
    if: github.event_name != 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install BomLens
        run: |
          mkdir -p /tmp/bomlens
          curl -fsSL "https://github.com/sktelecom/bomlens/releases/download/$BOMLENS_VERSION/bomlens-cli.tar.gz" | tar -xz -C /tmp/bomlens
      - name: Generate SBOM + reports
        run: |
          /tmp/bomlens/scripts/bomlens.sh \
            --project "${{ github.event.repository.name }}" \
            --version "${{ github.sha }}" \
            --all --generate-only --fail-on-conformance \
            --fail-on vulnerability=critical --fail-on malicious-package

      # The scan above already failed this step if the conformance check report says
      # "fail" (exit 2) or was not produced (exit 3), if a Critical finding or a
      # malicious package was found (exit 4), or if either could not be judged
      # (exit 5). Add
      # `--license <SPDX id> --fail-on license-conflict` to gate on license
      # conflicts too. Outputs land in a {project}_{version}/ subfolder (see the
      # CLI reference), hence the */ glob below.

      - uses: actions/upload-artifact@v4
        if: always()   # keep reports even when the gate fails
        with:
          name: sbom
          path: |
            */*_bom.json
            */*_security.*
            */*_risk-report.*
```

## GitLab CI

The scan itself gates, so the job needs no `jq`.

```yaml
stages: [security]

# Assumes a Docker executor that allows privileged services, as GitLab.com's Linux instance runners do.
generate-sbom:
  stage: security
  image: docker:latest
  services:
    - docker:dind
  variables:
    DOCKER_HOST: tcp://docker:2376
    DOCKER_TLS_CERTDIR: "/certs"
    BOMLENS_VERSION: v1.19.0   # the BomLens release to use; raise it to take a newer one
  before_script:
    - apk add --no-cache bash curl
    # With docker:dind the Docker daemon sees only the project directory, so the
    # CLI is unpacked there and left out of the scan with --exclude.
    - mkdir -p "$CI_PROJECT_DIR/.bomlens/cli"
    - curl -fsSL "https://github.com/sktelecom/bomlens/releases/download/$BOMLENS_VERSION/bomlens-cli.tar.gz" | tar -xz -C "$CI_PROJECT_DIR/.bomlens/cli"
  script:
    - $CI_PROJECT_DIR/.bomlens/cli/scripts/bomlens.sh
        --project "$CI_PROJECT_NAME"
        --version "$CI_COMMIT_SHA"
        --all --generate-only --fail-on-conformance
        --fail-on vulnerability=critical --fail-on malicious-package
        --exclude .bomlens
    # The scan already fails this job: exit 2 if the conformance check report says
    # "fail", 3 if it was not produced, 4 if a Critical finding or a malicious
    # package was found, 5 if either could not be judged. Outputs land in a
    # {project}_{version}/ subfolder (see the CLI reference), hence the */
    # globs below.
  artifacts:
    when: always
    paths:
      - "*/*_bom.json"
      - "*/*_security.*"
```

With `docker:dind`, only paths under the project directory can be mounted into the scan: the daemon runs in another container and shares just the builds directory with the job. That is why the CLI is unpacked under `$CI_PROJECT_DIR` (the scan mounts files from its own folder) and `--exclude .bomlens` keeps that folder out of the SBOM. Settings files such as `~/.m2/settings.xml` in the job container are not visible to the daemon either. To pass one, write it under the project directory and point `HOME` there for the scan: put `.m2/settings.xml` in `$CI_PROJECT_DIR/.bomlens/home` and run the command with `DOCKER_CONFIG="$HOME/.docker" HOME="$CI_PROJECT_DIR/.bomlens/home"` in front of it. The shell expands `$HOME` in `DOCKER_CONFIG` before the new `HOME` applies, so the Docker client keeps reading its `docker login` credentials from the old home. The file named by `SBOM_EXTRA_CA_CERTS` must also be under the project directory, because it is bind-mounted and a path the daemon cannot see makes the scan fail.

## Declared components in CI

Your own executables, libraries and firmware, and the vendor binaries or copied sources a scan cannot find, are listed in a declaration file kept in the repository (see [Declaring your own components](declared-components.md)). The scan reads the build outputs that file names, so the job builds first and scans after. This release job also checks the result against BSI TR-03183-2 and takes the version from the tag.

```yaml
name: Release SBOM

on:
  push:
    tags: ['v*']

env:
  BOMLENS_VERSION: v1.19.0   # the BomLens release to use; raise it to take a newer one

jobs:
  sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build
        run: make   # writes the files sbom-declared.cdx.json names, e.g. out/bin/media-daemon
      - name: Install BomLens
        run: |
          mkdir -p /tmp/bomlens
          curl -fsSL "https://github.com/sktelecom/bomlens/releases/download/$BOMLENS_VERSION/bomlens-cli.tar.gz" | tar -xz -C /tmp/bomlens
      - name: Generate SBOM
        run: |
          /tmp/bomlens/scripts/bomlens.sh \
            --project "${{ github.event.repository.name }}" \
            --version "${GITHUB_REF_NAME#v}" \
            --components sbom-declared.cdx.json \
            --conformance-profile bsi-tr-03183-2 --fail-on-conformance \
            --supplier "Example Corp <https://example.com>" \
            --sbom-author "Example Corp <sbom@example.com>" \
            --license LicenseRef-ExampleCorp-Proprietary \
            --generate-only

      # A declaration file that is refused (a build output it names is missing,
      # a component has no bomlens:origin, and so on) fails this step with exit
      # 1. The SBOM is then kept as {project}_{version}_bom.refused.json, not
      # _bom.json, so nothing downstream takes the incomplete one. A BSI row
      # that fails ends the step with exit 2 (--fail-on-conformance).

      - uses: actions/upload-artifact@v4
        if: always()   # keep the conformance check report and a refused SBOM too
        with:
          name: sbom
          path: |
            */*_bom.json
            */*_conformance.*
            */*_bom.refused.json
```

`${GITHUB_REF_NAME#v}` turns the tag `v2.1.0` into `2.1.0`, which a `first-party` component without its own `version` takes. `--components` names the file explicitly; without it, `sbom-declared.cdx.json` at the repository root is read anyway. `--license` takes an SPDX identifier, an SPDX expression or a `LicenseRef-` name, here the product's own proprietary terms.

## What should the runner provide?

A CI runner starts with no images and no credentials, so a few things that are already in place on a developer's computer have to be provided.

- Disk space. The first scan on a fresh runner downloads the scanner image (about 1.4 GB on disk) and a language image (3 to 16 GB, [sizes](../reference/docker-image.md#how-much-disk-do-the-images-take)). The script stops before the download when the engine has less free than that plus 2 GB, and a stop is an exit 1 with the numbers in the log. Free space on the runner, or cache the images, rather than turning the check off with `BOMLENS_SKIP_DISK_CHECK=1`; set it only when the free space cannot be read correctly on your runner type.
- A private repository. Maven and Gradle read their credentials from the runner's home folder, the same files as on a laptop. Write `~/.m2/settings.xml` (or `~/.gradle/gradle.properties`) from a CI secret in a step before the scan, and BomLens passes it into the scan read-only. With `docker:dind` the file must sit under the project directory instead (see [GitLab CI](#gitlab-ci)). [Details and checks](java-maven.md#does-my-private-repository-work).
- A proxy that re-signs HTTPS. Set `SBOM_EXTRA_CA_CERTS` to the PEM file of the company CA. `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` are passed on by name.
- A folder with both `pom.xml` and `build.gradle`. It is read as Gradle unless you pass `--build-tool maven` or set `BOMLENS_BUILD_TOOL=maven`, so pin the tool in CI to get the same result on every run.
- A typo in `--target`. A path that does not exist (one that starts with `.`, `/`, `~` or a drive letter) exits 1 instead of being read as an image name, so a pipeline with a wrong folder fails.
- Long builds. A step that takes minutes prints `Still running` once a minute, so a CI log that goes quiet is not a hang. A runner that kills jobs after a period without output is satisfied by it.

## When the runner has no Docker

`bomlens.sh` starts containers, so it needs a Docker engine: a runner without one (a Kubernetes runner, a GitLab job without `docker:dind`) cannot use the examples above. Run the scanner image itself as the job image instead. A source scan inside it needs no Docker socket when a lock file covers the whole tree (a `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock` or `gradle.lockfile`, with no other manifest below the root): it reads the lock file as it is and fills the licenses it lacks from deps.dev (`api.deps.dev`; `LICENSE_REGISTRY_API` names a mirror). A tree without such a lock file is read by syft from its manifests, which gives direct dependencies only (a Node project that declares dependencies but has no lock file is refused with guidance), so commit a lock file or use a runner that has Docker.

```yaml
stages: [security]

generate-sbom:
  stage: security
  image:
    name: ghcr.io/sktelecom/bomlens:1.19.0   # a release tag without the leading v; raise it to take a newer one
    entrypoint: [""]
  variables:
    MODE: SOURCE
    SOURCE_ROOT: $CI_PROJECT_DIR
    PROJECT_NAME: $CI_PROJECT_NAME
    PROJECT_VERSION: $CI_COMMIT_SHA
    GENERATE_NOTICE: "true"
    GENERATE_SECURITY: "true"
    UPLOAD_ENABLED: "false"
    HOST_OUTPUT_DIR: $CI_PROJECT_DIR/sbom-out
    FAIL_ON: "vulnerability=critical,malicious-package"
  script:
    - mkdir -p sbom-out && cd sbom-out
    - /usr/local/bin/run-scan
    # In a direct run the gate's verdict is a file, not an exit code: fail the job
    # when a condition was met (status "met"), could not be judged ("unjudged"),
    # or the gate did not run (no file).
    - 'set -- *_gate.result; test -f "$1" || { echo "no gate result"; exit 1; }; ! grep -qE "^(met|unjudged)" "$1"'
  artifacts:
    when: always
    paths:
      - sbom-out/
```

The variables are the ones of the [direct `docker run`](../reference/docker-image.md); the scan reads the project from `SOURCE_ROOT` and writes into the folder it runs in.

---

> **Related**: [CLI reference](../reference/cli.md) | [Generate notice, security & risk reports](reports.md) | [What the reports mean](../concepts/reports-explained.md)
