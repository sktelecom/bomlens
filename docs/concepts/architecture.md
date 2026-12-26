---
description: How BomLens is structured and which tool runs at each step of the scan pipeline, and in what order.
---

# Architecture

This document describes the overall system structure of BomLens and explains which tool runs at which step of the scan pipeline, and in what order.

For the per-input tool flow (source code with the ScanCode and SCANOSS options, firmware, a received SBOM, and an AI model), see [Pipeline by input type](pipeline-by-input.md).

## At a glance

BomLens is a 2-stage pipeline in which two kinds of Docker images work together.

- Stage 1, generation: for source code, the official per-language cdxgen images generate the SBOM (CycloneDX 1.6 by default, or 1.7 with `--spec-version 1.7`); for container images, binaries, and directories, syft does.
- Stage 2, post-processing: the lightweight `bomlens` image takes the SBOM and runs normalization, optional deep license detection, the security report, the notice, the risk report, the optional SPDX export, signing, and upload in order.

![BomLens two-stage pipeline: per-language cdxgen images or syft build bom.json, and the bomlens image post-processes it](../images/diagrams/architecture-overview.png)

The single entry point for orchestration is `scripts/bomlens.sh` (`bomlens.bat` on Windows); this is the script users invoke.

Another program can run the same two stages through the [engine contract](../reference/engine-contract.md) and the Python [engine runner](../reference/engine-runner.md), on Docker or Kubernetes.

## Why two stages

Previously, every language runtime plus every analysis tool lived in a single huge image. The redesigned pipeline splits the responsibilities in two.

| | Stage 1 image | Stage 2 image (`bomlens`) |
|---|---|---|
| Role | Generates the SBOM from source | SBOM post-processing (normalization, security, notice, risk report, signing, upload) plus syft scans |
| Contents | Official per-language cdxgen images (java, python, node, ...) | No language toolchain, lightweight `python:3.12-slim` |
| Acquisition | Pulled on demand after detecting the project language | Pulled once and reused |
| Benefit | cdxgen maintains up-to-date per-language toolchains | Small image; pinned tool versions ensure reproducibility |

> `build-prep.sh` runs the ecosystem's build tool before cdxgen (Cargo, Bundler, Composer and Swift only when no lock file is committed), so that cdxgen sees the full dependency graph instead of only the manifest's direct dependencies. What runs for each ecosystem is in [How dependencies are resolved](dependency-resolution.md). To compare this against running cdxgen alone, see [`tests/compare-cdxgen-vs-docker.sh`](https://github.com/sktelecom/bomlens/blob/main/tests/compare-cdxgen-vs-docker.sh).

## Tool inventory

The tools the pipeline invokes.

| Tool | Stage | Role | Enabled when |
|------|------|------|-----------|
| cdxgen | Stage 1 | Generates the SBOM from source code (`--spec-version 1.6`, or `1.7` when the scan asks for it) | `MODE=SOURCE` |
| build-prep.sh | Stage 1 | Runs the ecosystem's build tool before cdxgen (some steps only when no lock file is committed) and narrows the SBOM to what ships | `MODE=SOURCE` |
| syft | Stage 1 | Scans images, binaries, and root filesystems. Also the fallback for a source scan that cannot start a language image (no Docker socket) | `MODE=IMAGE/BINARY/ROOTFS` |
| jq (`normalize-sbom.sh`) | Stage 2 | Normalizes and sorts the SBOM | Always |
| ScanCode Toolkit | Stage 2 | Precise license detection on first-party source | `--deep-license` (opt-in build) |
| SCANOSS | Stage 2 | Identify vendored open source in C/C++ source with no package manager | `--identify-vendored` |
| jq (`generate-notice.sh`) | Stage 2 | Generates the open-source notice (NOTICE) | Default (off with `--no-report`) |
| Trivy | Stage 2 | Vulnerability (CVE) security report | Default (off with `--no-report`) |
| grype | Stage 2 | CPE matching of Maven components against the NVD | `--deep-cve` (opt-in image) |
| govulncheck | Stage 2 | Marks which known Go vulnerabilities the code reaches | `--reachability` |
| Go vulnerability database (`scan-go-vulndb.py`) | Stage 2 | Matches Go modules against the Go vulnerability database bundled in the image | Default for Go modules |
| NVD CPE index | Stage 2 | Matches firmware, root filesystem and binary components by CPE | Those scans (no `--deep-cve` needed) |
| Cosign | Stage 2 | Detached SBOM signature | `--sign` |
| curl | Stage 2 | Upload to Dependency-Track | Default (unless `--generate-only`) |

> Versions are pinned as `ARG`s in `docker/Dockerfile` and listed in [Docker image](../reference/docker-image.md). To keep the image lean, ScanCode is an opt-in build arg (`--build-arg SBOM_DEEP_LICENSE=true`). The SCANOSS client is included by default; build with `--build-arg SBOM_SCANOSS=false` to drop it. Firmware unpacking/identification (unblob, cve-bin-tool) ships in the separate opt-in `bomlens-firmware` image, and AI-model SBOM generation (OWASP AIBOM Generator) in `bomlens-aibom`. For the per-input tool flow, see [Pipeline by input type](pipeline-by-input.md).

## Full pipeline flow

The order in which tools are invoked, in one diagram. Dashed boxes are optional steps enabled by flags.

![Full tool order: build-prep and cdxgen, or syft, produce bom.json, then the numbered post-processing steps run through upload](../images/diagrams/architecture-full-pipeline.png)

The sequence from the user's invocation through post-processing:

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant S as bomlens.sh
    participant D as Docker
    participant L as Stage 1 language image
    participant P as bomlens (run-scan)

    U->>S: bomlens.sh --project App --version 1.0 --all
    S->>S: Parse arguments, detect target type
    rect rgb(227,242,253)
    note over S,L: Stage 1: Generation
    S->>D: (source) docker run the language image
    D->>L: build-prep.sh → cdxgen
    L-->>S: bom.json
    end
    rect rgb(241,248,233)
    note over S,P: Stage 2: Post-processing
    S->>D: bomlens docker run (MODE=POSTPROCESS)
    D->>P: run-scan (entrypoint)
    P->>P: normalize → scancode → Trivy → notice → risk report → cosign
    P->>P: Copy artifacts to host
    P-->>U: (optional) upload to Dependency-Track
    end
```

## Stage 1: SBOM generation

The generation tool depends on the target type.

### Source code (`MODE=SOURCE`): cdxgen language image

`bomlens.sh` detects the project language with `detect_lang()`, picks the matching official cdxgen language image with `img_for_lang()`, pulls it, and runs `build-prep.sh` inside that image (`scripts/bomlens.sh`, with the detection in `docker/lib/source-detect.sh`). The lightweight post-processing image has no language toolchain, so generation is handled entirely by the language image.

The per-language cdxgen image mapping is as follows (`img_for_lang()` in `docker/lib/source-detect.sh`; the tag is pinned via `CDXGEN_TAG`). The images are published by the cdxgen project on `ghcr.io/cdxgen` and pulled on the first scan of each language; see [How dependencies are resolved](dependency-resolution.md#where-the-build-tools-come-from).

| Detected language | Image |
|-----------|--------|
| rust | `cdxgen-debian-rust` |
| go | `cdxgen-debian-golang124` |
| ruby | `cdxgen-debian-ruby34` |
| java | `cdxgen-temurin-java21`, or `cdxgen-temurin-java8`, `cdxgen-java11`, `cdxgen-java17`, `cdxgen-temurin-java24` or `cdxgen-temurin-java25` when the Gradle toolchain or wrapper version calls for that JDK ([Java (Gradle)](../reference/ecosystems.md#java-gradle); `CDXGEN_JAVA_IMAGE` overrides the choice) |
| python | `cdxgen-python312` |
| node | `cdxgen-alpine-node24` |
| php | `cdxgen-debian-php84` |
| dotnet | `cdxgen-debian-dotnet9` |
| swift | `cdxgen-debian-swift` |
| android | `bomlens-android-sdk<API>`, built on the scanning machine because the Android SDK cannot be redistributed (compileSdk extracted automatically) |
| mixed / unknown | cdxgen all-in-one (`CDXGEN_ALLINONE`) |

Two steps run inside the image:

1. `build-prep.sh` (`docker/lib/build-prep.sh`) prepares the project right before cdxgen: it runs the ecosystem's build tool (some steps only when no lock file is committed), and after cdxgen it narrows the SBOM to what ships. A failure in it never stops the scan. What runs for each ecosystem is in [How dependencies are resolved](dependency-resolution.md).

2. Run cdxgen: `build-prep.sh` auto-detects the cdxgen binary path, which differs per image, and runs `cdxgen -r --spec-version 1.6 -o bom.json` (`1.7` instead with `--spec-version 1.7`). The generated SBOM is then handed to the Stage 2 (`MODE=POSTPROCESS`) post-processing image.

### Image / binary / directory: syft

syft, included in the `bomlens` image, generates the SBOM directly. (`docker/entrypoint.sh`)

| MODE | Input | syft invocation |
|------|------|-----------|
| `IMAGE` | Docker image | `syft <image> -o cyclonedx-json` (from the Docker daemon with the docker.sock mount, otherwise from the registry or an archive) |
| `BINARY` | Single file | `syft file:<path> -o cyclonedx-json` (falls back to a minimal SBOM on failure) |
| `ROOTFS` | Directory that holds a root filesystem | `syft dir:<path> -o cyclonedx-json` |

## Stage 2: post-processing pipeline

The `bomlens` image's entry point `run-scan` (`docker/entrypoint.sh`) takes the SBOM and runs the steps in a fixed order. Each step is enabled by an environment variable (equivalent to a CLI flag), and outputs accumulate in the `ARTIFACTS` list.

![Stage 2 post-processing: nine fixed steps from normalize to upload, each gated by its environment variable](../images/diagrams/architecture-stage2-steps.png)

Step details. The table lists the steps that write files or are switched by a flag. Enrichment and checks that are on by default run between them (CPE and SPDX enrichment, the end-of-life and malicious-package checks, the conformance check and the completeness grade); `ENRICH_*=false` turns the enrichment off.

| # | Step | Script / tool | Condition | Output |
|---|------|-----------------|------|--------|
| ① | Normalize | `normalize-sbom.sh` (jq) | Always (deterministic mode with `--byte-stable`) | Updates `bom.json` |
| ② | Deep license | `scancode` | `--deep-license` and `/src` exists | `_scancode.json` |
| ③ | Security report | `scan-security.sh` (Trivy) | Default (off with `--no-report`) | `_security.{json,md,html}` |
| ④ | Notice | `generate-notice.sh` (jq) | Default (off with `--no-report`) | `_NOTICE.txt`, `_NOTICE.html` |
| ⑤ | Risk report | `generate-risk-report.sh` | Default (skip with `--no-report`) | `_risk-report.{md,html}` |
| ⑥ | SPDX exports | `convert-to-spdx.sh`, `convert-to-spdx3.sh` | `--spdx` / `--all` (2.3), `--spdx3` (3.0.1) | `_bom.spdx.json`, `_bom.spdx-3.0.json` |
| ⑦ | Signing | `cosign sign-blob` | `--sign` and `COSIGN_KEY` | `bom.json.sig`, and a signature for each SPDX file |
| ⑧ | Copy to host | `cp` | Always | Copied to `HOST_OUTPUT_DIR` |
| ⑨ | Upload | `curl` | Default (skipped with `--generate-only`) | Upload to a Dependency-Track server or TRUSCA's native ingest (select with `UPLOAD_TARGET`) |

> Why the order is fixed: normalization stabilizes the input for every later step, so it runs first; the risk report aggregates the license and vulnerability results, so it follows the security report and the notice; signing must cover the final `bom.json` and the SPDX copies, so it runs after them. Each step is best-effort: failures are handled with `|| true` or a warning and do not abort the whole scan (signing and upload excepted).

## Branching by input type

`bomlens.sh` determines the mode automatically from `--git`/`--analyze`/`--firmware` and the `--target` value. `--merge` and `--diff` are separate modes that take SBOM files instead of a scan target.

The checks run top to bottom; the first matching branch wins.

```mermaid
flowchart TD
    D1{"--git URL<br/>or URL-like target?"} -->|yes| R1["clone → MODE=SOURCE"]
    D1 -->|no| D2{"--target<br/>archive (.zip, .tar*, .tgz)?"}
    D2 -->|yes| R2["docker save tar → IMAGE (read as is)<br/>--firmware → FIRMWARE (not extracted)<br/>otherwise extract:<br/>root filesystem → ROOTFS, else SOURCE"]
    D2 -->|no| D3{"--analyze sbom?"}
    D3 -->|yes| R3["MODE=ANALYZE<br/>validate + convert to CDX"]
    D3 -->|no| D4{"target omitted?"}
    D4 -->|yes| R4["MODE=SOURCE<br/>current directory → cdxgen"]
    D4 -->|no| D5{"existing file?"}
    D5 -->|"yes · --firmware/extension"| R5["MODE=FIRMWARE<br/>opt-in firmware image"]
    D5 -->|"yes · otherwise"| R6["MODE=BINARY → syft"]
    D5 -->|no| D6{"existing directory?"}
    D6 -->|yes| D7{"looks like a root filesystem?<br/>(etc/ plus at least two of bin, sbin, usr, lib, var)"}
    D7 -->|yes| R7["MODE=ROOTFS → syft"]
    D7 -->|no| R9["MODE=SOURCE → cdxgen<br/>(Yocto build directory → ANALYZE)"]
    D6 -->|no| R8["MODE=IMAGE → syft"]
```

> Independently of the branching above, `--ui` starts `MODE=UI` (the web server `server.py`) and runs subsequent scans through the form or file upload.

| Mode | Trigger | Generation tool | Notes |
|------|--------|-----------|------|
| `SOURCE` | No target, `--git <url>`, `--target <project folder>`, or an archive that holds source | cdxgen | Language detection selects the per-language image. Git targets are cloned; archives are routed by content: a `docker save` tar is detected before extraction and read as an image, a `--firmware` archive is not extracted, and any other archive is extracted and goes to `ROOTFS` when it holds a root filesystem and to source otherwise. With `--detection auto` (the default), a lock file that covers the whole tree is read without running cdxgen. The web UI runs the same cdxgen language image as a sibling container; without a Docker socket it falls back to syft. |
| `ANALYZE` | `--analyze <sbom>` (alias `--sbom`), or a Yocto build directory as `--target` | None | Validates a supplier SBOM (CycloneDX/SPDX), converts it to CDX, and re-aggregates. A Yocto build directory is analyzed through the image SBOM the build recorded. Produces `_conformance.*` |
| `FIRMWARE` | `--target <file> --firmware`, or a firmware file extension | unblob + syft + cve-bin-tool | Opt-in image `bomlens-firmware`. Details in the [firmware analysis guide](../guides/firmware.md) |
| `BINARY` | `--target <file>` | syft | `file:` scheme |
| `ROOTFS` | `--target <directory>` that holds a root filesystem (etc/ plus at least two of bin, sbin, usr, lib, var) | syft | `dir:` scheme |
| `IMAGE` | `--target <image name>` | syft | Docker daemon (docker.sock mount), or the registry |
| `AIBOM` | `--model <owner/name>` | OWASP AIBOM Generator | Opt-in image `bomlens-aibom`. CycloneDX 1.7 ML-BOM from a HuggingFace model card; adds a G7 conformance check |
| `MODELFILE` | `--model-file <path>` | `identify-model-file.py` (stdlib) | Base image, offline. CycloneDX 1.7 ML-BOM read from a model file's own header (GGUF, safetensors, PyTorch, pickle, npz, npy, ONNX); adds the same G7 check |
| `DATASET` | `--model <Figshare item>` or `--model datasets/<owner>/<name>` | `scan-figshare.py`, `scan-hf-dataset.py` (stdlib) | Base image. A published research dataset read from the public Figshare item endpoint (no account): licence, DOI, authors and a per-file MD5 digest become a CycloneDX 1.7 `data` component. A HuggingFace dataset (`datasets/<owner>/<name>`, `https://huggingface.co/datasets/<owner>/<name>` or `hf:<owner>/<name>`) becomes the same `data` component with its licence, hub revision and per-file SHA-256 digests, and the datasets its card lists under `source_datasets` are read with it |
| `AIDECLARE` | `--ai-declare <file>` alone (no `--model`, `--model-file` or `--target`) | `declare-ai-model.py` (stdlib) | Base image. A model that has no hub repository or file yet, described from its publisher's declaration: the model is `metadata.component`, named by the project and version and marked `bomlens:origin=declared-input`; the base models and HuggingFace datasets the declaration names are read from the hub by id, as in a model scan. Most declared values go only into the SPDX 3.0.1 AI document; a declared service and the model's input and output kinds, training compute and adversarial testing also reach the CycloneDX SBOM, marked as the publisher's declaration |
| `MERGE` | `--merge <a.json> <b.json> [...]` | None | Merges two or more CycloneDX SBOMs into one, deduplicated by purl, for layered deliveries. Details in the [CLI reference](../reference/cli.md) |
| `DIFF` | `--diff <old.json> <new.json>` | None | Compares two AI-model SBOMs and reports drift (a worse risk verdict, a changed license, a weight-file hash that changed). Writes no SBOM |
| `UI` | `--ui` | None | Browser UI; runs every scan target type through the form or file upload |

## Flag-to-step mapping

How CLI flags translate into environment variables and which steps they enable (`bomlens.sh` converts them and passes them to `entrypoint.sh`).

| Flag | Environment variable | Steps enabled |
|--------|----------|-------------|
| (default) | `GENERATE_REPORT=true` (plus notice and security) | normalize + ③ security + ④ notice + ⑤ risk report + upload |
| `--no-report` | `GENERATE_REPORT=false` | Does not force-enable the risk report, notice, or security steps |
| `--notice` | `GENERATE_NOTICE=true` | ④ notice |
| `--security` | `GENERATE_SECURITY=true` | ③ security report |
| `--spdx` | `GENERATE_SPDX=true` | ⑥ SPDX 2.3 export |
| `--all` | `GENERATE_NOTICE`, `GENERATE_SECURITY`, `GENERATE_SPDX` | ③ + ④ + ⑥ |
| `--git <url>` / `--branch` | (cloned on the host) | SOURCE input collection |
| `--analyze <sbom>` | `MODE=ANALYZE` | Supplier SBOM validation, conversion, and report |
| `--firmware` | `MODE=FIRMWARE` (firmware image) | Unpack, then syft + cve-bin-tool |
| `--model <owner/name>` | `MODE=AIBOM` (aibom image) | Generate an ML-BOM from a HuggingFace model, plus a G7 check |
| `--model-file <path>` | `MODE=MODELFILE` | Read one model file's header into an ML-BOM, offline, plus a G7 check |
| `--model <Figshare item>`, `--model datasets/<owner>/<name>` | `MODE=DATASET` | Describe a published dataset from its Figshare item or its HuggingFace dataset page, no account needed for a public one |
| `--ai-declare <file>` alone | `MODE=AIDECLARE` | Describe a model not yet published from its declaration, plus a G7 check and the SPDX 3.0.1 AI document |
| `--deep-license` | `DEEP_LICENSE=true` | ② scancode |
| `--byte-stable` | `BYTE_STABLE=true` | ① deterministic normalization (also the UI's Reproducible output toggle) |
| `--sign` | `SIGN_SBOM=true` (plus `COSIGN_KEY`/`COSIGN_PASSWORD`) | ⑦ signing |
| `--generate-only` | `UPLOAD_ENABLED=false` | ⑨ skips the upload |
| `--ui` | `MODE=UI` | Web UI |

> The risk report (`_risk-report.{md,html}`) is generated by default in every mode (it aggregates licenses and vulnerabilities). To support it, the notice and security scans are turned on automatically alongside it; disable with `--no-report`.

For how to use each feature, see the [notice and security report guide](../guides/reports.md).

## Output files

Every scan writes its files to a `{Project}_{Version}/` folder, named `{Project}_{Version}_...` (special characters in the project name and version become `_`). Which file appears for which input and option, including the conformance check written on every scan that produces an SBOM, is listed in the [artifacts reference](../reference/artifacts.md).

## Extension points

### Adding support for a new language
1. Check whether an official cdxgen image exists for the language; if so, add it to the routing table.
2. If cdxgen cannot resolve transitive dependencies automatically, add preparation logic to `docker/lib/build-prep.sh`.
3. Add an example project under `examples/{language}/` and a test block in `tests/test-scan.sh`.

For the full procedure, see the [package manager guide](../contribute/package-managers.md).

### Adding a new post-processing step
Add a helper script under `docker/lib/`, call it from the shared pipeline section of `entrypoint.sh` (after normalization) behind an environment variable guard, and append its outputs to `ARTIFACTS`. Place it before the signing step so its outputs are covered by the signature.

## Design principles

- Isolation: all analysis runs in Docker containers; the host environment stays untouched.
- Separation of concerns: generation (Stage 1) and post-processing (Stage 2) are split, keeping the post-processing image small.
- Reproducibility: tool versions are pinned via `ARG`; `--byte-stable` produces byte-identical output.
- Standards compliance: conforms to the CycloneDX specification, 1.6 by default and 1.7 with `--spec-version 1.7`.
- Robustness: post-processing steps are best-effort and do not abort the whole scan.
- Single interface: every language and mode is invoked through the one `bomlens.sh`; other programs use the engine contract.

## Division of roles (TRUSCA)

BomLens specializes in generation. Governance (company-wide project management, vulnerability triage, and license policy gates) is delegated to the sister project [TRUSCA](https://github.com/trustedoss/trusca) (formerly TrustedOSS Portal). Both tools share cdxgen and Trivy, so the output files (CycloneDX) are directly compatible.

```mermaid
flowchart TB
    subgraph dev["Developer · single project"]
        direction LR
        A["Source / image / binary"] --> B["BomLens"]
        B --> C["SBOM"]
        B --> D["Notice"]
        B --> E["Security report"]
    end
    subgraph org["Organization · central management"]
        direction LR
        F["TRUSCA"] --> G["Vulnerability triage"]
        F --> H["License policy gate"]
        F --> I["Project dashboard"]
    end
    C -. upload .-> F
```

Related pages: [Pipeline by input type](pipeline-by-input.md), [First scan](../start/first-scan.md), [CLI reference](../reference/cli.md), [Use the Docker image directly](../reference/docker-image.md), [Adding a package manager](../contribute/package-managers.md).
