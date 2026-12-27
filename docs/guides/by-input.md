---
description: How BomLens produces an SBOM, an open-source notice and a risk report from each input form, such as a GitHub URL, a ZIP archive, local source, a container image, an existing SBOM, a Yocto build directory, firmware, and an AI model or dataset.
---

# Input scenarios guide

## Overview

An open-source compliance manager receives deliverables from many teams in different forms. This guide shows how to produce the same five deliverables for each input form. (An AI model differs slightly: it gets an ML-BOM and no security report; see [An AI model (HuggingFace)](#an-ai-model-huggingface).)

### The five deliverables

| Deliverable | File | Meaning |
|-------------|------|---------|
| Open-source notice | `{Project}_{Version}_NOTICE.{txt,html}` | the notice that satisfies license obligations |
| SBOM | `{Project}_{Version}_bom.json` | CycloneDX 1.6 component inventory (1.7 with `--spec-version 1.7`) |
| Security report | `{Project}_{Version}_security.{json,md,html}` | known vulnerabilities (Trivy, with the other engines' findings merged in) |
| Open-source risk report | `{Project}_{Version}_risk-report.{md,html}` | aggregated license + vulnerability risk (with deadlines) |
| Conformance check report | `{Project}_{Version}_conformance.{json,md,html}` | whether the SBOM meets the submission quality criteria, and what is missing |

The conformance check report's file is always produced, and the web UI shows it under **Conformance check** for a supplied SBOM and a self-generated one alike (an AI model scan shows its G7 result under **Models & datasets** instead), naming the profile it was graded against. See [Reading the conformance check report](supplier-sbom.md#reading-the-conformance-check-report).

Every scan writes these five by default. `--no-report` turns off the notice, the security report and the risk report for a source, image or firmware scan; for an SBOM given to `--analyze` or a Yocto build directory it has no effect, since all three are always made there. `--all` adds only an SPDX 2.3 copy of the SBOM, and the commands below use it so that copy is made too.

## Common setup

> **Windows**: the commands here are for macOS/Linux. Pick one of the following. See [First scan](../start/first-scan.md) for installation.
>
> - Replace `./scripts/bomlens.sh` with `scripts\bomlens.bat`, run from PowerShell or Command Prompt in the unzipped folder. It needs Git for Windows installed and finds Git Bash by itself; you do not open Git Bash.
> - Under WSL2, run the commands as-is.
> - To work without a command line, double-click `scripts\bomlens-ui.bat`.

```bash
# Docker 20.10+ required. The first scan pulls the scanner image of your release.

# For convenience, keep the script path in a variable.
SBOM=/path/to/bomlens/scripts/bomlens.sh
```

## At a glance

`$SBOM` in every command below is the script path variable from [Common setup](#common-setup). If you skipped that step, put the full path to `bomlens.sh` in its place. The Mode column names how the input is read: SOURCE reads source code, ANALYZE reads an existing SBOM or a build record, BINARY reads a build artifact, IMAGE a container image, FIRMWARE an unpacked firmware image, and the AI modes describe a model or dataset.

| Input form | Mode | Core command (summary) | Deliverables |
|------------|------|------------------------|--------------|
| GitHub URL | SOURCE | `$SBOM --git <url> --all --generate-only` | notice, SBOM, risk report, conformance check report |
| Source ZIP | SOURCE | `$SBOM --target app.zip --all --generate-only` | same |
| Local directory (C/C++) | SOURCE | `cd dir && $SBOM --all --generate-only` | same |
| Existing SBOM JSON | ANALYZE | `$SBOM --analyze sbom.json --generate-only` | same, but the SBOM is the converted input rather than freshly generated |
| Yocto build directory | ANALYZE | `$SBOM --target ~/poky/build --generate-only` | same |
| Build artifact (`.jar`, `.deb`, …) | BINARY | `$SBOM --target app.jar --all --generate-only` | same |
| Installer (`.exe`, `.msi`, `.dmg`) | FIRMWARE | `$SBOM --target installer.exe --all --generate-only` | same |
| Mobile app (`.apk`, `.ipa`) | FIRMWARE | `$SBOM --target app.apk --all --generate-only` | same |
| Docker image | IMAGE | `$SBOM --target nginx:alpine --all --generate-only` | same; for a private registry, `docker login` and `docker pull` first ([Docker image](#docker-image)) |
| Firmware `.bin` | FIRMWARE | `$SBOM --target dev.bin --firmware --all --generate-only` | same |
| AI model (HuggingFace) | AIBOM | `$SBOM --model owner/name --generate-only` | notice, ML-BOM (1.7), risk report (no security) |
| AI model file (GGUF, safetensors, …) | MODELFILE | `$SBOM --model-file ./model.gguf --generate-only` | notice, ML-BOM (1.7), risk report (no security) |
| Published dataset (Figshare or HuggingFace) | DATASET | `$SBOM --model <item URL or datasets/owner/name> --generate-only` | notice, ML-BOM (1.7), risk report (no security) |
| Model not yet published (declaration only) | AIDECLARE | `$SBOM --ai-declare declaration.json --generate-only` | notice, ML-BOM (1.7), risk report (no security), SPDX 3.0.1 AI document |

> Every command also needs `--project <name> --version <version>` (see examples below).
>
> C/C++ without a package manager (Conan/vcpkg): add `--identify-vendored` so open source copied straight into the sources is detected as named components. Strongly recommended for this case; see [Local C/C++ source](#local-cc-source).

## From a GitHub URL

A team handed you a GitHub repository. Pass the URL directly, no manual `git clone`. (`$SBOM` is defined in [Common setup](#common-setup).)

<!-- runnable -->
```bash
$SBOM --project team1-app --version 1.0.0 \
  --git "https://github.com/docker/getting-started-app" \
  --all --generate-only
```

- Specific branch/tag: `--branch v1.2.3`
- Private repository: `GIT_TOKEN=ghp_xxx $SBOM ... --git https://github.com/org/private ...` (the token never appears in logs)
- A shallow clone (`--depth 1`) is fetched to a temp directory and analyzed; only the deliverables remain, in a `{Project}_{Version}/` subfolder under the current directory.
- Manifests under test, example, benchmark and demo folders (`examples/`, `fixtures/`, `tests/` and similar) are left out by default and recorded in `bomlens:excluded-paths` ([Ecosystems](../reference/ecosystems.md)). To leave out another folder, such as a second app in a monorepo, add `--exclude <path>` (repeatable, relative to the repository root).

**Deliverables**: `team1-app_1.0.0_NOTICE.{txt,html}`, `team1-app_1.0.0_bom.json`, `team1-app_1.0.0_security.{json,md,html}`, `team1-app_1.0.0_risk-report.{md,html}`, `team1-app_1.0.0_conformance.{json,md,html}`, and with `--all` the SPDX copy `team1-app_1.0.0_bom.spdx.json`

## From a source ZIP

A team handed you the source as a ZIP. Pass the archive directly, no manual extraction.

<!-- runnable -->
```bash
$SBOM --project team2-app --version 1.0.0 \
  --target "./team2-app.zip" \
  --all --generate-only
```

- Supported: `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.tar`
- It is extracted to a temp directory after a zip-slip (path-escape) check; a single top-level folder is entered automatically.

**Deliverables**: notice, SBOM, security report, risk report, conformance check report (five)

## Local C/C++ source

A team shared the source via a folder you copied locally (`~/project/c-dev`). Run from inside the directory.

```bash
cd ~/project/c-dev
$SBOM --project team3-dev --version 1.0.0 --all --deep-license --identify-vendored --generate-only
```

- Dependencies declared in Conan's `conanfile.txt` or `conan.lock`, and the package names in CMake files (`find_package`), appear in the SBOM. For `conanfile.txt` the packages its recipes require are added too when Conan Center is reachable, and build tools (`[tool_requires]`) are left out; commit a `conan.lock` for a reproducible result ([C/C++ (Conan)](../reference/ecosystems.md#cc-conan)). vcpkg's `vcpkg.json` and Conan's `conanfile.py` are not read: when a dependency they declare is in no component, the result is partial with the reason `manifest-not-read`, which names the manifest and the dependencies. List them with their versions in `sbom-declared.cdx.json` at the project root ([declared components](declared-components.md)), or commit a `conan.lock` beside `conanfile.py`, and scan again.
- Pure CMake/Make sources have no manager metadata, so the SBOM can be sparse. Enrich license headers of your own source with `--deep-license` (the post-process step runs on the `ghcr.io/sktelecom/bomlens-deep-license` image, which carries ScanCode and is pulled automatically; when it cannot be pulled, the scan runs on the base image without the license scan, warns, and records the step as `skipped` (`fallback`) in the result manifest), and analyze build output (a staging/rootfs with installed libraries) separately with `$SBOM --target <build-dir> --all --generate-only` (syft). For a full server SBOM workflow (OS rootfs, application, and static-link dependencies as separate layers), see the [server SBOM guide](server-delivery.md). For network equipment that ships a Linux distribution with your own daemons on top, see the [Linux device SBOM guide](linux-device.md). In the web UI, `--deep-license` is the **Per-file license scan** toggle in the Result quality group, offered only when the UI itself runs from the deep-license image (`SBOM_SCANNER_IMAGE=ghcr.io/sktelecom/bomlens-deep-license:<version> $SBOM --ui`, see [Deep license detection](reports.md#deep-license-detection---deep-license)); it scans your own source files (`/src`), not the declared dependencies, and is slow, so turn it on only when you need per-file license detection.
- When the source has no package manager (plain Make/CMake) and bundles open source copied straight into the tree (common for embedded and firmware sources), `--identify-vendored` is strongly recommended. Without it the SBOM stays sparse and misses the bundled libraries; with it they are detected as named components with CPEs, so the risk report can match CVEs. See [Identify copied-in open source](identify-vendored.md). BomLens also nudges you toward this option automatically when it detects this situation.
- Even without a package manager, the risk report is still generated, aggregating licenses and vulnerabilities of detected components.

**Deliverables**: notice, SBOM, security report, risk report, conformance check report (five)

## An existing SBOM

A team handed you an SBOM (JSON). Validate and analyze it even without the source.

<!-- runnable -->
```bash
$SBOM --project team4-proj --version 2.0.0 \
  --analyze "./team4-sbom.json" \
  --generate-only
```

- CycloneDX (JSON or XML) and SPDX (2.x JSON or Tag-Value, 3.0 JSON-LD) are accepted and converted to CycloneDX internally. SPDX RDF/XML is not supported yet.
- `--analyze` turns on notice and security automatically, so you do not need `--all`.
- An SBOM your own build wrote (the CycloneDX Maven or Gradle plugin, AOSP `m sbom`) goes in the same way. What each of these includes is in [Build tool SBOMs](build-tool-sbom.md).
- A conformance check report (`_conformance.{json,md,html}`) is also produced, and the first section of the risk report includes the conformance result (whether required fields are present). For what counts as a `fail` vs. a `warn`, see [Reading the conformance check report](supplier-sbom.md#reading-the-conformance-check-report) in the supplier SBOM guide.

**Deliverables**: notice, SBOM (converted), security report, risk report, conformance check report

## A Yocto build directory

You build an embedded Linux image with Yocto and want to know what shipped in it. Point the scan at the build directory; the build already recorded the answer.

```bash
$SBOM --project team5-image --version 1.0.0 \
  --target ~/poky/build \
  --generate-only
```

- Configure the build to emit an SBOM (add `INHERIT += "create-spdx-3.0"` and `INHERIT += "vex"` to `conf/local.conf`) and you get the most out of it. Without it, BomLens still reads what the build wrote by default. See the [Yocto build SBOM guide](yocto.md) for the SPDX-version compatibility table and what happens when a build produced no SPDX at all.
- The image SBOM under `tmp/deploy/images/<machine>/` is analyzed, not the build tree, which holds sysroots and native build tools that never ship in the image.
- The component list is the packages installed in the image, and vulnerabilities carry the verdicts the build itself made (patched by a recipe, judged not applicable, or still open). Only the open ones count as findings.
- Components get the upstream repository purl for the projects the [firmware guide](firmware.md#upstream-repository-purl) lists. A build that wrote only SPDX 2.2 carries no build verdicts, so with `--security` its CPEs are matched against the NVD CPE index in the image instead; SPDX 2.2 does not record which CVEs a recipe patched, so these findings can include CVEs the recipe already patched. SPDX 3.0 records it.
- If several machines or images were built, the newest SBOM is analyzed and every candidate is listed in the log; pass `--analyze <file>` to choose a different one.
- In the web UI, pick the folder with the **Choose folder** input (mount it with `--ui --mount ~/poky/build`, or use Add folder in the desktop app); the same detection runs there.
- For the full behavior and its limits, see the [Yocto build SBOM guide](yocto.md).

**Deliverables**: notice, SBOM, security report, risk report, conformance check report

## A firmware binary

A team handed you a built firmware image (`dev.bin`). Unpack it and identify components.

```bash
$SBOM --project team6-fw --version 1.0.0 \
  --target "./dev.bin" --firmware \
  --all --generate-only
```

- Firmware analysis needs the opt-in firmware image, which includes GPL tools (unblob, cve-bin-tool, etc.). The scan pulls `ghcr.io/sktelecom/bomlens-firmware` with your release tag; set `SBOM_FIRMWARE_IMAGE` to use another.
- Recognized extensions (`.bin/.img/.squashfs/.ubi/...`) are auto-detected even without `--firmware`, but being explicit is recommended.
- For behavior and limits, see the [firmware analysis guide](../guides/firmware.md). When the firmware carries a Linux distribution and your own programs, the [Linux device SBOM guide](linux-device.md) shows how to declare the programs in the same scan.

**Deliverables**: notice, SBOM, security report, risk report, conformance check report (five)

## An AI model (HuggingFace)

A team points you at a HuggingFace model instead of code. Generate an ML-BOM from the model id, with no source code and no model-weight download.

```bash
$SBOM --project bert-base --version 1.0.0 \
  --model "google-bert/bert-base-uncased" \
  --generate-only
```

- Needs the opt-in aibom image (`ghcr.io/sktelecom/bomlens-aibom`), pulled automatically with the same release tag as the scanner image. Set a different tag via `SBOM_AIBOM_IMAGE`.
- `--model` is mutually exclusive with `--target`/`--analyze`/`--git`/`--merge`.
- Produces a CycloneDX 1.7 **ML-BOM** (not 1.6), the notice, and the risk report, plus a G7 minimum-element conformance check. There is **no security report**, since a model has no package CVEs.
- The other AI inputs are run from the [AI model guide](ai-model.md): a published dataset on Figshare or HuggingFace ([Scanning a published dataset](ai-model.md#scanning-a-published-dataset)), a model file such as `.gguf` ([Scanning a model file](ai-model.md#scanning-a-model-file)), and a model with no repository or file yet, described with `--ai-declare` ([The SPDX 3.0.1 AI document](ai-model.md#the-spdx-301-ai-document)). The guide also explains the model card, dataset and G7 results.

**Deliverables**: notice, ML-BOM (CycloneDX 1.7), risk report, G7 conformance

## Docker image

A team handed you a container image. Pass its name as `--target`; a `docker save` tar works the same way.

```bash
$SBOM --project team8-image --version 1.0.0 \
  --target nginx:alpine \
  --all --generate-only
```

- The scanner reads the image through this machine's Docker engine. For an image in a private registry, run `docker login` and `docker pull <image>` here first: your Docker login is not passed into the scan. An image the engine does not have can be read with the `SYFT_REGISTRY_AUTH_*` variables instead ([CLI reference](../reference/cli.md#options-reference)).
- A name that starts like a path (`./`, `/`, `~`) and does not exist stops the scan rather than being read as an image name.

## Reading the five deliverables

- **Notice (NOTICE)**: components grouped by license. Use it to satisfy the obligation to include or disclose notices when distributing.
- **SBOM**: CycloneDX 1.6 by default, or 1.7 with `--spec-version 1.7`. The artifact you upload to a vulnerability-management system.
- **Security report**: known vulnerabilities by component and severity, from Trivy with the other engines' findings merged in. The risk report draws on it.
- **Open-source risk report**: aggregates vulnerabilities by severity with recommended deadlines (Critical 7 days, High 30 days). Includes a license summary and the format conformance result.
- **Conformance check report**: the per-item check of whether the SBOM meets the submission quality criteria (required fields, PURL coverage, transitive dependencies, and more). The file is produced by default alongside the other four, and the web UI shows it under **Conformance check**. See [Reading the conformance check report](supplier-sbom.md#reading-the-conformance-check-report) in the supplier SBOM guide.

## All at once in the web UI

If you are not comfortable with the CLI, use the web UI.

```bash
$SBOM --ui   # http://localhost:8080 in the browser
```

Pick a scan target at the top of the UI and provide the matching input.

| Scan target | Input |
|-------------|-------|
| Current folder | scans the source in the folder where the UI was launched |
| Choose folder | a subfolder under the launch folder, a folder mounted with `--ui --mount <dir>`, or a folder picked with the desktop app's "Add folder" button |
| GitHub URL | enter the URL |
| ZIP upload | upload a `.zip`/tar file |
| Build artifact | upload a build artifact: `.jar`, `.war`, `.ear`, `.deb`, `.rpm`, `.whl`, or an installer `.exe`, `.msi`, `.dmg` |
| SBOM upload | upload an existing SBOM (CycloneDX JSON or XML, SPDX, or a Yocto `.spdx.tar.zst`), ANALYZE mode |
| Firmware upload | upload a `.bin`, etc.; the tile appears automatically whenever Docker is running |
| Docker image | enter the image name. For a private registry, run `docker login` and `docker pull <image>` on this machine first: the scanner reads the pulled image, and your Docker login is not passed into it |
| AI model or dataset | enter a HuggingFace model id; the tile appears automatically whenever Docker is running |
| Model file | upload a `.gguf`, `.safetensors`, `.pt`, etc. (up to 8 GB) |
| AI model or dataset, for a published dataset | enter a Figshare item (its page URL, its DOI, or the item number) or a HuggingFace dataset (`datasets/<owner>/<name>` or its `https://huggingface.co/datasets/...` address) in the same field as the model id |
| Enter model information | answer the questions about a model that has no repository or file yet (base models, training data, release date and the like) |

This table lists what the input scenarios in this guide cover; the full set (12 targets) is in the [web UI reference](../reference/ui.md#new-scan).

For source-code scans (current folder, GitHub URL, ZIP upload), a **Result quality** group offers toggles (Per-file license scan with ScanCode, Detect copied-in open source with SCANOSS) that change how the source is analyzed rather than which files are produced, both off by default. See [Result quality](../reference/ui.md#new-scan) in the Web UI reference for what each one does and per-target availability.

As it runs, logs stream live; when done you can view or download the notice, SBOM, and risk report. The conformance check report is shown under **Conformance check** for every scan except an AI model scan, whose G7 result is under **Models & datasets**.

> The firmware upload tab appears automatically whenever the Docker engine is running. See the
> [firmware guide](firmware.md) for how it works and how to point it at a different image tag.

## Troubleshooting / limits

- **GitHub URL**: for a private repo, the CLI authenticates with the `GIT_TOKEN` environment variable; the web UI has its own token field below the URL input instead (the two are separate paths). Disallowed URL forms (shell metacharacters, `..`, spaces) are rejected for security.
- **ZIP/tar**: archives containing a path escape (zip-slip) are rejected. If Git Bash on Windows has no `unzip`, `tar` is used.
- **C/C++**: pure source without a package manager produces a sparse SBOM (see [Local C/C++ source](#local-cc-source)).
- **Firmware**: statically linked libraries and vendor-modified squashfs have limited detection (see the [firmware analysis guide](../guides/firmware.md), Limits).
- **SBOM analysis**: converting SPDX to CycloneDX may simplify some license expressions.

Related pages: [First scan](../start/first-scan.md), [CLI reference](../reference/cli.md), [Generate notice, security & risk reports](reports.md).
