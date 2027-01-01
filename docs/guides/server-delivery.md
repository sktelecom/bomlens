---
description: How to build an SBOM for a server by scanning the OS rootfs, the application, and the static-link dependencies as separate layers, merging into one BOM only when an external system requires it.
---

# Server SBOM guide

## Overview

A server is not a single source tree. It is an operating system, the application installed on top of it, and libraries that were linked into the binaries during the build. A scan of any one of these misses the others, which is the usual reason a server SBOM ends up incomplete.

This guide treats a server as two layers, the OS and the application, and scans each with BomLens. Keep the layer SBOMs separate. That is the default, and it keeps each one reviewable on its own. Merge them into one product SBOM only when an external system asks for a single file (see [Optional: merge into one SBOM](#optional-merge-into-one-sbom)).

| Layer | What it covers | Symptom if omitted |
|-------|----------------|--------------------|
| OS | The OS and its installed packages (e.g. CentOS plus everything in the rpm database) | OS vulnerabilities missing |
| Application | The target application and its package-manager dependencies, direct and transitive | Application dependencies missing |

Beyond the two layers, statically linked libraries (for example an openssl or liblfds built into the binary) are a blind spot. A package manager does not declare them and the OS package database does not list them, so neither layer's scan finds them. They have to be detected and recorded separately, and missing them is the most common omission. See [Static-link libraries, missed by both layers](#static-link-libraries-missed-by-both-layers) below.

One tool, BomLens, produces both layers; only the input changes. The requirement is that the OS, the application, and the static-link libraries are all accounted for, not that they end up in one file.

## Common setup

> **Windows**: the commands here are for macOS/Linux. See [First scan](../start/first-scan.md) for the `bomlens.bat` and WSL2 equivalents.

```bash
# Docker 20.10+ required. The first scan pulls the scanner image of your release.

# Keep the script path in a variable, and send every layer's output to one
# shared directory (each still lands in its own {project}_{version}/ subfolder
# under it; see "Where outputs go" in the CLI reference).
SBOM=/path/to/bomlens/scripts/bomlens.sh
OUT=/path/to/server-sboms
```

## OS packages layer

Scan the server's rootfs (the extracted root filesystem) or a container image of it. Syft reads the rpm/dpkg/apk database and records every installed package with a real purl (`pkg:rpm/...`).

```bash
# A rootfs directory:
$SBOM --project mms-relay-os --version 6.10 \
  --target /path/to/server-rootfs \
  --output-dir "$OUT" \
  --all --generate-only

# Or, if the server is packaged as a container image:
$SBOM --project mms-relay-os --version 6.10 \
  --target mms-relay:6.10 \
  --output-dir "$OUT" \
  --all --generate-only
```

The target must contain the package database. A folder holding only unpacked install files, with no rpm database, yields empty purls and a useless result. Use the real rootfs or image.

## Application layer

Scan the application source after the build. With a package manager (Maven, npm, pip, Go modules, Conan, and others), transitive dependencies resolve automatically.

```bash
cd /path/to/app-source
$SBOM --project mms-relay-app --version 2.0.0 --output-dir "$OUT" --all --generate-only
```

Build first. Scanning before the build or install leaves transitive dependencies unresolved. For a pure CMake/Make application with no manifest, the component list is sparse; add `--deep-license` to record the licenses of your own source.

## Static-link libraries, missed by both layers

Source scanners do not see libraries that were statically linked into a binary, and neither does the OS package database. This is the blind spot the two layers leave. Scan the delivered binary for what the tooling can find, and declare the rest.

Analyze the build-output binary or firmware image to catch what tooling can find:

```bash
$SBOM --project mms-relay-bin --version 2.0.0 \
  --target /path/to/delivered-binary \
  --output-dir "$OUT" \
  --all --generate-only
```

A binary knowledge base built from the sources of the libraries you expect finds some of them automatically, including a library that left no version string (`--binary-kb <path>`, see the [CLI reference](../reference/cli.md#options-reference) and the [firmware guide](firmware.md#identifying-components-with-a-binary-knowledge-base)). A component found without a version is listed in a `component-versions.template.csv` for you to fill in and pass back with `--component-versions`.

For what the scan still misses, declare it from the build script, for example the openssl release the build pulls in (`openssl 1.1.1za`). In a source scan, list the library as a `third-party` component in `sbom-declared.cdx.json`. In a root filesystem or binary scan, pass that file with `--components` and add the dependency yourself ([Declaring your own components](declared-components.md#a-delivered-root-filesystem)).

## Verify each layer

Keep the per-layer SBOMs (and the static-link SBOM) as they are. Check each one, not a combined file, so a gap is caught where it belongs. Confirm it is well formed and that its components carry real purls.

```bash
cd "$OUT"
for bom in mms-relay-os_6.10/mms-relay-os_6.10_bom.json \
           mms-relay-app_2.0.0/mms-relay-app_2.0.0_bom.json \
           mms-relay-bin_2.0.0/mms-relay-bin_2.0.0_bom.json; do
  echo "$bom: $(jq '.components | length' "$bom") components, \
$(jq '[.components[] | select(.purl)] | length' "$bom") with purl"
done
```

The two counts should be close for each layer. A large gap means many components lack a purl, which usually points to a raw-directory scan or a hand-written entry. Then validate the schema with the [CycloneDX validator](https://github.com/CycloneDX/cyclonedx-cli).

Keeping the layers separate is the default for a reason: a reviewer sees at a glance which layer is missing or where a vulnerability sits, and each layer's dependency graph stays cleanly scoped to that layer.

## Optional: merge into one SBOM

Merge only when an external system expects a single product BOM (Dependency-Track and TRUSCA both register one BOM per project). `--merge` combines the layers, dedupes components by purl, and stamps the top-level component with the product name and version.

<!-- runnable -->
```bash
cd "$OUT"
$SBOM --project mms-relay-server --version 1.0.0 \
  --merge mms-relay-os_6.10/mms-relay-os_6.10_bom.json \
          mms-relay-app_2.0.0/mms-relay-app_2.0.0_bom.json \
          mms-relay-bin_2.0.0/mms-relay-bin_2.0.0_bom.json \
  --generate-only
```

This writes `mms-relay-server_1.0.0/mms-relay-server_1.0.0_bom.json` with `metadata.component` set to the server product, plus the notice and risk report over the merged set. Each component keeps a `bomlens:layer` property set to the `--project` of the layer it came from, so you can still filter by layer (`jq '.components[] | select(any(.properties[]?; .name == "bomlens:layer" and .value == "mms-relay-os"))'`).

The merge preserves each layer's `dependencies` graph, so the merged BOM keeps its transitive-dependency information and passes the conformance check's transitive-dependency item. Each layer's own root component stays in the merged SBOM, marked `bomlens:layerRoot`, and the product root (`bomlens-root:<Project>@<Version>`) depends on every layer root, so the graph reaches each layer from the product. A layer root keeps the version and purl its input states. One without a purl gets `pkg:generic/<name>@<version>` (percent-encoded) and `bomlens:purl-source` = `generated`; one without a version takes the version of the merge (`--version`), with `bomlens:version-source` = `merge-version` and a warning. The purl and version rows then pass, but a generated `pkg:generic` purl is untraceable: under `skt-submission` the no-pkg:generic row fails and the upstream-purl row warns, in the merge's report and in a receiver's `--analyze` alike. The merge's report names each such input in an advisory row; set a real purl and version on that input's `metadata.component` (or give the right `--project` and `--version` when you produce the input) before you merge. When the same package appears in two layers, the edges of the copy that was dropped and the components nested in it move to the one that was kept, and an edge to a component that is in no layer is dropped. When two layers use the same `bom-ref` for different components, the later layer's gets a new one and its edges follow, so the layers stay apart.

Besides components and `dependencies` (`provides` included), the merge carries `services` and `compositions`. What layers disagree about in `compositions`, and the product itself, are stated as `unknown`. A layer's statement about its whole document, one that names no component, is not carried. It does not carry the other sections of a layer: `vulnerabilities`, `annotations`, `formulation`, `declarations`, `definitions`, and the document's own metadata, external references and signature. When two copies of a package differ in other fields, such as the license or the CPE, the first layer's stay. Keep the layer SBOMs when you need any of these.

Add `--merge-type device` (or `firmware`, `operating-system`) when the product is an appliance rather than an application. `--merge-root <file>` names the one input whose specVersion and root component the product keeps (an ML-BOM's 1.7 and model card, for example); it must be one of the `--merge` files.

The submission profile exempts first-party and vendor components without a purl in a merged SBOM too, when they keep their `bomlens:origin`, supplier and SHA-512 (a library or framework with no file of its own needs a version instead of the SHA-512; see [When does a first-party component need no purl?](declared-components.md#when-does-a-first-party-component-need-no-purl)). The entry that stands for each input SBOM (`bomlens:layerRoot`) is written with a purl and a version (see above), and an input root that is your own software with its `bomlens:origin`, supplier and SHA-512 stays exempt with the generated purl, as it is without one. Any other entry with a generated purl is read as an untraceable package, in the merge and in a receiver's `--analyze` alike, and the merge names these entries on an advisory row: scan each input with `--purl <purl>` (and `--version`), or, for your own software, with `--first-party --supplier <supplier> --first-party-hash <file>` (the SHA-512 of the delivered file), which the submission profile excuses from the purl rows; or give the root (`metadata.component`) of an input you did not scan a real purl and version, before you merge, or submit the input SBOMs one by one. Only a merged file whose entries have no purl at all (written by an older release or another tool) is left out of the purl rows in the merge, with a log line and an advisory row saying a receiver does not do so. A Yocto vendor component accepted on its SHA-256 alone needs a SHA-512 or a purl in a merged SBOM, so submit the Yocto SBOM on its own. When the product is a Linux device, scan the delivered root filesystem once with a declaration file instead (see the [Linux device SBOM guide](linux-device.md)).

## What makes a server SBOM incomplete

- **Hand-written SBOMs.** A `tool: manual` SBOM almost always omits components. Always generate with a tool.
- **`pkg:generic` components.** Use the standard purl types (`pkg:rpm`, `pkg:maven`, and so on) so vulnerability matching works.
- **Raw-directory scans with no metadata.** Scanning a folder of unpacked install files, with no package database, leaves purls empty and the whole result useless. Target a real rootfs or image.
- **Scanning before the build.** Building the SBOM from a pre-build source tree drops transitive dependencies.

## Using the web UI

The OS and application layers can also run from the web UI (`$SBOM --ui`). Put the rootfs under the folder where you launch the UI and use the **Choose folder** input, or scan a container image with the **Docker image** input. Paths outside the launch folder are rejected for safety; to scan a rootfs stored elsewhere, launch the UI with `--ui --mount <dir>` and the folder appears as a read-only location in the folder list of that input. `--mount /` exposes the running host OS itself the same way (pseudo filesystems such as `/proc` and `/sys` are skipped automatically, and results still save under the launch folder). Container stores under the root that hold images, containers or guests (Docker, containerd, Podman, Kubernetes, LXC, LXD and the others listed under `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES` in the [image reference](../reference/docker-image.md#environment-variables)) are left out and named in a warning. If the server ships those images, scan each image and combine the SBOMs with `--merge`, or set `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1` to read them as part of the root. The static-link step and the optional merge are most direct from the CLI.

Related pages: [Input scenarios guide](by-input.md), [Firmware analysis guide](firmware.md), [Supplier SBOM validation guide](supplier-sbom.md), [CLI reference](../reference/cli.md).
