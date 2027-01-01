---
description: How a supplier of network equipment that runs a Linux distribution with its own daemons on top produces one product SBOM with BomLens, from a firmware image, a root filesystem, a container image, a running device or the source tree.
---

# Linux device SBOM guide

This guide is for a supplier who delivers network equipment that runs a Linux distribution (Debian, Ubuntu, RHEL, a Yocto build, Buildroot or OpenWrt) with its own communication software on top. The supplier's daemons are usually C/C++, and they often carry open source copied into the source tree or linked statically. The aim is one SBOM for the product that lists all of it.

The example used throughout is a gateway, `telco-gw 1.0.0`, built on Debian 12. It ships the distribution's packages and kernel, and the supplier's daemon `/usr/sbin/telcod` 3.2.1, which links OpenSSL from the distribution and has zlib 1.2.13 compiled into it from a copy in its source tree.

## What does the product SBOM contain?

| Part | How it appears in the SBOM | Where it comes from |
|------|----------------------------|---------------------|
| The product | `metadata.component`, the root of the dependency graph | `--project` and `--version` |
| Distribution packages | One component per package with a distribution purl, for example `pkg:deb/debian/libssl3@3.0.22-1~deb12u2?arch=arm64&distro=debian-12.15` | The package database in the delivered filesystem |
| Operating system | An `operating-system` component, for example `debian@12.15` | `/etc/os-release` |
| Kernel | The kernel package (for example `linux-image-6.1.0-59-arm64`); modules the package installed are not listed again | The package database |
| Your programs | `application` or `library` components marked `bomlens:origin = first-party`, with supplier, licence and SHA-512 of the delivered file | Your declaration file |
| Open source inside your programs | Components marked `third-party` with an upstream purl, for example `pkg:github/madler/zlib@v1.2.13` | Your declaration file, or `--identify-vendored` on the source |
| Dependencies | The product depends on its packages and programs; each program depends on the libraries it loads and on what you declared | The scan and the declaration |

The [submission conformance profile](supplier-sbom.md#submitting-an-sbom-you-made) checks the fields SK Telecom asks for together with the NTIA minimum elements and BSI TR-03183-2. The SBOM is CycloneDX 1.6.

## Which input do you scan?

Scan what you deliver. The delivered filesystem holds the package database, so the distribution's packages get real purls; a source tree alone does not show them.

| What you deliver | `--target` | Notes |
|------------------|------------|-------|
| A firmware image (`.bin`, `.img`, squashfs, UBI) | the image, with `--firmware` | Unpacked first, see the [firmware analysis guide](firmware.md) |
| A root filesystem folder or a tar of it | the folder or the archive | Scanned as a root filesystem |
| A container image | the image name or a saved image archive | Given by name, it needs the Docker socket when you pass a declaration file; an archive made with `docker save` does not |
| A running device or VM | a tar of its filesystem, made as shown below | Scanned as a root filesystem |
| A Yocto build directory | the build directory | See the [Yocto build SBOM guide](yocto.md) |
| The source tree and its build output | the source tree | For your own records, see [Source and build output](#source-and-build-output) |

To scan a running device, copy its filesystem off it, leaving out the pseudo filesystems:

```bash
ssh root@device 'tar -C / --one-file-system -cf - .' > telco-gw-rootfs.tar
```

To scan the machine BomLens itself runs on, launch the web UI with `--ui --mount /` instead (see [Using the web UI](server-delivery.md#using-the-web-ui)).

Container stores under the root that hold images, containers or guests (Docker, containerd, Podman, Kubernetes, LXC, LXD and the others listed under `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES` in the [image reference](../reference/docker-image.md#environment-variables)) are left out and named in a warning. If the device ships those images, scan each image and combine the SBOMs with `--merge`, or set `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1` to read them as part of the root.

## Declaring your programs

The package database lists only what the distribution installed. Your daemons belong to no package, so the scan cannot tell whose they are. Name them in a declaration file, a CycloneDX document of your own, and give each one's path inside the delivered filesystem in `bomlens:artifact`:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {
      "type": "application",
      "bom-ref": "declared:telcod@3.2.1",
      "name": "telcod",
      "version": "3.2.1",
      "supplier": { "name": "Example Telecom Systems", "url": ["https://example.com"] },
      "licenses": [ { "license": { "name": "LicenseRef-Example-Proprietary" } } ],
      "properties": [
        { "name": "bomlens:origin", "value": "first-party" },
        { "name": "bomlens:artifact", "value": "usr/sbin/telcod" }
      ]
    },
    {
      "type": "library",
      "bom-ref": "declared:zlib@1.2.13",
      "name": "zlib",
      "version": "1.2.13",
      "purl": "pkg:github/madler/zlib@v1.2.13",
      "supplier": { "name": "zlib project", "url": ["https://zlib.net"] },
      "licenses": [ { "license": { "id": "Zlib" } } ],
      "properties": [ { "name": "bomlens:origin", "value": "third-party" } ]
    }
  ],
  "dependencies": [ { "ref": "declared:telcod@3.2.1", "dependsOn": ["declared:zlib@1.2.13"] } ]
}
```

Open source compiled into a program leaves no file of its own in the delivered filesystem, so declare it as a `third-party` component and add the dependency yourself, as zlib above. The fields a component can carry, and what is refused, are in [Declaring your own components](declared-components.md).

## Scanning the delivered filesystem

Give the declaration with `--components` and choose the submission profile:

```bash
SBOM=./scripts/bomlens.sh

# A firmware image
$SBOM --project telco-gw --version 1.0.0 \
  --target ./telco-gw-1.0.0.bin --firmware \
  --components ./sbom-declared.cdx.json \
  --supplier "Example Telecom Systems" --sbom-author "Example Telecom Systems" \
  --conformance-profile skt-submission --generate-only

# A root filesystem folder or tar, including one copied off a running device
$SBOM --project telco-gw --version 1.0.0 \
  --target ./telco-gw-rootfs.tar \
  --components ./sbom-declared.cdx.json \
  --supplier "Example Telecom Systems" --sbom-author "Example Telecom Systems" \
  --conformance-profile skt-submission --generate-only

# A container image
$SBOM --project telco-gw --version 1.0.0 \
  --target telco-gw:1.0.0 \
  --components ./sbom-declared.cdx.json \
  --supplier "Example Telecom Systems" --sbom-author "Example Telecom Systems" \
  --conformance-profile skt-submission --generate-only
```

The vulnerability report and the open-source notice are written by default; add `--all` to also export SPDX 2.3. For a delivered filesystem no default declaration file is read, so `--components` is always given.

The log names what was done with your programs:

```text
[declared-components] telcod loads libc6, libssl3
```

## What does the scan record?

**Packages and the operating system.** Each installed package gets a distribution purl with the release in its `distro` qualifier, and the distribution appears as an `operating-system` component. Vulnerabilities are matched against the distribution's own advisories through that context.

**The kernel.** The kernel package is listed like any other package. The modules it installed under `/lib/modules` are its files, so they are not listed again as separate components; the log says how many were left out. A module stays in the SBOM unless a package listed there owns every file it was found at. Set `FW_DROP_OWNED=false` to keep them all. Details are in [Pipeline by input type](../concepts/pipeline-by-input.md#kernel-modules-a-package-owns).

**Your programs and what they load.** A declared program gets its SHA-512 and file properties from the delivered file. When it is an ELF executable or library, each library it needs (`DT_NEEDED`) is looked up the way the dynamic loader would, through its `RUNPATH`, `/etc/ld.so.conf` and the standard and multiarch library folders, and the program depends on the package that owns that file, or on the declared component whose file it is. In the example `telcod` depends on `libssl3` and `libc6` from Debian and on the declared zlib.

**A library nothing owns.** When a program needs a library that is in no package and no declaration, the log names it so you can declare it:

```text
[delivered-files] WARN: telcod needs libvendor.so.2 (found at /usr/lib/libvendor.so.2, owned by no package or declared component); declare it in the --components file to record the link
```

## Filling in the programs the scan could not place

Every firmware, root filesystem and container image scan lists the ELF programs and libraries that belong to no package, are not in your declaration and were not identified otherwise, in `telco-gw_1.0.0/telco-gw_1.0.0_components.template.cdx.json`. Each entry has `bomlens:artifact` filled in and `bomlens:origin` and the supplier left empty. Mark each one `first-party` or `third-party`, fill in the supplier and a version for third-party ones, delete what you do not ship, and scan again with the filled file as a second `--components` beside your declaration (the option repeats). An entry left empty is refused. When nothing is left to place, no template is written. Check the log before you read that as complete: it says so when the filesystem holds more than 200,000 files and only the first 200,000 were checked, when a folder could not be read, and when the image could not be unpacked at all.

Components the scan found without a version, for example a binary identified only by name, are listed in `telco-gw_1.0.0_component-versions.template.csv`. Fill it in and pass it with `--component-versions` (see [Supplying the versions the scan could not read](firmware.md#supplying-the-versions-the-scan-could-not-read)).

## Source and build output

Your build is where the open source inside your programs is known best. Scan the source tree of each daemon with `--identify-vendored` to find the open source copied into it, then carry the result into the declaration you give the delivered-filesystem scan:

```bash
$SBOM --project telcod --version 3.2.1 --target ./telcod-src \
  --identify-vendored --generate-only
```

A copy of a known project, such as `third_party/zlib-1.2.13`, comes back named after its project (`zlib` 1.2.13) with the upstream purl, and the build's own entry for the same folder is folded into it. See [Identify copied-in open source](identify-vendored.md). Open source linked statically from a prebuilt archive is not in the source tree; record it in the declaration from your build scripts.

## Check before you submit

Open `telco-gw_1.0.0/telco-gw_1.0.0_conformance.md`. With the declaration in the same scan, your first-party programs need no purl: the purl rows accept them because they carry a supplier and a SHA-512, and the report says how many it accepted that way. Fix what any failed row names and scan again. Submit only `telco-gw_1.0.0_bom.json` ([What to submit](supplier-sbom.md#what-to-submit)).

## One scan, or layers merged?

Scan the delivered filesystem once with your declaration. That one SBOM has the packages, the kernel, your programs, the open source inside them and the links between them.

When you have separate SBOMs instead, for example one per layer, `--merge` combines them into one product SBOM; add `--merge-type device` for an appliance ([Optional: merge into one SBOM](server-delivery.md#optional-merge-into-one-sbom)). Under `skt-submission` your own programs need no purl in the merged SBOM either, as long as they keep their `bomlens:origin`, supplier and SHA-512 and have no purl. The entry that stands for each input SBOM (`bomlens:layerRoot`) is written with a purl and a version; a generated `pkg:generic` purl reads as untraceable on receipt and in the merge report alike, so give each input root a real purl and version, or submit the input SBOMs one by one.

## Limits

- Open source statically linked into a stripped binary is not found from the binary. Declare it, or identify it with a [binary knowledge base](firmware.md#identifying-components-with-a-binary-knowledge-base).
- The files a package installed are listed as `file` components without hashes; the package component carries the identity.
- A container image given by name is unpacked for the declaration step only when the Docker socket is available to the scan. A saved archive must hold one image, for one platform.
- The web UI cannot take a declaration file for these scans; use the CLI.
- Buildroot and OpenWrt images usually have no package database, or an opkg one; components are then identified from the binaries, with the limits in the [firmware analysis guide](firmware.md#limits).
