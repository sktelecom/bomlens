---
description: Unpack network-device firmware binaries (.bin, squashfs, and more) to identify components and check the SBOM, licenses, and vulnerabilities with BomLens firmware analysis.
---

# Firmware analysis guide

How to identify components and check the SBOM, licenses, and vulnerabilities in a network-device firmware binary (`.bin`, `.img`, squashfs, and so on). Use it when you only have the binary and no source, such as firmware received from a supplier. If you deliver a device that runs a Linux distribution with your own daemons on top, start with the [Linux device SBOM guide](linux-device.md), which uses this page for the unpacking.

## How it works

Firmware is a single file that packs and seals an operating system and dozens of libraries. Feeding a firmware file straight into a normal scan detects almost nothing and yields an empty SBOM. Firmware analysis first unpacks the contents, then identifies components.

1. Unpack the firmware (unblob, falling back to `unsquashfs`, `7z`, then `binwalk`) to extract the rootfs.
2. Use `syft` to identify components installed by a package manager (opkg, dpkg, apk, rpm).
   A container image store, a second filesystem with its own package database, and an interpreter's library set such as a Python `site-packages` are cataloged too ([how](../concepts/pipeline-by-input.md#extra-filesystems-in-an-image)). With `--binary-kb`, the knowledge base also reads the rest of the extraction ([details](../concepts/pipeline-by-input.md#binary-knowledge-base)). Set `FW_EXTRA_ROOTS=false` to read only the rootfs in both.
   A Docker data directory inside the rootfs or inside such a second filesystem (a `/var/lib/docker` with images preloaded on the device, recognized by Docker's image index) is taken out of that filesystem's scan and read on its own, the way a store beside the rootfs is: each package carries the image it belongs to in `bomlens:container:image` and the distro of that image, not the device's, and is not listed among the device's own packages. The binary knowledge base and the Java fingerprint walk read it too, naming each file by the place the store had in the image; as for a store beside the rootfs, what they find does not carry `bomlens:container:image`. Such a store counts toward `FW_MAX_EXTRA_ROOTS` (default 16, the trees read besides the rootfs) and is read before the trees beside the rootfs, on purpose; one left unread by the cap is recorded as left out. A copy of a store already read, with the same image index and layers (unblob's second unpacking of the rootfs, for example), is not read again. Any other container store there (containerd, Podman, LXC and the rest) is left out, as a root filesystem scan leaves it out: its packages are not the device's own and would be listed with the device's distro. The scan names it in a warning and in `bomlens:excluded-container-stores`, and grades the result partial (`container-stores-excluded`). To list those images, scan each one with `--image` and combine the SBOMs with `--merge`, or set `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1` to read the stores with the root ([the stores and the rules](../reference/docker-image.md#environment-variables)).
3. Use the signature checkers of `cve-bin-tool` to identify stripped static binaries (busybox, openssl, dropbear, and so on) and give them a CPE.
   This step needs no network: the data the checkers read, such as the SQLite release list, is in the image as of the image build, so a scan with no network or behind a proxy identifies the same binaries. A SQLite release made after the image was built is not in that list, so its version can be reported as the SQLite source ID (a date and a hash) instead of a release number.
   Only the signature checkers run: cve-bin-tool's language parsers, which read package manifests such as `requirements.txt` or `go.mod`, are turned off, since syft reads those in step 2. A file a checker cannot read is skipped with a warning that names it, and the other files are still read. cve-bin-tool runs only at the release the scan was checked against; on another release, binary identification does not run.
4. Merge the two results into one SBOM, then run the same post-processing as a normal scan (licenses, CVEs, signing). CVEs of components with no package PURL come from the NVD CPE index in the image (see [How CVEs are matched](#how-cves-are-matched)).

## Preparing the firmware image

Firmware analysis needs a separate image that bundles the unpacking and binary-identification tools (unblob, cve-bin-tool, and so on). These are GPL-family tools, so they are kept out of the lightweight base image and split into an opt-in firmware image.

On the CLI, the first `--firmware` scan pulls it, with the same release tag as the scanner image. A root filesystem with no package database uses this image only when it is already here; otherwise the scan prints the `docker pull` command to run.

In the desktop app and the web UI, the firmware input shows a **Download now** button with the download size and the layer progress.

To use a different tag or an internal mirror registry, set `SBOM_FIRMWARE_IMAGE`. It takes effect only as a real environment variable; the settings file `bomlens.settings.txt` that a double-clicked `.bat` reads does not support this key.

## Running it

### From the desktop app or the web UI

Open the desktop app or the web UI (setup is in [First scan](../start/first-scan.md)). Enter a project name and version, choose the firmware upload tile, upload the file, and run.

### From the CLI

Pass the firmware file you received to `--target` and add `--firmware`:

```bash
./scripts/bomlens.sh --project device-fw --version 1.0.0 \
  --target "./device.bin" --firmware \
  --all --generate-only
```

- Recognized extensions (`.bin`, `.img`, `.squashfs`, `.sqsh`, `.ubi`, `.ubifs`, `.trx`, `.chk`, `.fw`, `.rom`, `.dlf`, `.bix`) are auto-detected even without `--firmware`, but being explicit is recommended. A compressed image (`.bin`, `.img`, `.squashfs`, `.sqsh`, `.ubi`, `.ubifs`, `.ext4` or `.jffs2` with `.gz` or `.xz`, plus `.img.bz2`, `.img.zst` and `.img.lzma`) is taken as firmware too, for example the `.img.gz` root filesystems OpenWrt publishes; a compressed stream that starts with a filesystem image counts by its content. A `.tar.gz` is not taken.
- The outputs are those of a normal scan: the notice (`_NOTICE`), the SBOM (`_bom.json`), the security report and the risk report (`_risk-report`), plus SPDX 2.3 with `--all`. Two templates are written too: `_component-versions.template.csv` for the [versions the scan could not read](#supplying-the-versions-the-scan-could-not-read), and `_components.template.cdx.json` for programs no package owns ([Linux device guide](linux-device.md#filling-in-the-programs-the-scan-could-not-place)).
- A release folder can be passed as it is. When `--target` is a folder with no manifest or build file at its top level that directly holds one firmware image or one extracted root filesystem (for example `images/` with `rootfs/`, `install/`, a kernel and an image file), that image or root filesystem is scanned and the scan prints which one. A file counts as a firmware image by its firmware or filesystem signature, or by an extension used for firmware (`.bix`, `.trx`, `.chk`, `.dlf`, `.ubi`, `.ubifs`, `.squashfs`, `.sqsh`, `.rom`, `.fw`, `.jffs2`, `.cramfs`); a `.bin` or `.img` needs the signature. A folder with executables, shared libraries, `.asar`, `node_modules`, model weights or tokenizer files at its top level, or with more than 20 top-level files, is scanned as source, so an unpacked desktop app, a model snapshot or a build output staging folder keeps its source scan. When there are several, the scan stops and lists the `--target` for each. When the root filesystem it picked has no package database and the firmware image is not present, the warning also lists the larger files beside it (over 1 MiB, at most five) as `--target "<file>" --firmware` commands to try. `--as-source` scans the folder itself as source instead.
- A root filesystem folder from the build can be passed instead of the firmware file. When the folder has no package database (apk, dpkg or rpm) and the firmware image is present, its binaries are identified the same way as after unpacking a firmware file, and the result and the version template are the same. Without the firmware image the scan reads the folder as a root filesystem and says which image to pull. `--firmware` with a folder does the same for any folder holding an unpacked image. The folder is copied for the scan and mounted read-only, so nothing in it is changed. A Yocto build directory is refused with `--firmware`, since the scan reads what the build recorded.

## Reading the results

The output is the same NOTICE, SBOM and risk report as any other scan (see [What the reports mean](../concepts/reports-explained.md) and the [artifacts reference](../reference/artifacts.md) for the general shape), but a firmware SBOM has one thing worth knowing before you read it: some components carry no version at all. When a binary's version string did not survive the build, BomLens still records that the library is linked in (read from the ELF's SONAME and NEEDED entries, structure rather than a string match) and tags that component `bomlens:evidenceGrade = presence-only`. A missing version there is not a gap in the scan; it means the binary itself carries no version to read, and the component is real regardless. For a license obligation this is enough (the library is present whether or not anything says which release), but it means version-based CVE matching has nothing to key on for that component.

The unpacker also reports how much of the image it could open, and BomLens records that beside the result. The totals go on the firmware component as `bomlens:firmware:*` properties (`input-bytes`, `recognized-regions`, `unknown-regions`, `unknown-bytes`, `unknown-top-level-percent`, `nested-unknown-regions`, `encrypted-regions`, `extraction-failed`, `extraction-failed-formats`, `missing-extractors`), and the risk report adds a "Firmware analysis scope" section when any part of the image went unopened. Read it as the scope of the scan: components inside a region that was not recognized, was encrypted, or needed an extraction tool the scanner image does not include are not in the SBOM, so a clean vulnerability table describes only what could be opened. The unrecognized share and byte count are measured at the top level of the image; unrecognized regions inside extracted content are counted apart. The section is written only for a scan BomLens ran itself, not for an SBOM you submit for review. Only totals are kept; the unpacker's full report is not written to the output folder.

If the syft package-identification pass fails, the scan does not stop: syft's own error goes into the scan log, and the SBOM records which pass failed as `bomlens:pipeline-step-failed` (`firmware-packages` for the main rootfs; `firmware-extra-roots` for a secondary package source unpacking finds alongside it, such as a nested container image store or a filesystem with its own package database). A component count lower than expected is worth checking the scan log for this before assuming the firmware genuinely holds that few packages.

When the binary identification of step 3 does not finish (it stops while reading a file, a language parser is called, or cve-bin-tool ends with an exit code other than 0 or 1, the two codes of a finished run), the warning names the file it was reading, the SBOM records `bomlens:pipeline-step-failed = firmware-binaries`, and cve-bin-tool is not listed among the SBOM's tools. The scan goes on without binary components. When it finishes but the record of the file each finding was read from is missing or not complete, or the step that checks the findings against the installed packages fails, the findings are kept as cve-bin-tool reported them, cve-bin-tool stays listed, and the SBOM records the same `firmware-binaries`.

A binary finding is dropped when an installed package already accounts for every file it was read from. The rules are in [Why is a binary finding sometimes left out?](#why-is-a-binary-finding-sometimes-left-out) below.

## Upstream repository purl

A component read out of a binary or a firmware package database has no purl, a `pkg:generic` one, or a `pkg:opkg` one. None of these names a project, so a tool that looks components up by purl cannot identify it even when the name and version are right. A component read from a Yocto build's own records has the same gap. For firmware, root filesystem and binary scans, and for an SBOM read from a Yocto build's records (a Yocto build directory as `--target`, or its SPDX or manifests under `--analyze`), BomLens sets the purl of the project's upstream source repository at its release tag, for example `pkg:github/mirror/busybox@1_22_1`, `pkg:github/gregkh/linux@v3.10.18`, `pkg:sourceforge/boa@0.94.13` or `pkg:gnu/readline@5.2`.

Only projects in a closed table whose repository and tag spelling were checked are converted, so a component not in it keeps the identifier it had. The version, the CPE and the evidence are not changed, so the CVEs found from them stay in the report. The new purl is marked `bomlens:purlSource = upstream-map`, and a purl it replaced is kept in `bomlens:originalPurl`. Set `ENRICH_UPSTREAM_PURL=false` to turn it off. The projects covered and the matching rules are in [Pipeline by input type](../concepts/pipeline-by-input.md#upstream-repository-purl). When this SBOM is later passed to `--analyze`, `--analyze-cpe-index` matches these components against the same index ([details](reports.md)).

## Supplying the versions the scan could not read

A component tagged `presence-only` has no version, so neither a CVE lookup nor a purl lookup can use it. Every firmware, root filesystem and binary scan lists those components on the console and writes them to `<Project>_<Version>_component-versions.template.csv` in the run's `<Project>_<Version>/` subfolder. Write the version shipped in the product after each name and pass the file back:

```bash
./scripts/bomlens.sh --project device-fw --version 1.0.0 \
  --target "./device.bin" --firmware \
  --component-versions device-fw_1.0.0/device-fw_1.0.0_component-versions.template.csv --generate-only
```

The file is CSV with the columns `name,version,reason`; the third column is optional, so a two-column `name,version` file is read as before. Lines starting with `#` and rows with neither a version nor a reason are skipped. The template can be filled in where it is: when the file passed is that template, the scan leaves it as you wrote it and only lists what is still missing. A filled version is marked `bomlens:versionSource = supplier-declared` and gets the upstream purl above. When the scan read a version from the delivered files, that version is kept and a warning shows both, because a source tree can hold several releases of one project and the binary shows which one shipped. A name the scan did not find is added as a component marked `bomlens:identifiedBy = supplier-declared`. A file over 256 KiB, a row that is not two or three fields, a name with characters other than letters, digits and `. _ + -`, a version with characters other than those and `~`, a file of more than 5,000 rows, or one name given two versions is refused with the line number: the SBOM and the other files are written without the file's versions, and the scan exits 1. A component whose version reads `UNKNOWN` (a kernel module with no version in its metadata) counts as having none, so it is in the template. A component whose name holds other characters, such as a space, is listed on the console instead of in the template.

When a component has no version to give, leave the version empty and write a reason instead. The reason is one of `own-code` (the manufacturer's own code), `not-open-source` (only the name matches an open source project) or `version-unknown` (open source, but the shipped version cannot be confirmed); case is ignored, and any other value, or one name given two different reasons, refuses the file with the line number. The component stays in the SBOM without a version and carries `bomlens:versionReason` with the reason. A row with both a version and a reason applies the version and ignores the reason with a warning, and a reason given for a component the scan read a version for, or for a name the scan did not find, is ignored with a warning. A `version-unknown` component is still listed in the security report under the components that could not be checked.

```text
name,version,reason
busybox,1.36.1,
libvendor,,own-code
telnetd,,not-open-source
libfoo,,version-unknown
```

The template has the header `name,version,reason` and comment lines that explain the three reasons, and it leaves out components that already carry a reason.

## Identifying components with a binary knowledge base

Signature checkers read a version out of a string the build left behind. A library linked into a program, or a daemon whose banner was compiled out, leaves none, so the component is missing from the SBOM or has no version. A binary knowledge base fills that gap from the other side: it is built from the release sources of the components you want to find, and a binary is matched against the string literals and the large constant tables those releases contain.

It is opt-in and local. Nothing is downloaded and no database is shipped in the image; you build the base once from sources you trust and pass it to a scan.

These commands run helper scripts from `docker/lib/` on your own machine, with Python 3 and nothing else (they use only the standard library). Both command-line archives, `bomlens-cli.tar.gz` and `bomlens-cli-windows.zip`, contain them, so run the commands from the folder you extracted it into, or from a clone of the repository.

```bash
# kb.csv: one line per release, component,version,path-to-tarball[,url[,purl]]. List every
# release of a component: a version missing from the list comes back as the nearest release
# that is there. The optional url is where the tarball was published, and the optional purl
# (without a version, for example pkg:generic/busybox) goes on the component's result; the
# merge keeps it only when no other pass gave the component a purl.
python3 docker/lib/binarykb.py build --kb kb.csv --bg ./background-tarballs \
  --release my-kb-2026-11 --out kb/kb.sqlite3

./scripts/bomlens.sh --project device-fw --version 1.0.0 \
  --target "./device.bin" --firmware --binary-kb ./kb --generate-only
```

When the sources do not fit on the disk at once, run `binarykb.py extract --cache DIR --jobs N --kb part.csv` on each part, delete its tarballs, and build with `--cache DIR`. Write the tarball field as `sha256:<hex>:<path>`: a file with another hash is not read, and once it is deleted the cache entry is used, so the same `kb.csv` serves both steps. The top of the file gives the forms of the background and reference lists. The names of the `--bg` directories or lists, not the order of the arguments, set the order of the background groups and are part of the input, so number them (`01.list`, `02.list`).

Put the tarballs of packages you do not want reported in the `--bg` folder, above all the neighbours of what you scan (the C library, the shell utilities, the router's own daemons); a base without them reports components that merely share code with them. A component gets a `version` only when exactly one release in the base fits. Otherwise the candidates are listed, no vulnerability is matched, and the component goes into the component-versions template above. The build options, the detection thresholds and every field a result carries are in [Pipeline by input type](../concepts/pipeline-by-input.md#binary-knowledge-base).

When one project carries code of another under a name and with a share that no copy rule can read, `binarykb.py build --declared-copies <file>` takes a tab-separated list of `component`, `path`, `original` and an optional `versions` column. The listed files of that component give up only the strings the original keeps, and the build log says for each row how many strings it removed. A string the copy rules take from every component that has it is kept under `bg:copies`, so no score changes. [Pipeline by input type](../concepts/pipeline-by-input.md#binary-knowledge-base) has the rules in full.

A review page turns the results into a queue to decide. It is one HTML file that loads nothing from the network:

```bash
python3 docker/lib/binary-kb-review.py device-fw_1.0.0/device-fw_1.0.0_bom.json --lang en > kb-review.html
```

The components that need a decision come first: no single release fits, the version may be newer than the base knows, or only constant tables matched. The ones whose evidence is clear are listed but folded. Each result shows its score, the files it was found in, the longest strings that matched and the hash of the evidence file. Press `1` to confirm, `2` to exclude, `3` to correct the version (both ask for a reason), `4` to decide later, `j` and `k` to move and `u` to undo. **Download decisions** writes the file below; what you decided stays in the browser while the tab is open.

A person can record a decision about a result in a JSON file and pass it with `--kb-decisions`:

```json
[{"component": "busybox", "decision": "version", "version": "1.36.1",
  "reason": "banner read in /bin/busybox", "reviewer": "name", "evidence_sha256": "<sha256 of the file>"}]
```

`exclude` drops the component, `version` replaces the version and `confirm` marks the result reviewed; each is recorded as `bomlens:review`. An entry without a reason is ignored. With `evidence_sha256` the entry applies only while the file the result was found in has that hash, so a file that changed goes back to review.

Limits: a component the base does not contain is not found; a program that links only a small part of a library may keep too few strings and tables to reach the thresholds; and a vendor that applies a security fix without changing the version string looks like the old release, here as in every version-based check.

## How CVEs are matched

Trivy matches components by their package PURL, with a database it downloads at scan time as in any other scan. A component with no package PURL (none, `pkg:generic`, `pkg:opkg`, or a source repository PURL such as `pkg:github`) is matched by its CPE against the NVD CPE index built into the image (`cpe_match.sqlite`), and its CVEs go into the same security report. This match runs whenever the security report does (by default) in firmware, root filesystem and binary scans and for a Yocto SPDX 2.2 archive (`<image>.spdx.tar.zst`), once, after every step that adds CPEs. A component identified by name and version through BomLens's name list (`cpe-name-map.json`), OpenSSH or BusyBox for example, is matched as well as one the signature checkers gave a CPE. The details for a Yocto build, and the switches that turn the match off, are in [Pipeline by input type](../concepts/pipeline-by-input.md#cve-matching-by-cpe).

The index is distilled from the NVD data when the image is built, so the match needs no network and no NVD API key, and its data is as recent as the image. A newer release brings a newer index.

A component with no version, with no package PURL and no CPE the index was asked about, or whose version is a git commit id, is listed in the security report under "Components that could not be checked" (`UncheckedComponents` in `_security.json`). A short vulnerability table therefore covers only the components that were checked.

The scan prints "This product uses NVD data but is not endorsed or certified by the NVD.", and the image carries the data attribution in `/opt/cve-bin-tool-home/CVE-DATA-NOTICE.txt`. OSV (Open Source Vulnerabilities) advisories are not bundled, to keep share-alike data out of the redistributed image.

A kernel image's banner (`Linux version ...`) counts only when it names the compiler that built the kernel; a boot log quoted in a document has no such part. When a kernel image's banner names the running release and modules of that release are present, a module built for another release with no `lib/modules` directory of its own is listed as `linux_kernel` with `bomlens:kernelMatch=other-build` and is not matched. Without a kernel image, or when the banner and the modules disagree, every release is matched. A release that only modules name carries `bomlens:kernelInferredFrom=module`. `FW_KERNEL_MAX_VERSIONS` (default 2) caps the releases reported.

A component that only a `name/version` string stands for, such as `PHP/x.y.z` in an HTTP header, with no file of the product in the root filesystem and no other kind of evidence beside it (an error message, a configuration name, the engine's symbols), carries a low confidence in `evidence.identity` and is not matched. Its CPE is kept in `bomlens:suppressedCpe`; set `FW_LOW_CONFIDENCE_CVE=true` to match it anyway.

Language runtimes are read from the files that state their release: the Java `release` file, Python's `patchlevel.h` or build string, `node_version.h`, Perl's library directory and `php_version.h`. The packages a wheel or package carries under `_vendor` are read from its `vendor.txt`, or else from their dist-info metadata or version constants.

## Why is a binary finding sometimes left out?

The scan leaves a binary component out of the SBOM when the package that owns its files is already listed. Read this when you compare the SBOM with a package list and a component seems to be missing.

Each binary component is decided file by file. A file it was read from is accounted for when an installed package of the same project and release owns it, or when one of the content rules below applies to it. A component is left out when every file is accounted for, since the package is already listed with the distribution's version. Otherwise it is kept, its evidence lists only the files not accounted for, as paths inside the firmware, and when packages of another project own them, `bomlens:insidePackage` names those packages (zlib inside klibc). The rules are these.

- The same project means the package's name, its source package, its apk origin or its purl's upstream name. A package name may add a number (`libgcrypt20`, `lua5.1`), and products that differ by such a number or by `lib` are kept apart (`pcre` and `pcre2`, `libssh` and `libssh2`, `git` and `libgit2`, `memcached` and `libmemcached`, `rsync` and `librsync`).
- The same release means that, with the epoch and the distribution revision removed, the finding's version components are the package's or a leading part of them: 5.23 for 5.23.2 and 257 for 257.13 agree; 1.2.3 for 1.2.13 does not, and neither does a package version that says less than the finding (1.2 for 1.2.3). Two `pN` suffixes that differ do not agree (9.0p1 and 9.0p2), except OpenSSH 10.0p1, whose portable release states itself as 10.0p2. For a deb package, the `+` suffix of a repacked upstream (`+dfsg`, `+ds`, `+20250216`) is removed, and a `+really` version is read as the release after it. Berkeley DB's version is read as a.b.c only from the full form 11.2.a.b.c (11.2.5.3.28 as 5.3.28).
- Packages account for files only where they are matched against their distribution's own vulnerability data: the rootfs's `os-release` (`ID` and `VERSION_ID`) and the purls of the installed packages name the same release, one the vulnerability scan has advisory data for and whose security support has not ended (releases of Debian, Ubuntu, Alpine, Red Hat Enterprise Linux, CentOS, Rocky Linux, AlmaLinux and Amazon Linux), and the owning package's purl is of that release. On OpenWrt, Yocto or Buildroot package databases, a release without known advisory data or past its security support (Debian 10, for example), or when `os-release` and the purls disagree or say nothing, no file is accounted for by a package, and the scan log says why. Without a package database, or with `FW_DROP_OWNED=false`, no file is accounted for by a package.
- A file unpacked from an archive of the rootfs is given as the archive, unless a package owns the unpacked path as it stands; a directory that only carries such a name is an ordinary path. A file unpacked from an archive no package owns, such as an initramfs written at install time, counts as the installed file whose bytes it equals.

The content rules are these.

- A manual (`usr/share/doc`, `usr/share/info`, `usr/share/man`).
- A version that occurs only in a Rust crate's source path (`cargo/registry/<crate>-<version>/` or `.cargo/registry/src/<index>/<crate>-<version>/`).
- libjpeg 6b in a library that names itself libjpeg-turbo. This rule and the one before read the whole file, so a file longer than the read limit keeps its finding.
- The Go release of a program syft lists with the same `stdlib` release.
- binutils in a kernel image whose own banner names that version of the linker that built it (`GNU ld (GNU Binutils for Debian) 2.44` for binutils 2.44), including a compressed kernel image cve-bin-tool unpacks itself and a piece of a kernel image whose banner has no build number. A linker adds no code of its own. A banner that names no linker, or another version, keeps the finding.

gcc read only through the mark gcc writes into the `.comment` section of what it compiles (`GCC: (GNU) 4.4.6`, in a native library inside a jar, for example) is not left out. The component is kept, with its CPE and CVEs, and marked `bomlens:evidenceGrade = compiler-mark` when every file it still lists holds only that mark; the web UI's components table labels such a finding "compiler mark". The mark says which compiler built the file, not that gcc is shipped, but some gcc CVEs are flaws in the code gcc generates, and a GCC runtime (`libstdc++`, `libgcc`) linked in statically leaves the same mark, so the finding stays for review. Both this and the binutils rule read the whole file and need no other text that cve-bin-tool's gcc or binutils checker matches. A file of gcc or binutils itself is neither left out nor marked: one named as its library or program (`libgcc_s`, `libstdc++`, `libbfd`, `ld`, `objdump`), one under a `gcc` directory, or one that a package of that project owns (this is checked with `FW_DROP_OWNED=false` too). When the installed cve-bin-tool's gcc or binutils checker has other patterns than the release it was checked against, neither applies and the scan log warns. When the read of a compiler mark or a kernel banner fails, the findings of that file are kept unmarked and the scan log warns.

## License note

The firmware image contains GPL tools (cve-bin-tool, sasquatch, and some extractors that unblob depends on). The shell scripts only invoke them as separate processes, so copyleft does not propagate into our code, but redistributing GPL binaries in an image carries the obligation to include the license texts and offer the source. For the full inventory, see [Bundled tool licenses](https://github.com/sktelecom/bomlens/blob/main/THIRD_PARTY_LICENSES.md). The GPL analysis tools live only in this firmware image. Every image including the base one is Debian-based, though, so all of them also carry GPL system packages; source directions for those are in the same document.

## Limits

- What is found depends on the firmware type, how far it is stripped and whether unpacking succeeds. The Firmware analysis scope section of the risk report says what could not be opened when any part of the image went unopened.
- A component whose version string was removed is listed without a version (presence only) or not at all. A [binary knowledge base](#identifying-components-with-a-binary-knowledge-base) can find a library linked into a program when it holds that library's releases.
- Encrypted or signed images, and renamed libraries, go undetected or are misidentified.
- The resulting SBOM is a best-effort estimate, so do not use it as the sole basis for legal license compliance.

Related pages: [First scan](../start/first-scan.md), [Input scenarios guide](by-input.md), [CLI reference](../reference/cli.md), [Generate notice, security & risk reports](reports.md), [Linux device SBOM guide](linux-device.md).
