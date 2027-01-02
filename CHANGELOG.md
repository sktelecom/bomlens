# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- When the match engine image cannot be downloaded, `--install-match-db` says it may not be published yet, and the guide says so before the commands. (guides/identify-vendored.md)
- With `--identify-vendored`, files that Autoconf, Automake, Libtool, gettext and texinfo copy unchanged into every project (`compile`, `depcomp`, `missing`, `install-sh`, `ltmain.sh`, `INSTALL`, the gettext `po/` files and the like) and the unchanged GNU licence texts (`COPYING`, `COPYING.LIB`) no longer count as evidence of a copied library: a component named only by them is not listed, and they add nothing to a component's file count, version or licence or to the source match review. The list is `docker/lib/build-tool-files.json`. The files are left out once, when the scan runs: a decision carried over to a rescan whose files include such a file asks for a recheck once.

## [v1.19.8] - 2027-01-02

### Added

- A source scan with Detect copied-in open source in the web UI, the desktop app and `bomlens-ui.bat` now starts the local match engine on the installed match database when no address or key is given, removes it when the scan ends, is cancelled or fails, and removes leftovers of a web UI container that is gone. The scan form says where the fingerprints go; after a local scan the originals of matches are not fetched from a match service.
- `--install-match-db` installs the local match database into Docker volumes (from the latest release, or from a bundle folder with `--match-db-from`; the line index of the same version is installed with it unless `--no-match-index` is given; no release is published yet, so install from a bundle folder until one is) after checking its signature, hashes and a probe of the match engine, and `--remove-match-db` removes it. A scan with `--identify-vendored` and no `SCANOSS_API_URL` or `SCANOSS_API_KEY` then starts a local match engine on the installed database, in a private Docker network of its own that is removed when the scan ends; `BOMLENS_MATCH_ENGINE=off` turns that off. (guides/identify-vendored.md)
- A guide for running one match server for a team. (guides/match-server.md)
- `--purl <purl>` writes the product's package URL on the root of a scan (its syntax is checked, and a version in it must equal `--version`), and `--first-party` and `--first-party-hash <file>` mark the product as your own software and record the SHA-512 of the delivered file. With `--supplier`, a merged SBOM then needs no purl for that product under `skt-submission`, and `--merge` keeps a stated purl.

### Changed

- The component count now means one thing everywhere: the software components a scan identified, leaving out file and operating-system entries, the scanned image, binary or firmware, a merge's input roots and AI usage items. The web UI (header, Overview, Recent list, diagnostics), the closing summary, the conformance `softwareComponentCount` and the heads of the risk, security and conformance reports give the same number, and the model or dataset an AI SBOM describes (with what it holds) and the data a merge's input root holds are components in all of them; a scan of a model or dataset SBOM that main reported as an empty result (`emptyResult` true, so `--fail-on empty-result` met) is no longer one, because its subject is a component; `licenseCoverage` keeps measuring the entries of `components[]`, the set the licence row and `--fail-on license-coverage` use, so no licence verdict changes. The NOTICE now also lists the AI model or dataset root itself (a root with no licence shows as NOASSERTION) and the packages it holds. The CycloneDX license coverage row leaves out file and operating-system entries, as `licenseCoverage` and `--fail-on license-coverage` do, so the row and the gate read the same entries; on the test fixtures this changes the row of 10 of 62 documents, and one (vendored-merged-normalized) goes from warn to pass (the row is recommended, not required). The row also treats a license of NOASSERTION or NONE as no license, as `licenseCoverage` does; no test fixture changes under any conformance profile. The NOTICE total is the entries the notice lists, and its `Counted:` line names each difference from that number (a merge's input roots, the scanned artifact of a received SBOM, first-party components left out). Before, the web UI also counted file entries and the closing summary counted AI usage items, so the two differed on firmware, image and AI-using source scans. The web UI shows the file count beside it, the component list's "N of M" line now says entries (every row, files included), and the result summary carries `componentRows` and `fileEntries`. A result with files and no software shows a warning that says so, not the source-scan advice.
- The web UI reads the project, layer root and scan target marks of a result by the scan mode that the web UI, the desktop app or `bomlens.sh` recorded for its SBOM in the state folder the launcher mounts, no longer by `.scanmeta.json` or `bomlens-result.json` in the result folder. The results already in the output folder, including any copied there before, are recorded with their earlier mode the first time this version starts, so they keep their project and layer groups. A result added after that without a record, such as a folder copied from another computer, or one whose SBOM changed after the scan, opens as a received SBOM, and its Overview says so. (reference/ui.md)
- In the web UI and the desktop app, a source scan of an uploaded archive or a cloned repository now holds its folder's lock from the UI, as a scan of a picked folder already did, and the cleanup of what an earlier, interrupted scan of the folder left now runs from the UI before the scan starts. The scan's output and log lines are unchanged.
- With `BOMLENS_SOURCE_BROKER=1` set for the web UI container, a source scan started from the web UI runs in a separate container without access to the Docker engine, started from the UI's image (or the deep CVE image when deep CVE matching is on), and the UI starts the build container for it, with only the scanned folder, the result folder and the build settings and caches the launcher mounts. The build container's settings, the SBOM and the log lines are the same as before. When this cannot be set up (for example no guard-state folder, an engine reached over TCP without TLS, or a deep CVE image from before this version), the scan runs as before and its log says why. The web UI now reduces the project name and version once, when the scan starts, to the characters a scan container was already given (letters, digits, `_`, space and `. + : / @ = & ( ) , ' -`, at most 256 characters), so a scan in the UI process, in a separate container or through the build broker uses the same name for the SBOM and its files, and the form's question about replacing an earlier scan and the AI declaration check use that name too; an ordinary name is unchanged. A scan that stops for a missing Android SDK image now gets the same answer in the web UI whichever check found it. Scanner images now carry the `com.sktelecom.sbom.build-broker` label.
- The cdxgen image for each language and each Java version is now listed in `docker/lib/build-images.txt`, which the command line, the scanner image and the web UI read; the command-line archives include it. The images chosen are unchanged.

### Fixed

- A source scan no longer stops with no message, or loses a good SBOM, when another scan starts at the same moment: the startup cleanup now removes only scan containers that finished an hour or more ago, so it leaves alone the container a running scan keeps between the end of cdxgen and its own removal of it, and that removal no longer ends the script when the container is already gone.
- With `--identify-vendored`, a copied-in library whose name cdxgen had only read from a CMake file (`pkg:generic/<name>`, no version, no CPE) is no longer left without a version: the match of that name fills the entry in place with its version, purl and CPE (or its version candidates), and with its licence only when the entry has none, and the entry keeps its identifier, scope, evidence and references. The entry is left as it is, as before, when a versioned copy of the same library is already listed, and an entry with a version, a CPE, a package-manager purl or a declared mark still wins. A match left out as a coincidence in the review puts the entry back as the scan listed it.
- In the web UI and the desktop app, a root filesystem folder picked with "Resolve transitive dependencies" on now scans as a root filesystem, as it does with the option off and as `bomlens.sh` reads such a folder, and the log says so. A root filesystem without an apk, dpkg or rpm database is read with the firmware image when it is present, as `bomlens.sh` does, and otherwise warns; a scan rerouted this way is recorded as a directory scan, without the excludes and build tool that do not apply to it. A new option, "Scan as source even if the folder looks like a root filesystem", keeps the source scan for a repository shaped like one (the web UI's `--as-source`).
- A project name and version that together pass 170 characters are now cut to fit, so the run folder and every file a scan writes stay within the 255-byte file-name limit in `bomlens.sh`, the scanner container and the web UI; shorter names are unchanged.
- Sibling scan containers of a run whose name and version together pass about 100 characters now get a shortened container name ending in a hash, and keep the whole run id as their run label, so a cancel and the cleanup after a scan still find them. A result folder with a long name written before the 170-character cut is still listed.
- A web UI source scan of a folder the web UI copies, extracts or clones for it (a picked folder, the launch folder with excluded paths, an uploaded archive, a Git repository) no longer writes a leftover-cleanup record, so a cancelled scan of one no longer leaves a record naming the removed copy in the state folder. At its start and after each source scan, the web UI removes a record left for one of those copies once the copy no longer exists and its scan container no longer runs; a record for any other folder stays, even when that folder is missing.
- The web UI records the mode of the results already in a results folder once for each results folder, not once for the state folder, so the earlier results of the default results folder no longer open as received SBOMs after the web UI was first started with another `SBOM_OUTPUT_DIR`. Only SBOMs from before the first such recording are recorded. A results folder that already has a record made for it is not recorded again; records now name their results folder, and a record written by an earlier version, which names none, still counts for any folder that holds the same SBOM.
- `{Project}_{Version}_vendored.cdx.json` and the other files of a scan with `--identify-vendored` now belong to the user who ran the scan. They belonged to root, and the first could not be read.
- A scan with `--identify-vendored` whose `SCANOSS_API_URL` does not answer now gives up after about two minutes instead of more than ten, and says that there was no connection. A refusal (HTTP 401 or 403) from an address set without a key also points at the server's operator.
- In the web UI and the desktop app, an uploaded source archive (zip or tarball) or wheel is now extracted, and a Git repository cloned, in a separate container without access to the Docker engine, started from the UI's image. The extraction has no network, the clone runs on the engine's default network, and the repository URL (with its token) is passed on standard input, not on a command line or in the container's settings. A `file://` repository must be in a folder that can be given to that container. An archive that holds a FIFO or a device file is now refused, a tarball whose hard link leads out of the archive is now refused as its symbolic links already were, and extracted files no longer keep a set-user-ID or set-group-ID bit. (reference/ui.md)
- Image scans of an image given by name or with `docker:` started from the web UI or the desktop app now run in a separate container without access to the Docker engine too: the UI pulls the image through the engine when it is missing, saves it to a temporary file in the launcher's state folder after checking the free space, gives that file alone to the scan container and deletes it when the scan ends. The SBOM, the image's purl and `bomlens-result.json` stay as before; the file view now lists only the image's own files, and it and the delivered-files check now also work for `docker:` references. (reference/ui.md)
- Image scans of a saved image (`docker-archive:`, `oci-archive:`, `oci-dir:`) or a `registry:` reference started from the web UI or the desktop app now run in a separate container without access to the Docker engine, as file and folder scans do; registry credentials set for the UI (`SYFT_REGISTRY_*`, `DOCKER_CONFIG`, `BOMLENS_REGISTRY_AUTH_FILE`) are passed to it. A web UI container that reaches the Docker engine over TCP without TLS (`DOCKER_HOST=tcp://...` with no `DOCKER_TLS_VERIFY`) no longer starts scan containers: scans that need one stop with the reason, and source scans read the manifests and lock files without a build container, with a warning. The check reads the UI's settings only, so the engine must require TLS client certificates. (reference/ui.md)
- With `SCANOSS_VERSION_INDEX`, a component of files copied whole now takes the release that holds the most of its matched files, not the early release the engine names, with or without `SCANOSS_SNIPPETS`; when several releases tie it has no version and no CPE, and `bomlens:versionCandidates` lists them. `snippet-versions.py build` no longer stores a leading `/` or `./` in a path, which made such files unfindable: build an index again to use them. (guides/identify-vendored.md)
- A firmware scan now reads a Docker data directory inside the root filesystem, or inside a filesystem beside it with its own package database (such as a `/var/lib/docker` with images preloaded on the device, recognized by Docker's image index), on its own, as it reads one beside the root filesystem: each package carries the image it belongs to in `bomlens:container:image` and that image's distro, the images are listed as `container` components, and none of it is listed among the device's own packages. The binary knowledge base and the Java fingerprint walk read it as well, naming its files by the store's place in the image (their findings carry no `bomlens:container:image`, as for a store beside the root filesystem). Such a store counts toward `FW_MAX_EXTRA_ROOTS` and is read before the trees beside the root filesystem, and a copy of a store already read (same image index and layers) is not read again. Such a store is no longer recorded in `bomlens:excluded-container-stores`, unless `FW_EXTRA_ROOTS=false` or `FW_MAX_EXTRA_ROOTS` stops the read. Other container stores in a root filesystem are still left out. A container store reached through a relative link that climbs past the root is now found at its real path inside the root, as the link works on the device, instead of being read with the root. (guides/firmware.md)
- A firmware scan no longer catalogs the root filesystem a second time when an extra package database root holds it, such as the unpacked folder itself: that root is read without the root filesystem's subtree, so the packages found outside it are kept and none appear twice.
- A firmware scan now resolves the symbolic links of an unpacked folder and of each filesystem image it opens with unsquashfs, including each squashfs found inside the firmware, inside that tree: an absolute link is read from the tree's own root, a `..` that climbs past the root stops there as it does at `/` on the device, and such a link is written as a relative target, so it keeps working when the root filesystem is kept for the declared components, and a link that leads out of the tree, directly or through another link, is removed. A link that takes more than 40 links to follow is removed too. When the links of a tree cannot be handled, they are all removed and the SBOM records the step `firmware-links` in `bomlens:pipeline-step-failed`. The file view still shows each link's original target. unblob's own copy of the root filesystem is no longer used when it is a symbolic link or lies outside the unpacked image; the scan log warns instead.
- Components nested inside other components in an SBOM (as CycloneDX allows, for example a firmware component holding its packages) are now counted, listed and checked like the others in the conformance check, the closing summary, the NOTICE, the risk report, the AI profile and the web UI rows, once per `bom-ref`, with the component that holds them kept in its place (also under a part mark the run did not write), and the AI profile and the risk report count model verdicts once per `bom-ref` as the web UI does; nested components of type `file` stay with their component as its delivered files (a package nested in such a file is listed), and so does nested `data` that no dataset collector marked. AI usage items (set aside from the conformance measurement) and build-tool marks are read at every depth, the malicious and license-conflict totals of the web UI, the risk report and `--fail-on` count each `bom-ref` once, and the SPDX 2.3 and 3.0.1 exports record which component holds which as CONTAINS. (guides/supplier-sbom.md)
- In a source scan, a package that two projects or modules hold, or that a project holds while it is also at the top level, is now listed and counted once per bom-ref in the conformance check, the closing summary, the NOTICE, `--fail-on`, the risk report and the web UI.
- In image, binary, firmware and merge runs, whether the engine wrote the SBOM or received it, the files and uncollected data a scan target holds now take rows in its place (the target itself is never a row), and a merge's layer root keeps its files under it in the conformance check (the web UI, which gives a layer root no row, lists them in its place). What else either holds is listed once per bom-ref, in the conformance check, the closing summary, the NOTICE and the web UI rows.
- The license-conflict and malicious totals of `--fail-on`, the risk report and the web UI now count the same packages: the root of a source project, the scanned artifact of an image, binary or firmware scan or a merge (in a run that wrote those marks), and an AI usage item are not counted, as the web UI already left them out, while the layer roots of a merge, the document's own model or collected dataset, and the files a component delivers are counted once per `bom-ref`. The web UI totals now include the layer roots of a merged SBOM, and a new list in the Components and Licenses sections names each layer root that carries a malicious or license-conflict finding; the files of a duplicate copy that was left out are named on the row that was kept. The risk report says what its copyleft summary and its outbound-license section each count, since the second also counts the files a component delivers.
- A root filesystem scan now labels the packages inside a snap (`/snap/<name>/<revision>`) with the snap's own Ubuntu release, not the host's: a base snap's from its `os-release` (Ubuntu Core 22 is Ubuntu 22.04), an app snap's from the base in its `meta/snap.yaml`; none for `bare` or no base. They carry `bomlens:snap`, `bomlens:snap-revision` and `bomlens:snap-base-distro`, and the security scan matches each release on its own and reports snap packages with no known release as not checked. (reference/artifacts.md)
- `bomlens.sh` and the web UI's deep CVE scan container no longer get the Docker engine socket for an image scan of a saved image (`docker-archive:`, `oci-archive:`, `oci-dir:`, or a `docker save` tar) or a `registry:` reference; a plain image name and `docker:` still do. The deep CVE container also receives the saved image's folder, read-only, so that scan can read it.
- `--merge` now writes each layer root with a purl and a version: the input's own are kept, a missing purl becomes `pkg:generic/<name>@<version>` (marked `bomlens:purl-source=generated`) and a missing version takes the merge version (marked `bomlens:version-source=merge-version`, with a warning), so a merged SBOM passes the purl and version rows when it is received and checked; a generated purl is untraceable on receipt, and the merge's own report now gives the same no-generic and upstream-purl result and names each input it filled in.
- When the web UI container has the Docker engine socket, as it does from `bomlens.sh --ui`, `bomlens-ui.bat` and the desktop app, root file system, binary, received SBOM, firmware, model file, AI model, AI declaration and dataset scans now run in a separate container without access to the Docker engine, started from the UI's own image when that image has the tools for the scan. Trivy's database for these containers is kept in the `SBOM_TRIVY_CACHE` folder that `bomlens.sh --ui` mounts, or otherwise in the Docker volume `bomlens-trivy-cache`. (reference/ui.md)
- The BSI TR-03183-2 dependency graph row now reaches the packages of an image, binary or firmware scan from the product root, as it does when the same SBOM is received for analysis; it read 0 of N components reached because the scanned artifact was set aside together with the edges that linked the packages to the root.
- Purls are now compared with the case rule of their type in the web UI and the VEX import and export: Maven coordinates, generic and rpm names keep their case, while golang, pypi (also normalizing `_` and `.`), nuget, npm and similar case-insensitive types, and versions, still match across case. Verdicts saved earlier keep matching.
- A scan of a jar, war, ear, zip, whl, aar or nupkg file now shows the archive's file view in the scanner image, which has no unzip; the archive is opened with a bounded, link-free extractor that skips links, absolute and ".." member names and stops at the size limit.
- AI model risk assessment now covers models and datasets nested inside other components, at any depth, and the AI profile, the risk report, the model comparison and the web UI model list and verdict tile count them.
- The separate scanner container that the web UI starts for firmware, AI model, received SBOM, root file system and binary scans no longer has access to the Docker engine. Source and image scans keep it.
- A binary scan and a root file system scan from the command line mount the folder that holds the scanned file, or the scanned folder, read-only, as a firmware scan already does.
- A received or merged SBOM whose components are nested too deeply for the pipeline is now refused with an error that names the file, the depth and the limit, and no step replaces an SBOM with a damaged copy any more.
- Source scans started from the web UI or the desktop app now give the build step only the scanned folder and the scan's own result folder, instead of the whole folder the UI was started from, the whole results folder and the added folders. Scanning the start folder itself is unchanged, and a folder from a read-only mount stays read-only. When the scanned folder is reached through a link or lies inside a Docker volume, the build step is skipped and the scan reads the manifests only, as it does without Docker. A wrapping folder that is a link is no longer taken as the scan root. A git repository whose only top-level entry is a link out of it is refused, as such a link in an archive already was; links out of a repository that sit beside other files are named in one warning in the scan log.
- The separate containers the web UI and the desktop app start for firmware, AI model, received SBOM, root file system and binary scans and for deep CVE matching now get only the scanned folder, or the folder that holds the scanned file, and the scan's own result folder, instead of the whole folder the UI was started from, the whole results folder and the added folders. The folder of an uploaded or found file and a scanned root file system folder are read-only there. The SPDX export container gets only the SBOM's folder. When they cannot be given on their own, the container is not started and the scan or the export stops with an error that gives the reason.
- The containers the web UI and the desktop app start for a scan now check, before they start work, that each folder of the user's they were given is the one the UI checked. They also keep the options of the mounts they are given again: a volume's sub-folder, bind propagation, a bind that leaves out the mounts below it, and the SELinux level for a mount with a private label. With `SBOM_UI_SCAN_ROOTS=/` they still get the state folder, the caches and the CA bundle.

## [v1.19.7] - 2026-12-31

### Fixed

- The source-tree guard now acts only on paths inside the scanned folder, and puts back a resolver file replaced by a link as a regular file. Paths it leaves as they are, and saved copies it does not put back, are counted in one warning in the scan log.
- Each scan's guard record is now kept apart from other folders' records. The command line, `bomlens-ui.bat`, `bomlens.sh --ui` and the desktop app keep this state in a new folder, `bomlens/scan-guard` (under `%LOCALAPPDATA%` on Windows, under `$XDG_STATE_HOME` or `~/.local/state` elsewhere), and no longer read `bomlens/guard`, which can be deleted. The web UI asks once more to accept the Android SDK terms.
- The web UI's build step no longer has access to the Docker engine.
- A firmware scan of a single image file (`--firmware` on a file) mounts the folder that holds it read-only, as a firmware scan of an unpacked folder already did.
- An SBOM received from outside is checked for more fields without the CycloneDX shape: `externalReferences`, `services`, `metadata.tools`, `dependencies` and `dependsOn`. A value that is not a list of the expected kind is left out and named in the `document-shape` row and in the log, and the other values are kept. The NOTICE and the risk report read such an SBOM the same way, and a component whose `properties` is not a list of objects no longer changes the NOTICE counts.
- The AI compliance profile reads components the way the NOTICE does, so `bomlens:licenseReview` flags on components inside a scanned project, layer or scan target and the scanned dataset of a DATASET scan are counted, and first-party components stay out as in the NOTICE's license review. A malformed property or license list on one component no longer resets the counts of the others to zero.

## [v1.19.6] - 2026-12-31

### Added

- `BOMLENS_UI_NO_BROWSER=1` (or `true`, `yes`) makes `bomlens.sh --ui`, `bomlens-ui.bat` and `sbom-ui.bat` start the web UI without opening a browser.
- The web UI lists a license conflict on a component nested under another one. The license conflict list on the Licenses page shows each nested `incompatible` or `conditional` verdict under its verdict, with the name and version of the top-level component that holds it, and the license tier filter places it by its own licenses. The row of that component in the component table names them, one label per verdict. `sbom_summary` gives the row `nestedLicenseConflict` (name, version, group, licenses, verdict and reason of each, at most 20, in document order) and `nestedLicenseConflictMore`. When the component list is cut to its first 2000 rows, rows with a license conflict of their own or nested under them come first. Output for an SBOM with no license conflicts is unchanged.

### Fixed

- The web UI launchers (`bomlens-ui.bat`, `sbom-ui.bat` and `bomlens.sh --ui`) report a UI container that ended with exit code 130 (Ctrl+C), 137 (`docker stop`) or 143 (SIGTERM) after the UI answered as stopped (`BomLens has stopped.`) and exit with 0. It used to be reported as a UI that did not start correctly, with its exit code. Ctrl+C before the UI answers prints `BomLens UI start was interrupted.` and exits with 130. A container that ends before the UI answers with another exit code, or after it with an exit code other than these, is still reported as a failed start with its exit code, and `bomlens.sh --ui` now prints that message too. Without curl or wget (curl.exe on Windows), the launcher cannot tell whether the UI answered, and every non-zero exit code other than 130 is reported as before.
- `bomlens.sh --ui` stopped with TERM or HUP (`kill`, a process supervisor, an editor's stop button) stops the UI container and exits with 143 or 129. The container used to keep running on its port after the launcher had ended.
- The malicious-package check, the name-map CPE and license step and the upstream repository purl step now read every component at any depth, not only the top-level `components[]`. A package nested under another component, as in a received SBOM, a merged output or a container or firmware layer, is flagged as malicious, gets its CPE and license, and gets its upstream purl like any other. `--fail-on malicious-package`, the risk report's known-malicious list and the counts in the scan log include nested components. In the web UI the malicious-package count includes them, and the row of the component that holds one names it (`nestedMalicious`). Output for an SBOM with no nested components is unchanged.
- Trivy now checks a component nested under another component's `components[]`, at any depth. Trivy reads only the top level, so a nested package, as in a received SBOM, got no vulnerability match. The copy of the SBOM that Trivy reads now lists every nested component at the top level, with its `bom-ref` kept, so a finding names the nested component's own `bom-ref` in `_security.json`. A nested copy that has the same `bom-ref` as a component already listed is not listed twice; if its purl differs, it is given to Trivy without the `bom-ref`, and its finding is named by the purl. The operating-system and rpm namespace names given to Trivy now reach nested components too. The delivered SBOM keeps its nesting, and Trivy reads an SBOM with no nested components exactly as before. The web UI counts a vulnerability reported on several components that share a purl once, in the severity totals, the vulnerability rows and each component's count, as the security report does.
- A VEX judgement now reaches a component nested under another component's `components[]`, at any depth. Exporting the judgements as CycloneDX VEX (`/vex-export`) used to leave out one recorded on a nested component, and a received VEX (`--vex`, or an import in the web UI) used to count a statement on one as unmatched, although Trivy reports findings for nested components. A nested component is matched by `bom-ref`, purl, or name and version, like a top-level one. When a nested copy shares its purl or name and version with a top-level component or the root, the judgement stays on that component as before. When the SBOM writes one `bom-ref` on two different packages (a nested copy can reuse a top-level component's or the root's; two copies with the same purl, qualifiers aside, or without a purl the same group, name and version, are one package), the exported VEX gives the second package a ref of its own (its purl when free, else the `bom-ref` with a `#2` suffix), so its judgement is not written under the other package or the product, and importing that VEX puts each statement back on its own package. A received statement that names such a `bom-ref` without a copy of the component in the VEX is counted as unmatched instead of being applied to the first package. Output for an SBOM with no nested components and no `bom-ref` shared by two different packages is unchanged.
- The outbound license conflict check (`bomlens:licenseConflict`) now gives a verdict to every component at any depth, not only the top-level `components[]`. A dependency nested under another component, as in a received SBOM, a merged output or a container or firmware layer, has its license normalized to an SPDX id (`licenses`), gets its review flag (`bomlens:licenseReview`) and its copyleft class (`bomlens:licenseClass`) and is checked against the outbound license like any other. `--fail-on license-conflict`, the risk report's outbound license section and the web UI's conflict counts (`conflictCounts`) include nested components. Output for an SBOM with no nested components is unchanged.

## [v1.19.5] - 2026-12-31

### Fixed

- A source scan of a folder whose package manifests are one or two folders down (for example `app-node/package.json` and `app-python/requirements.txt`, with none at the top) no longer warns `No package manifest detected`. The all-in-one image reads those subfolders, and the log, in the CLI and in the web UI, now names the first manifest found there. Deeper manifests, manifests under `third_party`, `third-party`, `thirdparty`, `3rdparty`, `external`, `extern`, `contrib`, `vendor`, `deps` or `docs` at any depth and in any letter case, and the folders the language detection skips (installed packages, test suites, installed Python environments) do not count, so a C/C++ tree with a `.sln` inside a vendored library still gets the warning. The `--identify-vendored` note is still printed for a tree with C or C++ sources (not counting `node_modules` and `.git`) when manifests are found in subfolders, and for any tree that gets the warning.
- `bomlens:source-project` is honoured only in an SBOM this run wrote from a source scan (`SOURCE`, and `POSTPROCESS`, the CLI's source scan), `bomlens:layerRoot` only in a `--merge` of this run, and `bomlens:scan-target` only in an image, binary or firmware scan or a `--merge` of this run. A `--merge` keeps `bomlens:layerRoot` only on the root of each of its own inputs (the input roots of a file merged earlier become components, marked `bomlens:formerLayerRoot`, and one without a purl gets a suggested fix that says so) and `bomlens:scan-target` only on an artifact an input root depends on. Elsewhere (`--analyze`, an uploaded SBOM, the inputs of `--merge` for a project mark, any other scan for an input-root or scan-target mark), a component with the mark is read as any component by every conformance row, `--fail-on` condition, the NOTICE, the risk report, the closing summary, the web UI, the upstream purl, CPE and malicious package steps, the vulnerability coverage and Trivy, and what is nested in it is listed after it in the conformance check, the NOTICE, the risk report, the closing summary and the web UI. One exception keeps the structure of a received image, binary or firmware SBOM: when exactly one component of an artifact type at the top of `components[]` carries `bomlens:scan-target`, the root depends on it directly and no other component carries its `bom-ref`, it is left out of the component count (the conformance count, the closing summary and the web UI), its dependencies are read as the direct ones (findings, the web UI), and the transitive-dependency row does not count the edges that only connect it, as in the image scan. It stays in the NOTICE, the risk report, the licence rows and every other row, which read it and its edges as received. In a received image SBOM in which every other component is licensed, `cisa-component-license` and, on a very small SBOM, `license` can therefore show warn, because the artifact has no licence. The closing summary then says that its licence share counts the scanned artifact. The web UI decides from the mode the run was recorded with, not from the SBOM. Under `skt-submission`, the input roots of a merged SBOM received with `--analyze` are no longer excused a purl or a version, and its layers are not checked for being empty: those checks apply to a `--merge` of this run. That merge says in its log and on the advisory row that a receiver does not excuse the entries, so each input root needs a purl and a version, and under `--analyze` the suggested fixes name this cause for each input root without a purl. A VEX imported with `--vex` is matched to a scanned artifact only when this run wrote its mark. A components declaration (`--components`) that puts `bomlens:source-project`, `bomlens:layerRoot` or `bomlens:scan-target` on a component is refused.
- In a `--merge` output, the root kept for each input (`bomlens:layerRoot` on an `application`, `container`, `firmware`, `device` or `platform`) and the scanned image, binary or firmware under it (`bomlens:scan-target`) are read as parts of the product when dependencies and components are counted, as the projects of a multi-ecosystem source scan are. What each input root depends on directly is now a direct dependency of the product, in the dependency reasons of findings, the risk report and the web UI (the overview, the component list and the dependency tree and graph), and the roots are not counted as components in the conformance count, the closing summary or the web UI. The product used to have the input roots as its only direct dependencies: a Debian image merged with a Node.js source scan read as 3199 components, 2 direct and 3197 transitive, and now reads as 3197 components, 3022 direct and 175 transitive. A library nested in a source project, an input root or a scan target is listed in the NOTICE, classified in the risk report and measured by the conformance check. The roots themselves are still checked by every conformance row, included in the licence coverage and the empty-result check that `--fail-on license-coverage` and `--fail-on empty-result` read, and listed in the NOTICE and the licence classes as before; the mark changes only how dependencies and components are counted. A `library`, `framework` or `machine-learning-model` marked `bomlens:layerRoot` is still a measured package. The closing summary of a merge gives the licence share over the same total as the licence coverage and names the input roots it counts (`159 of 160, counting the 2 merged SBOM roots`), and a merge whose inputs list nothing but their roots is not reported as having no software. For input roots and scan targets, vulnerability coverage, CPE and upstream purl assignment, the malicious package index and what Trivy reads are unchanged, so an input root with a purl or CPE of its own is still looked up. The merged SBOM itself is unchanged.
- In a source scan of a folder that holds projects of more than one ecosystem, a Python project in a subfolder that declares no name cdxgen reads (a `requirements.txt` project, or one named only in `setup.cfg`) takes the name its `pyproject.toml`, `setup.cfg` or `setup.py` declares, or else its folder name (`pkg:pypi/app-python@latest`), as an npm project without a name is. It used to be named after the scanned folder, which is the CLI's mount (`pkg:pypi/app@latest`) or the web UI's scratch copy (`pkg:pypi/srccopy-<hex>@latest`), in the CycloneDX and the SPDX output. A requirements file in a `requirements/` folder counts for the folder above it, a `setup.py` name is read from the `name=` argument of its `setup(` call (not from a comment or a nested call such as `Extension(`), and a manifest that is a symbolic link is not read. Only the project itself is renamed (the root, or a project nested in it), not a package of the same purl under another bom-ref, and every reference to the project follows the new name. When the Python manifests are at the top of the tree or in more than one folder, the name is left as cdxgen wrote it; when that project is not the document root, a note in the log asks for a name in `pyproject.toml` or `setup.cfg`.
- A received SBOM with values that do not have their CycloneDX shape no longer stops a step with a jq error: a `metadata`, `metadata.component` or entry of `components[]` that is not an object (`"metadata":"m"`, `"metadata":{"component":"x"}`, `"components":["x", ...]`), or a `properties`, `licenses` or `hashes` value that is not a list of objects (on a component, on `metadata` or on `metadata.component`). With `"metadata":"m"`, `--analyze` used to end at once with exit code 5; it now runs to the end. Such a value is read as missing, and a new conformance row, `document-shape`, names how many there were and where (`components[0]`, `components[2].components[0]`, `metadata.component`). It fails under `skt-submission` and warns under the other profiles, and `top-component` says when the root is missing because it is not an object. A received SBOM with a valid root and string entries in `components[]` therefore no longer passes `skt-submission`. Normalization leaves such values out of the converted SBOM (`_bom.json`) and its log names each one, as do the conformance check, the security scan and the metadata stamps. The NOTICE, the risk report, the security report, the CPE, end-of-life and malicious package steps, the AI model assessment and profile, the completeness verdict, `--fail-on`, the metadata stamps and the result manifest read the other components. A malicious package in such an SBOM is now flagged and meets `--fail-on malicious-package`, where it used to be left unjudged. A well-formed SBOM gives the same output as before, apart from the new `document-shape` row, which passes.

## [v1.19.4] - 2026-12-30

### Upgrade note

- A firmware scan (`--firmware`) of an image whose root filesystem holds a container store with images in it (a `/var/lib/docker` with images preloaded on the device, for example) listed the packages of those images as the device's own. Scan such images again. To read the stores as part of the root, as before, set `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1`.

### Fixed

- A firmware scan leaves out the container stores in each root filesystem it reads, the rootfs and a filesystem beside it with its own package database, by the same rules as a root filesystem scan. Their packages used to be listed as the device's own, with the device's distro. Each store is moved out of the scan's own copy of the unpacked image before any pass reads it, so the package, binary, version-string and knowledge base passes, the file tree, the snapshot and the declared components do not read it either. The stores are named in a warning per root filesystem, which says to scan each image with `--image` and combine the SBOMs with `--merge`, and in `bomlens:excluded-container-stores` (a store in a second filesystem with that filesystem's path inside the image in front); the result is graded partial (`container-stores-excluded`) and the dependency graph is declared incomplete. A store reached through an absolute link in a folder input (`var/lib/docker -> /mnt/disk/docker`) is found at its real path, as on the device, although the scan points the copy's links into the copy. A filesystem beside the rootfs that is not cataloged (past `FW_MAX_EXTRA_ROOTS`, or with `FW_EXTRA_ROOTS=false`) and unblob's own unpacking of the rootfs have their stores left out too, since `--binary-kb` and the Java fingerprint walk read the whole extraction. A store that is, holds or lies in the rootfs is never taken out of another filesystem around it. A path in the unpacked image whose name holds a control character, a line separator or text that is not valid UTF-8 is not read as a root filesystem, a package store or an image to open, and a warning says how many there were. A Docker data directory beside the rootfs is read as before. `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1` (or `true`, `yes`) reads the stores as part of the root, in a firmware scan as in a root filesystem scan.

### Added

- `check-setup.bat` shows whether Git Bash, which `bomlens.bat` runs through, is found, using the same search as `bomlens.bat`; the bash of WSL does not count. When it is missing, the check says how to install Git for Windows or point `SBOM_BASH` at it. That is a note, not a problem to fix: the web UI (`bomlens-ui.bat`) works without Git Bash. Exit codes are unchanged.

## [v1.19.3] - 2026-12-30

### Upgrade note

- An SBOM made by scanning a server that runs containers as a root filesystem (`--ui --mount /`) listed the packages of its container stores as the server's own. Scan such servers again. To read the stores as part of the root, as before, set `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1`.
- A source scan of a folder that holds projects of more than one ecosystem now has a product root (`bomlens-root:<project>@<version>`) that depends on each project root. A consumer that read the first project's root as the document root should read `metadata.component` instead.

### Fixed

- A root filesystem scan (`--ui --mount /`, or a directory scanned as a root filesystem) leaves out the container stores in it that hold images, containers, guests or build snapshots (Docker, containerd, Podman and CRI-O, Kubernetes, LXC, LXD, Incus, systemd-nspawn and BuildKit, rootless stores, and a data-root or graphroot the root's own configuration names; the full list is under `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES` in [the image reference](docs/reference/docker-image.md#environment-variables)). Their packages used to be listed as the root's own, with the root's distro. The stores left out are named in a warning and in `bomlens:excluded-container-stores`, the result is graded partial (`container-stores-excluded`) and the dependency graph is declared incomplete. A store that is missing or holds no such content is not reported, and a store reached through a symbolic link is left out at its real path (a store in a home folder, whether built in, configured under `/home/<name>` or made with `$HOME`, only when that path stays in the same home; a path made with `$USER` or `$UID` only when no link is on its way; a folder a link inside a store leads to only when it lies in another store left out). A scan pointed at a store or a folder inside one (an image layer) reads it as before. `BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1` (or `true`, `yes`) reads the stores as part of the root; to list the images a device ships, scan each image and combine the SBOMs with `--merge`.
- A source scan of a folder that holds projects of more than one ecosystem (an npm project and a Python `requirements.txt` project side by side, for example) now writes a root for `--project`/`--version` (`bomlens-root:<project>@<version>`) that depends on each project, the same shape `--merge` writes. Each project root is listed in `components[]` as the scanner wrote it (bom-ref, purl, licences and what is nested in it), marked `bomlens:source-project=true`, and keeps its own dependency edges. The product root takes the projects' licences when they all declare the same ones; otherwise it records none and a warning asks for `--license`, and a licence read from one project's manifest is not used. A stamp with another `--project`/`--version` renames the product root. The root used to be one project's root, renamed, and the other projects' dependencies sat behind a reference no component carried (`pkg:pypi/app@latest`, or a temporary folder name in the web UI), so the SPDX conversion warned about unresolved edges. Nested modules of one ecosystem, such as a Gradle build's, are unchanged.
- The projects of such a scan (`bomlens:source-project`) are read as parts of the product, as the scan target of an image, binary or firmware scan is. What each of them depends on is a direct dependency in the risk report and in the web UI (the overview, the component list and the dependency tree and graph), and they are left out of the NOTICE, the licence classes, the conformance measures, the component counts of the closing summary and the web UI, the vulnerability coverage, CPE and upstream purl assignment, the malicious package index and what Trivy reads. The modules of such a project (a Maven or Gradle build's, nested in it) are read with it: what they depend on is direct, and what is nested in them is counted. A finding reached through a module of a one-ecosystem build names the module rather than its reference.

## [v1.19.2] - 2026-12-29

### Changed

- Under `skt-submission`, a declared `library` or `framework` with no purl and no file of its own (compiled into another component, such as a chip vendor's HAL) no longer fails PURL coverage for lacking a SHA-512. With `bomlens:origin`, a name, a version and a supplier it warns on a new row, `declared-without-file`, which lists it by name and asks the supplier to state the reason in the submission email. The verdict is the same in a scan, under `--analyze` and after `--merge`. Other component types, a missing fact and `pkg:generic` still fail, and the other profiles are unchanged.
- **New failures under `skt-submission`** in a firmware, root filesystem or Yocto build scan, and under `--analyze` of the SBOM it wrote. These scans no longer excuse a component the supplier declared (`--components`): a first-party application or firmware with no purl and no SHA-512, a first-party component with no purl that lacks its name, version or supplier, and a declared component with a `pkg:generic` purl, versioned or not, now fail instead of warning. The failure says what to fill in the declaration file. Components the scan found itself keep their warnings, and so does a package declared by its Yocto recipe when the build recorded no SHA-512 for it.

## [v1.19.1] - 2026-12-27

### Added

- JSON Schemas for the source match review: `schemas/match-review-1.json` (the queue, the file texts, the counts, the state, the validation and the carry) and `schemas/match-decisions-1.json` (the decisions file). A decisions file is a list in the order the decisions were made; the later entry of an item stands and a later `later` cancels, `at` and `reviewer` are optional, and a field the schema does not list is ignored, not refused. The carry of earlier decisions lists every entry it did not carry in `notCarried`, with a fixed reason (`invalid`, `no_match`, `later`, `superseded`, `needs_recheck`, `already_decided`, `marked_later`, `ambiguous`). The refusal codes of an entry (`malformed`, `unknown_decision`, `missing_target`, `missing_reason`, `missing_version`, `missing_declared_as`, `missing_choice`, `too_long`, `too_many_pins`) are listed in the schema and the contract page ([engine contract](docs/reference/engine-contract.md#source-match-review)). Engine contract 1.7.0.
- New output roles in the result manifest: `vendored.raw`, `match-review.queue`, `match-review.texts`, `match-review.originals`, `match-review.page` (the offline review pages), `match-review.counts`, `match-review.state`, `match-review.validation`, `match-review.carry` and `sbom.cyclonedx.reviewed`, for the files a source match review writes, and the role `vex.reachability` the schema was missing. An output has `sensitive: true` when its file lists or quotes the scanned sources, quotes an open source original or holds what a person wrote (`vendored.raw`, `match-review.queue`, `.texts`, `.originals`, `.page`, `.state`, `.carry`); the field is absent on every other output. `Output.sensitive` of the engine runner reads it, and the runner treats those seven roles, and files named `_vendored_raw.json`, `_vendored_review.json`, `_vendored_texts.json`, `_match_originals.json`, `_vendored_review.html`, `_vendored_review.ko.html`, `_match_state.json`, `_match_carry.json` or `_match_decisions.json` under any role (a manifest of an earlier engine, for one), as sensitive even when the engine does not say so. The reasons of decisions are copied into `_bom.reviewed.json` (`bomlens:review`) and must not contain internal details. A decision text that is blank is judged by a fixed character set, the same in the engine and the schema, and `needs_sample` of a decision must be a boolean (the web UI always sends one); other values make the entry `malformed`. A run that does not ask for a match review has none of these roles and no `sensitive` field. Engine contract 1.7.0.
- The engine runner runs the source match in stage 2 of a source scan: `stage2_env` takes `IDENTIFY_VENDORED`, `SCANOSS_SNIPPETS` and `BOMLENS_KEEP_MATCHES`, and `SCANOSS_API_KEY` and `SCANOSS_API_URL` as a `SecretRef` only. `IDENTIFY_VENDORED=true` needs `stage2_network`. `run_source_scan` takes the decisions file of an earlier review per scan as `match_decisions` (a workspace path or bytes; `--match-decisions` of `bomlens-runner source`). The runner checks it (a regular file with no link in its path, at most 8 MiB, a JSON array of objects), writes its own copy with mode `0600`, owned by the policy's `uid` (a decisions file needs `uid`, and a runner that runs as another user than `uid` must run as root), mounts it at `/vendored-in/decisions.json` and gives its sha256 as `RunResult.match_decisions_sha256`. A new `caller_mounts` role, `scanoss-version-index`, a workspace path only, is mounted read-only at `/vendored-in/versions.sqlite3`, and refused when it has a hard link, lies in a stage 1 mount, cannot be read by stage 2's user by its mode, or changed between the check and stage 2 (device, inode, size, modification and change time). The runner sets `SCANOSS_DECISIONS` and `SCANOSS_VERSION_INDEX`. On Docker the log masker also masks the resolved `SecretRef` values of `stage2_env` and `image_env`, and the host of `SCANOSS_API_URL`, also in its IDNA form. An execution plan that mounts under `/vendored-in` is refused ([engine runner](docs/reference/engine-runner.md#source-match-review)).
- The result manifest records the decisions file a source match was given as `match_decisions` on the `vendored` step: its `sha256`, `bytes` and whether it was `applied`, not its content. A file that was not applied leaves the step `degraded` with `not_applied`. A scan without a decisions file has no such field (engine contract 1.7.0). The engine runner raises `ContractError` when the engine reports another sha256 than the copy it gave, or, from contract 1.7.0, a `vendored` step that is `ok` without reporting the file as applied.
- `MODE=REVIEW` runs one action of a source match review on the files of a finished scan, with no network: `apply` (the reviewed SBOM and the items left), `state` (every item's state for a decisions file), `validate` (every entry checked, with its index and a fixed code) or `carry` (an earlier scan's decisions, each carried entry marked with `carried_from` and every entry not carried listed with a reason code). It reads only fixed names in a read-only input folder (`BOMLENS_REVIEW_INPUT_DIR`) and refuses a folder that holds or is reached through a symbolic link. The steps are `match-apply`, `match-state`, `match-validate` and `match-carry`, with counts and the decisions file's sha256; `apply` with no decision that holds for the scan is `skipped` with the new reason `no_match`, and the run `succeeded_degraded` (engine contract 1.7.0).
- The engine runner runs a match review: `run_match_review(policy, backend, action=..., scan_id=..., scan_dir=..., result_dir=..., decisions=..., previous_decisions=..., carry_source_id=...)`, with `run_apply_decisions` for `apply`, and `bomlens-runner review`. It reads the scan's outputs through their sha256, copies them and the decisions files under fixed names into `scan_dir/bomlens-review/`, and runs one `engine-review` container with no network, a read-only root and the policy's `uid`, within `timeouts.review` (300 seconds). A scan or an engine image before contract 1.7.0 is refused with `ContractError`. Upgrade the engine image and the engine runner together.
- The engine runner has a function for each match review action: `run_review_state`, `run_validate_decisions` and `run_carry_decisions`, next to `run_apply_decisions`, each taking the arguments its action uses.
- A re-scan of the same project and version removes `_match_counts.json`, `_match_state.json`, `_match_validation.json` and `_match_carry.json` with the other artifacts of the scan; `docs/reference/artifacts.md` lists them.

### Changed

- Engine contract 1.7.0: new output roles and the optional output field `sensitive` (minor change). An engine runner from an earlier release reads an unknown role as it is and ignores `sensitive`, so it would not keep the review files out of what it hands on; upgrade the engine image and the engine runner together.
- The web UI refuses `_vendored_raw.json`, `_match_state.json` and `_match_carry.json` in `GET /file`, as it does the other files of a match review.
- cdxgen 13.9.0 (was 13.8.0) for the language images, their digests in the execution plan, the Android SDK base and the AI SBOM image. A source scan no longer reads a manifest that a symbolic link places outside the scanned folder. The proxy and TLS settings in a project's `.npmrc` are no longer used for the npm install cdxgen runs in a folder without a lock file; the scan's own settings, or npm's defaults, apply. When the project uses yarn or pnpm, or gives such a setting for one registry or scope, cdxgen refuses that install instead, dependency resolution stops for the whole folder and the scan falls back to reading the manifests only. Commit a lock file, or pass the proxy settings through the environment. When cdxgen refuses a setting in the project's `.npmrc`, such as a proxy, CA, `strict-ssl` or `prefix` value, the scan log names it and the fix, and `bomlens:sbom-tool-degraded` records the reason `npmrc-refused`.
- The `bomlens-runner` command refuses a policy file with a top-level key it does not know, such as a misspelled field, with a `PolicyError`; before, the key was ignored and the scan ran without the setting.
- `bomlens.sh --help` lists `BOMLENS_JAVA_FINGERPRINT_DB` in its environment section, and the `--lang` text now names every report it translates (the risk report, the conformance and AI-profile reports, the security report's HTML) and what stays English (the SBOM, except the reasons of an AI model or dataset risk assessment, which follow the language).

### Fixed

- A Go source scan no longer lists a `stdlib` component. cdxgen 13.9.0 added one versioned from the Go toolchain the scan ran with (usually the one in its own image), not one the project is built or shipped with, with no purl and no license, and the security report listed that Go release's CVEs for every Go project. The component and its dependency edges are removed, and so is the root's `cdx:go:stdlibVersionSource` property; the other `cdx:go:*` properties stay. The standard library of a Go binary in an image, binary, root filesystem or firmware scan is unchanged.
- A scan removes the earlier `_summary.result`, `_gate.result` and `_conformance.result` of the same project and version at its start, whether or not it uses `--fail-on` or `--fail-on-conformance`. Before, a scan without those options left an old result file that a CI job could read as this run's.
- `SCANOSS_MIN_FILES` now reaches the scan container from `bomlens.sh --identify-vendored`; before, only a direct run of `identify-vendored.sh` read it and the default of two files always applied.
- A component whose version is a git commit id no longer has that id written into its CPE: a CPE that came with the SBOM keeps its own version, and no CPE is built from the commit id. The firmware and rootfs CVE match no longer reads a commit id as a version, so it matches no version range (a libxml2 recorded at a commit id used to match 87 advisories), and the security report lists such a component as not checked when only the CPE index could have checked it (a component with a package-manager purl is still checked by its purl).
- A Rust, npm, PyPI, RubyGems, Go, Maven, NuGet or other language-ecosystem package, and a Docker or OCI image, that shares its name with a C or system project (the Rust `openssl` crate, `zlib`, `expat`, `ntp`) no longer receives that project's CPE or SPDX license from the name list. Packages from system package managers and build systems (deb, rpm, apk, Arch, OpenWrt, Yocto, Nix), Conan and conda packages, `generic`, `github` and `sourceforge` identifiers and components without an identifier are matched as before.
- The conformance report counts a component identified by CPE instead of a PURL in every form the SBOM writes it: SPDX `cpe22Type` as well as `cpe23Type` references, and a CycloneDX CPE kept in a property.
- The component count, license and PURL shares and the count basis in the closing summary are now read from the SBOM that is delivered, not from the document the conformance check judged. They differed whenever conversion or later steps changed the component list: an SPDX file of 853 packages that became 425 libraries (and 8586 files) read 852, and a firmware scan counted its files differently from the delivered SBOM.
- The `bomlens-runner` command reads `root_capabilities` from the policy file, and reports an unreadable `--token-file`, an unknown option in `limits` or `timeouts`, and a `trivy_db` or `grype_db` without a name as a JSON `PolicyError` with exit code 1 instead of a traceback. `tests/test-engine-contract.sh` now reads the languages from `img_for_lang()` itself, so a new language without a pinned digest in `docker/lib/cdxgen-images.json` fails the check.
- The engine's `state`, `carry` and `apply` read a decisions file as the web UI saves it: only the known fields of a decision are kept, and a decision with a text over its limit counts as incomplete (the entry is skipped with the same warning). Before, such a decision counted in the engine and not in the web UI.
- A source scan no longer reads the results of an earlier scan in the scanned folder (a current-folder scan writes `<project>_<version>/` there) as source: the file tree (`_files.json`), the source snapshot (`_source.json`), the per-file license scan (`--deep-license`) and the SCANOSS search (`--identify-vendored`) leave out a folder directly under the scanned folder whose `.scanmeta.json` names the folder's project and version, or whose `bomlens-result.json` is a result manifest listing only files of that run, and that holds nothing else than what a scan writes there (files named `<project>_<version>_*` and the scan's own files, and its work folders holding only the files the scan writes in them), and the output folder of the running scan when it lies inside the scanned folder. Each such folder is named in the scan log and in the detail of those steps in `bomlens-result.json`, and `_source.json` lists them in `resultFolders` with their file count in `totals.skippedResultFolders`. A folder that only has the same name, or one deeper down, stays.

## [v1.19.0] - 2026-12-26

### Added

- The engine runner takes a key of a Kubernetes Secret, as a `SecretRef`, as the source of the `caller_mounts` roles `gradle-properties`, `gradle-init-script` and `gradle-init-script-kts` too, mounted in stage 1 as for the Maven settings roles. Gradle reads the file through the scan's own Gradle user home, which links to the mount, and `caller_config` reports it as for a workspace path. The `gradle-init` folder role still takes a workspace path only ([engine runner](docs/reference/engine-runner.md#settings-files-from-a-secret)).
- A new stage 1 mount role, `npm-userconfig`, for an npm user config (`.npmrc`) of a registry that needs a login, read-only at `/bomlens-settings/npm/npmrc`. Stage 1 points npm and pnpm at it with `NPM_CONFIG_USERCONFIG`, and cdxgen's installs inherit it. The file is accepted only when each credential in it names its registry as a `//host/` key and it holds only registry and resolution settings; otherwise `caller_config` reports it as `refused` with a reason (`npmrc-unscoped-token`, `npmrc-strict-ssl-off`, `npmrc-tls-override`, `npmrc-registry-insecure`, `npmrc-proxy`, `npmrc-registry-invalid`, `npmrc-auth-invalid`, `npmrc-unsupported-key`), the file is not used, and with `BOMLENS_REQUIRE_CALLER_CONFIG` the run fails. While it is applied, stage 1 sets `strict-ssl`, the proxies and `noproxy` through the npm and pnpm environment, and `cafile` for npm, so a project `.npmrc` or `pnpm-workspace.yaml` cannot turn TLS checks off or send the requests through another proxy; the caller's `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` still apply. It is not used, reported as `ignored`, when the registries npm resolves in the project name one of its hosts over `http://` (`project-npmrc-insecure-registry`) or npm does not report them (`project-npm-unresolved`), when pnpm may install the tree and its settings files set `ca` or `cafile` (`project-pnpm-tls`) or hold more than plain lines (`project-pnpm-unverified`), or when the image has no CA bundle (`no-ca-bundle`). It is reported as `applied`, `not_used` (`no-npm-build`), `not_found` or `unreadable` too. The engine runner takes it in `caller_mounts` as a workspace path or a Kubernetes `SecretRef`, and masks its credential values in the stage 1 log when it is a workspace path ([engine contract](docs/reference/engine-contract.md#npm-user-config)). Engine contract 1.6.0.
- Image scans take registry credentials as a Docker config file (`config.json`) named by `BOMLENS_REGISTRY_AUTH_FILE`. The engine checks the file and gives its folder as `DOCKER_CONFIG` only to syft's and Trivy's reads of the image. The result manifest reports it in `caller_config` as the role `registry-auth`: `applied` with the registry hosts it holds credentials for, `not_found`, `unreadable`, or `refused` with a reason (`registry-auth-creds-store`, `registry-auth-cred-helpers`, `registry-auth-key-conflict`, `registry-auth-key-non-ascii`, `registry-auth-no-auths`, `registry-auth-not-json`, `registry-auth-host-invalid`, `registry-auth-auth-invalid`, `registry-auth-no-credentials`, `registry-auth-too-large`, `registry-auth-file-name`). With `BOMLENS_REQUIRE_CALLER_CONFIG` a file that is not applied fails the run before the image is read. The engine runner takes it in `caller_mounts` as the `registry-auth` role, a workspace path or a Kubernetes `SecretRef` (such as the `.dockerconfigjson` key of an image pull secret), mounts it read-only at `/bomlens-settings/registry/config.json` in the image scan only, and masks its credentials in the log when it is a workspace path ([engine contract](docs/reference/engine-contract.md#registry-credentials)). Engine contract 1.6.0.
- When syft cannot read the image of an image scan, the result manifest says why in `input.image.read_error`: `registry-auth-denied`, `registry-tls`, `registry-unreachable`, `image-not-found`, `archive-unreadable` or `read-failed`. The engine runner gives it as `RunResult.image_read_error`.

### Changed

- Engine contract 1.6.0: the execution plan lists the `npm-userconfig` mount role, and an image scan takes `BOMLENS_REGISTRY_AUTH_FILE` and reports its registry credentials in `caller_config` and why an image could not be read in `input.image.read_error`. An engine runner from an earlier release refuses a plan that lists a role it does not know and the `registry-auth` role, and an engine image from an earlier release ignores `BOMLENS_REGISTRY_AUTH_FILE`, so upgrade the engine image and the engine runner together.
- When Gradle settings files are mounted, the scan's own Gradle user home now keeps its own `caches` folder also with only `gradle.properties` mounted, and keeps the build cache (`caches/build-cache-*`) and the configuration cache key (`caches/<version>/cc-keystore`) there: they are neither linked to nor copied into the Gradle cache. With only `gradle.properties` mounted, the compiled build scripts are linked as before. A build with the build cache on starts with an empty one on every scan ([engine contract](docs/reference/engine-contract.md)).

## [v1.18.0] - 2026-12-25

### Added

- The Go standard library, written as `pkg:github/golang/go@go<version>`, now carries the standard library purl as the scanner wrote it, and as releases before 1.15.13 wrote it (`pkg:golang/stdlib@<version>`), in a `bomlens:purl-alias` property. Its version form follows the scanner and may differ from what a given vulnerability tool prints. It is in CycloneDX output only.
- The components table marks a gcc finding whose version was read only from the compiler mark with a "compiler mark" label. The label's tooltip says the mark shows what built the binaries, not that gcc itself is shipped in the firmware.
- The engine runner takes a key of a Kubernetes Secret, as a `SecretRef`, as the source of the `caller_mounts` roles `maven-settings` and `maven-settings-security`. On Kubernetes, stage 1 mounts it read-only from a `secret` volume in the Job's namespace, as a file of mode `0400`, and the file is not copied onto the workspace volume. A missing Secret or key is reported as a mount problem of stage 1 after `timeouts.mount` (120 seconds by default) on clusters that report the `PodReadyToStartContainers` Pod condition, and after `timeouts.pull` on others. The Gradle settings roles take a workspace path only. Workspace paths work as before. On Docker such a policy is refused before any container starts ([engine runner](docs/reference/engine-runner.md#settings-files-from-a-secret)).
- The result manifest reports what stage 1 did with each settings file the caller mounted (`maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `gradle-init`) in a new `caller_config` field: `applied`, `not_used`, `not_found`, `unreadable`, `ignored` or `not_mounted`, with a reason. The plan names two stage 1 settings: `BOMLENS_CALLER_CONFIG_ROLES`, the roles mounted, so a missing file is reported, and `BOMLENS_REQUIRE_CALLER_CONFIG`, which stops stage 1 with exit code 78 and fails the run with a new `caller-config` step (`not_applied`) when a file is not applied. Given to stage 2 as well, the setting also fails the run when stage 1 wrote no valid record or left out a role. Without it the run goes on as before. Engine contract 1.5.0.
- The engine runner passes both settings from the policy (`require_caller_config`) to both stages, raises `ContractError` for a required run the engine did not fail without reporting every role, returns the record as `RunResult.caller_config`, and records `not_mounted` when stage 1 did not start (`mount-problem` for a role mounted from a Secret when the volumes were not set up). It masks each line of `bomlens-stage1.log`, of what `on_log` gets and of a stage's `start_error` before keeping it: credentials in URLs, `Authorization` and token values, `<password>` elements and credential-named properties, the credential values in the settings files of `caller_mounts`, and the values listed in the new policy field `log_mask_values`, which no container is given, in any case, also URL-encoded or JSON-escaped, and for a URL also without a trailing `/`, a `sparse+` prefix or the default port. Lines longer than 64 KiB are joined before masking.

### Changed

- The engine runner now refuses a secret env value in a policy file (`{"secret": ...}`) with keys other than `name` and `key`, and a `SecretRef`, in a policy file or from Python, whose Secret name or key Kubernetes would refuse. This applies with the Docker backend too.
- On a Kubernetes cluster that reports the `PodReadyToStartContainers` Pod condition, the engine runner's `start_error` for a container that did not start before `timeouts.pull` now ends with `(image problem)` or `(mount problem: ...)`, also without Secret mounts. The text before it is unchanged.
- Gradle reads the mounted `gradle.properties`, `init.gradle`, `init.gradle.kts` and `init.d` scripts through a Gradle user home of the scan's own under `/tmp`, which links to them and to the Gradle cache. They are no longer copied into the Gradle cache.

### Fixed

- A firmware scan whose read of a compiler mark or kernel banner fails keeps the findings of that file, unmarked and with a warning, where it used to skip the file and lose them.

## [v1.17.0] - 2026-12-25

### Added

- `binarykb.py build --declared-copies` reads a tab-separated list of files that hold code of another component where the copy rules cannot tell the way. Each listed file gives up only the strings the original component keeps, so no string is left without an owner, and the build log gives for each row the strings it removed, the releases that gave some up and the releases it checked. In a path, `*` and `?` match any characters and one character within one folder or file name. A list with an unknown component, a row without a field for every column of the header, a path that is absolute, starts with a drive letter or goes up, a version range with a bound that has no version or bounds not joined by single commas, a duplicate row, a component named as its own original or a row that matches no file stops the build.
- The Help menu in the web UI and in the desktop app links to the GitHub repository.
- `--maven-args "<args>"` (or `BOMLENS_MAVEN_ARGS`) passes profiles, `-D` properties and module selection to the Maven runs of a source scan. Options that would change what the scan reads or writes are refused before it starts ([CLI reference](docs/reference/cli.md)).
- A conformance check of an SBOM given to `--analyze` under a profile other than `skt-submission` now notes which declared first-party components it counts as missing a purl, though they are exempt only in the run that generated the SBOM. The note is in the report, the supplier message and the JSON (`declaredFirstPartyNotExempt`, the count only); the result is unchanged.

### Changed

- `binarykb.py build` no longer leaves a string without an owner. A string that the copy rules take from every component that has it, such as one of a vendor folder or of a folder copied from a background package, is kept under `bg:copies`, a background owner that is never reported and has no string another owner has, so it changes no score. The build log counts these strings, and a background package named `copies` or a component named `bg:copies` stops the build.
- The public OSSKB scan service has been suspended by the Software Transparency Foundation with no restart date. `--identify-vendored` uses the engine named by `SCANOSS_API_URL`, else the SCANOSS commercial service when `SCANOSS_API_KEY` is set; with neither, the scan reports the suspension, says what to set, and is marked as not completed. `SCANOSS_SCAN_URL` and `scanoss.json` files are not used.
- A firmware scan identifies binaries with cve-bin-tool's signature checkers only, at the cve-bin-tool release it was checked against; its language parsers are turned off, and a file a checker cannot read is skipped with a warning that names it. Each binary finding is decided file by file: a file is accounted for when an installed package of the same project and release owns it (only where the packages are matched against their distribution's own vulnerability data, for a release within its security support that both `os-release` and the package purls name), or when it is a manual, a Rust crate path, libjpeg-turbo's libjpeg 6b, a program syft lists as `stdlib` of the same Go release, or a kernel image whose banner names that binutils release as its linker. A finding is left out when every file is accounted for; otherwise it lists only the remaining files, as paths inside the firmware, and carries `bomlens:insidePackage` when packages of another project own them. A file unpacked from an archive no package owns, such as an initramfs, counts as the installed file with the same bytes. When binary identification does not finish (including a cve-bin-tool exit code other than 0 or 1), or its findings cannot be checked against the installed packages, the SBOM records `bomlens:pipeline-step-failed = firmware-binaries` ([firmware guide](docs/guides/firmware.md#reading-the-results)).
- A firmware scan leaves out a binutils finding read only from the linker a kernel names in its banner, also in a piece of a kernel image whose banner has no build number. A gcc finding read only from the `GCC: (GNU) x.y` mark gcc writes into what it compiles, such as a native library inside a jar, is kept with its CVEs and marked `bomlens:evidenceGrade = compiler-mark`, since gcc's code-generation CVEs and statically linked GCC runtimes leave the same mark. A file of gcc or binutils itself, by its name, a `gcc` directory or a package of that project, is neither left out nor marked ([firmware guide](docs/guides/firmware.md#reading-the-results)).
- Under `skt-submission`, an SBOM checked with `--analyze` or combined with `--merge` no longer fails for a `first-party` component without a purl when it has a supplier and a SHA-512, as in the scan that declared it. The component is listed on an advisory row.
- Under `skt-submission`, a `third-party` component from no public repository, such as a chip vendor's driver, is accepted without a purl when it has a name, a version, a supplier and a SHA-512, and is listed on an advisory row. A component with `pkg:generic` still fails.
- Under `skt-submission`, a declared vendor component without a purl that lacks its version, supplier or SHA-512 fails in firmware, root filesystem, binary and Yocto scans too, where it used to be a warning. Components those scans find themselves still warn. In the SBOM of a Yocto build a SHA-256 is accepted for a vendor component, because Yocto 5.x records no SHA-512.
- Under `skt-submission`, the entry `--merge` keeps for each SBOM it combined no longer fails PURL coverage. The entries are listed on an advisory row, and a layer whose SBOM listed no package fails.
- A Maven source scan uses a newer Java image than 21 when the root `pom.xml` compiles for a newer release, or when its Enforcer or Toolchains configuration does not admit Java 21. `CDXGEN_JAVA_IMAGE` still takes precedence.

### Fixed

- The conformance check knows the `nix`, `spack` and `virtual` purl types from purl-spec (each requires a namespace), so `pkg:virtual/compiler/gcc@12` is a defined type and `pkg:virtual/gcc@12` is reported as missing its namespace.
- With `--conformance-profile skt-submission`, a scan that found no component fails the conformance check. It used to pass with a warning, for example when the scanned folder was not the project's. The default profile still warns. A received SPDX JSON document with no package, which also passed, now fails under every profile, as a CycloneDX one does.
- `--no-report` no longer drops the conformance check report from container image, root filesystem, binary, firmware, AI model, dataset and merge scans. Only the risk report is skipped, as documented, and `--fail-on-conformance` works together with it.
- A source scan of a git work tree no longer leaves files that the build wrote outside the lock files and build folders BomLens already put back, such as a `gradle/wrapper/gradle-wrapper.jar` the Gradle wrapper downloaded or a generated `docs/generated/` folder. A path that git ignores after the scan and did not know before is removed; what was there before, files git tracked and the SBOM are kept, and a new untracked file git does not ignore is kept and named in a warning. Cleaning up after a scan that was stopped still uses the file names alone. `BOMLENS_KEEP_BUILD_OUTPUT=1` still keeps everything.
- `--analyze` no longer deletes the SBOM it is given when that SBOM is the result of an earlier scan with the same `--project` and `--version` in the same output folder, as in `--analyze myserver_1.0.0/myserver_1.0.0_bom.json --project myserver --version 1.0.0`. The scan reads a copy and writes its SBOM at the same path. When the scan stops before its SBOM is written, including by Ctrl+C, the earlier SBOM is put back, and a file the scan had already written there is kept as `{Project}_{Version}_bom.json.incomplete`. When a scan was killed outright, the next scan with the same `--project` and `--version` puts the earlier file back. The same holds for `--merge`, `--vex`, `--components`, `--ai-declare` and `--model-sbom` files in that folder.
- A components template or AI declaration template filled in where the scan wrote it and passed back with `--components` or `--ai-declare` is no longer removed or written over by the scan. The programs a filled-in components template still does not account for are listed in `{Project}_{Version}_components.remaining.cdx.json`, which is kept in the same way when it is filled in and passed back. A scan that finds a base model or dataset a filled-in declaration does not list says so in a warning.

## [v1.16.1] - 2026-12-22

### Fixed

- A firmware scan no longer reports a kernel release from a boot banner quoted in a document or a configuration archive. A banner counts only when it names the compiler that built the kernel, as every kernel banner does.
- A firmware scan no longer lists a component found by its version string a second time beside the installed package of the same project and release, for example glibc 2.41 beside `libc6` 2.41-12 or `net-tools` 2.10 beside `net-tools` 2.10-1.3. A copy of another release is still listed.

## [v1.16.0] - 2026-12-22

### Added

- `binarykb.py extract` reads release sources into a per-release cache, with `--jobs` for parallel reads, and `binarykb.py build --cache` builds the binary knowledge base from those entries, so sources can be processed in parts and deleted as they are read.
- A guide for suppliers of network equipment that runs a Linux distribution with their own daemons on top: which delivered form to scan, how to declare the programs and the open source inside them, and what to check before submitting ([Linux device SBOM guide](docs/guides/linux-device.md)).
- `--merge-type <type>` sets the CycloneDX type of a merged product root, for example `device` or `firmware`.
- `--components` works with root filesystem, firmware image and container image scans. A declaration names the supplier's own programs by their path in the delivered filesystem (for example `usr/sbin/telcod`). Hashes and file properties come from the delivered file, and a declared ELF program depends on the distribution packages that own the libraries it loads. A container image saved with `docker save` needs no Docker socket for this. One scan of the delivered system then gives the product SBOM, with the first-party exemption of the submission profile.
- Root filesystem, firmware image and container image scans list the ELF programs and libraries that belong to no package and were not identified in `{Project}_{Version}_components.template.cdx.json`, a declaration file to fill in and pass back with `--components`.
- A software scan can be exported as SPDX 3.0.1 JSON, from the results screen or with `--spdx3`. The file is `{Project}_{Version}_bom.spdx-3.0.json`.
- The component detail in the web UI shows the supplier, hashes and CPE names the SBOM records, the components that depend on it, and the path to it from the project. Components can be sorted by the number of dependents and filtered to those with no license, version, purl, supplier or hash.
- The web UI Overview shows the direct and transitive dependency counts and the share of components that have a license, version, purl, supplier and hash, each share linking to the components without it.
- Java libraries that carry no metadata (a renamed, repackaged or shaded jar) can be found by their classes in source, root filesystem, binary and firmware scans, including jars nested in a war or ear. The scan needs a database you build with `docker/lib/javafp.py` and name in `BOMLENS_JAVA_FINGERPRINT_DB`; without it nothing changes. Versions are candidates, and these components are not matched for vulnerabilities ([Java guide](docs/guides/java-maven.md#can-it-find-libraries-in-jars-that-carry-no-metadata)). The CLI archives carry `docker/lib/javafp.py`.
- A firmware scan reads the glibc release from its file name and library banner, the releases of Java, Python, Node.js, Perl and PHP from their version files, and the packages under `_vendor` in Python packages and wheels.

### Changed

- The commands are now `scripts/bomlens.sh`, `scripts/bomlens.bat` and `scripts/bomlens-ui.bat`. `scan-sbom.sh`, `scan-sbom.bat` and `sbom-ui.bat` still work: each prints a one-line notice and runs the new script. The CLI archives carry both sets of names.
- In `bomlens-result.json`, the engine component of the input fingerprint that names the command-line script is now `bomlens.sh`.
- A Gradle or Android source scan starts the Gradle daemon once: the dependency resolution before cdxgen runs Gradle with a daemon, and cdxgen (and the `BOMLENS_ANDROID_R8` build) reuse it instead of starting Gradle again. The scan stops the daemon when it ends or is cancelled. The SBOM is unchanged.
- In a firmware scan, a component that only a `name/version` string stands for, with no file of the product in the root filesystem and no other kind of evidence, is marked low confidence in `evidence.identity` and is not matched for vulnerabilities. Its CPE is kept in `bomlens:suppressedCpe`. `FW_LOW_CONFIDENCE_CVE=true` matches it as before.
- In a firmware scan, kernel modules built for another release than the running kernel are listed with `bomlens:kernelMatch=other-build` and are not matched for vulnerabilities.

### Fixed

- Open source that cdxgen finds copied into a C/C++ source tree (for example `third_party/zlib-1.2.13`) is named after its project and gets its upstream repository purl (`pkg:github/madler/zlib@v1.2.13`) instead of the folder name and `pkg:generic`. The unversioned CMake subproject entry for the same project and folder is folded into it, with its license, CPE, evidence and dependencies, and so is any other component for the same release of the same repository.
- A project copied into a CMake source tree without a license file of its own (for example `third_party/zlib-1.2.13`) is listed. The folder needs C/C++ files, a versioned or known open source name in a place such as `third_party/`, and a `CMakeLists.txt` whose `project()` names the same project ([conditions](docs/guides/identify-vendored.md)). Other subfolders are left out as the project's own code.
- The web UI shows every component of a scan with more than 2,000 components (up to 100,000), so search, filters, sorting, the license classification and the comparison with the previous scan cover the whole SBOM. Packages come before file entries while the rest of the list loads, and when part of the list is missing the screen says how many components are not listed. When the component or vulnerability list of one scan is incomplete, the comparison shows only the changes that are certain and says what is not known.
- Malformed entries in the `components` of a received SBOM are not counted in the web UI, which lists only what it can read.
- A firmware scan no longer lists Dropbear twice, once without a version, when it finds both the program file and the version in the binary.
- A merged SBOM keeps each layer's root component, and its product root has a bom-ref and depends on every layer root. Inputs that use the same bom-ref for different components are kept apart. Services and compositions of the inputs are carried over. Before, the product reached no component, and edges from a layer root or a deduplicated package pointed at components that were not in the file.
- The product of a root filesystem scan now depends on the operating system and the top-level packages. Before, its root reached no component of the SBOM.
- A root filesystem or container image scan of a Debian or Ubuntu system no longer lists each kernel module of the distribution kernel package as its own unversioned `pkg:generic` component. A firmware scan of a merged-`/usr` system (where `/lib` links to `usr/lib`) no longer misses that the kernel package owns them. A module is left out only when a package listed in the SBOM owns every file it was found at; any other, such as a vendor driver, is still listed with the kernel version.
- The web UI vulnerability table no longer collapses its Severity, CVSS and EPSS columns in a narrow window, and its header row no longer covers the first rows there.
- A long value in a component's detail wraps inside the detail instead of widening the table.
- SPDX exports keep component hashes.
- SPDX 2.3 exports describe the project instead of a package named "unknown".
- SPDX 2.3 and 3.0.1 exports write every dependency edge of the SBOM, including those of a container image, a firmware image and their files. A file without a hash no longer gets a SHA-1 of zeros, and a file without a SHA-1 is written to SPDX 2.3 as a package with the purpose `FILE`.
- `--stable` SPDX 3.0.1 exports give the same bytes on every run when the SBOM names package authors or license exceptions.
- The web UI Overview no longer counts file entries in the license, version, purl, supplier and hash shares, and the lists they open leave files out.
- The web UI component list keeps the License column in view in a narrow window.
- SPDX exports list every tool that made the SBOM, including BomLens, and use a BomLens document namespace. They no longer name the converter's vendor as the creator.
- A firmware scan gives a product identified by its bundled tool's version (for example a MySQL client) the release version that other files of the image state.

## [v1.15.16] - 2026-12-15

### Changed

- A source scan that builds runs its two AI usage analyses (cdxgen `ai` and `mcp`) at the same time instead of one after the other, so the pass takes about as long as the slower of the two. Each keeps its own `BOMLENS_AI_USAGE_TIMEOUT`, and the SBOM and the failure reporting are unchanged.

### Fixed

- An extra CA bundle (`SBOM_EXTRA_CA_CERTS`) is added to the Java trust store in about a second instead of tens of seconds: certificates the store already holds are skipped, and the rest are imported with one `keytool` call when the image has OpenSSL 3.2 or later.
- Firmware components identified by binary signature no longer carry a location on the scanning machine, such as the scanner image's own Python packages, or `NotFound`. Only a path inside the firmware is kept.
- A firmware root filesystem that unblob and the squashfs pass both unpack is catalogued once when unblob's copy holds nothing more.
- A firmware scan warns when the binary signature pass ends without writing its result, instead of listing no binary components without a word. The warning now ends with the error cve-bin-tool stopped on.
- Firmware binary identification works with no network and behind a proxy that inspects HTTPS. The SQLite release list cve-bin-tool downloaded from sqlite.org at every start, and without which it identified nothing, is built into the firmware image as of the image build, so a scan finds the same binary components online and offline. A SQLite release made after the image build is not in the list, and its version can show as the SQLite source ID.

## [v1.15.15] - 2026-12-14

### Added

- `BOMLENS_ANDROID_R8=1` builds the minified release variant of an Android source scan with R8 and leaves out the release classpath libraries none of whose classes R8 keeps. They are recorded in `bomlens:excluded-components`. Off by default.

### Changed

- When an earlier scan of the same project has decisions but none of them still holds, the source match review says how many need another look instead of showing nothing. The carry line, the carry message and the History tab name the earlier scan the same way, by its folder name.

### Fixed

- The Git Bash command of the offline review page passes the results folder in a form that Docker on Windows reads.
- `apply-bom` says why it stopped when the decisions file cannot be read or has the wrong form.
- A scan with copied open source identification turned on no longer tells you to turn it on, and the warning about a scan with no components comes after the identification step has added its own.

## [v1.15.14] - 2026-12-13

### Added

- C/C++ source scans with `conanfile.txt` resolve the dependency graph with the Conan 2 client in the image (`conan graph info`, which builds nothing), so packages that a recipe requires in turn are listed with their versions, licenses and dependency tree. Build tools and test requirements are left out. A committed `conan.lock` is read as it is.
- `BOMLENS_GO_TARGET_PLATFORM` (`<goos>/<goarch>`, default `linux/amd64`) names the platform whose build decides which Go modules a source scan lists.
- The review screen of the web UI offers to carry over the source match decisions of the most recent earlier scan of the same project that still hold for the current files. The carry can be undone as a whole.

### Changed

- Go source scans list the modules that the build for the target platform compiles in, so a scan gives the same modules on every host. Modules built only for another of `linux/amd64`, `darwin/amd64` and `windows/amd64` get scope `excluded` and the property `bomlens:go-build-platforms`; modules in no build are left out.
- Maven `system` dependencies are left out, as Maven keeps them off the runtime classpath, unless Spring Boot's repackage sets `includeSystemScope`. `BOMLENS_MAVEN_INCLUDE_PROVIDED=1` keeps them with `provided` ones.
- Android scans leave out release classpath jars with no class file and no resource for the APK, such as the empty `kotlin-stdlib-jdk7` and `kotlin-stdlib-jdk8`.

### Fixed

- Compressed firmware images such as `*.img.gz` are scanned in firmware mode.
- OpenWrt apk packages in a firmware image are matched through the CPE index, and file-level components that a package already owns are dropped. Kernel modules that no package owns take the kernel version.
- Ruby scans no longer list the Bundler that resolved a `Gemfile.lock` unless the project declares it.
- Library and Lesser GPL v2 license names map to the matching `LGPL-2.0` or `LGPL-2.1` identifier, and every license of a PyPI package is kept when cdxgen folds them into one entry.
- A long scan target in the result header of the web UI no longer widens a narrow screen.

## [v1.15.13] - 2026-12-12

### Changed

- Image, binary and firmware scans name the SBOM's top-level component after `--project` and `--version`, as source scans already did, so it matches the `{name}_{version}_bom.json` file name. The scanned image, binary or firmware is kept as the first entry of `components` with the property `bomlens:scan-target`. A container image there carries a `pkg:oci` purl with its digest, and a firmware file is written as type `file`. Tools that read the image name or digest from `metadata.component` should read it from that component instead. The web UI shows it next to the project name and leaves it out of component counts.
- The Go standard library is written as `pkg:github/golang/go@go<version>` instead of `pkg:golang/stdlib@<version>`. Vulnerability matching is unchanged. The main module of a Go binary is first-party code: it is no longer listed as a component and is recorded in the top-level property `bomlens:go-main-module`.
- A VEX written for the scanned image, binary or firmware by an earlier release, and VEX statements that name either Go standard library purl, are still accepted.
- `--conformance-profile skt-submission` checks that the top-level component's name and version match the file name.

### Fixed

- The conformance check no longer fails the dependency-graph row for an SBOM with one package component, such as an image that holds a single jar.
- Firmware scans read files in a fixed order when the file limit applies, so the same firmware gives the same components on every run.

## [v1.15.12] - 2026-12-12

### Added

- The source match review can decide several items at once. Tick items in the To decide or Check again list, then choose Coincidence, Our own code, Later or Add as third-party code. Multi-source items with different obligations are left out and counted, one save covers up to 200 items and can be cancelled, and Undo all takes back exactly the decisions it saved.
- The History tab of a match marks the current decision, shows replaced decisions as such and flags the ones that need a second look.
- `snippet-review.py apply-bom --out FILE` writes the reviewed SBOM only when it succeeds, so a failed run no longer leaves an empty file.

### Changed

- The code comparison in the source match review is easier to read. Only differing lines are highlighted, identical stretches fold, a map beside the code jumps to each matched stretch, long lines wrap by default with sideways scrolling as an option, and the source tree has its own tab. The overview merges its two cards into one.
- The offline review page that a scan writes is now the web UI's own review screen in one self-contained HTML file, so the two no longer differ. Decisions are kept in the browser, and the decisions file can still be downloaded and imported. Decisions made in the old offline page are not carried over.
- Low severity is cyan (#0891b2) everywhere: the web UI's labels, bars and badges, the dependency graph, the Recent scans menu and the HTML reports. BomLens Portal uses the same colour. Low was grey on most screens and in the reports and blue on the badges, and the blue was hard to tell from the navy used for links and the primary button. Text uses a darker cyan in the light theme and a lighter one in the dark theme, so every Low label keeps at least 4.5:1 contrast.

## [v1.15.11] - 2026-12-11

### Fixed

- A firmware scan keeps each file's path inside the firmware. In v1.15.10 only the file name was left, and files with the same name could be merged into one entry.

## [v1.15.10] - 2026-12-11

### Added

- A scan with vendored open source identification shows its source matches in the web UI: a "Source match review" section, and an entry on the overview with the number of items waiting for a decision.
- That section reviews the matches inside the app. Your source tree stays beside the code, the original is shown side by side, decisions are saved as you make them and can be undone, a decisions file can be imported and exported, and the reviewed SBOM is made from the same screen.
- The original file of a match is downloaded when the item is opened, and shown only when its hash matches the match result. `BOMLENS_FETCH_ORIGINALS=false` turns this off, as does `EXTERNAL_LOOKUP=false`.

### Changed

- The standalone source match review page uses the app's design, with search, tabs, decision buttons that stay in view and a "later" decision.

### Fixed

- `scan-sbom.sh --ui`, `sbom-ui.bat` and the desktop app pass `SCANOSS_API_URL` and `SCANOSS_API_KEY` to the web UI.
- A failed source match lookup says why: an untrusted certificate, a busy service, the request limit or a refused key.

## [v1.15.9] - 2026-12-08

### Added

- The web UI can ask for partial matches ("Also find partial matches"), open the source match review page, and apply its decisions file to a copy of the SBOM (`_bom.reviewed.json`). A line index is given with `SCANOSS_VERSION_INDEX` when the UI is started.
- A review page for source matches (`snippet-review.py`) with a decisions file, partial matching on request (`SCANOSS_SNIPPETS=true`), and a line index of your own releases (`snippet-versions.py`, `SCANOSS_VERSION_INDEX`) that lists every release a copied fragment can come from.
- A `libthrift` finding whose GitHub advisory names only the Thrift library of another language (Go, npm, Python, Rust) is marked as another language's implementation in the security report and in `_security.json` (`bomlens:otherLanguage`, with the advisory). NVD files every Thrift binding as `apache:thrift`. The findings stay listed and counted.
- The web UI's vulnerability table labels the findings the security report marks as version unverified (`--deep-cve`) or as another language's implementation, and the detail panel explains each label.

### Fixed

- A license expression with many ANDed `(A OR B)` groups, such as the one some Linux distributions give `kernel-headers`, no longer makes license classification take exponential time and memory. Above 64 alternatives the class and the conflict verdict now come from the expression tree, with the result the full expansion would give, instead of from the unparsed string. The web UI does the same.
- When Trivy cannot match an SBOM's operating-system packages (a Red Hat release or content set with no CPE entry in its database, "unable to find CPE indices"), the other components are now scanned without them instead of the whole security report failing. The report, `_security.json` (`ScanError` with `Scope: "os-packages"`) and the web UI say that the OS packages were not checked, and the result stays graded partial.
- When Maven cannot read a project (a parent POM it cannot find, for one), the dependencies written in the root `pom.xml` are now direct dependencies of the project. They had no link from the project root.

## [v1.15.8] - 2026-12-08

### Fixed

- A container image built on Oracle Linux, AlmaLinux or Amazon Linux now gets its OS package vulnerabilities. Syft names these systems and their packages `ol`, `almalinux` and `amzn`, which Trivy does not read; Trivy's input copy uses its own names and the SBOM keeps syft's.
- In a `yarn.lock` project, only the packages `package.json` declares are direct dependencies of the project. Every locked package was listed as one.
- A yarn, pnpm or bun project no longer loses packages that its production dependencies use, along with their vulnerabilities. A package needed only by the locked version of its parent was dropped as a development dependency.
- The deep CVE match finds the NVD records of `libthrift` (filed as `apache:thrift`) and of the Spring Cloud Config, Function, Gateway and Netflix artifacts. Spring Cloud artifacts are no longer matched against Spring Framework CVEs.
- A Maven `system` dependency, a jar the project carries and ships, is no longer left out with the `provided` ones.
- The `bomlens-deep-cve` image can run as a non-root user. Its bundled grype database was readable by root only, so the deep CVE step failed with `permission denied` under a runner that sets a user.
- A project with manifests of two ecosystems in one folder (such as `package.json` and `requirements.txt`) no longer leaves one of them cut off from the dependency graph. The scope filters kept only links between listed components and the root, which removed the sub-project cdxgen links the other ecosystem through.
- A `pom.xml` or `package.json` in a subfolder whose dependencies cannot be resolved no longer yields a result that reads as complete. When cdxgen falls back to reading `pom.xml` itself, the step `maven-dependency-tree` is recorded as failed, and a `package.json` with no lock file and none of its dependencies resolved gets its declared dependencies listed, as one at the root already did.

### Added

- The engine runner takes a `grype_db` volume, a grype database the deep CVE match reads in place of the image's own, for a network that cannot download one.
- `BOMLENS_MAVEN_INCLUDE_PROVIDED=1` keeps Maven `provided` dependencies in the result, marked with the property `bomlens:mavenScope`.
- `binarykb.py build` makes a knowledge base that holds strings and tables as hashes, records the source archives it was built from, and takes an optional download address and package URL in `kb.csv`. A component found with such a base carries the package URL when no other pass gave it one. BomLens v1.15.7 and earlier cannot read this format.
- `LICENSE_REGISTRY_EXCLUDE` names purl prefixes that the registry licence lookup (`--license-registry`) never asks about, such as in-house packages whose names should not leave the network. The engine runner takes it as a scan option.
- The engine runner passes the addresses where stage 1 asks registries for licences (`NPM_URL`, `PYPI_URL`, `MAVEN_CENTRAL_URL`, `RUST_CRATES_URL`, `RUBYGEMS_V1_URL`, `NUGET_URL`, `GO_PKG_URL`, `PUB_DEV_URL`, `GITHUB_API_URL`) from `stage1_env`, so a scan on a network that reaches only a mirror can keep the licence lookup on.

### Changed

- With `--binary-kb`, a firmware scan reads the ELF files of the whole extraction (a second system tree, container layers, driver archives) beside the rootfs. A component can then appear more than once, with different versions or candidate lists. `FW_EXTRA_ROOTS=false` reads the rootfs only. `scan-sbom.sh` now also passes `FW_BINKB_MAX_FILES`, `FW_BINKB_MAX_BYTES` and `FW_BINKB_TRUST_NEWEST` to the scan.
- Binary knowledge base identification reports a component from a file only when its strings reach the threshold both with and without the symbol names, so a wrapper or a table of function names is no longer reported as carrying it.

## [v1.15.7] - 2026-11-28

### Fixed

- A container image built on Red Hat Enterprise Linux or SUSE Linux Enterprise now gets its OS package vulnerabilities. Syft names the Red Hat system `rhel` and the SLES packages `pkg:rpm/sles/...`, which Trivy does not read, so such images reported only application findings. Trivy's input copy now uses `redhat` and `pkg:rpm/suse/...`; the SBOM keeps syft's names and the findings carry its purls.
- Building a binary knowledge base no longer skips a component whose name is also a background release, and no longer stops with an SQLite integer overflow on a component with more than 63 releases. Version masks that wide are stored as bytes; existing knowledge bases read as before.
- In a kernel image or module, binary knowledge base identification reports only kernel-only components. A driver module was credited to a user-space project that shares the driver code.
- Binary knowledge base identification reports a second copy of another release as its own result when the strongest file of the component fits none of the releases the other files name, and each version group cites a file that named its version.

## [v1.15.6] - 2026-11-27

### Changed

- cdxgen 13.8.0 (was 13.5.0) for the language images, their digests in the execution plan, the Android SDK base and the AI SBOM image. A yarn.lock whose dependency names a scoped npm alias without a version (`ref "npm:@scope/name"`) no longer stops stage 1 with `E_MISSING_NAME`; cdxgen fixed this in 13.8.0. A Swift scan no longer lists the platform modules a package imports (`Foundation`, `XCTest`, `dispatch`) as `pkg:generic` components; the Swift example and its note follow.

### Fixed

- When stage 1 gives no SBOM, the reason recorded in `bomlens:sbom-tool-degraded` no longer comes from BomLens's own note on the licence lookup. A scan whose licence probe timed out was reported as `network` although stage 1 ended for another cause.
- When Kubernetes evicts stage 1 of an engine runner scan, the runner records the kubelet's message on the stage (`evicted`) and in `bomlens-stage1.log`, and passes the reason to stage 2: `disk-space` when ephemeral storage ran out, `oom` for memory. Such a scan was recorded as `network` or `cdxgen-crash`.
- When stage 1 gives no SBOM and the manifest-only scan takes its place, the Python dependencies that `requirements.txt` and the `[project]` dependencies of `pyproject.toml` declare are listed without versions, marked `bomlens:evidenceGrade=declared-only` with the range in `bomlens:declaredRange`, and the result is graded unreliable (hint `python-declared-only`). The manifest-only scan lists exact pins only, so a requirements file of version ranges left almost no Python package.
- Stage 1 turns off the pip and uv download caches (`PIP_NO_CACHE_DIR`, `UV_NO_CACHE`) unless the caller sets them. With large wheels the cached copies beside the installed ones filled the temporary volume. The runner reference says that such projects need a larger `tmp_bytes`.
- In the web UI, choosing SBOM upload after the new scan form opened on another input now sets the conformance profile to the SKT submission profile, as its help text says. A profile the user picked is kept.

## [v1.15.5] - 2026-11-27

### Added

- The engine runner's Kubernetes options take `host_aliases`, added to every Job Pod, and stage 1 takes package registry settings in `stage1_env` (`MVNW_REPOURL`, `NPM_CONFIG_REGISTRY`, `PIP_INDEX_URL`, `UV_INDEX_URL`, `CARGO_REGISTRIES_<name>_INDEX`, `BUNDLE_MIRROR__RUBYGEMS__ORG`, `GONOSUMDB` and others listed in the runner reference) whether or not the execution plan lists them.

### Changed

- The release workflow can publish the engine runner again as `MAJOR.MINOR.PATCH.postN` from a release tag (`runner_post` input), with that release's images, when the images were pushed again after the first upload to PyPI.

### Fixed

- A package that one npm project in the tree ships and another lists as a development dependency is no longer left out of the SBOM. cdxgen merges such a package into one component and keeps one development marker, so the marker is now checked against each lock file the component came from.
- A Gradle scan with the user's Gradle cache mounted no longer runs `--offline` when the only repository that answers is a mirror named in the mounted init scripts or `gradle.properties` in a shape other than `url "..."`, such as a variable. Every http(s) address in those files is now asked.
- A source scan that reaches the network copies the Gradle wrapper's distribution from the mounted wrapper folder when its own Gradle home lacks it, as an offline scan already did, unless the wrapper names a `distributionSha256Sum`. The runner reference now says that scans running at the same time need their own `cache-gradle`, sharing downloads through the read-only `gradle-cache` role.
- The engine runner's `extra_ca_file` now reaches stage 1 and stage 2 of a source scan, not only an image scan, so a source scan works behind a proxy that inspects TLS.
- A Node.js project with no lock file whose dependencies could not be resolved no longer gives an SBOM with no npm package. The direct dependencies `package.json` declares are listed without versions, marked `bomlens:evidenceGrade=declared-only`, and the result is graded unreliable. Local folder, workspace, repository and URL dependencies are left out, and development dependencies are listed only with `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1`.
- A requirements.txt line with no version (`flask`) no longer leaves a second, versionless pypi component beside the installed one (`flask@3.1.3`) when the licence lookup is off or the package index cannot be reached. The versionless entry is merged into the installed one, comparing names the way PEP 503 does; an entry with no installed counterpart, or one the dependency graph refers to, is kept.
- A jar in the scanned folder that is read as a component now carries the file's SHA-256 and SHA-1 and its real path in `internal:SrcFile`, in place of cdxgen's temporary `jar-deps-*` path and no hash. A name found in more than one place, or a component that already has hashes, is left as it was.

## [v1.15.4] - 2026-11-24

### Fixed

- An Android scan no longer lists a BOM (`kotlinx-coroutines-bom`) or the root module of a Kotlin Multiplatform library (`okio`, `kotlinx-coroutines-core`) as components: the release runtime filter leaves out an artifact whose name ends in `-bom` and a module whose `-jvm` or `-android` module is in the same release set.
- A BOM that Gradle resolves as a platform (`jackson-bom`, `kotlinx-coroutines-bom`) and the root module of a Kotlin Multiplatform library (`okio`, `kotlinx-coroutines-core`, whose jar is in `okio-jvm`) are no longer components of a Gradle scan: the build path leaves out a component selected as a platform variant or redirected to another module, and the static read of `gradle.lockfile` leaves out a Maven component whose name ends in `-bom`.
- An SBOM read from a lock file (`--detection auto` or `static`) carries each package's hash, as a build does: the `integrity` of `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` and `bun.lock`, and the jar checksums of `gradle/verification-metadata.xml` when the project has one.
- The engine runner's Docker backend looks up a container with `docker container inspect`, so behind a socket proxy that refuses image, network and volume lookups a removed container is confirmed gone instead of failing the scan after the grace period.

### Documentation

- The Android guide explains how to build the SDK image behind a proxy that inspects HTTPS, with the company CA added to the build recipe.

## [v1.15.3] - 2026-11-22

### Added

- `sbom-ui.bat` and the desktop app pass `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` to the web UI container (a loopback proxy is not passed), and `bomlens.settings.txt` accepts the three keys.
- The CLI archives carry `docker/lib/binarykb.py` and `docker/lib/binary-kb-review.py`, the tools the firmware guide runs to build a binary knowledge base and to review its results.

### Changed

- The README and First scan install the command line from the release archive (`bomlens-cli.tar.gz` or `bomlens-cli-windows.zip`), which uses that release's scanner image; the CI/CD examples download the archive of a pinned `BOMLENS_VERSION`.
- `--ui` started from the extracted release archive says so, as it does for a repository checkout.
- The SKT submission profile label says `pkg:generic` is not allowed, and the Korean conformance verdict reads 통과/실패.
- The desktop app's "engine not reachable" screen names Rancher Desktop's dockerd (moby) setting.
- The settings example in the Windows archive names the release's scanner image. `sbom-ui.bat` and the setup checks give the scanner image's download size (about 0.35 GB) beside its size on disk (1.4 GB), and the `SBOM_PULL` help says only a moving tag such as `:latest` gets a newer copy.

### Fixed

- The folder visibility check before a scan runs as root, like the scan itself, so on Linux a folder readable only by its owner (mode 0700) is no longer refused as not visible when the project uses the all-in-one language image (C/C++, mixed or unknown projects).
- On the static path (a lock file read without a build), the root depends on the lock file's direct dependencies instead of the lock file's own node, so the dependency tree no longer shows an unnamed node under the project, the direct-dependency count is right and the security report names the dependency that brings a vulnerable package in.
- Docs: guides name the release tag instead of `:latest`; `SBOM_SCANNER_IMAGE` for a double-clicked `sbom-ui.bat` goes in `bomlens.settings.txt`; the `--component-versions` example and the signature check use the run's `{Project}_{Version}/` subfolder; the reports guide runs from the project folder; the input scenarios guide has a Docker image section with the private registry steps; the proxy section has a PowerShell form and `launchctl setenv` for the macOS desktop app; UI names match the screen (Per-file license scan, Reproducible output, Choose folder, Conformance check).

## [v1.15.2] - 2026-11-22

### Added

- `scan-sbom.sh` on a terminal prints the header, its own stages, warnings, errors and the closing summary; the scan container's processing detail lines are hidden. `--verbose` or `VERBOSE=true` shows every line, and output to a pipe, a file or CI is unchanged. Every scan writes `{Project}_{Version}_scan.log` with every line the container printed (credentials masked), and the summary names it.
- `--ui` started from the BomLens repository itself says so and suggests running from the project folder or `--mount`.
- The conformance check screen names the conformance profile the scan ran with.
- The CLI archives carry `scripts/check-setup.sh` and `examples/nodejs`, the Windows zip a short `README.txt`, and the Linux archive is also published as `bomlens-cli.tar.gz`. In the archives the scripts' default image tags are the release version instead of `latest`; environment overrides still win.
- New pages: Troubleshooting (getting stuck, opening the app on macOS, the settings file, removing BomLens) and the Yocto build SBOM guide.

### Changed

- The conformance check screen's intro says pass and fail are results against the selected profile's format requirements, not a legal compliance determination.
- The Node.js example has a committed `package-lock.json`, so the README's first scan reads exact versions and grades complete.
- The README, the no-CLI quick start, the supplier SBOM guide and the AI model guide are shorter. The supplier SBOM guide starts with how to submit an SBOM you made, the no-CLI quick start maps each task to its New scan tile, and the help menu's start link and the docs page are named First scan.
- Verify a release reads the latest release instead of a fixed version, and starts with a checksum-only check.

### Fixed

- Docs: `--all` already includes the SPDX copy; `bomlens.settings.txt` is read by `sbom-ui.bat` (and `check-setup.bat`), not by `scan-sbom.bat`; the desktop app takes `SBOM_EXTRA_CA_CERTS` from the environment (`setx` on Windows, `launchctl setenv` on macOS); the pass/fail conformance screen is shown for every scan, not only `--analyze`; CocoaPods licenses are looked up online for trunk pods only; Rancher Desktop must use the dockerd (moby) engine.
- The folder hint and the docs name the current New scan tiles (Choose folder, Build artifact, AI model or dataset).
- The conformance report's Yocto version guidance links to the Yocto guide.
- Docs site code blocks use the shared muted background in the dark theme.

## [v1.15.1] - 2026-11-22

### Added

- A no-derivatives license (CC-BY-ND, "NoDerivatives") is flagged for review as `no-derivatives` in `bomlens:licenseReview`, next to `behavioral-use` and `non-commercial`: the NOTICE review section, the AI profile (`licenseReview.noDerivatives`), the conformance report and the web UI's "License review needed" box list it.
- A source scan whose SBOM was written although the package registry refused some downloads (HTTP 401 or 403) records `bomlens:registry-refused` (`registry-auth`) on the SBOM, declares the dependency graph `incomplete`, and the web UI Overview shows a warning with advice for the input (a folder, a Git URL or an archive) and a link to the company-network guide.
- `--fail-on incomplete-result` exits 4 when the result is partial or unreliable (the grade the reports state), and `--fail-on incomplete-result=unreliable` only when it is unreliable. The closing summary now prints the grade, the reason codes and how to fix each, and the advice for a source with no component depends on the reason (a damaged lock file, a failed resolution step). The default exit code is unchanged: an incomplete result still exits 0 unless you ask.
- CMake `FetchContent_Declare` dependencies are recognised as declared C/C++ dependencies: a source whose only manifests are vcpkg, Conan or CMake FetchContent ones and that resolves no component is graded unreliable, with `--identify-vendored` and `sbom-declared.cdx.json` as the alternatives.
- When no SBOM author is named, `metadata.authors` records BomLens as the tool that generated the document, with `bomlens:sbom-author-source` set to `tool` (it was left empty). The SPDX 3.0.1 AI document does not credit it as the creator. A default author can be saved as `sbom_author=<name>` in `~/.config/bomlens/config`; `--sbom-author` and `SBOM_AUTHOR` take precedence.
- The engine runner (`runner/`, the Python package `bomlens-runner`) runs the scan engine on Kubernetes for another program: it runs `MODE=PLAN`, checks the execution plan, runs stage 1 and stage 2 as Jobs (passing stage 1's exit code, out-of-memory state and log to stage 2, and restoring the source after a killed stage 1), checks the result manifest and its outputs, and removes every Job and Pod before it returns. Image scans run as one Job. Every Pod carries `app.kubernetes.io/part-of=bomlens-engine`, `app.kubernetes.io/component` and `bomlens.engine/network` (`none` or `egress`) labels for the cluster's NetworkPolicies, and secret values are referenced from Kubernetes Secrets. See [Engine runner](docs/reference/engine-runner.md). CI runs it on a kind cluster with the image built from the commit.
- The engine runner's Docker backend (`bomlens_runner.docker`) runs the same containers through the `docker` CLI, for a daemon behind a socket proxy: the workspace and Trivy database as named volumes mounted by subpath or as host folders, values in an owner-only env file removed once the container is created, the recorded mounts and settings checked before start, a log stream that ends while the container runs followed again, removal confirmed, and `bomlens.engine/deadline` and instance labels on every container. The `bomlens-runner` command uses it when the policy has a `docker` object.
- The engine runner lists and removes the engine containers in a backend's scope, for a program that cleans up after a worker that was killed: `list_engine_containers()` gives each container's name, scan id, component, deadline and whether it runs, and `remove_engine_container(name)` removes one and confirms it is gone, never a container outside that scope. See [Engine runner](docs/reference/engine-runner.md#removing-containers-a-killed-worker-left).
- The engine runner's image scan takes `BOMLENS_TRIVY_DB_MAX_AGE_DAYS` in `image_env` and an `extra_ca_file` policy field, a PEM file it mounts read-only for a proxy that inspects TLS. The Docker backend's "container could not be created" and "did not start" errors include the daemon's message. The step times in the manifest are documented as the stage 2 container's, with stage 1's time in the runner result's `stages.stage1`.
- A release publishes the engine runner to PyPI as `bomlens-runner`, with the release's version and the digests of its engine, deep-license and deep-CVE images, and adds the published files' SHA-256 and those image references to the release notes.
- When the dependency analysis in the language container fails because a package registry could not be used, the scan names the cause: `tls-trust` (the registry's certificate was not trusted) or `registry-auth` (the registry refused the login, HTTP 401 or 403), ahead of `network`, in `bomlens:sbom-tool-degraded` too. The advice depends on how the source came in (a folder, a cloned Git URL, an archive). A run whose SBOM was written although the registry refused some downloads prints one `[WARN]` that dependencies may be missing. The web UI classifies the failure with the same rules as the CLI.
- A Maven source scan reads your Maven local repository (`<localRepository>` in `~/.m2/settings.xml`, else `~/.m2/repository`) read-only, so a project you have built on this machine resolves without a company repository or network; Maven runs offline (`-o`) only when the repository it would use does not answer. The SBOM records `bomlens:maven-user-repository` and `bomlens:maven-offline`, the execution plan offers the optional `maven-repository` mount, and `BOMLENS_MAVEN_USER_REPOSITORY=false` turns it off.
- A Gradle source scan reads your own Gradle cache: the CLI, `--ui`, the desktop app and the execution plan (new optional roles `gradle-cache` and `gradle-wrapper`) mount the folder that holds `modules-2` and the wrapper distributions read-only, and Gradle reads the cache as its read-only dependency cache (`GRADLE_RO_DEP_CACHE`). Gradle runs `--offline` only when none of the build's repositories answers, and offline a wrapper's distribution is copied from your wrapper folder. The SBOM records `bomlens:gradle-user-cache` (`online` or `offline`). `BOMLENS_GRADLE_USER_CACHE=false` turns it off.
- A Python source scan reads the project's installed virtual environment (`.venv/`, `venv/` or one other top-level folder with a `pyvenv.cfg`) read-only when the package index does not answer or `pip install` fails: the packages the declared dependencies reach through each `*.dist-info` `Requires-Dist` (environment markers evaluated for the environment's Python version and platform) become the Python part of the SBOM with their dependency graph and licenses, and a tool installed beside them, such as pytest, is left out. An online scan is unchanged. The SBOM records `bomlens:python-environment`, `bomlens:python-environment-reason` and, for what could not be settled, `bomlens:python-environment-unsure` (completeness reason `installed-environment-unsure`); the execution plan mounts `read-python-venv.py`, and `BOMLENS_PYTHON_VENV=false` turns it off.
- A Node.js source scan of a project installed on this machine with no lock file committed reads the lock file npm or pnpm wrote at install (`node_modules/.package-lock.json`, `node_modules/.pnpm/lock.yaml`), so the dependency graph resolves with no registry or network, and the npm production set is read from that lock without running npm. The SBOM records `bomlens:node-lock-source` and the step `npm-installed-lock` or `pnpm-installed-lock`; nothing is left in the source tree. A lock that lacks a dependency `package.json` declares, and the lock of a workspace, are not read. `BOMLENS_NODE_INSTALLED_LOCK=false` turns it off.

### Changed

- `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1` keeps development dependencies in every ecosystem: it now also turns off the npm production filter (as `BOMLENS_NODE_FULL_GRAPH=1` does) and the Composer `require-dev` filter (as `BOMLENS_PHP_FULL_GRAPH=1` does). The empty-SBOM hint for an npm project with only development dependencies names it. By default development dependencies are still left out.
- Log masking covers npm `_auth`, a password that holds an `@` in a URL, and `<password>`, `<passphrase>`, `<token>` and `<secret>` elements, and also applies to the web UI scan log and to the temporary cdxgen log a failed scan leaves. The SBOM carries no user or password from a URL (component URLs, `repository_url` in a package URL).
- The source snapshot (`<Project>_<Version>_source.json`, the file viewer's content) masks credentials in every captured text file with the log masking rules, and in registry and service configuration files (`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `pip.conf`, `pip.ini`, `.pypirc`, `settings.xml`, `gradle.properties`, `.netrc`, `.docker/config.json`, `nuget.config`, `.env` files) also the value of a key named as a credential, a `.netrc` password, a Docker `auth` and a NuGet password. A file with a masked value carries `"masked": true`, and `totals.maskedFiles` counts them.
- `.gitattributes` names the jq, Python, JavaScript, TypeScript, YAML, TOML, text, HTML and CSS files and `Dockerfile` as LF text explicitly, beside the catch-all rule.
- A supplier SBOM (`--analyze`) that lists no component now fails the conformance check's mandatory result-completeness row, so `--fail-on-conformance` exits 2 for it. A source scan with no component stays a warning.
- The web UI names the running version at the foot of the left navigation, so the static demo shows which release it is a copy of. The demo's help menu no longer offers a link to itself.
- A source scan with `FETCH_LICENSE` on first checks that each package registry it will ask answers within a few seconds (`BOMLENS_LICENSE_PROBE_TIMEOUT`, default 6), and turns the license lookup off for that scan when one does not, naming the host and the cause in the log and recording `license-fetch` in `bomlens:pipeline-step-failed`; a cdxgen run with the lookup on that passes `BOMLENS_LICENSE_FETCH_TIMEOUT` (default 1800 seconds) is run again with it off. Licenses in lock files and package manifests are kept.

### Fixed

- In the web UI, the accessible name of the sidebar sections, the license rows, the severity cells, the package rows on Vulnerabilities, the advisory rows on External lookup, the What's new menu entry, the AI declaration steps and the dependency and source tree rows now contains the text the element shows, in the order it shows it, and the documentation site's search button is named with its keyboard shortcut.
- Under a rootless container engine (Docker or Podman), a scan no longer leaves the output files and the scanned folder owned by a subordinate user ID that you cannot write to or delete: the CLI sends `HOST_UID`/`HOST_GID` as 0, and the containers skip the hand-back chown when their user ID 0 maps to another user. `<Project>_<Version>_security_epss.json` is now handed back to your user like the other outputs.
- A Node.js source scan with no lock file whose npm registry did not answer, and whose offline npm install resolved every dependency from npm's cache, now says where the versions came from: it records `npm-offline-cache` in `bomlens:prep-step-applied`, the CLI prints an `[INFO]` line after stage 1, and the web UI Overview shows a note that the versions are the newest cached ones `package.json` allows and may not be the newest releases.
- The web UI Overview and the risk report no longer say the versions are what a fresh install would get when they were read from what is installed: an installed Python environment (`bomlens:python-environment`) or the lock file npm or pnpm wrote at install at the scan root (`bomlens:node-lock-source`). The summary reports this as `versionSource`.
- The source snapshot no longer masks `always-auth`, `auth-type`, `npmAlwaysAuth`, `npmAuthType` or a `true`, `false`, `yes` or `no` value in registry configuration files.
- `docker/README.md` says how to give a local image build its version (`--build-arg BOMLENS_VERSION`), so its SBOMs do not name the tool version `unknown`.
- CocoaPods pods reach the SBOM with a license: `Podfile.lock` names none, so with `FETCH_LICENSE` on BomLens reads each trunk pod's license from the podspec the CocoaPods trunk CDN publishes for that version (a subspec takes its pod's), marked `bomlens:licenseSource` = `CocoaPods trunk podspec`. Pods from another spec repo or a git or path source are not looked up. `COCOAPODS_CDN_URL` points at a mirror and `COCOAPODS_LICENSE_BUDGET` bounds the time; a CDN that does not answer leaves the pods without a license and the log says so. The CLI and the execution plan pass `FETCH_LICENSE` to the post-processing stage.
- A Gradle dependency that could not be resolved (no repository reachable, for example) left the `gradle-dependencies` step recorded as succeeded, because Gradle exits 0 for it and the SBOM then held only the direct dependencies. The step is now recorded as failed, with a log line that names how many entries were unresolved, so the result completeness is partial. The Android release classpath step counts them the same way.
- A source scan from the web UI or the desktop app reads a conda `environment.yml`: `identify-conda.py` is handed to the language container beside the stage 1 script, as the CLI and the execution plan already mount it at `/tmp/identify-conda.py`. The language container does not share the web UI container's `/tmp`, so the conda step found no parser and cdxgen's python cataloger ran in its place without a message; a missing parser is now logged.
- A source scan leaves an installed Python environment in the tree (`.venv/`, `venv/` or another top-level folder with a `pyvenv.cfg`) out of cdxgen's search, the syft fallback (used when cdxgen fails or cannot run) and the static read of a lock file, whether or not BomLens reads it and also with `BOMLENS_INCLUDE_NON_SHIPPED=1`, and adds its pattern (`.venv/**`) to `bomlens:excluded-paths`. A scan with no network no longer stalls on it.
- When the registry license lookup was skipped (`license-fetch`), the CLI no longer warns that the SBOM may lack dependencies: it prints one `[INFO]` line saying licenses come from lock files and package metadata. A warning for other failed preprocessing steps names only those. The web UI shows the skipped lookup as an information note on the Overview and the conformance check, not as "Some data may be incomplete".
- A Python source scan with a complete lock file at the scan root (`poetry.lock`, `uv.lock`, `pdm.lock` or `Pipfile.lock`) reads the lock file and not an installed environment beside it, also when the package index does not answer, and logs one line saying so.
- A Node.js workspace whose lock file written at install is not read (an npm workspace root, a pnpm lock with more than one importer) is recorded as the failed step `npm-installed-lock` or `pnpm-installed-lock`, so the result is graded partial and the dependency graph `incomplete`. A workspace root with no lock file no longer logs that it keeps the full graph.
- A Node.js source scan with no lock file asks the npm registry configured outside the project (the environment and the user and global npm configuration; the resolve runs in a temporary folder without the project's `.npmrc`) once before resolving the production set; when it does not answer, the resolve and its retries are skipped at once, the log says dependency relations are not available, and only `npm-production-set` in `bomlens:pipeline-step-failed` is recorded.
- A Maven source scan that runs offline with your Maven local repository uses the image's Maven in place of a `mvnw` older than 3.9 (for cdxgen too, unless the tree has a Gradle build, when `maven-dependency-tree` is recorded as failed). It records `maven-dependency-tree` as failed, with a log line saying what to run, when neither repository holds `maven-dependency-plugin` or Maven's plugin prefix data for it (a repository a Maven older than 3.9 filled has none), and when none of the resolved jars is in either repository.
- A Node.js source scan with no lock file no longer waits for many minutes when the npm registry does not answer: it asks the registry the project's own npm configuration names (a `registry=` line in the project's `.npmrc` included, without any login) once, and when that registry does not answer or its TLS certificate is not trusted, cdxgen's npm install and the production set resolve run with `--offline` (npm's cache only), the log names the registry and the cause, and the failed step `npm-registry:tls-trust` or `npm-registry:network` is recorded (result reason `resolution-failed`, graph `incomplete`) unless the offline install resolved every dependency from the cache, with the matching `[HINT]` in the CLI. Measured on `examples/nodejs` with a proxy that never answers: stage 1 ends in 16 seconds, where npm was still on the fourth of its 15 dependencies after 17 minutes.
- An npm certificate error reported as `DEPTH_ZERO_SELF_SIGNED_CERT`, `CERT_UNTRUSTED`, `UNABLE_TO_GET_ISSUER_CERT` or `self-signed certificate` is classified as `tls-trust` and prints the `SBOM_EXTRA_CA_CERTS` hint; `ECONNREFUSED` and `EAI_AGAIN` are classified as `network`.
- A folder picked in the web UI keeps the `pyvenv.cfg` and package metadata (`*.dist-info`, `*.egg-info`) of an installed Python environment at its top (also the Windows `Lib/site-packages` layout) in the copy it scans, so the environment is read and left out of cdxgen's search as in the CLI.
- The CLI's `Steps that failed` line leaves out `license-fetch`, which is reported on its own `[INFO]` line; the SBOM still records it.
- The web UI's note on a skipped license lookup says that skipping it removes no dependency, and the note that versions are those a fresh install would get is not shown when a resolution step failed.
- The Go vulnerability database is no longer reported as old while it is current: its age counts from when the export was taken from vuln.go.dev (recorded beside the snapshot at image build and beside a download, else the file's modification time), not from the `index/db.json` date, which stays at the last advisory change while the export is republished daily. With no Go advisory for more than seven days, every Go source scan was recorded as degraded. The `go-vulndb` sidecar gives the time as `GoVulnDB.Taken`.

## [v1.15.0] - 2026-11-15

### Added

- `SBOM_EXTRA_CA_CERTS=/path/to/bundle.pem` makes the scan containers trust an extra CA bundle, for a proxy that inspects TLS. The CLI (`--ui` included), `sbom-ui.bat` and the desktop app bind-mount it read-only at `/bomlens-ca/extra.pem` (`--mount`, so a file the Docker engine cannot see stops the scan) and set `BOMLENS_EXTRA_CA_CERTS`. Each container adds it to a copy of the bundle it already uses (`SSL_CERT_FILE`, else `REQUESTS_CA_BUNDLE`, else the system bundle) and points `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO` and `PIP_CERT` at it, adds it to `NODE_EXTRA_CA_CERTS`, and imports it into a JKS copy of the Java trust store in use (the one `JAVA_TOOL_OPTIONS` names, else the JDK's), all under `/tmp`. A file that is missing, holds no PEM certificate or has a comma in its path stops the scan with the cause; a Git Bash path with backslashes is accepted.
- A step that fails on an untrusted certificate (`x509: certificate signed by unknown authority`, `PKIX path building failed`, `CERTIFICATE_VERIFY_FAILED` and the like) prints one `[WARN]` line per run naming `SBOM_EXTRA_CA_CERTS`.
- The G7 check reads the model values that AIsbom and k8s-aibom keep in their own properties (identifier, licence, version) and the CycloneDX lifecycle phase, and says where each came from (`also read from`, `via`). The model risk assessment uses the licence AIsbom recorded from the hub while `licenses[]` is empty.
- A source scan records the AI the code uses: the models it references (`machine-learning-model`), the AI services it calls and the MCP servers in its configuration files (`services[]`), and the MCP configuration and agent instruction files (`file`). Each item carries `bomlens:ai:usage` and `bomlens:ai:scope`, and an MCP server given the whole filesystem, run without a pinned version or reached over plain http carries `bomlens:ai:reviewReason`. Environment values and prompt texts are not copied. The conformance check, the NOTICE and the model risk assessment leave these items out. `BOMLENS_NO_AI_USAGE=1` turns the step off, `BOMLENS_AI_USAGE_TIMEOUT` bounds it.
- `--resolve-models` (a checkbox on the new-scan form) reads each Hugging Face model a source scan found the code using from the hub and adds its licence, weight file formats and digests, gated state and base-model chain, with the model risk assessment's verdict on it. A model the hub answers an error for is marked `unreadable`, one it could not be asked about `unreachable` or `not-attempted`, and nothing is guessed. `--model-sbom <file>` links a model to the SBOM a `--model` scan wrote with a CycloneDX BOM-Link. `MODEL_RESOLVE_MAX` bounds the lookups (20).

### Changed

- The web UI is rebuilt on Primer: the app shell, New scan, Scan management, Overview, Components, Vulnerabilities, Artifacts, Licenses, Conformance, Dependencies, Source tree, Input SBOM, External lookup, Models and datasets, and the scan progress and failure screens. Sorting, filters, search, exports, links, URL keys and state are unchanged. The accent is navy (light `#1d4ed8`, dark `#60a5fa`), and red marks risk only. The new logo is used in the web UI, the desktop start screen and the docs.
- The HTML reports use the same look as the web UI. The NOTICE stays in English.
- The read-only demo shows the New scan form.
- The docs site is built with Astro Starlight in place of MkDocs, with a new landing page.
- Dependency updates: the frontend and desktop app packages, SCANOSS 1.54.3, aiohttp 3.14.5, anyio 4.15.1, the Docker CLI 29.9.2 and GitHub Actions. `@axe-core/playwright` stays at 4.13.0.
- A Java Gradle source scan keeps what each project's runtime classpath resolves, and leaves out dependencies only on a compile or test classpath (such as `j2objc-annotations` from guava 33.0.0, or JUnit). One Gradle run resolves every project through an init script, with the configuration cache off for that run, in place of the root project's `dependencies` warm-up. The full graph is kept when the build includes other builds for their code (`includeBuild`), when a configuration cannot be resolved, or when the Gradle run fails. A build included only through `pluginManagement { includeBuild(...) }`, such as a convention plugin build, does not turn the filter off, as long as no project depends on a module of it and the settings can be read (Gradle 7 or later); its own dependencies (a Kotlin DSL plugin build brings the Kotlin compiler) then no longer reach the SBOM. A dependency a project ships through another configuration (a custom `agent` or `distribution`, Shadow's `shadow`) is left out; `BOMLENS_GRADLE_FULL_GRAPH=1` keeps the full graph.
- On the Android SDK image, a Java Gradle build with no release configuration is narrowed the Java way.

### Fixed

- A source scan no longer deletes go.mod, lock files, vendor/ or other build folders from the scanned folder after an earlier scan of it whose cdxgen container never started. The cleanup of an interrupted scan runs only when that scan recorded a complete snapshot of the folder, and the CLI and the web UI remove the record a scan leaves when its cdxgen container did not get that far. The cleanup also leaves in place any file or folder that git tracks.
- A `gradlew` or `mvnw` without the executable bit runs through `sh` for the dependency step (`bash` when its first line names bash), instead of the image's Gradle or Maven. The Gradle version that runs is logged.
- A Gradle source scan reads licenses from the POMs Gradle downloaded: cdxgen gets `GRADLE_CACHE_DIR` pointing at Gradle's own cache, unless it is already set.
- An Android source scan marks the components on the release runtime classpath `scope: required`; cdxgen had marked some `optional` from a test configuration.
- A Gradle toolchain declared through a variable picks the cdxgen Java image too: `JavaLanguageVersion.of(v)` and `jvmToolchain(v)` read `v` from its definition in the same file, taking the Gradle property it reads from `gradle.properties` or else its default (`def v = hasProperty('p') ? getProperty('p') : '25'`, `val v = findProperty("p")?.toString() ?: "25"`, `providers.gradleProperty("p").getOrElse("25")`, `val p: String by project`). Only regular `gradle.properties` files are read.
- When Gradle fails in a Java source scan because no JDK matches its toolchain and another cdxgen Java image has that JDK, the dependency step runs once more in that image (`[INFO] Gradle asked for Java N; rerunning in <image>`), in the CLI and in the web UI. Not when `CDXGEN_JAVA_IMAGE` names the image, when the Gradle wrapper cannot run on that JDK, or when the image is not here and `SBOM_PULL=never`. An absent image is pulled with its progress shown, and `SBOM_PULL=always` pulls it first. If the second run leaves no SBOM, the first result is kept. `scan-sbom.sh --ui`, the Windows launcher and the desktop app pass `SBOM_PULL` on to the web UI container for this.

## [v1.14.5] - 2026-11-12

### Added

- With `--security`, Go modules (`pkg:golang`) are also matched against the Go vulnerability database (vuln.go.dev), by module path and by the package paths an advisory names. Findings another engine already reports under the same CVE, GHSA or GO id are not added again. The image carries a snapshot; when it is older than `BOMLENS_GO_VULNDB_MAX_AGE_DAYS` (7) days and the scan is online, a fresh copy is downloaded for that scan, otherwise the new `go-vulndb` step is recorded as degraded. `BOMLENS_GO_VULNDB=false` turns it off, `BOMLENS_GO_VULNDB_PATH` and `SBOM_GO_VULNDB` name another export, `BOMLENS_GO_VULNDB_URL` a mirror. The engine contract is 1.4.0 (`go-vulndb` engine, `data_sources.go_vulndb`).
- A Java source scan picks the cdxgen Java image from the declared Gradle toolchain and the Gradle wrapper version: `cdxgen-temurin-java8`, `cdxgen-java11`, `cdxgen-java17`, `cdxgen-temurin-java21`, `cdxgen-temurin-java24` or `cdxgen-temurin-java25`. A wrapper older than 8.5 no longer runs on Java 21, and a Java 25 toolchain resolves. `CDXGEN_JAVA_IMAGE` names the image directly.
- `--deep-cve` adds package-style Maven CPE candidates (`<groupId>:<artifactId>`, `target_sw=maven`) and hands every CPE candidate to grype in one run.

### Changed

- `--deep-cve` updates a grype database older than `BOMLENS_GRYPE_DB_MAX_AGE_DAYS` (7) days before the match. When it cannot (offline, or the update fails), it reads the old one and records the `deep-cve` step as degraded with its age. `GRYPE_DB_UPDATE_URL` names a mirror.
- A Maven CPE derived from the groupId takes its product from the artifactId when the last groupId segment does not name the artifact (`apache:httpclient5` instead of `apache:client5`).
- The Maven pom.xml fallback leaves out test, provided, system and optional dependencies, as the resolved tree does (`BOMLENS_MAVEN_FULL_GRAPH=1` keeps them).
- A CLI source scan keeps the stage 1 log as `{Project}_{Version}_cdxgen.log`, with credentials masked, when a dependency preparation step failed.

### Fixed

- `--deep-cve` no longer stops matching five days after the deep-cve image was built.
- Go modules marked `// indirect` that are part of the build are `required`, not `optional`.
- A Gradle build that declares dependencies but whose packages cdxgen did not resolve records the `generate` step as degraded (`gradle-packages`), and a subproject named like the root project has its dependencies resolved.
- A pom.xml that Maven 3.10 refuses for a duplicate dependency declaration is resolved with the project's Maven wrapper or Maven 3.9; when no Maven reads it, the `maven-dependency-tree` step is recorded as failed.

## [v1.14.4] - 2026-11-12

### Added

- The conformance check now reports an rpm, deb or apk identifier whose namespace is not a distribution id (`pkg:rpm/examplevendor/glibc@…`) and a component version that is clearly malformed (whitespace, `key: value` shape, control characters, over 128 characters). Both warn under the default profile and fail under `skt-submission`. The accepted ids are in `docker/lib/os-distros.json`; a namespace equal to the SBOM's operating-system component or to the identifier's own `distro=` id is accepted too, and firmware, root filesystem, binary and Yocto build scans warn instead of failing.
- The conformance report has a "Suggested fixes" section (`suggestions` in the JSON) with rule-based candidates, each with its basis and confidence, and none when the answer is ambiguous. A candidate must fit the package type, and a Maven `group` candidate is medium confidence. The submitted SBOM is not changed.
- `--analyze-cpe-index` (env `ANALYZE_CPE_INDEX=true`, off by default) matches the components of a received SBOM whose `bomlens:purlSource` is `upstream-map` against the bundled CPE index. Results are labeled "CPE index (NVD, upstream table)". The web UI has a matching toggle in the SBOM analysis options.
- Experimental: `--binary-kb <path>` and `--kb-decisions <file>` add an opt-in pass to the firmware, root filesystem and binary scans that identifies components from a knowledge base built from release sources. A version is written only when exactly one release fits; otherwise the candidates are listed in `bomlens:versionCandidates`, and a result that is the newest release in the base carries `bomlens:versionMayBeNewer`. A component found inside a file that is not its own library or program carries `bomlens:linkage` and `bomlens:embeddedIn`. Nothing runs without the option and no base ships in the images. Results for small or statically linked components can be incomplete.

### Changed

- The unchecked-components list names a repository purl (`pkg:github` and similar) as `repository-purl`, apart from a component with no purl. A received SBOM (`--analyze`) gets a note that the CPE index step does not run in that mode. Counts are unchanged.

### Fixed

- The binary knowledge base pass checks the version per release series, bounds its ELF section reads, matches a component's own files by name, reports one component per release found, sorts its file walk, reports a damaged base and records the base hash.

## [v1.14.3] - 2026-10-26

### Security

- Source scans run cdxgen 13.5.0, whose language images ship Node.js 24.22.1, for CVE-2026-111497 in the Brotli decoder. The Android image and the AIBOM image move to cdxgen 13.5.0 too.

## [v1.14.2] - 2026-10-26

### Security

- The AIBOM image installs Node.js 24.22.1 and the firmware image brotli 1.2.1, for CVE-2026-111497 in the Brotli decoder.

## [v1.14.1] - 2026-10-24

### Added

- Web UI: a "Read sbom-declared.cdx.json" switch under Result quality, on by default. Turning it off skips the declaration file, as `--no-components` does.
- Web UI: a Yocto build directory scan reads `sbom-declared.cdx.json` at the root of the picked folder. Only a regular file is accepted.
- Web UI: when a declaration is refused, the Overview shows the reasons with links to view or download `_bom.refused.json`. The run stays in Recent scans with a badge and reopens on that card.
- Web UI: declared components carry a first-party or third-party badge in the Components table.

### Changed

- The image SBOM attestation in the publish workflow gives syft the runner's temporary directory.

## [v1.14.0] - 2026-10-24

### Added

- Declared components: a source scan merges components that no package manager reports, such as the product's own executables, vendor binaries or vendored sources, from a CycloneDX fragment. `--components <file>` (repeatable) names it; without it, `sbom-declared.cdx.json` at the scan target root is read when present, and `--no-components` skips that file. Each component states `bomlens:origin` (`first-party` or `third-party`). For each `bomlens:artifact` path the scan adds SHA-512 and SHA-256, the BSI TR-03183-2 file properties and a `distribution` external reference. A file that cannot be accepted stops the run with exit 1 and a message naming the component and the reason; the SBOM written so far is kept as `_bom.refused.json`. First-party components are left out of the NOTICE. See the new guide "Declaring your own components".
- A Yocto declaration can name a recipe with `bomlens:yocto-recipe`. Every package the build recorded for that recipe gets the declared supplier, licence, origin and marker, and the per-file hashes Yocto recorded are attached as nested file components.
- `--conformance-profile bsi-tr-03183-2` checks the SBOM against BSI TR-03183-2 v2.1.0: creator with a URL or email, timestamp, CycloneDX 1.6 or later, a dependency graph reachable from the product, stated completeness, and for the product and each declared component the creator, name, version, concluded licence and, for build outputs, file name, SHA-512 and file properties. Scanned components are measured on an advisory row.
- `--supplier "Name <url-or-email>"` and a Product supplier field in the web UI write the product supplier. `--sbom-author "Name <email>"` records the email.
- An SBOM read from a Yocto build directory is stamped like a generated scan: `--sbom-author`, `--supplier`, `--license`, the tool entry, lifecycle and an image root that depends on every installed package. `SPDX_PACKAGE_SUPPLIER` set in the build is read as the package supplier.

### Changed

- `--license` accepts an SPDX id, a `LicenseRef-` name or an SPDX expression and writes it in the CycloneDX field that takes it. An explicit `--license` replaces the root licence the generator read, as `concluded`. Free text such as `Proprietary` is refused before the scan starts, with the `LicenseRef-` name to use.
- `--conformance-profile skt-submission`: first-party components added by this scan's declaration step, with a supplier and a SHA-512, are exempt from the purl requirement and are listed by name.
- Compositions list the refs their aggregate applies to.
- Web UI: status badges sit under the CVE id, toolbars share one height, the dark theme uses a quieter selected fill and stronger borders, text links are underlined, the licence list shows the top 20 with a show-all toggle, met G7 checks on the Models page are folded, and licence conflict and model assessment reasons are shown in the UI language.
- The AI model guide states the current regulation crosswalk counts and the regenerated Aether-7B sample figures.

### Fixed

- Yocto 6.x SPDX 3.0 image documents gave no licences and no VEX judgements. Licences now fall back to the declared licence, judgements on a recipe apply to the packages it generates, and `software_packageUrl` becomes the component purl.
- A static read (`--detection static`) of `yarn.lock` or `uv.lock` listed the project itself as a component.
- A nested fold in the web UI looked open when only its parent was open.

## [v1.13.9] - 2026-10-20

### Added

- A root filesystem folder with no package database (apk, dpkg or rpm) is identified by binary signature with the firmware image when that image is present, and gives the same result and version template as the firmware file it came from. `--firmware` takes a folder holding an unpacked image as well as a file. The folder is copied for the scan and mounted read-only.
- A Yocto build directory scan writes a conformance check report for the SBOM it produces. The SBOM records `bomlens:scanMode` `YOCTO`, and `--conformance-profile skt-submission` judges it the way it judges a firmware scan.

### Changed

- Without the firmware image, the warning for a root filesystem with no package database names the image to pull instead of suggesting `--firmware`.
- `--firmware` with a Yocto build directory is refused with a message that says the build records are read instead.

## [v1.13.8] - 2026-10-20

### Added

- The Overview opens with "Items to check first" (known exploited vulnerabilities, and Critical or High findings that have a fix), and the links to the other sections moved to the end of the page.
- The Licenses section has a card that lists what each license in the scan asks of you when you redistribute (keep the notice, state changes, disclose source, share alike), for 47 well-known licenses.
- The Vulnerabilities table has a "No fix yet" preset view next to "Fix available", so findings with no published fixed version can be listed on their own.
- A GitHub URL scan in the web UI takes an optional branch, tag or commit, as `--branch` does on the command line. A commit id falls back to a full clone and a checkout. A re-scan fills the field from the earlier scan.
- `CITATION.cff`, so GitHub offers a "Cite this repository" entry.
- The release verification guide has a Windows section: the PowerShell commands that download the installer, verify the signature on its checksum file and compare the installer's hash.
- `--exclude <path>` leaves a path out of a source scan (repeatable), and the web UI has a matching "Paths to leave out" box for source scans. The scan runs on a tree without the excluded paths, so the build, the license scan and the file tree all skip them. A re-scan fills the box from the earlier scan.

### Changed

- The Overview is titled with the project name and version instead of "Overview". The Needs attention card, the upgrade bundle card, the active sidebar row and the model quotation no longer have a coloured bar on their left edge. The Overview links open the Vulnerabilities table on the same set of findings as the number they sit next to: a new "Critical and High with a fix" view backs the fixable count.
- On a wide window the results use the space. The Components, Dependencies, Source tree, Vulnerabilities tables and the Scan management list take the whole width and grow in height with the window, and the Artifacts section shows three columns. From 1536 px up the Overview, Licenses and Conformance check sections put a narrow column beside the main one (risk distribution and section links, license obligations, summary and filters). Below that width the sections look as before.
- The default button's hover colour is darker, so its white label keeps 4.5:1 contrast while hovered.
- The medium-severity amber and the success green are darker in the light theme, so bars, dots and progress fills reach 3:1 against the page (they were 2.8:1 and 2.4:1). A new check, `npm run token:contrast`, fails when a text color falls under 4.5:1 or a fill color under 3:1 in either theme. The web UI reference has an Accessibility section that lists what is measured and what is not.
- The risk report (Markdown and HTML, English and Korean) now says when the scanned source stated version ranges and shipped no lock file: the versions in the SBOM are what a fresh install resolved on the scan day, and the vulnerability counts were measured against them. Before, only the web UI and the SBOM property `bomlens:source:versionPinning` said so.
- The README says which Docker engines the desktop app works with on Windows: Rancher Desktop or Docker Desktop, not WSL2 + docker-ce (CLI only).
- The conformance check flags a top-level component name that is a fixed value instead of a product name (`.`, `..`, `/` or `/scan`): it fails under `--conformance-profile skt-submission` and warns under the default profile. The supplier SBOM guide now lists what the check does not cover.

### Fixed

- The input fingerprint of a scan is computed over files in sorted order, so the same input gives the same fingerprint on every filesystem.
- The top-bar search field is wide enough to show its placeholder.
- The New scan form shows an inline error for a branch, tag or commit and for excluded paths the server would refuse, and its hints are tied to their inputs. The outbound license and SBOM author fields use the shared input style, so their focus ring matches the rest of the form. The License obligations card tells screen readers how many components each license has and whether the list is expanded. The medium-severity and success tint backgrounds follow the darker light-theme fills.

## [v1.13.7] - 2026-10-17

### Upgrade note

- A source scan reads a lock file instead of building when one covers the whole tree: `--detection auto` is the default (`--detection build` is the old behaviour, `DETECTION=build` in the environment does the same). Only a `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock` or `gradle.lockfile` counts, with no manifest below the root (a workspace is built: its members' dependencies would come into a static read) and no manifest under a folder that is left out of the scan. On the benchmark's lock-file projects and on a real package-lock.json with 38 development dependencies the static SBOM has the same components and the same licenses as the built one, in 4 to 5 seconds instead of 11 to 21, and no cdxgen language image is pulled. The licenses a lock file does not carry come from the package registry, so `--byte-stable` and `FETCH_LICENSE=false` keep the build. The SBOM says which way it was made (`bomlens:detection`, `bomlens:detection-source`). If reading the lock file fails, `auto` builds. A project with no complete lock file is built as before. The image's own source scan (`MODE=SOURCE`, which the web UI and a CI job that runs the image directly use) reads a covering lock file the same way, with no Docker socket, so a runner without Docker can use it (`DETECTION=build|static|auto` in the environment; the CI guide has a GitLab job). In a direct run the `--fail-on` verdict is the `*_gate.result` file, not an exit code.
- The CLI and the web UI keep Trivy's vulnerability database in a host folder by default (`~/.cache/bomlens/trivy`, `%LOCALAPPDATA%\bomlens\cache\trivy` on Windows; about 1.5 GB) instead of downloading it inside the scan container on every scan. A scan with the security report is 15 to 25 seconds shorter after the first one. Set `SBOM_TRIVY_CACHE=` (empty) to download on every scan as before, or point it at another folder. The engine contract and the plan format are unchanged.

### Changed

- The web UI's source scans use the same package caches as the CLI: `scan-sbom.sh --ui` mounts the Maven, Gradle, Cargo, Go, pip and npm cache folders into the UI container, which the cdxgen container of each source scan inherits. Before, a UI scan downloaded everything again (a small Rust project took 29 s the first time and takes 12 s after).
- The CLI keeps the package downloads a source scan repeated every time in folders under the BomLens cache (`cargo/registry`, `go/mod`, `go/build`, `pip`, `npm`, beside the Maven and Gradle ones that were already there), instead of in the throwaway scan container. On a small Rust project the dependency step took 30 s and now takes 13 s from the second scan; Go, Python and Node projects with few dependencies change little, larger ones save the downloads. The folders can be deleted at any time. The web UI's source scans and the engine contract are unchanged.
- Scans that share the cache folder keep Trivy's per-scan layer cache in memory, so several scans can run at once. Before, a second scan opening the same cache file at the same time failed with "cache may be in use by another process" and its security report was incomplete.

### Added

- Two documentation pages: [Verify a release](docs/guides/verify-release.md) (the cosign commands for the release checksum file, the container image and the SBOM attached to it as a signed attestation, run against a real release) and [What BomLens does not do](docs/concepts/limitations.md) (the limits we know about), in English and Korean, linked from the README and SECURITY.md. The CI guide has a GitLab job that runs the scanner image as the job image where there is no Docker.
- The New scan form has "Read a lock file instead of building" (on by default) for a source scan. Turning it off sends `detection=build`, the web UI's `--detection build`. The choice is kept with the scan, so a re-scan refills the toggle.
- The web UI's Overview says "Read from the lock file (package-lock.json), no build" for a scan that read a lock file instead of building, so the speed and what the dependency list rests on are not a surprise. A scan that built says nothing.

### Fixed

- The pattern that masks `user:password@` in a URL took time proportional to the square of the input on a long line full of colons with no `@` (16,000 colons took two seconds); it is now linear and masks the same strings. The web UI reads a query-string key such as `__proto__` as data, the third-party notices build step reads a license file without checking it first, and a test anchors the URL it matches. All four were reported by code scanning.
- A license written as an SPDX expression was classed `uncategorized` even when every term was known: 77 of the 98 crates of a Rust project (`MIT OR Apache-2.0`) read as needing a license decision. The license class of an expression is now the strongest of its terms (a copyleft branch of an OR still shows, because the class is a warning; the conflict verdict still takes the best branch of an OR), `<permissive id> WITH <exception>` stays permissive, a single `/` between two ids reads as OR, and Unicode-3.0 and Unicode-DFS-2016 are permissive. A string that is not an expression, such as `GNU General Public License v2 or later`, is read whole as before.
- The license conflict verdict reads a parenthesised expression (`(MIT OR Apache-2.0) AND Unicode-3.0`, `A AND (B OR C)`) with AND over OR, where it used to answer `unknown`. An expression it cannot parse (an unbalanced parenthesis, an operator in the wrong place) is still `unknown`.
- When the dependency resolver failed and the manifest-only fallback found no component, the CLI no longer says the SBOM holds "direct dependencies only". It says the fallback found none, that the SBOM does not list the project's dependencies, and that a dependency file with fixed versions is what the fallback can read.

## [v1.13.6] - 2026-10-17

### Upgrade note

- The titles of the HTML reports and the Korean names of the rail groups changed to the interface's glossary terms. File names, JSON fields, the artifact list and the engine contract version are unchanged.

### Added

- The web UI's Help menu has Getting started, Keyboard shortcuts and What's new in this version; `?` outside a text field opens the shortcut list. An empty scan list links to an example result next to the New scan button.
- The New scan form groups the options by purpose (Result quality, Output format, External transfer), marks each option that sends data off the machine (the SCANOSS lookup and the server upload) the same way, and keeps the scan button pinned below the scrolling settings. The Licenses section's "not checked" notice has a button that opens the form on the outbound-license field; the command-line form of the advice is folded below it.
- The result screens have a compact header with a summary strip, an "Items to check first" card (a reference order, not a ranking), a skip link, per-package upgrade bundles in the vulnerability table (the single upgrade that resolves the most CVEs), shareable preset views, a row density switch, and a tree view that opens first for dependency graphs of more than 60 packages (it was 150). Package groups of a long list start open only for the first three; a short list (five or fewer) starts open.
- The desktop app's start screen shows start-up as three steps with download progress and a next action when one fails.
- The demo has a second version of one project, so its Overview shows the comparison with the earlier version, and its start strip links there. A demo-mode check keeps every screen free of sideways scrolling at 390px and the demo free of axe violations.

### Changed

- A scan that ends without a requested artifact closes with the heading "Analysis finished with errors" (the exit code stays 0), and the web UI launchers open the browser only once the server answers.
- When an npm project's SBOM has 0 components because the project declares only development dependencies, the warning says the lock file was read and names `BOMLENS_NODE_FULL_GRAPH=1` to list them.
- One set of design tokens (`docker/shared/bomlens-tokens.css`, checked by `npm run tokens:check`) drives the web UI, the four HTML reports, the documentation site and the desktop start screen. Brand red is limited to the primary button, the logo and the focus ring; roles (severity, license class, status) have their own colours, each also carries a shape so colour is never the only signal, and selection and focus are separate states. The font sizes follow an eight-step scale.
- The reports use the same terms as the interface: "Open-source risk report" and "Conformance check report". They print cleanly, show times in a readable form, and the build fails if the image lacks the token file. Zero colour-contrast findings in the four reports is enforced in CI.
- The Korean rail groups are named 구성 정보 and 규정 준수 (they were 인벤토리 and 컴플라이언스), and the Korean pipeline diagrams and training slides use the glossary terms.
- "Needs attention" no longer repeats a failed conformance check that "Items to check first" already lists.
- The documentation site uses the app's fonts, links and buttons, and its build now runs axe over representative pages in both languages and both colour schemes.
- The demo data is recaptured from this code; a source scan shows its path inside the repository instead of the capture machine's.
- `@electron/asar` is a declared, pinned dev dependency of the desktop package.

### Fixed

- Hidden text no longer extends the web UI's scrolling content area, which let the page scroll into blank space.

## [v1.13.5] - 2026-10-16

### Upgrade note

- In a `MODE=PLAN` plan, stage 1's `env` also sets `GOPATH=/tmp/sbomhome/go`, `GOMODCACHE=/tmp/sbomhome/go/pkg/mod` and `GOCACHE=/tmp/sbomhome/go-build`, so `go mod tidy` runs when stage 1 has a read-only root filesystem and only `/tmp` writable (before, it failed on `mkdir /go/pkg`, `go-mod-tidy` was recorded as `failed` and the run read `succeeded_degraded`). A Go toolchain that `go.mod` asks for is downloaded into `GOMODCACHE`. The CLI and the UI's scan set the same variables for stage 1. The engine contract version is unchanged: it is an additive `env` entry, like `MAVEN_OPTS` and `cache-maven` in v1.13.3, and no field, step or role changes.
- Under `--conformance-profile skt-submission`, the "No upstream purl" row (`upstream-purl`) is no longer required: it still lists the versioned components without an upstream purl, as a warning, and no longer makes the result `fail`. For a firmware, root filesystem or binary scan, the name+version, PURL coverage, `pkg:generic` and transitive-dependency rows also warn instead of failing on what the "Version needed" and "No upstream purl" rows cover; none of them is relaxed while any component has neither a version nor a reason, or for an SBOM that lists no package. These scans now record `bomlens:scanMode` (`FIRMWARE`, `ROOTFS` or `BINARY`) in `metadata.properties`, and `--analyze` relaxes the same rows only for an SBOM that carries it, saying so in the report summary (`submissionJudgedAs` in the conformance JSON). Source scans, other SBOMs under `--analyze`, including firmware SBOMs from earlier BomLens versions, and the default profile are judged as before. A caller that reads the overall result of a firmware submission sees `pass` where it saw `fail`.
- An SBOM read from a Yocto build's records (a Yocto build directory, its SPDX or its manifests) now gets the upstream repository PURL step that firmware, root filesystem and binary scans already had: components that had no PURL get `pkg:github/...` or `pkg:gnu/...` with `bomlens:purlSource=upstream-map`. Set `ENRICH_UPSTREAM_PURL=false` to keep the earlier PURLs. A build that published SPDX 2.2 also gets, with `--security`, the CPE index match, so the security report lists the CVEs matched from Yocto's CPEs where it listed none. SPDX 2.2 does not record which CVEs a recipe patched, so these can include CVEs the recipe already patched; an SPDX 3.0 build and the manifest reader keep Yocto's own verdicts and are not matched again.

### Added

- `--component-versions` takes an optional third column, `reason`: `own-code`, `not-open-source` or `version-unknown`, for a component the supplier has no version to give. The component stays in the SBOM without a version and carries `bomlens:versionReason`. Under `skt-submission` the "Version needed" row fails only on components with neither a version nor a reason and lists the explained ones with their reason (`explained` in the conformance JSON, "Explained by the supplier" in the reports and the web UI), also under `--analyze`. Two-column files are read as before. Any other reason value refuses the file with the line number; a row with both a version and a reason applies the version and warns. The template `<Project>_<Version>_component-versions.template.csv` now has the header `name,version,reason` and explains the three values.
- The upstream PURL step matches a component by the name of what it was built from as well as its own: the Yocto recipe (`bomlens:yocto:recipe`, now also written by the SPDX 2.2 reader), the OpenWrt source package (the last part of `syft:metadata:source`, so `libmbedtls12` is read as Mbed TLS and `ip-full` as iproute2), and the product of a CPE whose vendor is `*`. OpenWrt's toolchain packages (`libc`) and kernel module packages (`kmod-*`) are left alone.
- The upstream PURL table covers OpenSSL 3.x, jansson, json-c (0.13.1 to 0.19), libbpf, iproute2, musl and util-linux.
- A component the table does not cover at all gets a PURL from its source address (`bomlens:sourceUrl`, written by the Yocto SPDX 2.2 reader) when the address states the release of the component's version: a GitHub release asset or tag archive, or a GNU release.
- The CPE index match reads a 2.3 CPE whose part is `*` as an application, and looks one whose vendor is `*` up by product alone, across every vendor, as Yocto's own cve-check does. New images index the product column for that lookup.

### Changed

- The web UI says what a vulnerability's package status means: a status of "fixed" reads "Fix available" in a neutral tone, since a fixed version is published but the installed one is still affected until it is upgraded. Green stays for states that really mean resolved. Notices about what a scan did not cover (components that could not be checked, kernel advisories left out of the counts) use a neutral notice box instead of the red one.
- Counts are grouped by thousands in the interface language (`60,123`), and `<html lang>` matches the interface language from the first render.
- One set of terms across the interface, kept in `docker/web/frontend/src/locales/GLOSSARY.md` and enforced by `npm run i18n:check`: "Conformance check" (적합성 검사), "Artifacts" (산출물) for what a scan writes, "Build artifact" (빌드 산출물) for the New scan input category, "Re-scan" (다시 스캔). License classes keep their English names and carry a plain-words hint in the interface language.
- The advanced option selects stay inside the settings card. In the read-only demo, the scan list opens with a start-here strip, long scan names are shortened in the middle, the list becomes stacked rows on narrow screens, and the model information questions open (only their last step, starting a scan, needs a server).
- Documentation: the home page leads with the live demo and a short subtitle, the home screenshot is per language at the current release, Korean pages have their own share title, description and image, and the language switch now keeps the page you are on. The install guides use a shallow clone and say what the first run downloads and how long the web UI takes to answer. `scan-sbom.sh` says what to do next for a missing Docker, an unreachable engine and an unknown option, and warns when a `--target` that looks like a path is treated as an image name; `check-setup.sh` no longer reports a stopped engine as a missing Docker.

### Fixed

- The risk report of an AI model or dataset scan left the model or dataset itself out of the license count and the license classification, so a model with no dependent dataset read as 0 licenses. Its own license is now counted; source and image scans still leave their own project out.

## [v1.13.4] - 2026-10-15

### Fixed

- Normalizing a firmware or root filesystem SBOM with tens of thousands of components could take hours: the step that folds the `file` entry syft writes for an identified binary into that binary compared every file entry with every component. It now looks up only the binaries filed under the same file name, with the same result (a 60,000-component SBOM went from several minutes to about a second in this step).
- A firmware, root filesystem or binary scan that reports a project both as the operating-system component and as a package or binary of the same name and version, as syft does for BusyBox (`os:busybox@1.35.0` and the classified `busybox` binary), gave both the same upstream repository PURL, so the SBOM listed that PURL twice. The PURL now goes to the package or binary only; the operating-system component stays, without it. An operating-system component with no such package still gets the PURL.

## [v1.13.3] - 2026-10-14

### Upgrade note

- Firmware, root filesystem and binary scans now give a component identified with no package PURL (none, `pkg:generic` or `pkg:opkg`) the upstream source repository PURL when it is in `docker/lib/upstream-purl-map.json`, for example `pkg:generic/openssl@1.0.2h` becomes `pkg:github/openssl/openssl@OpenSSL_1_0_2h`; the replaced one is kept in `bomlens:originalPurl`. A tool that joins these scans with an earlier BomLens SBOM by PURL sees these components as new once. Set `ENRICH_UPSTREAM_PURL=false` to keep the earlier PURLs. The engine contract counts this as a minor change: the version rules now name package PURLs.
- A step that failed while the SBOM was generated, and was until now recorded only in the SBOM's `bomlens:pipeline-step-failed` (a resolver step in build-prep such as `go-mod-tidy`, `cargo-lockfile` or `npm-production-set`, or a firmware syft pass), now makes `run.status` in `bomlens-result.json` read `succeeded_degraded` instead of `succeeded` (engine contract 1.3.0). This is common in offline scans, where the resolver steps cannot reach their registries; a caller that treats `succeeded_degraded` as a failure will see more of them.
- Stage 1 no longer writes into the user's `~/.m2` or `~/.gradle`. The CLI used to mount them read-write into stage 1, which runs as root; it now mounts BomLens's own cache folders, `${XDG_CACHE_HOME:-~/.cache}/bomlens/m2` (`.m2`-shaped, with the Maven repository in `repository/`) and `.../bomlens/gradle` as the Gradle user home (`%LOCALAPPDATA%\bomlens\cache` on Windows), and hands what it wrote there back to the host user. `~/.m2/settings.xml`, `~/.m2/settings-security.xml`, `~/.gradle/gradle.properties`, `~/.gradle/init.gradle`, `~/.gradle/init.gradle.kts` and `~/.gradle/init.d` are mounted read-only when they exist, so mirrors, proxies and init scripts still apply. The first scan after the upgrade fetches the Maven and Gradle files again into those folders.
- In a `MODE=PLAN` plan, stage 1's `env` sets `MAVEN_OPTS` to `-Duser.home=/tmp/sbomhome -Dmaven.repo.local=/tmp/sbomhome/.m2/repository` (it was `-Dmaven.repo.local=/tmp/sbomhome/.m2`), and the `cache-maven` mount's `target` is `/tmp/sbomhome/.m2` (it was `/root/.m2`). The role keeps its meaning, a `.m2`-shaped folder that holds `repository/` and, if the engine wants one, `settings.xml`, so an engine's existing cache fits as it is, at the new path. Six optional read-only mounts are new, at paths under `/bomlens-settings` outside the cache folders: `maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script` (`init.gradle`), `gradle-init-script-kts` (`init.gradle.kts`) and `gradle-init` (`init.d`); a mounted `maven-settings` is used in place of the cache's `settings.xml`, and the Gradle ones are meant to be used with `cache-gradle`. Mount caches of the engine's own as `cache-maven` and `cache-gradle`, not a user's `~/.m2` or `~/.gradle`: stage 1 writes there as root, and gives the files to `HOST_UID`/`HOST_GID` when they are passed. An engine that runs the plan as written needs no change. One that set the stage 1 environment or the mounts itself with the earlier values should take the new ones: with the earlier `MAVEN_OPTS` stage 1 does not fetch the Maven dependency jars, only logs that it skipped them, and the Maven components come out without hashes; with the earlier `cache-maven` target the cache is not used and Maven does not read its `settings.xml`. When the jar fetch reports an error and none of the jars it resolved is in the local repository, stage 1 records the failed step `maven-dependency-jars`, so `generate` reads `degraded`.
- For a program that runs this image as its scan engine: `vulnerabilities.all` (`_security.json`) no longer lists a finding under a distribution advisory number such as `DLA-4792-1` or `SUSE-SU-2024:0002-1`. It is listed under the CVE the advisory names, with the number in that CVE's `VendorIDs`, or, when the advisory names none, moved to a new top-level `Advisories` list that is not counted. A `NSWG-ECO-...` entry that names a CVE is listed under that CVE in the same way, and a lower-case `ghsa-` id is written in upper case. Whenever this changes the report, `vulnerabilities.trivy` points to `_security_trivy.json`, Trivy's result as it came, even when no other engine added results; before, it pointed to `_security.json` in that case. Read the path from the manifest's `outputs` rather than assuming it. The engine contract version is unchanged: the output roles keep their meaning and `Advisories` is a new optional part of the file.

### Added

- The execution plan's `generate` stage has `input_fingerprint`: a sha256 over the whole source tree (every file and its execute bit, except any `.git`), the files stage 1 runs from BomLens, the stage 1 and BomLens image digests and the stage 1 settings, with whether the result can be reused and why not (`no-lockfile`, `unpinned-versions`, `registry-resolution`, `unsupported-ecosystem`, `plan-unsupported`, `unhashable-input`, `unknown-stage1-image`, and `stage1-degraded` in the result manifest). A caller that kept an earlier stage 1's SBOM with the same value may skip stage 1; stage 2 always runs. The result manifest's `generate` step carries the value stage 2 computes again from the source, with `plan_mismatch` when it differs from the plan's, `reused` when the caller passes `BOMLENS_STAGE1_REUSED=1`, and `reuse_unsafe` when that reuse was not allowed. Engine contract `1.3.0`.
- `IMAGE` mode reads the image again by the digest syft read (`<repository>@sha256:...`) for Trivy's Debian package licenses and the file view, so a tag that moves during the scan cannot give them a different image. A registry read uses the platform manifest digest, a Docker daemon read the repository digest; an archive is read as it is, and when no digest can be resolved (an image built locally and never pushed) the reference is used as given, with a warning. When syft cannot write the record the digest comes from, the scan goes on without it. An image name starting with `-` is refused, by the CLI and in `IMAGE` mode, since the scan tools would read it as an option. The result manifest records the image read in `input.image`: `reference`, `source` (`registry`, `daemon`, `unknown`, `archive`, `other`), `digest` (`null` when not resolved), `platform` (`os/architecture[/variant]`) and, for a registry read through an image index, `index_digest`. Engine contract `1.3.0`.
- A directory `--target` that is not a source tree (no manifest, lockfile, build file or `.git` at its top level) and directly holds one root filesystem or one firmware image, such as a release `images/` folder, is scanned as that root filesystem (`ROOTFS`) or image (`FIRMWARE`), with a notice naming the path. A file counts as a firmware image by a firmware or filesystem signature, or by an extension used for firmware (`.bix`, `.trx`, `.chk`, `.dlf`, `.ubi`, `.ubifs`, `.squashfs`, `.sqsh`, `.rom`, `.fw`, `.jffs2`, `.cramfs`); `.bin` and `.img` count only with the signature. A folder with executables, shared libraries, `.asar`, `node_modules`, model weights or tokenizer files at its top level, or with more than 20 top-level files, such as an unpacked desktop app, a model snapshot or a build output staging folder, is scanned as source. Several such entries stop the scan with the `--target` to use for each. `--as-source` scans the folder as source as before. When the chosen root filesystem has no package database, the warning lists the files over 1 MiB beside it (at most five) as `--target "<file>" --firmware` commands.
- `.bix` firmware image files are recognized as firmware and routed to `FIRMWARE` without `--firmware`.
- Firmware, root filesystem and binary scans add the upstream source repository purl (`pkg:github/<owner>/<repo>@<tag>`, `pkg:sourceforge`, `pkg:gnu`) to components identified with no purl, a `pkg:generic` one or a `pkg:opkg` one, so tools that look components up by purl can identify them. The table, `docker/lib/upstream-purl-map.json`, covers BusyBox, curl, OpenSSL 1.x, OpenSSH, Linux, zlib, U-Boot, Net-SNMP, ncurses, net-tools, libxml2, SQLite, glibc, Dropbear, Mbed TLS, Python, Boa and readline, each with the release tag form of its repository (`busybox 1.22.1` becomes `pkg:github/mirror/busybox@1_22_1`; a Linux or glibc `5.4.0` takes the `5.4` tag). A name not in the table keeps its identifier. The version, CPE and evidence are kept; the new purl is marked `bomlens:purlSource=upstream-map` and a replaced one is kept in `bomlens:originalPurl`. `ENRICH_UPSTREAM_PURL=false` turns it off.
- `--component-versions <file>` takes a CSV file (`name,version`) with the versions of components a firmware, root filesystem or binary scan found without one. A version the scan read is kept and a warning shows both; a name the scan did not find is added as a supplier-declared component (`bomlens:identifiedBy=supplier-declared`), and a filled version is marked `bomlens:versionSource=supplier-declared`. These scans list the components still missing a version on the console, counting a placeholder `UNKNOWN` as missing, and write them to `<Project>_<Version>_component-versions.template.csv` in the same format; a name the format cannot hold is listed on the console only. Rows left empty are skipped. A refused file fails the `component-versions` step, and the scan writes its files without those versions and exits 1 with the reason.
- The `skt-submission` conformance profile adds two required rows, "version needed" and "no upstream purl", that list the components behind each failure, accepts `pkg:sourceforge` and `pkg:gnu` as purl types, and states in the summary (and `submitFile` in the JSON) that `<Project>_<Version>_bom.json` is the one file to submit. Under `--analyze` the two rows say to ask the supplier for a corrected SBOM.
- Root filesystem and binary scans with `--security` match the CPEs of components that have no package PURL (none, `pkg:generic`, or a source repository PURL such as `pkg:github`) against the NVD CPE index, as firmware scans do. A binary syft identifies by its version string, such as OpenSSL or BusyBox in an embedded root filesystem with no package database, now gets its CVEs. The index (`cpe_match.sqlite`, about 146 MB) is built into the base image and the images built from it, so the match works offline; `--build-arg SBOM_CPE_INDEX=false` leaves it out. The step is `match-cpe` in the result manifest, with `offered`, `components` and `cves` counts. Where cve-bin-tool is not installed, versions are compared with a letter release as later than its base version (`1.0.2 < 1.0.2h < 1.0.2i < 1.0.3`, `6.2 < 6.2p2`), a pre-release word (`rc`, `beta`, `alpha`, `pre`, `dev`) as earlier (`2.0.0rc1 < 2.0.0`), and trailing zero components as equal (`1.0` = `1.0.0`). A component with no version is matched with its CPE's version.
- The security report lists the components no check could reach, with the reason (`no-version`, or `no-identifier` for no package PURL and no matched CPE), under "Components that could not be checked", and `_security.json` keeps them as `UncheckedComponents`. A version in the component's CPE counts as its version, and the recipes of a Yocto build whose cve-check judgements were read (`_yocto_vex.json`) are not listed. The risk report's vulnerability section names them too, in English and Korean.
- `--spec-version 1.7` (or `CYCLONEDX_SPEC_VERSION=1.7`, or the web UI's CycloneDX version option) writes the SBOM as CycloneDX 1.7. An SBOM that reaches the last step at 1.4, 1.5 or 1.6 is labelled 1.7 there, `$schema` included, and a 1.4 or 1.5 property without a name (required from 1.6 on) is removed; 1.3 and older keep their version. The default stays 1.6, and AI model and dataset SBOMs are always 1.7. A Dependency-Track server older than 4.14.4 or 5.1.0 refuses a 1.7 SBOM with HTTP 400. When the server's `/api/version` names such a version, or none, the upload is sent once more as a 1.6 copy, in which a license list that mixes licenses and an expression is rewritten in a form 1.6 allows and the fields only 1.7 has are removed; the saved SBOM stays 1.7. If the copy is refused too, both responses are printed. NOTICE, the security report, the conformance check and the web UI read either version.
- A component without a supplier gets one from its own package metadata: the publisher (a Maven POM's organization, an npm publisher), its authors (PyPI, RubyGems, Composer) or the older author field, with email addresses and URLs removed wherever they appear (`Jane Doe jane@example.org` gives `Jane Doe`, `Bob <b@x.org>; Carol <c@y.org>` gives `Bob; Carol`); parentheses that hold anything else, as in `Example (Holdings), Inc.`, are kept. `bomlens:supplierSource` names the field used. Nothing is guessed. Distribution and firmware packages (`pkg:deb`, `pkg:rpm`, `pkg:apk`, `pkg:alpm`, `pkg:opkg`, `pkg:generic`) and operating-system components are not given one, and a supplier SBOM under `--analyze` and the output of `--merge` are left as written.
- `--reachability` (and the web UI's Go reachability option): for Go source and Go executables, govulncheck judges whether the code each Go advisory names is reached (the source's call graph, run in the Go image of stage 1 for each Go module in the tree, up to 20, and for GOOS linux, darwin and windows, or the executable's symbols). An advisory reached in any module or on any GOOS counts as reached. The modules are those the SBOM reads. A GOOS a module does not build for is left out and named in the VEX; a module that builds for none of the three is not judged, the modules its `go.mod` requires get no `not_affected` from the others, and the step is `degraded`. Code built only under a custom build tag, or called only from tests, is not covered, and the VEX says so. Judgements are written to `{Project}_{Version}_reachability.cdx.json` as a CycloneDX VEX: `not_affected` with `code_not_present` or `code_not_reachable`, or `exploitable` with the call path. The security report and the web UI mark each finding (`bomlens:reachability` in `_security.json`), list the unreachable ones in their own section and leave them out of the totals, as the risk report and `--fail-on vulnerability=` do. The step is `reachability` in `bomlens-result.json`; without access to the Go vulnerability database it is skipped (`unavailable`). The scanner image now carries a pinned govulncheck.

### Changed

- Bundled tools are updated: Trivy 0.75.0, syft 1.54.1, grype 0.120.1 (deep-CVE image), cdxgen 13.3.0 (language images, digests and the AI SBOM image) and docker CLI 29.9.0.
- Components named net-snmp, ncurses, readline, dhcpcd or quagga (and their `lib` names) get a CPE from `docker/lib/cpe-name-map.json`, so a firmware, root filesystem or binary scan matches their CVEs once they have a version.

### Fixed

- With only `SBOM_SCANNER_IMAGE` set to a BomLens image under a registry path, `--deep-license` now runs on `bomlens-deep-license` with the same registry path and tag instead of the scanner image, which has no scancode. The firmware, AI SBOM and deep-cve images follow it the same way, in the CLI, the desktop app and the web UI started with `docker run -e MODE=UI`. A short local name such as `sbom-scanner:local` and a version tag before 1.13.2 keep the earlier defaults. A digest-only reference gives the opt-in images `:latest` (the app's own version in the desktop app), and each `SBOM_*_IMAGE` still takes precedence; the desktop app treats an empty one as unset. The desktop app now pins the deep-cve image to its own version too.
- The result manifest now records `generate` as `degraded` (reason `failed`, the failed steps named in `detail`) when a step inside generation failed and was recorded only in the SBOM's `bomlens:pipeline-step-failed`, such as a firmware syft pass or a resolver step in build-prep, so the run reads `succeeded_degraded` instead of `succeeded`; in a `POSTPROCESS` run the same stage 1 also gets `stage1-degraded` in `input_fingerprint.reasons`. The label of a post-process step is not counted, also when it comes from an SBOM an earlier run left (a reused stage 1), and `ANALYZE` and `MERGE` do not read the labels of the SBOMs they are given. When a firmware syft pass failed and the amd64 image ran under emulation on an ARM host, `detail` says so, and on an arm64 host names the `linux/arm64` image to use.
- A firmware scan tries a failed syft pass once more, except one that ran out of its time limit (exit 124) or was killed, as for running out of memory (exit 137). When the amd64 image runs under emulation on an ARM host, syft runs with `GOGC=off`, `GOMEMLIMIT` at 75% of the container's memory limit (or of the machine's memory when there is none) and a 30-minute limit when `timeout` is installed; once a pass has failed there, the remaining passes (the extra roots) run once each. A pass that still fails says so, and on an arm64 host gives the `linux/arm64` image of the same version as an example to use instead.
- A firmware scan matched CPEs against the NVD index before the CPEs from `cpe-name-map.json` were added, so components identified by name and version, such as OpenSSH and BusyBox, were reported with no vulnerabilities. The match now runs over the final SBOM after every CPE enrichment step, once.
- The security report said "No known vulnerabilities found." when some components could not be checked at all (no version, or no package PURL and no matched CPE). It now says how many could not be checked and lists them.
- A Debian package whose copyright file names several licenses, for example `BSD-2-Clause` and `GPL-2.0-only`, could be judged compatible with a permissive product license (`bomlens:licenseConflict`, the risk report's conflict section and `--fail-on license-conflict`): the licenses were read as a choice, so the most permissive one decided. They usually belong to different files and all apply, so the least compatible one now decides, and a license with no rule makes the package `unknown`. The SBOM still lists each license as its own entry. A choice the copyright file states (`GPL-2+ or Artistic`) is also read as licenses that all apply, since Trivy lists it the same way. Several licenses on a Maven package are still read as a choice. Debian's `MIT-X11` license (on ncurses) is now classed as permissive.
- A source scan with `--deep-cve` ran its post-processing stage on the base image, which has no grype, so the grype CPE match did not run and no `_security_grype.json` was written. That stage now runs on the deep-cve image, with `NVD_API_KEY` passed by name (also when the scanner image is the deep-cve image itself; the execution plan lists `NVD_API_KEY` in stage 2's `env_passthrough`). When the image cannot be pulled (offline, `SBOM_PULL=never`), the scan goes on without the match, says so, and the result manifest records the new `deep-cve` step as `skipped` (`fallback`); an image without grype records it as `skipped` (`not_installed`). When `SBOM_SCANNER_IMAGE` is a local build (`bomlens:dev`), a version before 1.13.2 or not a BomLens image name and `SBOM_DEEP_CVE_IMAGE` is not set, post-processing stays on that image instead of mixing in `bomlens-deep-cve:latest`, with a one-line note; the step is `skipped` (`fallback`), or runs as usual when that image has grype (built with `SBOM_DEEP_CVE=true`; read from the new `com.sktelecom.sbom.deep-cve-tools` image label, or from a short container start for an image without it), also with `--deep-license`. With `--deep-license` as well, the licence scan runs first in the deep-license image and post-processing then runs on the deep-cve image, so both `_scancode.json` and `_security_grype.json` are written; the web UI does the same when it runs from the deep-license image. That licence scan stops on Ctrl+C (CLI) or a cancelled scan (web UI), and a `_scancode.json` from an earlier run is removed when it does not finish. A first pull of an opt-in image shows docker's progress with no time limit and happens once with `SBOM_PULL=always`, which uses the copy already here when the pull fails. The `deep-cve` step is `disabled` without `--security` and in a firmware or AI model scan, and the CLI no longer hands those scans `DEEP_CVE=true`, which made them `succeeded_degraded`.
- Ctrl+C (or `kill`) during a CLI scan stopped the running container but then went on to the next stage, so a cancelled source scan still post-processed. The CLI now stops the container before it removes the temporary folders, and exits with 130 (143 for `kill`). A `kill` sent to the script during a stage that runs in the foreground takes effect when that container ends.
- A binary that syft identifies by its signature, such as `openssl` in a firmware or root filesystem scan, was listed twice: once as the identified component and once as a `file` component for the same path, with no PURL and no version. The file entry is now dropped, its hashes are moved to the identified component when it has none, and references to it are removed from `dependencies`.
- A source scan no longer lists the Gradle wrapper jar (`gradle/wrapper/gradle-wrapper.jar`) as a component. The `gradle/wrapper` folder joins `.github/workflows` in the paths left out by default and recorded in `bomlens:excluded-paths`; `BOMLENS_INCLUDE_NON_SHIPPED=1` keeps it.
- Development-only components that cdxgen marks (npm, pnpm, yarn and bun development packages, uv and Poetry dependency groups, Cargo dev-dependencies, sbt, Crystal and Gleam development dependencies) are dropped, together with the dependencies only they reach, when nothing else in the dependency graph reaches them. A marker with several values counts only when every value is a development one, so a crate in both `[dependencies]` and `[dev-dependencies]` stays. A Python package that a `pyproject.toml` names in `[project]` `dependencies` or `optional-dependencies`, or in `[tool.poetry.dependencies]`, stays even when a dependency group lists it too, and no Python package is dropped when those files cannot be read, or when a `requirements*.txt`, `setup.py`, `setup.cfg` or `Pipfile` outside `vendor` and the non-shipped folders may declare production dependencies elsewhere (the log names the file), or the project has folders deeper than the 8 levels searched. A workspace member keeps what it depends on, so the dev-dependencies of a Cargo member crate and the dependency groups of a uv member stay; npm development packages are dropped even when a member lists them, since cdxgen 13.3.0 sets that marker over the whole workspace. A component the root does not reach keeps what it depends on. The dropped components are recorded in `bomlens:excluded-components`. `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1` keeps them all, and `BOMLENS_NODE_FULL_GRAPH=1` keeps the npm ones.
- A source scan no longer lists gems a Gemfile declares only in its `development` and `test` groups (a `group ... do` block or a `group:`/`groups:` option), along with what only those gems need, unless a production gem also needs them. The Gemfile is read conservatively: a condition, `gemspec`, `eval_gemfile`, a declaration over several lines, or a Gemfile.lock that names a gem the Gemfile does not leaves every gem in place, and so does another Gemfile or Gemfile.lock below the scan root or a `.gemspec` file in the project (searched 8 folders deep, skipping `vendor`, `node_modules`, `.git`, `.venv` and `venv`; a deeper folder also leaves every gem in place). The dropped gems are recorded in `bomlens:excluded-components`, and `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1` keeps them.
- When the Maven non-deployed-module filter dropped components, `bomlens:excluded-components` kept only its own entries and lost what an earlier filter had recorded there. It now keeps both.
- A source scan of a tree with no dependencies wrote a root component without a type, which fails CycloneDX schema validation. It is now `application`.
- An SBOM whose `metadata.tools` is the older flat array (CycloneDX 1.4 and before) got BomLens added to it with component fields (`type`, `publisher`), which fails schema validation. It is now added as a tool, with `vendor`, `name` and `version`.
- A CycloneDX 1.4 SBOM post-processed at the default version stayed 1.4 but got `metadata.lifecycles` and, without a tools list, a `metadata.tools` object, both of which 1.4 does not define. It now keeps its version and gets neither the lifecycle nor the object form: BomLens goes into the flat tools array.
- A binary scan no longer writes syft's own messages into the SBOM, which broke the scan when syft could not reach the network for its update check.
- Maven components in a source scan now carry hashes (MD5, SHA-1, SHA-256 and SHA-512, measured on `examples/java-maven`): the dependency jars are fetched into the local repository cdxgen reads before it runs. The CLI keeps that repository in BomLens's cache folder, so a second scan of the same project reuses the jars instead of fetching them again.
- The security report no longer lists distribution advisory numbers (such as DLA-4792-1, ELSA-... or SUSE-SU-...) as vulnerabilities. One that names a CVE, in VendorIDs or as a link to that CVE's record page, is reported under that CVE, with the number kept in VendorIDs; one that names none is listed in its own section, in Advisories in _security.json and in the web UI, outside the counts and the --fail-on gate. Other ids, such as GHSA, MAL or TEMP, stay findings. A Node.js security working group entry (NSWG-ECO-516) that names a CVE is reported under that CVE in the same way, and a lower-case ghsa- id is written in upper case.

## [v1.13.2] - 2026-10-12

### Upgrade note

- Operating system package PURLs change form to the one Trivy and the purl-spec use: a deb epoch moves from the version into an `epoch` qualifier (`bsdutils@1:2.38.1-5` becomes `bsdutils@2.38.1-5?...&epoch=1`), the `upstream` qualifier is no longer written for deb, rpm and apk (the source package stays in `aquasecurity:trivy:SrcName`), an apk `distro=alpine-3.20.10` becomes `distro=3.20.10`, and qualifiers are sorted. Trivy finds the same vulnerabilities (checked on Debian and Alpine packages). A tool that joins this scan's components with an earlier BomLens SBOM by PURL sees these packages as new once; `--merge` treats both forms as the same package. grype, which some users run on BomLens SBOMs, needs `distro=alpine-<release>` to match Alpine advisories and falls back to CPE matching on the new form.
- `--deep-cve` no longer adds grype's matches on deb, rpm and apk packages. Those packages are matched by Trivy against the distribution's own advisories; a CPE match on them reported CVEs the distribution had already patched.
- `_scancode.json` paths are now relative to the scanned tree (`src/app.js` becomes `app.js`), the same as `_files.json`; the source file viewer reads them either way.
- `--deep-license` now scans only the project's own files: dependency folders (`node_modules`, `vendor`, virtual environments), build output and tool folders are left out of `_scancode.json`, and a tree with more than 20,000 such files is not scanned. Set `BOMLENS_DEEP_LICENSE_ALL=1` to scan everything, or raise `DEEP_LICENSE_MAX_FILES`.
- A source scan now also leaves out manifests under `sample`, `bench`, `benchmark`, `demo` and `demos` folders. A project with dependencies declared only there shows fewer components than before; set `BOMLENS_INCLUDE_NON_SHIPPED=1` to keep them.

### Added

- The scan containers now get the proxy settings (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`), Trivy's settings (`TRIVY_*`, for example a database mirror in `TRIVY_DB_REPOSITORY`) and the EPSS and KEV endpoints (`EPSS_API`, `KEV_URL`) by name, and the execution plan lists them. `SBOM_TRIVY_CACHE` keeps Trivy's database in a host folder, so it is downloaded once rather than on every scan. The engine contract has a section on what a scan reaches over the network and how to turn each off or point it at a mirror.
- A Trivy database mounted read-only at `/trivy-db` (the execution plan's new `trivy-db` mount) is read as it is, with no download or update, so the post-processing stage runs with no network and a read-only root. A mount with no database fails the security step with that reason, and a database older than `BOMLENS_TRIVY_DB_MAX_AGE_DAYS` (7) days degrades it. The plan's stage 2 now turns the EPSS and KEV lookups off.
- `CDXGEN_IMAGE_PREFIX` names where the cdxgen images come from (default `ghcr.io/cdxgen/`), for a network that reaches a registry mirror but not ghcr.io. The CLI, the web UI's source scans (from `--ui`, `sbom-ui.bat` and the desktop app), the Android SDK image's build and the execution plan use it. The plan keeps the published digest, so the mirror must be a pull-through cache or a copy of every platform.
- `IMAGE` mode no longer needs the Docker socket: without it, syft reads the image straight from the registry (as in a Kubernetes job), or from an archive named with its scheme (`docker-archive:`, `oci-archive:`, `oci-dir:`), which the CLI mounts into the container. A private registry takes `SYFT_REGISTRY_AUTH_*` or a docker config file (`DOCKER_CONFIG`); the CLI passes those variables on by name. When the image cannot be read, the error now shows syft's own message.
- `BOMLENS_EVENTS=file` (or `stderr`) writes progress events as the run goes, one JSON object per line (`bomlens-events.jsonl`, `schemas/engine-event-1.json`): `run.start`, `step.start`, `step.end` with the step's status and reason, and `run.end` with the run's status. A numbered `seq` lets a reader tell a lost line; the result manifest stays the final record.
- Every scan writes `bomlens-result.json` to its output folder: how the run ended, each step's outcome (`ok`, `degraded`, `failed`, `skipped` with a reason such as `not_installed`, or `disabled` by a setting) with its time span, the tool versions, the Trivy database date, and the role, sha256 and size of each output file. It is written also when a run stops early. A step that was asked for but could not run (its tool not installed, its input over a limit, its image unavailable) makes the run `succeeded_degraded`, so a scan that skipped a requested detection never reads as a plain success. A failed Trivy scan is reported as a failed `scan-security` step, so a run whose vulnerability scan did not run is never reported as a plain success. The format, `schemas/engine-result-1.json`, is documented as the engine contract, version `1.2.0`, and checked by a new test. The scan's exit code is unchanged.
- `MODE=PLAN` writes the execution plan of a source scan (`bomlens-plan.json`, `schemas/engine-plan-1.json`): the stage 1 cdxgen image pinned by digest (`docker/lib/cdxgen-images.json`, refreshed with `scripts/update-cdxgen-digests.sh`), its arguments, mounts and environment, and stage 2. A program that runs the containers itself (a Kubernetes Job, a hardened Docker runner) runs what the plan says. When it passes stage 1's exit code (`BOMLENS_STAGE1_EXIT`), stage 2 runs the manifest-only fallback itself when stage 1 left no SBOM, as the CLI does.
- When another engine adds results to the security report, Trivy's own result is kept as `_security_trivy.json`.
- A new opt-in image, `ghcr.io/sktelecom/bomlens-deep-license`, carries scancode for `--deep-license`, for linux/amd64 and linux/arm64. A CLI source scan with `--deep-license` runs its post-process step on it and pulls it automatically (`SBOM_DEEP_LICENSE_IMAGE` overrides it; an `SBOM_SCANNER_IMAGE` you set is still used, as before). When it cannot be pulled (an offline host, `SBOM_PULL=never`), the scan runs on the base image without the licence scan, and the result manifest records the step as `skipped` (`fallback`) with the run `succeeded_degraded`. The image carries LGPL components (7-Zip on linux/amd64, intbitset, chardet 6.x); the source for 7-Zip and intbitset is in the image under `/usr/share/bomlens/sources/`, checked against pinned sha256 values at build time. `THIRD_PARTY_LICENSES.md` lists its contents.
- `--deep-license` is bounded: scancode is stopped after `DEEP_LICENSE_TIMEOUT` seconds (default 600), and each run writes to its own temporary file instead of a fixed `/tmp/scancode.json`. The result manifest records the step as `skipped` (`not_installed`, `no_input`, `too_large`) or `failed` (`timeout`).
- `--license-registry` (`LICENSE_REGISTRY=true` on the image) asks the package registry, through deps.dev, for the licence of a component that has none, and checks a component whose only licence is strong copyleft or non-commercial (GPL, AGPL, SSPL, BUSL, CC-BY-NC; `LICENSE_REGISTRY_VERIFY` changes the list). A generator that read one licence file can record a single GPL for a package the registry lists otherwise, and that reading is what blocks a release. When the registry disagrees, its answer replaces the recorded one and the old value is kept in `bomlens:license:superseded`; when it agrees (also under a deprecated id such as `GPL-2.0+`), lists a non-SPDX licence, or has no answer, nothing changes. A licence that carries its text, a url or a concluded acknowledgement is never checked, and a supplier's SBOM (`--analyze`) only has missing licences filled. Off by default; uses the network, and `LICENSE_REGISTRY_API` points it at a deps.dev-compatible mirror or proxy. The result manifest counts what was filled, replaced and confirmed, and records the step as degraded when lookups failed.

### Changed

- A Rust project's committed `Cargo.lock` is used as it is. Before, `cargo generate-lockfile` ran on every scan and moved crates to the newest compatible release, so the SBOM could list versions the project does not build with (a committed `syn 3.0.6` came out as `3.0.7`). The documentation already said the lock is resolved only when none is committed.
- deb, rpm and apk PURLs are written in the Trivy and purl-spec form (see the upgrade note), and an apk PURL with `distro=<release>` is recognized when the operating system component is filled in.
- A yarn, pnpm or bun project (no `package-lock.json`) keeps its production packages. The production-scope filter compared exact versions, but without a `package-lock.json` the production set came from npm's own resolution of `package.json`, whose newest releases differ from the project's lock, so production packages were dropped (a `yarn.lock` pinning lodash 4.17.20 left no component at all). Without a `package-lock.json` the set is now compared by name (a dev tool that shares a name with a production package is then kept). A yarn, pnpm or bun workspace root without a `package-lock.json` keeps the full graph, since the members' own dependencies cannot be resolved from the root alone.
- A Poetry project with no `poetry.lock` is scanned from the exact pins in `[tool.poetry.dependencies]` (written to a temporary `requirements.txt` that is removed after the scan). Before, it came back with no components. Ranged (`^2.0`) and table dependencies are still left out; the log counts them, and the result manifest records `generate` as degraded (`fallback`).
- A CLI source scan of a conda project keeps its `environment.yml` dependencies. The sidecar build-prep writes for them was removed by the leftover cleanup at the start of the post-process step, and since cdxgen's python cataloger is turned off when that file is parsed, the Python dependencies were missing altogether.
- A source scan that finds manifests or lock files declaring dependencies but produces no component now says so: the SBOM carries `bomlens:sbom-empty-with-manifests` with those files, the closing summary warns, and the result manifest records `generate` as degraded with the new reason `no_components`, so the run is `succeeded_degraded`.
- `--deep-license` runs only in a source scan, on the scanned tree. Before, it scanned whatever was mounted at `/src` in any mode, which in the web UI could be the server's own folder for an SBOM analysis.
- `--resolve-purl` now stops waiting at `PURL_RESOLVE_BUDGET`. Before, the budget only limited when lookups were started, so a slow repository could hold the scan far longer; identifiers that have not answered are reported as unchecked.
- The non-shipped folder list gains the singular and short spellings `sample`, `bench`, `benchmark`, `demo` and `demos`, next to the plural forms it already had.

### Fixed

- A project named `app` or `src` stopped every scan: the names scanners give a project they cannot name were refused even when the caller chose them. They are now refused only when the SBOM is uploaded (`UPLOAD_ENABLED` is not `false`), where they collide on an SBOM import platform; otherwise the name is kept with a warning.
- A Gradle project scanned with a read-only root filesystem (as an execution-plan caller runs stage 1) came back with no components: Gradle keeps its files under the account's `~/.gradle`, not `HOME`, and failed at once when it could not write there. It now uses `$HOME/.gradle` in that case; a writable `~/.gradle`, such as the CLI's mounted Gradle cache, is still used. When a source that declares dependencies yields none, the result manifest's `generate` detail now also names the resolver steps that failed.
- A Python project scanned from its `pyproject.toml` could list `pkg:pypi/unknown@latest`, linked from the project: a package cdxgen could not name in its own environment, not one of the project's. It is now left out, and the result manifest says so: `generate` counts it as `unresolved` and its `detail` names it.
- An image or root filesystem scan gave Debian packages whose copyright file is not machine-readable (libc6, libgnutls30, base-files and others) the file's hash as their license. Their licenses now come from Trivy's license scan of the operating system packages, which reads the license names, common-licenses references and license text in those files: libc6 reads `GPL-2.0-only` and `LGPL-2.1-only`, and some of Debian's short names become SPDX ids (`GFDL-NIV-1.3` reads `GFDL-1.3-no-invariants-only`). A package Trivy gives no license keeps syft's, less any hash; apk and rpm packages keep syft's licenses. The result manifest records the new `os-licenses` step (engine contract `1.2.0`); `BOMLENS_OS_LICENSES=false` turns it off, since it reads the image a second time. Firmware scans are not covered.
- The post-processing stage run as a user with no writable home (any UID, as a Kubernetes job runs it, or a read-only root filesystem) failed the `--deep-license` scan: scancode could not create its cache folder. Such a home is now replaced with a folder in the temporary directory, which also lets Trivy download its database there.
- The result manifest now records `generate` as `degraded` (`fallback`) when a lock-less Poetry project's pins could not be resolved further (`poetry-graph` failed, for one with no network), so the run reads `succeeded_degraded`; before, only the SBOM said so.
- A stage 2 told that stage 1 never ran (exit code 127, as for an `unsupported` plan, or `BOMLENS_STAGE1_REASON=cdxgen-unavailable`) records the fallback reason as `cdxgen-unavailable` instead of `cdxgen-crash`; the CLI reads exit code 127 the same way. A supplier SBOM under `--analyze` that carries these Poetry marks no longer degrades the analysis run.
- The CLI's manifest-only fallback, used when cdxgen fails, now runs inside the post-processing step, the same code a caller of the execution plan gets. It now honours `BOMLENS_INCLUDE_NON_SHIPPED=1` (it used to leave test and sample manifests out regardless). The "Manifest-only fallback used" warning now appears after post-processing, once the fallback has succeeded.
- When cdxgen exited without error but left an empty SBOM, the CLI stopped with "SBOM not found"; it now takes the manifest-only fallback, as the execution plan path does.
- When cdxgen fails and the post-processing image is older than the CLI (it cannot run the fallback), the CLI now says so and names the image to pull, instead of stopping on a missing SBOM.
- A Poetry project with no `poetry.lock` came back with its exact pins unlinked and without their own dependencies, so the conformance check on transitive dependencies failed. The pins are now linked from the project root, with their dependencies, resolved by a second cdxgen run on the temporary `requirements.txt` alone (the source tree is not touched). When some entries were left out, or that run fails (no network), `compositions` declares the graph `incomplete`.
- When the conformance check on transitive dependencies fails and the SBOM declares its graph completeness `unknown`, the detail no longer adds "not a defect", which read as if the failure itself were not a problem. A passing check keeps the note.
- When the dependency analysis gave no result (`cdxgen-unavailable`), the web UI's result overview asked to make sure Docker is available, also when cdxgen ran and left no SBOM. It now says the SBOM was built from the manifests only, that the scan log gives the reason, and asks to check Docker only for a scan that could not reach it.
- The published images' `org.opencontainers.image.source` and `org.opencontainers.image.url` labels now give `https://github.com/sktelecom/bomlens`.

## [v1.13.1] - 2026-10-10

### Upgrade note

- An AI declaration can now hold a `service` and the model keys `inputModality`, `outputModality`, `trainingComputeFlops`, `trainingComputeBasis` and `adversarialTesting`. BomLens v1.13 and earlier refuse such a file with "unknown key(s)" rather than dropping the values, so read it with this version or remove the keys.
- G7 counts change when a service or these model values are declared. The system data flow, data usage, input/output properties and application area leave the "need review" count and join the denominator once the SBOM holds a value, and the system name, producer and version can be met by the service, so the same model can show more elements present and fewer review items than before. Without a declaration the results are unchanged.
- The G7 system data flow element now accepts CycloneDX serviceData (`services[].data[]` with a `flow`) from any tool, and data usage a data flow with a `description`. An SBOM checked with `--analyze` whose services carry them can read better than with an earlier version.

### Added

- The AI declaration takes the service a model runs in (`service`): its name, version, address, provider and release date, which SPDX requires of it, and optionally what it is for, its fields of use, whether a person is involved in its decisions (`autonomyType`), its input and output kinds, its data flows (`dataFlows[]`, in the shape of CycloneDX serviceData), the standards it follows and a public disclosure page. The SPDX 3.0.1 document writes it as an `ai_AIPackage` with the purpose `application` that depends on the model at runtime; the model stays the document's root. A declaration without a service gives the same document as before.
- A declared service can list the AI models it calls through an API (`service.externalModels[]`, with a key, name, provider, version and endpoint). They are recorded by identity only, as a `software_Package` with the purpose `model` in the SPDX 3.0.1 document and as services in the CycloneDX SBOM; nothing is read about them, and they are not judged by the risk assessment.
- The declaration's `model` takes its input and output kinds and three values for regulatory filings: training compute in FLOPs as a decimal string (`trainingComputeFlops`, such as `"3.2e24"`), how it was counted (`trainingComputeBasis`), and whether adversarial testing was done (`adversarialTesting`). The AI model guide names the EU AI Act and Korean AI Basic Act provisions they relate to, as reference only.
- A new step after the declared dataset sources, and before the risk assessment and the G7 checks, writes the declared service into the CycloneDX SBOM: `services[]` with its data flows, endpoints and disclosure page, its dependency on the model and the external models in `dependencies[]`, and its standards as `declarations.claims[]`. The model component gains the declared regulatory values as `bomlens:regulatory:*` properties and its input and output kinds in `modelCard.modelParameters`, unless the scan already recorded them. Everything written is marked as the publisher's declaration (`bomlens:origin=declared-input`, `bomlens:declared`, `bomlens:declared:observedKept`), and only a declaration the SPDX 3.0.1 converter accepts is applied. The SPDX check reports whether the SBOM follows the current declaration (`service.state`: `none`, `applied` or `pendingScan`). The SPDX 2.3 export and `--diff` do not carry services.
- The G7 system-level checks read the declared service: the system name, producer and version when the SBOM's root does not give them, and the system data flow, data usage, input/output properties and application area, which were review-only before. An element met this way reads "present (publisher's declaration, not verified by BomLens)". A `modelCard.modelParameters` created only to hold declared formats does not count as a model card.
- The web UI's questions gain an optional Service step (the service, its data flows and the external models it calls), the model step a folded group for regulatory filings and the model's input and output kinds, and a dataset's known bias moves to its main questions. Models & datasets shows the declared service with a "Publisher's declaration" badge, and a service saved after a scan is flagged until a new scan brings it into the CycloneDX SBOM and the G7 checks.

## [v1.13.0] - 2026-10-10

### Upgrade note

- An AI model scan now reads the datasets a dataset's card names as its sources (`source_datasets`) and judges them with it, so a model whose training data contains a source under stricter terms can grade lower than before (for example `caution` where it was `ok`). Compare with an earlier result using `--diff`. `AIBOM_DATASET_DEPTH=0` restores the previous behaviour.

### Added

- An AI model scan follows the sources a dataset's card names (`source_datasets`), up to three levels and 40 dataset lookups per scan (`AIBOM_DATASET_DEPTH`, `AIBOM_DATASET_MAX_LOOKUPS`). Each source becomes its own `data` component linked from the dataset in `dependencies[]`, with `bomlens:dataset:derivedFrom` on the dataset and `bomlens:dataset:depth` on every traced dataset. Only a value shaped like a HuggingFace dataset id is looked up; a source named in words is kept verbatim as `bomlens:dataset:sourceDataset:unverified`. A cycle, the depth limit and the lookup limit are recorded on the dataset where the walk stopped. The strictest verdict among a dataset's sources becomes part of that dataset's verdict (`bomlens:assessment:sources`), and through it the model's datasets axis. A source that could not be read, declares no license or is named only in words, and a dataset whose sources lie past the depth limit, read review. Placeholders such as `extended` alone, `unknown` or `N/A` are not looked up. Dataset lookups use `HF_ENDPOINT` and `REQUESTS_CA_BUNDLE` when they are set. The web UI shows traced sources as indented rows in the datasets table.
- AI model and dataset scans also write the result as an SPDX 3.0.1 document with the AI and Dataset profiles (`{Project}_{Version}_bom.spdx3.json`), with a check of where each field came from and which required fields are still open (`_spdx3-check.json`, `_spdx3-check.md`) and an empty declaration for the publisher to fill (`_ai-declaration.template.json`). The documents pass the official SPDX 3 validator (SHACL model), checked nightly. Values the scan does not hold are not estimated: until the required ones are declared the document is marked a draft. `--sign` covers it, and `--no-spdx3` skips it. The CycloneDX ML-BOM stays the primary record.
- `--ai-declare <file>` applies the publisher's declaration (release dates, makers, how each dataset was used, base model revisions, the distributed weights, and the judgments only the publisher can make) to the SPDX 3.0.1 document. A declaration that names something the scan did not find, or a value outside a field's list, is refused with the reasons and the document stays a draft. An accepted declaration is kept as `_ai-declaration.json` and applied again on a re-scan.
- The web UI shows the SPDX 3.0.1 document's state on Models & datasets and asks for the open fields step by step (**Fill in empty fields**), saving them as the declaration (`POST /ai-declaration`). The Artifacts screen gains cards for the document and the declaration, with actions to write the document (`GET /spdx3-export`) and to upload an edited declaration. A declaration saved earlier that no longer fits the scan is reported until it is fixed.
- A model that has no hub repository or file yet can be described from its publisher's declaration alone: `--ai-declare <file>` without `--model`, `--model-file` or `--target`, or the web UI's **Enter model information** tile, which asks the questions and starts the scan with the answers. Its base models and datasets are read from the hub by id; the declared values go into the SPDX 3.0.1 document. The SBOM's lifecycle phase is `design`, and without `--sbom-author` its author is the declaration's `document.createdBy`. A declaration that does not fit is refused before the scan, with the reasons.
- The AI declaration can name a dataset's sources (`datasets[].sources[]`, and a "Where this data came from" row in the web UI's questions). A source given by its HuggingFace id is read from the hub on the next scan, before the risk assessment, and judged with the dataset; one known only by name is written to the SPDX 3.0.1 document with the licence given, marked as not verified. A dataset with no source on record is listed in the SPDX check for review.
- The AI declaration takes the model's own licence (`model.license`, a hub licence tag or SPDX id, and a "Licence of the model" question in the web UI). A model described from the declaration alone carries it in its SBOM and is judged on it instead of reading `review`; for a scanned model it fills the SPDX 3.0.1 document only when the scan read no licence or only `other`, and one that differs from the scanned licence is listed for review.
- `--model` and the web UI's AI-model field take a HuggingFace dataset as `datasets/<owner>/<name>`, its `https://huggingface.co/datasets/...` address or `hf:<owner>/<name>`, and describe it as the SBOM's root `data` component in the base image, with its sources traced and judged the same way as a model's datasets. A bare `owner/name` is still a model id. `HF_TOKEN` is passed by name for a gated dataset, and a dataset that cannot be read ends the scan with the reason.
- An AI model scan records each weight file's name next to its SHA-256 (`bomlens:weights:file`), the gate kind, the time of the revision it read, the hub's relation to the base model (`bomlens:lineage:relation`), a merged model's other parents, and the distributed weights scope (`bomlens:weights:scope`: full, adapter, quantized or merged) when the hub's signals agree. When no other tool supplied a pedigree, the base-model chain is written to `pedigree.ancestors[]` without a version.

### Fixed

- The note that names dataset names dropped from a model card's prose no longer disappears when the same SBOM is enriched a second time.
- Source scans no longer list an extra unversioned component for every licence file inside a package manager's install directory (`node_modules/`, a Composer or Go `vendor/`, SwiftPM's `.build/` and the like). The cdxgen language images were pulled by the `v13` tag, which cdxgen rebuilds nightly, and builds since 2026-10-05 began reporting those files; `examples/nodejs` went from 120 to 554 components. The images are now pinned to the 13.2.0 release, and such components are also dropped after generation. Vendored code in the project's own tree is kept.
- Two scans running at once no longer read each other's vulnerability-scanner errors: each run keeps them in a file of its own instead of a shared `/tmp/trivy.err`, so a retry is decided on the run's own error.

### Security

- Every image bundles docker CLI 29.8.1, whose newer Go toolchain fixes eight high-severity standard-library vulnerabilities.
- The AI SBOM image upgrades npm to 11.20.0 and cdxgen to 13.2.0, and overrides vulnerable pins in the OWASP AIBOM Generator's requirements (among them anyio 4.14.2 for critical CVE-2026-63374, urllib3 2.8.0, starlette 1.3.1, python-multipart 0.0.31, aiohttp 3.14.3, fsspec 2026.6.0 with datasets 5.0.1, transformers 5.10.4 and torch 2.13.0). The build fails if an upstream pin it replaces has moved, so an override never downgrades a package.
- The firmware image raises httplib2 to 0.32.0 and pyOpenSSL to 26.4.0.
- Rebuilt images pick up Debian security updates for OpenSSL, PCRE2, libheif, jq, xz and libpng.

## [v1.12.1] - 2026-09-23

### Upgrade note

- The conformance report's `os-purl-namespace` check is now `purl-namespace`, since it no longer covers only OS packages, and its detail reads "N without namespace" rather than "N without distribution". Anything that reads the report by that id needs the new one. Nothing else in the report's shape changed.

### Added

- A source scan that runs a Maven or Gradle build (CLI, web UI and desktop app) now warns before the build starts when the Docker engine has less than about 4 GB of memory, and names the setting to change for Colima, Docker Desktop and Rancher Desktop. The scan is not stopped.
- The CLI now ends every software scan by stating what the result holds: the number of components identified, the share with a purl and with a declared license, and a warning line when no software was identified, no component declares a license, the analysis was reduced (with its reason), or post-processing steps failed. The numbers are the scan's own conformance measurement. The exit code is unchanged.
- `--fail-on <condition>` makes a scan exit non-zero when a condition is met (exit 4) or cannot be judged from what the scan produced (exit 5). It can be repeated. The conditions are a closed list: `vulnerability=<critical|high|medium|low>`, `malicious-package` and `license-conflict`. A vulnerability scan that did not complete, or a license conflict with no `--license`, is reported as "cannot be judged" rather than passing. The CI/CD guide uses it in place of the `jq` step.
- `--fail-on empty-result` fails a scan that identified no software (operating-system and file entries are not counted), and `--fail-on license-coverage=<0-100>` fails one where fewer than that percent of components declare a license (the value is required, there is no default). Both read the scan's own conformance report and report "cannot be judged" (exit 5) when it is missing or has nothing to measure. The conformance report gains top-level `emptyResult`, `softwareComponentCount` and `licenseCoverage` fields; its checks and verdict are unchanged.
- The web UI can export the CVE judgements you recorded as a CycloneDX 1.6 VEX document (**Export VEX** on the Vulnerabilities screen, `GET /vex-export`), so another tool can read them. The four states map to CycloneDX `analysis.state` values, and each entry points at a copy of its component held in the document, so the file stands alone. The judgements and the export also get their own card on the Artifacts screen.
- The web UI can import a CycloneDX VEX document a supplier sent (**Import VEX** on the Vulnerabilities screen, `POST /vex-import`). Statements that apply to a component of the scanned SBOM show on their rows with a separate "Supplier VEX" label and never replace your own judgement. A document for a different product or version is refused.
- `--vex <file>` reads a supplier's CycloneDX VEX document during a CLI scan and keeps the statements that apply to the scanned SBOM in `{Project}_{Version}_vex_imported.json`. The SBOM and the security report are unchanged (the security report is turned on too, since the statements are shown on its findings), and a document for a different product or version is reported and skipped.
- A firmware scan now records how much of the image the unpacker could open, as `bomlens:firmware:*` properties on the firmware component (unrecognized share and bytes, encrypted regions, extraction steps that did not complete and their formats, missing extraction tools). The risk report adds a "Firmware analysis scope" section and the web UI Overview a matching note when part of the image went unopened, so a clean vulnerability count reads as covering only what was opened. Shown only for a scan that unpacked the image itself, not for a merged or submitted SBOM.
- `--analyze` and the web UI upload accept CycloneDX XML (1.0 to 1.6, UTF-8 or UTF-16; a version before 1.2 is written as 1.2, the first with a JSON form). The document is rewritten as CycloneDX JSON before validation, keeping component hashes, the root component, the dependency graph including the nested form, the supplier's compositions, and the manufacturer, authors and lifecycle fields the conformance checks read. The services, vulnerabilities, pedigree, evidence and formulation sections and the like are not carried over, and the scan log names any that were skipped wherever they sit. A document that declares a DTD or an entity is refused. SPDX RDF/XML is still not supported.
- The web UI and the desktop app can now hand a problem over: the result screen of a finished scan, succeeded or failed, has a Report a problem panel that shows a diagnostics summary (versions, container engine, options, per-stage results, warnings) built from a fixed list of fields, with home-directory user names and credential-shaped text masked, and copies it in one press. The run log has a Copy log button (credential-shaped text masked), and the Help menu, the desktop app's menu and its start screen link to a new issue form that asks for the command, scan mode, container engine and image tag. Nothing is sent anywhere.
- The conformance screen of the web UI and the desktop app no longer shows a plain green pass for a result that found no software or where no component declares a license (0% coverage). It shows a warning explaining what the pass does and does not mean, changes the verdict badge to "Pass, see the note below", and shows the share of software components that declare a license whenever there are components. An SPDX document holding only the package it describes now counts as empty, as the CycloneDX equivalent does. Reports written before these fields existed, and AI SBOMs, are unchanged.
- A source scan now fills the `copyright` of npm, Python (pip), Go and Rust components from the license files the installed package ships, so the NOTICE prints an attribution line for them. A component that already has a copyright is left alone, a package with no usable line stays empty, and each value set carries `bomlens:copyrightSource`. `BOMLENS_NO_COPYRIGHT=1` turns it off.
- A Rust source scan now fills each crate's license from `cargo metadata`, which reads the crate's own manifest. cdxgen reads only `Cargo.lock`, so the bundled example had a license on 1 of 147 libraries; it now has 146. A license the SBOM already has is left alone, a crate that declares none stays empty, and each value set carries `bomlens:licenseSource`. It needs a route to the crate registry; without one the step is recorded as failed on the SBOM and the licenses stay as before. Alternatives are written in a fixed order (`Apache-2.0 OR MIT`), a value that is not an SPDX expression is kept as a license name, and the crate's own workspace members are filled from their local manifests. `BOMLENS_NO_CARGO_LICENSE=1` turns it off, and so does `FETCH_LICENSE=false` on the command line. A `WITH` exception in an expression is no longer cut down to its base license by the normalize step. The `[cpe] filled a confirmed SPDX license` count now counts only licenses that step filled.
- The conformance check now reports an identifier whose purl type requires a namespace but carries none, for every such type rather than for OS packages alone. A `pkg:maven` identifier without its groupId, or a `pkg:github` identifier without its owner, is well-formed text that resolves to no package, and the syntax check cannot see it because the namespace is optional for npm and pypi. Which types require one is read from `docker/lib/purl-types.json`, which mirrors purl-spec's own type definitions. `pkg:golang` and `pkg:huggingface` are reported on a separate advisory row that never fails the SBOM, since an identifier of either can legitimately have no namespace (a Go module path can be a bare host, and a model published outside an organization has no owner segment).
- `--resolve-purl` asks each package repository whether the identifiers in a submitted SBOM name packages that exist, and adds the answer to the conformance report as an advisory row (`--analyze` only, off by default, the only part of the check that uses the network). It catches what no format check can: an artifactId that repeats its groupId, or a vendor display name sitting in the namespace slot. Both are well formed and resolve to nothing. The row never fails an SBOM, because a package published only to an internal repository answers the same way; `PURL_RESOLVE_IGNORE` leaves those namespaces out of the lookup, and `PURL_RESOLVE_BUDGET` caps the time the step may take. The coordinate is checked, not the version, so a vendor rebuild version is not reported as missing.
- The conformance check now reports a purl type that purl-spec does not define, such as `pkg:applications`. A generator that rebuilds identifiers from a component's display name can invent one, and until now only `pkg:generic` was recognized as untraceable. It warns under the default profile and fails under `skt-submission`, like the `pkg:generic` row.
- Modelica libraries identified from `uses()` now carry a license when the library is in BomLens's known-library table and the version is one whose upstream license was confirmed (Modelica Standard Library 3.2.3 and later: `BSD-3-Clause`; Buildings 13.0.0 and later: `BSD-3-Clause-LBNL`). Other libraries and older versions stay without a license.

### Fixed

- A source scan of a Python project no longer leaves a `*.egg-info` directory behind in the scanned project. A directory that did not exist before the scan is removed afterwards; one you already had stays, though the install can still rewrite files inside it.
- A PHP project with no `composer.lock` is now resolved without its `require-dev` section and without `config.lock=false`. A library whose dev tools could not be resolved (for example one that requires the library itself, or PHP extensions the image lacks) used to give an empty SBOM, and a resolvable one carried its dev tools as if they shipped. Your `composer.json` is put back right after the resolve, and `BOMLENS_PHP_FULL_GRAPH=1` still resolves the full manifest. The PHP version is not enforced during this resolve, so a dependency version that needs a newer PHP than the project declares can be picked.
- A source scan no longer leaves `vendor/` (PHP), `obj/` and `bin/` (.NET) behind in the scanned project. Directories that did not exist before the scan are removed afterwards; ones you already had are kept.
- A project or version name that starts or ends with a character outside `A-Za-z0-9.-` (for example `@acme/lib`) no longer fails the CLI with "SBOM not found on host". The script now names the files it looks for with the same rule the scanner container uses.
- A source scan launched through the web UI or the desktop app, in any language, could fail outright ("argument list too long") once `build-prep.sh` grew past the kernel's single-argument limit (128KiB on Linux, which every Docker host uses under the hood). It now runs from a file on the same shared mount the scanned tree already uses, instead of being passed inline as a single `sh -c` argument. The CLI path was unaffected (it already bind-mounts the file).
- A Swift source scan no longer lists a resolved package a second time. The versionless `pkg:generic` and purl-less copies that the import scan adds for a package `Package.resolved` already names are dropped, and dependency edges that pointed at them now point at the resolved package. On the bundled example the component count goes from 10 to 6 and license coverage from 20% to 33%.

### Changed

- The conformance check accepts CycloneDX 1.7 for every kind of SBOM, not only for AI SBOMs. 1.7 has been released since October 2025 and generators emit it, so a submission at 1.7 is a current document. What BomLens writes is still 1.6, because the bundled vulnerability scanner cannot read 1.7.
- `scripts/check-setup.sh` now speaks English and Korean (`SBOM_LANG`, else the locale), checks the Docker engine's memory for Maven and Gradle builds as `check-setup.bat` now does, and tells apart a blocking problem (exit 1) from problems that do not block (exit 2, with their number in the result line). It used to exit 0 in both cases. `scripts/check-ux-heuristics.sh` keeps the message sets of the two scripts equal.
- A PHP (Composer) source scan whose root `composer.json` has no committed `composer.lock` now resolves one itself (`composer update --no-dev --no-scripts --no-interaction`), the same as Ruby's `bundle lock` step already does for a missing `Gemfile.lock`. Previously nothing resolved it, and cdxgen came back with zero components and no indication anything was wrong. A resolve failure is now recorded on the SBOM instead of failing silently.

## [v1.12.0] - 2026-09-15

### Added

- The Overview screen now shows when a best-effort post-process step (CPE/EOL/malicious enrichment, conformance validation, notice generation, and the like) failed during a scan, naming which one, instead of a valid but silently incomplete SBOM giving no visible sign of it.
- The Overview comparison card's added/removed/version-changed component names and new/resolved CVE ids now link into Components/Vulnerabilities filtered to that one name, instead of leaving the reader to retype it into the section's own search box.
- The conformance report (JSON/Markdown/HTML) now names any post-process step that failed during generation, so a passing result is not read as a guarantee that every step ran cleanly. Does not affect the pass/fail result or any individual check's status.
- The web UI's conformance panel now shows the same failed-post-process-step note the Overview screen already carries, naming which step, instead of only Overview showing it. On a document someone else supplied for review, the note suggests asking the supplier to regenerate it instead of re-scanning.
- `--fail-on-conformance` makes the scan itself exit non-zero when this run's own conformance report says "fail" (2), or produced none to judge (3), instead of a separate step having to inspect the report for CI gating.
- The web UI's New scan advanced options now has an SBOM author field (`--sbom-author`/`SBOM_AUTHOR` on the CLI), so a supplier scanning through the web UI can declare who generated the SBOM without dropping to the command line. Hidden for ANALYZE, where the document already has its own author.
- Re-scanning with scan-sbom.sh, the web UI or the desktop app removes the previous run's artifacts from the output folder before writing new ones; other files in the folder are kept. A scanner image called directly with `docker run` is unaffected.
- A source scan of a directory that comes back with 0 components now names a root-filesystem-shaped subfolder one or two levels below it, when there is one, instead of leaving the reader to guess why a plainly-named delivery folder produced an empty SBOM.
- The Overview screen's notice about a direct-deps-only fallback now has dedicated wording for a scan tool crash (a dedicated reason, distinct from disk space, memory, network, or the tool being unavailable), naming neither the tool nor its raw error output.
- An rpm, deb, or apk component now gets its `supplier` filled with the distro project's name (Debian, Alpine, or Rocky so far), read from the same distro context the scanner already infers for CVE matching. Left blank for a distro not yet confirmed, a mixed-distro SBOM, or a component that already carries one.
- A scan that fails with no other classified reason now shows the scanner's own `[ERROR]` block(s) from the log on the Overview screen, deduplicated and capped, instead of only a generic "something went wrong, check the log" line with the actual cause buried in the collapsible log below it. Credential/token-shaped text (a URL's embedded userinfo, an `Authorization`/`Bearer` value, a `token=` parameter, a long hex or base64 blob) and any raw upstream HTTP response body are never included.
- A Maven component with no `<licenses>` of its own now inherits one from an ancestor POM that does declare it, read from the reactor or the local repository, when its own pom.xml has none either. Left untouched when no ancestor declares one, or when the component already carries a license.
- Every generated SBOM now declares how complete its dependency graph is (CycloneDX `compositions[0].aggregate`: `complete`, `incomplete`, or `unknown`), using `complete` only when there is positive evidence the graph actually resolved rather than just an absence of failure. The conformance report's transitive-dependency check notes the declared value in its detail text without affecting the pass/fail result. A supplier's own `compositions` declaration on an analyzed document is left untouched.
- The web UI's Vulnerabilities screen now lets you record your own judgement of a CVE (affected, not affected, fixed, or under investigation, with an optional note), shown separately from the vendor/advisory status Trivy already reports. Saved to the scan's own result folder (`{Project}_{Version}_vex.json`); the generated SBOM is not rewritten. Every CVE row can now be expanded to reach it, including one with no CVSS, description, or reference links of its own.
- Conda (`environment.yml`) source projects now identify the conda- and pip-declared dependencies directly, since cdxgen has no conda cataloger and previously returned zero components. cdxgen's own Python detection is skipped for the same project once this succeeds, so a co-located `setup.py` no longer produces an unrelated, separate set of Python components.

### Changed

- A source scan leaves out the manifests under test, fixture, example, benchmark and demo folders and the GitHub Actions workflows in `.github/workflows` by default, and records the patterns and the files it left out in the `bomlens:excluded-paths` and `bomlens:excluded-manifests` properties. `BOMLENS_INCLUDE_NON_SHIPPED=1` keeps them.
- A web UI scan now generates its conformance report, security report, AI-profile report and the model/dataset risk assessment's reason text in whichever language the web UI is currently showing (English or Korean), the same as `--lang` on the CLI, instead of always English. The generated SBOM and its third-party notice are unaffected, those are not localized either way.
- A Maven source scan now also leaves out a reactor module that is never deployed (`maven-deploy-plugin`'s `skip` resolving to `true`), and a dependency only that module needs, unless a deployed module in the same reactor declares it at any scope, and records the excluded modules and the components dropped because of them in the `bomlens:excluded-modules` and `bomlens:excluded-components` properties. `BOMLENS_MAVEN_FULL_GRAPH=1` (the same switch the existing Maven scope filter uses) keeps them.
- A Rust source scan now also leaves out a Cargo workspace member registered in `Cargo.lock` whose own directory sits under an excluded tree (test, fixture, example, benchmark or demo), and a dependency only that member needs, unless a kept member reaches it too, and records the excluded members and the components dropped because of them in the `bomlens:excluded-members` and `bomlens:excluded-components` properties. `BOMLENS_INCLUDE_NON_SHIPPED=1` (the same switch the file-level exclusion above uses) keeps them.
- An npm source scan now also leaves out a workspace member registered in `package-lock.json` whose own directory sits under an excluded tree (test, fixture, example, benchmark or demo), and a dependency only that member needs, unless a kept member reaches it too, and records the excluded members and the components dropped because of them in the `bomlens:excluded-members` and `bomlens:excluded-components` properties. `BOMLENS_INCLUDE_NON_SHIPPED=1` (the same switch the file-level exclusion above uses) keeps them.
- A dependency that an excluded npm workspace member hoisted into shared `node_modules`, and that no shipped member needs, is no longer left in the production dependency set the same npm source scan filters to.
- A pnpm source scan now also leaves out a workspace member registered in `pnpm-lock.yaml` whose own directory sits under an excluded tree (test, fixture, example, benchmark or demo), and a dependency only that member needs, unless a kept member reaches it too, and records the excluded members and the components dropped because of them in the `bomlens:excluded-members` and `bomlens:excluded-components` properties. `BOMLENS_INCLUDE_NON_SHIPPED=1` (the same switch the file-level exclusion above uses) keeps them.
- A Node/npm source scan that falls back to syft (direct dependencies only, no cdxgen) now fails with guidance instead of completing if the result covers none of the project's declared dependencies, on every path that can reach this fallback, not only the cdxgen-crash case below: a project with no committed lockfile and no cdxgen available (for example the web UI without Docker access) previously scanned "successfully" to a near-empty SBOM built from none of its own dependencies.
- The CLI no longer prints the dependency resolver's own output during SBOM generation; it goes to a log file named on screen instead.
- A deb, rpm, or apk component's `cpe` no longer carries the distro's own epoch or package-revision suffix in its version field; the component's own `version` and `purl` are unaffected. `libssl3` and `libcrypto3` now map to the `openssl` CPE.
- The web UI's toggle-style controls (New scan's source picker, the Dependencies Graph/Tree switch, Recent scans' type filter, the severity/license/conformance filter chips) now show a selected item the same way everywhere (a ring), instead of three different conventions (a tinted border, a filled segment, a ring) across screens. Overview's "Needs attention" card and the Licenses list's clickable rows also pick up hover/accent treatment already used elsewhere in the UI, for the same reason.

### Fixed

- The desktop app's declared minimum `electron` and `electron-builder` versions fell inside ranges with known vulnerabilities (a critical Electron advisory, high-severity advisories in electron-builder's dependencies). Both are now pinned to exact versions past their fixed versions.
- The desktop app's Docker-missing screen ran shell commands into plain sentences instead of showing them as code.
- Cancelling a scan from the CLI or the web UI stops its containers within a grace period and restores the scanned source tree.
- A firmware scan whose syft package pass fails prints syft's error in the scan log and records the failed pass in the SBOM as `bomlens:pipeline-step-failed` (`firmware-packages` or `firmware-extra-roots`).
- The Overview comparison card's "more severe than before" text failed WCAG AA contrast in light mode. A token-lint rule now catches a risk-severity color token used on body text instead of its text-safe variant.
- Language detection recognizes an Android project that uses the Kotlin DSL, declares the Android plugin in a version catalog or keeps `AndroidManifest.xml` under `app/src/main`, and a .NET solution whose projects sit in subfolders or that uses `.slnx`, so each is scanned with its own resolver image.
- A web UI scan that runs `--deep-cve` on a grype-less base image swaps to the deep-cve image in a sibling container, which was not forwarded `PURL_MIN_PCT`, `LICENSE_MIN_PCT`, `HASH_MIN_PCT`, `FIELD_MIN_PCT`, the New scan "Deep license (ScanCode)" toggle (`DEEP_LICENSE`) or the "Reproducible output" toggle (`BYTE_STABLE`), so an operator's conformance-threshold overrides, and a checkbox the reader had just turned on, silently reverted to the built-in defaults for exactly that scan. Forwarded now, on any mode `--deep-cve` can route to a sibling (SOURCE, IMAGE, ROOTFS, BINARY, ANALYZE), the same as the CLI already does. A malformed threshold value (not an integer, or outside 0-100) is now dropped rather than forwarded, on both the in-process and sibling paths: the in-process one previously crashed the conformance step on a non-numeric value. The published `bomlens-deep-cve` image does not currently bundle ScanCode, so `DEEP_LICENSE` forwards cleanly but has nothing to run there yet (the pipeline already logs this and skips rather than failing).
- A scan of a folder that never got the chance to restore its own build artifacts (a forced kill, an out-of-memory kill, a host crash) now has them cleaned up by the next scan of the same folder, from the CLI, the web UI, or the desktop app.
- A source scan's dependency-resolution steps (Cargo, Go, Bundler, pip, npm, Swift, Gradle/Android) had no time limit and discarded their own error output, so a stuck or failing step left no trace and the SBOM looked complete. Each step is now bounded (`BOMLENS_PREP_TIMEOUT`, default 900s / 1800s for Gradle and Android) and a failure or timeout is logged with the step's own output and recorded on the SBOM as `bomlens:pipeline-step-failed`.
- The web UI's estimated download size for an opt-in firmware/AI/deep-cve image always read the amd64 entry off the image's manifest, so an arm64 host (Apple Silicon Mac, arm64 Linux) saw the wrong size once an image also publishes an arm64 variant. It now matches the size to the daemon's own reported architecture, falling back to the amd64 entry when that architecture has not been published yet.
- A source scan whose dependency resolver crashes internally (an unhandled exception, or its own document validation rejecting the result) now falls back to a manifest-only scan (direct dependencies, no transitive resolution) and records `bomlens:sbom-tool-degraded=cdxgen-crash`, instead of a raw stack trace and no SBOM at all. The CLI did not fall back at all before this; the web UI already did for other cdxgen failures, and now does for this one too. For Node/npm, the fallback is discarded and the scan fails with guidance if it covers none of the project's declared dependencies, rather than reporting a misleadingly complete-looking SBOM built from none of the actual dependency tree.
- The small "Scan failed" badge next to the result heading failed WCAG AA contrast in light mode.
- The Vulnerabilities table's upgrade-bundle grouping ("one upgrade fixes N CVEs") keyed only on package name, installed version, and fixed version, so two different components (different ecosystems, or an unrelated package) that happen to share all three were bundled together as one upgrade. Each vulnerability row now also carries the affected component's purl when Trivy resolved one, and the grouping (and the table's row identity) uses it to tell such components apart; a row with no purl falls back to the previous name-based behavior. The Vulnerabilities table may now show more, smaller bundles than before on an SBOM with such collisions.
- A web UI scan that runs `--deep-cve` on a grype-less base image swaps to the deep-cve image in a sibling container, which was not forwarded an operator's `SECURITY_ENRICH`, `ENRICH_MALICIOUS`, `STALENESS_ENRICH`, or `SECURITY_NVD_VERIFY` (with `NVD_API_KEY`) container-level settings, so they silently reverted to the built-in default for exactly that scan. Forwarded now, the same as `PURL_MIN_PCT` and friends already are.
- PHP (Composer) source scans no longer inflate the SBOM with the require-dev toolchain (PHPUnit and its own dependencies, PHP_CodeSniffer, and the like). cdxgen already tags each composer component with its resolved scope, the same way it does for Maven, so the scan is scoped to the required set using that tag, the same mechanism the Maven fix above reuses rather than duplicates. Set `BOMLENS_PHP_FULL_GRAPH=1` to keep the require-plus-require-dev graph.
- Dependency-graph completeness detection (`compositions[0].aggregate`) now finds a `composer.lock` or a .NET `packages.lock.json` in a subdirectory, the same way an existing `Package.resolved` search already did, instead of checking only the scan root. A PHP or .NET project laid out as a monorepo with no lockfile at the root no longer reads as `unknown` when its components do have one.

## [v1.11.11] - 2026-09-14

### Added

- The Dependencies tree now has a search box, and a vulnerable package's row in Vulnerabilities/Components carries a "View in Dependencies" link that jumps straight to it in the tree, ancestors already expanded, instead of leaving the reader to hand-expand branches looking for it.
- The Vulnerabilities screen now shows a bundle summary when two or more CVEs on the same installed package share the same fixed version, naming the single upgrade that resolves all of them, instead of leaving the reader to notice the coincidence by comparing the Fixed column row by row.
- The Overview comparison against the previous scan of the same project now names what changed (components added/removed/version-changed, vulnerabilities new/resolved), instead of only a net component-count delta and a worst-severity direction that a like-for-like swap could leave looking unchanged.
- `--conformance-profile` (`CONFORMANCE_PROFILE`) selects `default` or `skt-submission`. `skt-submission` requires 100% PURL coverage and fails on any `pkg:generic` purl. The conformance report records the profile, and the web UI's New Scan advanced options can set it. Operating-system components no longer count toward the PURL and name-version coverage denominator.

### Fixed

- `BOMLENS_MAVEN_FULL_GRAPH`, `BOMLENS_NODE_FULL_GRAPH`, `BOMLENS_ANDROID_FULL_GRAPH` and `BOMLENS_KEEP_BUILD_OUTPUT` are passed to dependency resolution from the CLI and the web UI, and count as set only for `1` or `true`.
- A Go source scan could not resolve dependencies when `go.mod` required a newer Go than the cdxgen Go image carries (for example `go 1.26.0`): `go list` failed, leaving only the modules named in `go.mod`, or no SBOM. The required toolchain is now downloaded (`GOTOOLCHAIN=auto`), the host's `GOTOOLCHAIN`, `GOPROXY` and `GOSUMDB` are passed to dependency resolution, and a failed toolchain download is reported in the scan log.
- A scan's run log could show a literal, unrendered ANSI color code (`[1;35m...[0m`) instead of stripping it.
- A failed git clone showed the raw git error to the user; the web UI now classifies a missing/private repository or a network failure into a plain-language message, with the raw detail still available behind "Show detail".
- Overview could show two contradictory banners at once: "no components were found" alongside "direct dependencies only" (which implies dependencies WERE found). The second banner now stays hidden at zero components, and its cause is folded into the first banner's message instead.
- `--branch`/`--ref` accept a commit SHA, retrying as a full clone when the shallow clone can't resolve it.
- A Yocto build directory scanned through its manifest fallback, with no SPDX document, produces no conformance-report warning.
- A current-folder scan's source-tree listing excludes the scan's own output subfolder, from the CLI and from the web UI's Current folder target alike.
- `bsi:component:filename` is derived from a Maven purl's type and classifier when no location property exists. The signature check accepts an adjacent `<sbom>.sig` file and reports a same-run signing failure separately.
- A malicious-package advisory limited to a version range marks only versions inside that range. A version that cannot be compared against the range is marked `bomlens:malicious:rangeUnknown` instead.
- `scan-sbom.sh --help` output is English only. `docs/reference/cli.md` documents `CVE_BIN_TOOL_DISABLE_SOURCES`'s actual default (`GAD,OSV`) and adds `SBOM_BASH`.

## [v1.11.10] - 2026-09-13

### Added

- `--diff <old.json> <new.json>` compares two already-generated AI-model SBOMs and reports drift: a `bomlens:assessment:*` verdict that got worse, a changed declared license, or a SHA-256 weight-file hash that no longer matches under the same model name/purl/HuggingFace id. Needs no `--project`/`--version` or scan target; writes `<new>_model-diff.json`.
- `--verify-weights`, opt-in with `--model`: downloads only the repo's pickle-format weight files (`.bin`/`.pt`/`.pth`/`.ckpt` — the ones that execute code on load) and runs the same local picklescan verification `--model-file` already runs, instead of only trusting HuggingFace's own scan. Stamps `bomlens:localscan:*` on the model component, worst-status-wins across files.
- The model-file reader (`--model-file`) now recognizes Keras `.h5`/`.keras` files and checks them for a `Lambda` layer, the marshalled-code equivalent of a pickle-format risk; recognizes an ONNX external-data reference that escapes the model's own directory; and checks a GGUF chat template for known Jinja2 sandbox-escape gadget patterns. All three are static, header/config-only checks — no code is executed, unmarshalled, or rendered.
- The submission-format conformance check now also runs on the SBOM a scan itself generates (SOURCE, POSTPROCESS, ROOTFS, IMAGE, BINARY, FIRMWARE, MERGE), not only when validating an already-supplied document with `--analyze`. A scan's own output can now be checked before submission without a separate `--analyze` pass.
- The SBOM Validation section (renamed from "SBOM conformance") now shows for every scan, self-generated ones included, and its intro line states up front that it checks the SBOM's own fields against format and regulatory requirements rather than judging the scanned software. A self-generated AI SBOM's G7 minimum-element disclosure stays on Models & datasets only, so it isn't shown twice.
- An AI scan's Overview now leads with a summary card: risk verdict, G7 headline, and regulatory crosswalk.
- The web UI diagnoses why a sibling container scan failed (out of memory, network, or disk, via `docker inspect`) instead of surfacing a bare exit code, and a real pipeline defect (an empty dependency graph) now surfaces as a causal Overview banner.
- Conformance thresholds (`PURL_MIN_PCT`, `LICENSE_MIN_PCT`, `HASH_MIN_PCT`, `FIELD_MIN_PCT`) are now tunable from the CLI/web UI instead of fixed, and documented.
- A scan now stamps `bomlens:os-context-ambiguous` when packages from more than one OS were voted on during distro detection, and `bomlens:os-context-unmatched` when rpm/deb/apk packages exist but none carry a distro version.
- A CycloneDX/SPDX XML input is now named and refused with a clear message ("XML SBOMs are not supported yet") instead of the generic "unrecognized SBOM format" error, in both the CLI and the web upload handler.

### Fixed

- The top-bar External lookup icon did not respond while a scan was running, because the hash router ignores navigation during a run the same way it does for New scan.
- `--target <directory>` always fell through to ROOTFS unless it looked like a Yocto build directory, so cdxgen never ran on a plainly named source folder, silently dropping resolved licenses, hashes, and the dependency graph.
- The SBOM Validation filter chip labels read as vague and bureaucratic in Korean; reworded to match the wording already used elsewhere in the docs.
- A ROOTFS scan's syft failure was silently discarded instead of stating its cause, and a `--target` directory that routes to ROOTFS with no package database now warns, matching the existing archive-path warning.

## [v1.11.9] - 2026-09-09

### Added

- The CycloneDX `specVersion` literal, previously hardcoded in about 30 places across the scanner, is now a single source of truth, and the generated SBOM body is capped at 100 MB with a stamped warning above that — neither the CLI path nor the web UI's read paths had a size guard before.
- The web UI's scan listing is now cached instead of re-parsing every past scan's SBOM and security report on every request, and a picked-then-abandoned upload is swept automatically after a configurable TTL (`SBOM_UPLOAD_TTL_HOURS`, default 24h).

### Fixed

- A zip-slip guard on archive ingestion could be bypassed by an entry name containing a space, since the column-based parser it used split on whitespace the same way its own table format did.
- Archive extraction now also rejects member names containing characters Windows forbids in a path, closing a gap the existing zip-slip guard didn't cover.
- The web UI's upload handler destroyed non-ASCII filenames with an ASCII-only sanitizer, affecting the common case of a Korean project archive.
- A value in `bomlens.settings.txt` (the no-CLI Windows settings file) containing shell metacharacters could inject into the commands the launcher assembles from it; such values are now rejected.
- `scan-sbom.bat`'s delayed-expansion mode, needed for its Git Bash discovery loop, ate a literal `!` in arguments forwarded to the underlying script.
- The web server accepted any `Host`/`Origin` header, so DNS rebinding could reach a loopback-bound instance from a browser tab on an unrelated domain; a request now must name the server's own address.
- The project name was interpolated unescaped into the `<title>`/meta line of generated HTML reports, and in the web UI that name is user-supplied.
- A component carrying both a precise SPDX license id and a generic PyPI trove classifier for the same grant (e.g. `BSD-3-Clause` + "BSD License") was pulled down to Uncategorized instead of keeping its real permissive classification.
- The EOL and known-malicious-package checks exited silently when their offline data bundle wasn't built into the image, leaving a scan that never actually checked indistinguishable from one that checked and found nothing; both are now stamped as unavailable instead.
- Generated artifacts (the BOM, NOTICE, security report) now sync to the host incrementally as each is produced rather than only in one copy at the very end, so a container killed partway through a scan no longer loses artifacts that had already finished.
- A DATASET-mode scan logged a spurious "no lifecycle phase defined" warning on every run.
- The set of artifact suffixes tracked by the scanner, the web server, and the docs reference had drifted; `_yocto_vex.json` in particular was a real deliverable the web UI never surfaced (not listed, not downloadable, not deletable).
- Corrected several guide examples (the CI/CD pipeline snippets, the server-SBOM merge workflow, the reports quick-start) that referenced output paths from before scans moved into a per-run subfolder, and filled gaps in the Korean docs — a missing artifacts-reference table section, and links that pointed to the English page instead of its Korean mirror.

## [v1.11.8] - 2026-09-07

### Added

- The web UI can look up a CVE/GHSA/etc. advisory id, or check a package version for known vulnerabilities, on demand against OSV.dev, reachable from the top bar or from a search whose term looks like an advisory id, with or without a scan loaded, and as a shareable link. `EXTERNAL_LOOKUP=false` removes it entirely for a closed network.

### Fixed

- A scan started from the New scan screen that then failed left every "New scan" control (the top bar, the rail, and the error card's own button) unresponsive: the hash never moved off `#/new`, so none of them fired the navigation event the reset depended on. Clicking any of them now resets the form regardless.
- The CLI's own scanner image, the web UI's container, and the sibling firmware/AI-model/deep-CVE images it launches reused a cached image forever once one had been pulled, even after the registry published a newer one (a stale local image once caused a scan to fail outright). Each now quietly checks for an update before a run, bounded so a slow or offline registry never delays or blocks the scan.
- Creative Commons licenses (`CC-BY-4.0` and its variants), common on datasets and AI models, always fell to Uncategorized in the license-risk classification because it only recognized software copyleft families. Share-Alike variants now classify as weak-copyleft and plain attribution as permissive.

## [v1.11.7] - 2026-09-04

### Added

- Modelica (`.mo`) source projects now identify the libraries declared in a package's `annotation(uses(...))` block (e.g. `uses(Modelica(version="4.0.0"))`), since cdxgen has no Modelica cataloger and previously returned zero components. Direct declarations only — no lockfile, no transitive resolution.
- The conformance report now fails an SBOM whose OS package identifiers carry no distribution (`pkg:rpm/bind@9.11.36-16.el8_10.6` instead of `pkg:rpm/rhel/bind@...`). purl-spec requires that namespace for `rpm`, `deb` and `apk`, and vulnerability matching keys on it, so such an identifier is well formed and still matches nothing: a supplier's server SBOM passed every check with 261 identified packages and resolved zero. The check runs on CycloneDX, SPDX JSON and SPDX Tag-Value, and reports not-applicable when the SBOM carries no OS packages.

- The conformance screen carries the Korean wording for every check rather than only the registry rows, and gives the reader a way through its ninety-one checks instead of one long list.
- The AI screens fill the space their software counterparts already used, and four contrast failures on them are corrected.

### Fixed

- The desktop app ran whatever `main` had built that day. It pinned `ghcr.io/sktelecom/bomlens:latest` regardless of its own version, so a result could not be reproduced from the version a user reported. An installed build now pins the base and sibling images to its own version, falling back to `:latest` only when that version cannot be read. A missing tag is reported as its own pull failure rather than sending the user to look at the network.
- The desktop app told a user who already had Docker installed to install it again. Any non-zero exit from `docker version` counted as "not installed", including the common case of an engine that is installed but not started. The two are now separated, and an engine that exists only inside WSL2 is named as something this app cannot reach rather than recommended as a fix it could never detect.
- The result screens printed counts the scan had never measured. Checks marked as having nothing to measure reached the web UI as ordinary warnings, so an ML-BOM with no packages drew seven package-coverage rows as gaps and reported 6/8 mandatory instead of 6/6. An AI scan also labelled the root model a transitive dependency of its own SBOM.
- The web UI offered the deep-license toggle on an image that cannot run it. The toggle is now gated on a capability the server reports and hidden when the image lacks it.
- Source scans collected `.DS_Store`, `Thumbs.db` and their kin from any folder someone had browsed. They carry nothing an SBOM needs and are now excluded.
- Two different license counts were both labelled "Unknown", and two different training-data axes shared a name. Each now says which one it is.
- AI verdict badge tones follow the pipeline's own ranking, the fixed wording in assessment reason text is localized, and a model's limitations come from the card's own list rather than being inferred when the card states none.
- The `PURL syntax` row rendered in English on the Korean report. Its label had been reworded in the code without updating the translation catalogue's exact-match key.

## [v1.11.6] - 2026-09-01

### Added

- `GET /image-status` now reports the version baked into a firmware/AI-model/deep-CVE sibling image that is already on disk, read via `docker image inspect`. The scan form's "ready" indicator shows it, so a stale cached sibling image (one a `docker pull` never refreshed) is visible even when the app's own version is current.

## [v1.11.5] - 2026-08-31

### Added

- The web UI and desktop app now show the running BomLens version as an always-visible badge, not only inside the help menu. A build from `latest` stamps the real commit id instead of the literal string "latest", and the same value is mirrored into the image's OCI version label.
- The Windows settings file (`bomlens.settings.txt`) now accepts `UI_BIND_ADDRESS`, matching what the launcher scripts already read.

## [v1.11.4] - 2026-08-29

### Fixed

- The desktop app now refreshes its bundled scanner image when a newer one is published to the registry, instead of staying pinned to whatever was pulled once.

- A malformed or unusual SBOM (a mistyped CycloneDX `specVersion`, or one mixing multiple OS package types) no longer causes the security scan to silently return zero findings; the scan retries after normalizing or splitting the input.

- A CVE without grype's primary identifier is now recovered through its aliases instead of being dropped.

- The curated CPE maps used to attach NVD-only CVEs to GitHub- and Maven-coordinate components were expanded and corrected: Tor's release-tag prefix is stripped before matching, Go's "go1.x" tag no longer floods every Go CVE into scan results, several mismapped Maven groupIds now resolve to their real NVD vendor, and projects NVD has split across more than one CPE vendor over their history (Spring Framework, Spring Security, Jetty) now carry every relevant vendor's CVEs. Apache ActiveMQ's Artemis and Classic lines, which share a Maven groupId but are different NVD products, are now told apart by artifact name.

### Added

- Firmware scans now read the kernel version from outside the root filesystem when the kernel image lives there, so kernel CVE identification no longer silently comes up empty for those images.

## [v1.11.3] - 2026-08-20

### Fixed

- A Python component whose installed license file bundles a primary license followed by third-party notices in the same file (numpy, pandas, and similarly-packaged distributions) could resolve to a bundled license instead of its own. The scanner now reads only the leading license block and cross-checks it against the PyPI license classifier before accepting it. A batched `pip install -r` failure on one pinned dependency no longer drops installed-license evidence for every other dependency in the same file; each line is retried individually and pip's own error reaches the scan log.

## [v1.11.2] - 2026-08-17

The local web UI now answers only on the machine that started it.

### Changed

- `scan-sbom.sh --ui`, `sbom-ui.bat` and the desktop app publish the web UI on 127.0.0.1 rather than on every interface of the host. The UI container is given the engine socket so that it can start sibling scan containers for firmware and AI-model inputs, which makes reaching that port enough to start a scan. If you open the UI from another machine, set `UI_BIND_ADDRESS=0.0.0.0` and put something that authenticates in front of it; both launchers read the variable, and the Windows settings file accepts it as a key. (reference/ui.md)

- The scanner image carries syft 1.51.0 and grype 0.117.0.

### Added

- A release carries `bomlens-source-<version>.cdx.json`, a CycloneDX SBOM of what the source bundles ship, and `SHA256SUMS.txt` comes with a keyless signature (`.sig` and `.pem`) from the release workflow. The checksum file already covers every asset, so verifying that one signature covers the release. The scanner image keeps its own signed SBOM attestation.

## [v1.11.1] - 2026-08-16

Reading a scan result, rather than producing one. The components table on a
real image was hard to work through: Korean headers split down the middle of a
word, rows changed height with their contents, and scrolling right lost track
of which row was which. The controls above it had grown into four stacked
lines with no common axis.

An AI model scan also had its own section come up empty. A model SBOM names the
model as the document's own component and lists only its datasets underneath,
and both the scan list and the model view read the list alone.

### Fixed

- The Models & datasets section renders the model card when the model is the document's own component rather than an entry in the component list, which is the shape a model scan actually produces. The section showed its empty state on exactly the scans it exists for, while the rail badge beside it counted one.

- The scan list labels such a scan as an AI model scan and counts the model, instead of calling it a plain SBOM and reporting one component fewer than the scan's own page.

- Table headers stay on one line. Korean text breaks between any two characters, so a two-character header in a narrow column stacked itself vertically.

- Rows keep an even height. A component carrying many licences wrapped its badges over several lines; the first few are shown now, with the rest folded into a count that the expanded row already spells out in full.

### Added

- The name column stays in place while the table scrolls sideways, so a wide table can be read across without losing the row.

- Columns can be hidden from a menu, and the choice is remembered in the browser for next time — the same local storage the theme and the language already use.

- The overview names the components carrying the most risk and links into what put them there, instead of stopping at a count. It states how many affected components sit behind the list, and is absent when nothing carries a vulnerability.

- The comparison with the previous scan of the same project moves from a line of text into a card, and the scan list carries it too: the change in component count and the direction of the worst severity, on the rows that have an earlier run to compare against.

- Empty sections say why they are empty. A vulnerability list that ran and found nothing now reads differently from one that was never produced — the second says so, because an empty section is not the same as a clean result.

### Changed

- The components toolbar is a single row: search, the type and licence filters, the filter and column menus, the export button, and the row count. The state toggles moved into the filter menu, and the ones that are on appear as removable chips under it.

- A truncated component list says how many rows it is showing rather than only that it was truncated.

## [v1.11.0] - 2026-08-15

The web UI is the headline. A scan result was already thorough; this release is
about what a reader can do with one — reach it by keyboard, narrow it and send
someone the link, take a filtered list into a spreadsheet, and read the source
it was built from. Alongside that, an AI model file can now be scanned directly
from disk rather than only by HuggingFace id.

Three accessibility defects are fixed rather than added to: a progress bar that
announced nothing, and two labels rendering under the contrast minimum.

### Changed

- The Components and Vulnerabilities sections link to each other. A component's expanded detail opens the vulnerability list filtered to that component, and a vulnerability's detail opens the component list filtered to its package. Moving between the two lists meant retyping the name into the other section's search box. The links sit in the expanded detail because each table row is itself the expand control, and a control nested inside a control is not announced reliably by screen readers.

- The source viewer highlights what it is showing. A scanned file was rendered as numbered plain text, which is readable but says nothing about what is code and what is a comment. Grammars load only when a file that has one is opened, so a session that never opens a file carries none of them, and a file with no grammar — a licence, a binary, an unfamiliar extension — is shown as plain text rather than guessed at.

- Severity labels read from design tokens rather than colours written into the badge component. The five severity badges and the muted one each carried a light shade and a dark one as palette classes, kept in step by hand; the colours are unchanged, but they now live where every other colour in the app lives.

- The top bar has a help menu: documentation, the live demo, and the version that is running. Every link out of the app was inside a scan form before, so getting to the docs meant starting a scan first. The version comes from the running image; a local build that carries no version stamp says so rather than showing a blank.

- Korean text in the web UI is set in Pretendard, bundled with the app. It fell back to whatever the operating system supplied — Apple SD Gothic on macOS, Malgun Gothic on Windows — so a Korean screen looked different on each platform and its letterforms did not line up with the Latin text beside them. Latin still uses Inter; Korean falls through to Pretendard, which is drawn to match it. The face is split across unicode ranges, so a screen loads the ranges it actually shows.

- The Components and Vulnerabilities lists export to CSV, carrying whatever the table is currently showing rather than everything. Getting a filtered list into a spreadsheet meant copying rows out of the browser by hand. The file is written in the browser, so nothing about the scan leaves the machine, and it opens with the right characters in Excel.

- The dependency graph has zoom, fit-to-view and save-as-PNG controls. It could only be driven by a trackpad gesture before, which left a mouse or keyboard user with no way to change what was in view.

- Collapsible sections show that they can be opened. The conformance crosswalk row and its "Met with:" and "Example:" toggles were bare text with no chevron, so the way to see which requirements a count stood for was to guess that the label was clickable. Every folding surface in the app now carries the same turning chevron.

- Sections with nothing to show say so the same way everywhere. The dependency graph's "no relationships" and "too large" notes, its error, and the empty artifacts list were bare paragraphs while the rest of the app used a shared empty state.

- A file can be dropped onto the upload sources instead of picked through a dialog, and the upload reports how far along it is. The field was a bare file input: the firmware images and model weights these sources take run to gigabytes, and once the run started there was nothing on screen to say whether anything was moving. The chosen file now shows its name and size with a way to replace or remove it, and a percentage while it uploads.

- The progress bar reports its position to screen readers. It was rendered without its value reaching the underlying control, so it moved on screen while announcing nothing — this affected the scan progress bar as well.

- A narrowed table is somewhere you can return to. Filtering, searching or sorting the Components, Vulnerabilities or Licenses list writes that state into the URL, so reloading keeps it and the address can be handed to someone else as a link to exactly that view — "the critical CVEs in this scan" rather than "open this scan, then filter". The filters were held in memory before, so a reload dropped them and there was no way to point at a filtered view at all. Typing in a search box replaces the address rather than pushing it, which keeps the Back button meaning the previous screen instead of the previous keystroke.

- The global search takes Cmd/Ctrl+K from anywhere in the app and shows that shortcut in the box, and its results walk with the arrow keys. Reaching the search needed a mouse or a long tab sequence, and the result list could only be clicked: it carried a listbox role but no options to move between, so a keyboard user could type a query and then have nowhere to go. The list follows the ARIA combobox pattern now — focus stays in the input and the active result is named by `aria-activedescendant` — with Home and End for either end, Escape to close, and Enter still taking the first result when nothing is active.

- The fixed-version column reads in a darker green. The previous shade measured 3.77:1 against the light background, below the 4.5:1 minimum.

- The model integrity check reads in the same green as every other success mark. It used a shade that measured 3.77:1 on the light background, under the 4.5:1 minimum, and carried no dark-mode pair at all, so it stayed dark green against the near-black canvas.

- Deleting a scan asks for confirmation first, naming the scan it is about to remove. The delete control in the scan table and the one in the top bar's scan menu both removed a scan's output folder on a single click, and because the files are gone from disk with no copy kept, a mis-click could not be taken back. The prompt opens on Cancel, and a confirmed delete says so. Modal dialogs also hold the keyboard now: focus moves into the panel when one opens, Tab stays inside it, and it returns to whatever opened the dialog on close.

### Added

- A scanned AI model file is checked for whether loading it runs code. Pickle-format weights (`.pkl`, and the pickle inside a PyTorch archive or an `object`-dtype `.npz` member) are analyzed with picklescan, now installed in the base image, and the verdict feeds the file-security axis of the model risk assessment: a dangerous global reads `caution`, globals that need a human reads `review`, and a format that cannot execute code on load reads `ok`. BomLens reported this for models on HuggingFace by reading the Hub's own scan; a file that was never published had no such record and therefore no verdict at all. A clean result states its scope — it is a pickle analysis, not a malware scan — and a scan that could not run leaves no security axis rather than implying the file is safe.

- An AI model file can be scanned directly: `--model-file <path>` on the CLI, or the Model file tile in the web UI (up to 8 GB). The file's own header is read — GGUF, safetensors, PyTorch, pickle, npz, npy and ONNX are recognized by their magic bytes rather than their extension — and the result is the same CycloneDX 1.7 ML-BOM, with the same G7 conformance check and risk assessment, produced offline in the base image. Until now an AI SBOM required a HuggingFace model id, which left out weights a supplier delivers, internal models that were never published, and machines with no network. What each format can fill differs and is reported as such: GGUF declares a name, a license and an architecture, safetensors usually declares only tensor shapes, and a field the file does not carry is left empty rather than guessed. Every format contributes a SHA-256 over the whole file.

## [v1.10.5] - 2026-08-12

### Changed

Three changes alter what an AI-model scan writes, so a consumer of those artifacts sees different output than it did on v1.10.4. They are corrections rather than new behaviour, which is why this is a patch, but they are listed first because a tool reading the output has to know.

- The model is the subject of the ML-BOM. It moves to `metadata.component`, where CycloneDX names what a document describes, and the datasets it references stay under `components[]`. The generator had put its own scan job (`job-<timestamp>`) at the subject and left the model in the component list, so the document stated that it described a generator run. A tool that looked for the model in `components[]` has to look at the subject instead.

- The conformance report distinguishes a check with nothing to judge from one that is unmet. Such a check carries `naKind: "not-applicable"` in the JSON and leaves both sides of every coverage fraction, so the denominators move: an SBOM whose only subject is a model no longer collects format checks for having no packages to measure. Reports and the web UI label the state separately and count it on its own line.

- A model card whose license is `other` now carries the license the card declares, as a license name with a link to the file, rather than an SPDX identifier.

- Updated cdxgen to 12.8.3, which carries the BSD license-name correction from v1.10.4 in its own data: `0BSD` now covers only "Zero-Clause BSD", and "new BSD" resolves to `BSD-3-Clause`. BomLens still corrects the tables before a scan, because the sibling images pinned to an earlier cdxgen release ship the old ones. Running the correction against the 12.8.3 tables leaves both files byte-identical.

### Fixed

- A dataset a model card declares carries the repository owner as its producer. The owner was recorded only inside `componentData.governance`, which the conformance checks do not read, so every dataset arrived without one. The effect ran backwards: a card that declared its training data added a component per dataset with no producer and scored lower on the 2026 minimum elements than a card that declared none.

- The license of a model card tagged `other` is no longer guessed from the LICENSE text. With no identifier to copy, the generator matched its mapping table against the file body as a substring, and `mit` matches the `limited`, `submit` and `submitted` that ordinary license prose contains — an Apache-2.0-derived custom license was emitted as MIT, dropping the obligations the real terms carry. The discarded value is kept as a property so the correction is traceable.

- Dataset names scraped out of a model card's prose no longer count as declared training data. The generator fills `modelCard.modelParameters.datasets` from the card text, so a sentence reading "pretrained on approximately 12.5 trillion tokens" left a dataset named `approximately`, and a footnote left `only`; neither is a repository. A name survives when the card frontmatter declares it or the datasets API resolves it, and what was dropped is recorded on the model.

- An AI SBOM that follows the CycloneDX shape — a supplier submission, or a hand-written one, naming the model as the document's subject — is analyzed as an AI SBOM. Every model lookup expected the generator's layout, so such a document fell through all of them and was treated as ordinary software: no G7 minimum-element checks, no model risk assessment, no AI compliance profile.

- A dependency-graph check no longer fails a document that has no parts to relate, and the stale dependency root the generator emitted — keyed on an identifier nothing in the document defines — is folded into the model's own entry. A document that does have parts and no edges still fails.

- An SPDX document with no packages reports its name+version and PURL coverage as not-applicable, the way a CycloneDX document with no components does. Both checks had stayed "met" on an empty denominator, so a document that named nothing counted toward coverage on one format but not the other.

- A model card that publishes an evaluation table can satisfy the operational-KPI element. The check read its own path over `components[]`, which is the one place the model no longer sits now that it is the subject of its own ML-BOM, so no card could meet it.

- A Python component's license and version come from the installed distribution's own metadata, read through `importlib`, rather than from a filesystem guess at the `.dist-info` directory name.

## [v1.10.4] - 2026-08-10

### Fixed

- A BSD-3-Clause component is no longer reported as 0BSD. The two license-name tables the SBOM generator resolves against both mapped the generic BSD names — "BSD", "BSD License", "new BSD" — onto 0BSD, a license that carries no conditions at all, so components that require the copyright notice and license text to be shipped came out requiring nothing, and the notice generated from them left that attribution out. PyPI files every BSD variant under the single classifier "BSD License", which put most Python projects in reach of this; Maven poms naming "New BSD License" put Java ones there too. The tables are corrected before generation runs, which is the only point where the original name still exists — once the SBOM is written, a mislabelled component is indistinguishable from one that really is 0BSD. "new BSD" now resolves to BSD-3-Clause. "BSD" and "BSD License" resolve to nothing: the clause count cannot be known from those strings, so they reach the SBOM as a license name for a person to settle rather than as a wrong identifier.

- A Python component's license is settled on the installed distribution's own metadata — its PEP 639 license expression, the license text it ships, then its declared license name, in that order — rather than on the summary PyPI serves. That summary's license field increasingly holds the entire license text, which the generator scanned for the first license name it recognised: numpy and pandas were reported as Apache-2.0, off a bundled-dependency notice inside a BSD-3-Clause file. Evidence that settles on more than one answer, as a genuinely dual-licensed component does, keeps the upstream value for a person to read. Where a license was settled this way, the component records what settled it.

- The notice marks a license group whose name is not an SPDX identifier — "BSD License", "Dual License" — as unverified, instead of printing prose where a license belongs.

## [v1.10.3] - 2026-08-08

### Added

- The regulatory crosswalk's framework row opens to the requirements it counted. The table stated four numbers per framework and left the reader to work out which requirement each one was; the rows were already in the payload and nothing read them.

- A conformance element that is already met is one line. Its description and the values that satisfied it are folded away rather than dropped, because a reader who has just been told the element is met is not reading either again. Measured on an AI SBOM, the section went from 12,999 to 11,379 pixels — the elements that need attention had been sharing the page with forty that did not.

- The conformance screen leads with what blocks the SBOM. A line at the top says how many mandatory checks failed, how many advisory elements are short, and how many need a person, and the mandatory checks themselves now come first — they used to sit below every advisory row, which on an AI SBOM meant the bottom of a page twelve thousand pixels long. The rail badge counts the mandatory checks too, so it means the same thing on every scan instead of showing AI coverage on one and every-check passes on another.

- The 2026 SBOM minimum elements are their own block on that screen, grouped the way the guidance groups them, and their rows carry what the AI elements have carried all along: how the value was established, the fragment that would satisfy it, and — for the elements no scan can settle — what a person has to check. They had been rendering as three bare lines in the middle of the format list, because a row only did any of that for elements whose id began "g7-". Each of the 23 elements also has a plain-language description of what it is and what would satisfy it, in English and Korean.

### Fixed

- The regulatory crosswalk no longer reports failures as advisories. The table showed four counts and derived one of them as the remainder of the other three, which is the failure count; it was labelled "advisory", so the most serious category appeared under the mildest name on the page.

- The conformance report's regulatory crosswalk states how many requirements an SBOM fails, as its own column. The table carried present, gap and review, so a failure fell outside all three and the columns did not add up to the total. The four counts now account for every mapped requirement, and a regression test holds them to it.

- The conformance report explains what a person still has to check, and does so in the markdown as well as the HTML. The signing this tool offers is detached — the signature is a file beside the SBOM — and a report that reads one file cannot see it, so that row now says as much instead of reading as unsigned. A signature carried inside the document is still read and credited. The same notes cover the four practices no scan can settle: whether the SBOM covers everything, how corrections are issued, how it reaches the people who need it, and how often it is reissued.

- A binary or firmware SBOM now records the hash of the file that was scanned, on the component the SBOM is about. A recipient can hash their copy and tell whether it is the copy the SBOM describes. Scans with no single artifact — a source tree, a container image, an installed OS package spread across a root filesystem — record no hash rather than one computed over something that is not the artifact.

- The conformance report measures the target component alongside the components enumerated under it. The 2026 minimum elements describe their data fields over both, and measuring only the enumerated ones let an unidentified root pass without mention. The component hash algorithm is now checked against the recognized algorithm names rather than only for being non-empty, since a digest labelled with something unrecognized cannot be recomputed.

- A generated SBOM now states why a field is empty when it is empty. The 2026 minimum elements ask an author to distinguish a value they could not establish from one they are withholding, and a scan only ever produces the first — it writes what it managed to read and has no second set of findings to hold back. The statement is made once for the document rather than repeated on every empty field, which on a firmware image would mean thousands of properties saying the same thing. The conformance element that asks for it is measured automatically now instead of being left to a human reader, so a received SBOM that says nothing about its absences is reported as a gap.

- A component whose version the scan could not establish is no longer counted twice. Such a component is already marked as present with its version unestablished, and that marking is exactly the statement the minimum elements ask for, so the component-version element reads it instead of listing the component as missing the field.

- The conformance report now measures an SBOM against the 2026 SBOM minimum elements — 17 data fields and 6 practices, published by CISA, the NSA and the FBI with fifteen international partners including Germany's BSI, Japan's METI and Korea's KISA, replacing the NTIA elements of 2021. Every CycloneDX SBOM is measured, not only AI ones. The elements are advisory and none of them changes the pass or fail verdict, which stays with the submission criteria. Five of the six practices describe how an organisation operates rather than what a document contains, so they are surfaced as needing human review instead of being scored or quietly dropped.

- What counts as identifying a component is wider under this baseline than under the submission criteria: a PURL, a CPE, or an intrinsic identifier such as a hash. A firmware file entry that carries only a hash is identified here even though the submission criteria still ask for a PURL, so the report can say both things at once instead of only the stricter one.

- The regulatory crosswalk's US baseline was rewritten for the 2026 document. It previously mapped the 2021 elements onto the format checks; those mappings moved to the new elements, so a requirement is counted once rather than once per row.

- Every generated SBOM now records at which lifecycle phase it was produced, and with which tool at which version. A scan that reads source manifests is marked `pre-build` and one that reads a built artifact — an image, a binary, a firmware image, a root filesystem, a model — is marked `post-build`, which is the distinction a reader needs to know what the component data can mean. BomLens names itself among the tools that produced the document, alongside the scanners it drove, and a tool whose version was not recorded now says so instead of leaving the field empty. A merged SBOM claims no phase, because its inputs may each have had a different one.

- `--sbom-author` (or `SBOM_AUTHOR`) records the organisation or person that generated the SBOM. This is the entity running the scan, which is neither the tool nor the author of the software being scanned, and nothing in a scan can discover it. Left unset, the field is omitted rather than filled with a placeholder — and the generator's own default, which named the SBOM tool's publisher as the document's author, is no longer carried through.

### Fixed

- A binary or firmware SBOM is no longer marked short on fields its file entries cannot carry. Such a scan lists the delivered files alongside the packages it identified, and a file on disk has no package version and no PURL type, yet every one of them sat in the denominator of the name/version and PURL coverage checks. A firmware image whose packages were all identified reported 10% PURL coverage on that basis, and a binary reported 39 of 415 components named. Measured over the packages alone, the same two SBOMs report 18% and 39 of 39. Files are still expected to be identified, by the identifier they do carry: a new recommended check reports how many of them have a hash, and names the ones that do not.

- An SBOM whose only components are files now fails instead of passing. Once file entries stopped counting toward package coverage, a scan that recovered nothing but a file listing had an empty denominator and was reported as fully covered — the checks would have certified an SBOM that identified no package, which is what the submission criteria are asking about. An SBOM with no components at all, or one whose components are all datasets, is unaffected and reports no coverage complaint, as before.

## [v1.10.2] - 2026-08-05

### Added

- A desktop application's codec plugins now yield the libraries linked into them. A player ships each codec as a plugin that links the library statically, so the library is not a file of its own and nothing catalogs it — but the library stamps its own name and version into the plugin. Four such stamps are read now: a subtitle codec, a Dirac codec, the Theora reference library, and the runtime compiler the Dirac plugin carries inside it. Only the Theora entry carries a vulnerability identifier; the other three name products that exist in the vulnerability index as something else entirely, and attaching those would hand a codec another project's advisories.

### Fixed

- A firmware image shipped as a zip can now be uploaded through the web UI. Vendors commonly distribute firmware that way and the CLI has always unpacked it, but the upload form refused the extension while accepting every other compressed form, so a scan the CLI could run had no path through the UI at all.

- A component whose release could not be read is no longer reported as if its version were known. The scanner writes `UNKNOWN` in that case — a kernel module with no version in its metadata, a Go binary built without module information — and carrying it through made the conformance report count those components as versioned. The field is removed now and the component is marked as present with its version not established. On one switch OS this moves 3,581 components out of the "version known" count, where they never belonged. Which components are reported, and which vulnerabilities, is unchanged.

- A firmware SBOM now carries the dependency graph. What each installed package depends on is read out of the package database, but the step that assembles the SBOM from several identification passes took only the components, so the graph was dropped and the conformance report failed its transitive-dependency row on every firmware scan. References are followed to the record that survived the merge, and an edge whose endpoint did not survive is dropped rather than left pointing at nothing. The SPDX export carries it too.

## [v1.10.1] - 2026-08-04

### Added

- Firmware analysis opens more of what an image carries. Besides a container image store, a second filesystem with its own package database and an interpreter's installed library set are now cataloged when they sit beside the root filesystem rather than inside it. Each is recognized by the record of what is installed in it, not by a directory name. Set `FW_EXTRA_ROOTS=false` to read only the root filesystem.

- The frameworks an iOS app ships are now identified. A package holds one bundle per framework, each stating its name and version, and those are read as components. A framework that is the app's own code split into a bundle is marked with `bomlens:appOwnedFramework` rather than dropped, because the identifier that decides it is written by hand and can be spelled in a way the rule misses. No package identifier is written, since nothing in the bundle says which ecosystem the framework came from.

- An Android or iOS app package is now unpacked and read instead of being treated as one file, and the libraries an Android app declares about itself are identified. Gradle records each library that ships in the package under `META-INF`, one file per library holding its version, which gives a Maven coordinate the vulnerability step can use. Pass the `.apk` or `.ipa` as the target; the opt-in firmware image does the unpacking, and without it the scan says so.

### Fixed

- The conformance report no longer calls a package identifier without a version malformed. The version is optional in the identifier format, so a syntax check has nothing to say about a missing one, and two other rows already report it — one as a required failure, one as a warning that the identifier cannot be traced. A firmware image whose kernel modules carry versionless identifiers was failing a syntax row that had nothing to do with syntax.

- An SPDX export of a firmware scan now carries the container images the device holds and the distribution it runs. The converter writes a package only for what it counts as software, so both were absent, and so was the record of which container each package belongs to. They are packages in the SPDX file now, and the membership is a `CONTAINS` relationship. Which software the two formats list is unchanged.

- Packages installed inside a container carried by a firmware image are now matched against vulnerability data. A package database read out of a container layer gives a name and a version but no package identifier, because the identifier depends on which distribution the container runs and that is recorded inside the layer rather than at the root of what was scanned. The distribution is now read from the layer and the identifier written from it, including the source package the advisories are keyed on. Which components a scan reports is unchanged.

- A scan that cannot reach the upload server now says so and keeps its artifacts. It used to end on the transport's own exit code with nothing but a warning, which read as a failed scan even though every file had been written. The message names the server and says how to scan without uploading. A reply that carries no status code is reported the same way instead of ending the run mid-comparison.

## [v1.10.0] - 2026-08-03

### Added

- Yocto builds are analysed from the build directory itself, not only from an SPDX file handed over separately. The CLI takes the directory, the web UI recognizes one picked in the browser, and an uploaded SPDX archive is accepted. Where a build published no usable SPDX 3.0, the SPDX 2.x manifests it deploys are read instead.
- A firmware image's container image store is now catalogued. When the store sits beside the root filesystem rather than inside it — the usual layout on a switch OS, where most of what runs is in a container — its packages reach the SBOM, and each one records the container image and layer it came from. The images themselves appear as `container` components. `FW_EXTRA_ROOTS=false` reads only the root filesystem.
- Components a firmware carries but does not version are now reported. A library linked into someone else's binary is read from the symbols that binary exports; a program is read from the name it is installed under; the C library filling a `libc` slot is named from the marker inside its own file; a version stamped in an RCS keyword is read; and FRRouting is told apart from the quagga it forked from. Each judgement records the evidence behind it, and a component with no version recovered is marked as such so a clean vulnerability result is not read as covering it.
- Components that are known-malicious packages are flagged separately from vulnerabilities, since the response is removal and credential rotation rather than an upgrade. The check runs offline from a bundled snapshot of the advisories OSV publishes and matches by PURL only. `ENRICH_MALICIOUS=false` skips it. Each flag records the advisory id and the snapshot date.
- Dependencies are checked against the licence the project itself ships under, so a combination that cannot legally ship is visible before delivery. Declare it with `--license <spdx-id>` or `PROJECT_LICENSE`; every component gains a verdict with the reasoning recorded, and the risk report and the web UI list the clashes. Advisory only — nothing is stamped when no outbound licence is declared, and an absent verdict means "not assessed".
- The web UI accepts a build artifact where it previously accepted only source: `.jar`, `.war`, `.ear`, `.deb`, `.rpm` and `.whl`. A supplier who cannot hand over a source tree can often hand over what they ship.
- The result screens show what a scan looked at. The Source tree section pairs the file list with the file itself, for source trees, directory and rootfs scans, firmware, container images and archives. The capture is bounded — text only, per-file and total size caps — and says what it left out and why.
- A scan of someone else's SBOM now describes that document: its format and spec version, name and identifier, creation time, producing tool and the supplier it names, read before conversion. Fields the supplier left empty are omitted rather than shown blank.
- The Overview says what was scanned, and the left rail names the way out of a scan.
- Firmware analysis, AI-model SBOMs and deep CVE matching each need their own image, and the web UI and desktop app now offer to download it before the feature is used, with the download size and a count of the layers done. An unpulled image is still fetched on first use, and that download reports layer counts too.
- Installers are unpacked instead of read as a single file: `.exe`, `.msi` and `.dmg`, in the CLI and as a web-UI upload. What such a file carries is inside it, so the components were not visible before. Unpacking uses the opt-in firmware image; without it the file is read as before and the scan says what it looked at and what unpacking needs.
- Kernel advisories are matched. The bundled CPE index now also carries the Linux kernel, which every root filesystem holds. They are reported apart from the severity figures and in a list of their own, because a kernel accumulates thousands of advisories and most concern subsystems a given device never built.
- OS-context synthesis covers Debian/Ubuntu and Alpine packages as well as rpm, so OS packages in a supplier SBOM or rootfs scan get distro vulnerability matches.
- The documentation site's demo covers a container image, an AI model and a firmware image.

### Changed

- Vulnerability severity grades and licence classification names stay in English on the Korean UI and in the Korean report. They are the vocabulary of the advisory and of the classification itself, the generated reports already printed them untranslated, and the screen and the report now agree. The surrounding Korean is unchanged.
- Every distribution ships this project's own LICENSE and NOTICE, and the web UI reproduces the notices of the npm packages it bundles.
- The Android SDK images are no longer published, because publishing them redistributed the SDK. Build one locally, or point `ANDROID_IMAGE_PREFIX` at an image built elsewhere; the images published up to v1.9.0 are left in place so released versions keep working.

### Fixed

- Firmware unpacking reaches images it previously walked past: a filesystem image that was carved out but never extracted, a vendor squashfs whose magic is byte-swapped, an extraction that aborted on extended attributes, a Windows installer, and an image whose text carries one byte that will not decode. An archive is routed by what it holds rather than by its extension, and an empty result now says which of the possible reasons it was.
- A firmware image that nests bundled sub-packages is read from the real root filesystem rather than from whichever candidate the filesystem happened to list first, which was neither depth order nor stable between machines.
- Firmware identification no longer reports the same component twice, no longer carries an identifier built out of a kernel module's own name, and lets a versionless judgement yield to a versioned one even when the two spell the name differently. The caps whose warnings tell you to raise them now actually reach the scan.
- The NOTICE lists what a notice is for. A firmware's kernel modules fold into one line per licence naming their count and their kernel, and the file entries a scan records as inventory fold the same way instead of appearing as components with no attribution beneath them.
- A source scan no longer modifies the project it scans. Files the resolvers own are snapshotted and put back, and build directories that were not there before are removed; nothing that already existed is deleted, and the restore runs on an aborted scan too. `BOMLENS_KEEP_BUILD_OUTPUT=1` keeps the resolved tree. The generated SBOM is no longer written into the scanned tree first.
- Web UI corrections: the licence list is back in the Licenses section, the rail no longer clips "SBOM conformance", a scan is typed by what it scanned rather than by its SBOM's root, the risk colour tokens work with an opacity modifier, the licence distribution tint is softer, the regulatory crosswalk shows its advisory count, the result subtitle drops a redundant word, and the demo's install link follows the UI language.
- A CPE upstream-version pattern was wrong, and the message about a PURL failure now says when the components carry a CPE instead. The unpack path no longer leaks into firmware component names, and zstd's broken-pipe noise stays out of the scan log.
- The demo bundle and the release assets no longer publish the contents of other people's files or the scratch directories a build leaves behind.
- `--help` no longer runs a command while printing its own text, and the words it dropped are back.
- Vulnerability matching by CPE covers every component that carries one, not just those the signature pass identified, and reaches the components a purl cannot serve. Version comparison is stricter: release prefixes such as `go1.25.6` and `v0.37.0` are read as the numbers they are, and a value that cannot be compared as a version no longer satisfies every advisory bound.

## [v1.9.0] - 2026-07-25

### Added

- `--model` scans now carry a risk assessment beside the inventory: each model and dataset is given a usability verdict — `ok`, `conditional`, `caution` or `review` — so a development team can tell at a glance whether a HuggingFace model is usable and under what conditions. Three axes feed the verdict. The license axis matches every HuggingFace license tag against a curated terms registry (`docker/lib/ai-risk-knowledge.json`) that records whether commercial use, redistribution and derivatives are allowed, the conditions that apply, and a link to the license text; a `license: other` model has its LICENSE file read and any restrictive wording quoted verbatim, and a fine-tune whose declared license conflicts with an inheritable base-model license (Llama, Gemma, the RAIL family, non-commercial CC) is flagged. The file-security axis reads HuggingFace's own per-file scan results (ClamAV and picklescan) over the metadata API without downloading a weight, and records whether the weights use a pickle-format that can execute code on load. The datasets axis rolls up each referenced dataset's license and its declared risk markers (personal data, access-restricted repositories). `--usage internal|product|redistribute|outputs-only` tailors the verdict to how the model will actually be used, so only the conditions that bind that scenario decide it. The verdicts are stamped into the SBOM as `bomlens:assessment:*` properties, summarized in the AI compliance profile and shown as grade badges in the web UI, always with the note that the assessment is guidance, not legal advice. An unrecognized license always falls to `review`, never a guess. (#473, #474, #475, #476, #478, #479)
- The conformance report now maps every SBOM — not only AI ones — to the EU Cyber Resilience Act (through BSI TR-03183-2) and the NTIA minimum SBOM elements, so a plain software SBOM shows which baseline documentation elements it already satisfies. Reference only; it does not certify compliance. (#462)
- An AI model card names its training datasets and stops there. BomLens now resolves each id against the HuggingFace datasets API into its own CycloneDX `data` component — the declared license, content digests and upstream provenance — linked to the model as a dependency, which is what the G7 dataset cluster asks for and what a provider writes an EU AI Act training-content summary from. A dataset that cannot be read (withdrawn, renamed, or private to someone else) is kept with an explicit unresolved marker rather than a fabricated license. (#456)
- The AI compliance profile's rollup — G7 status by cluster, the regulatory crosswalk and the licenses flagged for review — now opens the conformance report itself, so the two artifacts no longer restate each other; the standalone AI-profile HTML is gone while the JSON and Markdown digests remain. (#455)
- The conformance HTML report was reworked to be read at a glance: numbered rows, a distinct colour for review-only elements, each requirement's regulatory provisions carried on its own row, and the fill-in guidance shown inline per row instead of in a separate section. The web UI conformance section is labelled "SBOM conformance" and states that a single mandatory-format failure — not an advisory G7 gap — is what fails an SBOM. (#454, #463)
- The conformance and AI compliance profile reports render in Korean with `--lang ko` (`REPORT_LANG=ko`); the machine-readable JSON stays English as a contract. (#447)
- The open-source risk report (`_risk-report.md`/`.html`) now renders in English by default and in Korean with `--lang ko`, matching the conformance and AI-profile reports. A global user no longer receives a Korean-only risk report, and the model risk assessment disclaimer prints in both languages.
- `--deep-cve` recovers NVD-only Maven CVEs that Trivy misses for older Java libraries, matching by CPE with grype in an opt-in `bomlens-deep-cve` image pulled on demand. Findings not verified against the live NVD version range are flagged version-unverified in the report. The web UI offers the same deep CVE matching for an uploaded SBOM. (#465, #472)
- A supplier SBOM that lists every rpm/deb package but omits the operating-system component now gets one synthesized from the dominant distro PURL, so Trivy can select the right advisory database instead of returning zero findings for valid PURLs. Skipped for AI SBOMs; disable with `ENRICH_OS_CONTEXT=false`. (#464)
- Supplier SBOM analysis (`--analyze`) now accepts UTF-16 and BOM-prefixed files and SPDX 3.0 JSON-LD, so an SBOM exported by a tool that writes those parses instead of failing. (#468)
- The Windows launchers (`sbom-ui.bat`, `check-setup.bat`) now speak English as well as Korean, following the same rule as the desktop app: `SBOM_LANG` wins, otherwise the Windows display language, and anything that is not Korean gets English. This also removes the boxes-instead-of-text problem on a Japanese console, where the font has no Hangul glyphs and no codepage can help.
- `bomlens.settings.example.txt`: environment variables do not survive a double-click, so `UI_PORT`, `SBOM_LANG`, `SBOM_PULL`, `SBOM_IMAGE_TAR`, `SBOM_SCANNER_IMAGE`, `SBOM_OUTPUT_DIR` and `SBOM_UI_MOUNT_DIR` are now also read from a text file beside the scripts (or `%USERPROFILE%\.bomlens\settings.txt`). A real environment variable still wins.
- Offline install: `SBOM_IMAGE_TAR` loads a `docker save` tar instead of pulling, and a `bomlens-image.tar` next to the scripts is picked up automatically. With `SBOM_PULL=never` the launcher never touches the network — a USB stick with the `.bat` and the `.tar` needs no registry, no command line and no proxy setup. `SBOM_PULL=always` refreshes a cached `:latest`, which previously stayed pinned forever once pulled.
- `sbom-ui.bat` picks a free port instead of failing: a busy **or Hyper-V/WSL-reserved** port now moves to the next free one. The reserved-range case was the common false green light — nothing is listening, yet Docker still cannot bind.
- The desktop app shows aggregate pull progress (layers complete, elapsed time) with a heartbeat, so the multi-GB first download no longer looks frozen during the long silent stretches, and both start screens gained an "Open log folder" button so a failing user can hand over `startup.log`.
- Pull failures are now classified (proxy, DNS, auth, disk, timeout) and the screen explains the actual fix. The proxy text states the thing that trips people up: the image is fetched by the Docker daemon, so setting proxy variables for the app has no effect.

### Changed

- Updated cdxgen to 12.8.0 and syft to 1.48.0. (#432, #433)
- Documentation: the AI model guide gained a worked conformance example with openable sample reports and now covers the model risk assessment, `--deep-cve` and the generalized regulatory crosswalk are documented, the architecture and pipeline diagrams were redrawn as authored SVG legible at page width, and the getting-started pages and environment-variable reference were synced across English and Korean. (#443, #445, #446, #448, #449, #469, #470, #471, #477, #481)

### Fixed

- Web UI / desktop firmware and AI-model scans no longer report failure after generating every artifact. These run as a sibling container, which inherited the entrypoint's upload-on default and then exited with "API_KEY and API_URL are required" because no credentials were forwarded — so the scan stream reported `ok:false` despite a complete result set. The sibling is now told generate-only by default (matching the in-process path); when an upload is configured, the destination is forwarded with the API key by name only, keeping it off the argv.
- `--identify-vendored` (SCANOSS) no longer reports a false "no vendored open source found" when the search response could not be processed. One malformed record in the remote response (a `purl` returned as a string) aborted the whole transform, discarding every genuine match and labelling the result "no-match"; the fields are now guarded and an unprocessable response reports "search didn't complete" so the user retries.
- `--sign` now fails loudly instead of exiting 0 when cosign cannot produce a signature (wrong or encrypted key), rather than leaving the user to believe an unsigned SBOM is signed.
- Firmware unpackers (unblob, BANG, unsquashfs, binwalk) run under a wall-clock `timeout` (`FW_UNPACK_TIMEOUT`, default 900s) so a decompression-bomb or malformed image cannot hang the scan; firmware input is attacker-supplied.
- The CLI forwards `API_KEY`, `SCANOSS_API_KEY` and `COSIGN_PASSWORD` to the container by name only, so a scan secret no longer sits on the `docker run` argv where a local `ps` could read it — matching the web-server path.
- The web UI no longer hangs or breaks its recent-scans list on a malformed uploaded SBOM. A supplier SBOM (the untrusted ANALYZE input) with a non-object component — or a component whose `properties`/`licenses` is not a list — made the result-summary raise, so the scan never reported completion and one poisoned scan folder crashed the whole recent-scans sidebar. Malformed component entries are now skipped, valid ones still summarize, and the scan stream always terminates. The uploaded docker-image reference is validated like every other scan target, and the tarball-upload guard now also rejects a symlink member whose target escapes the extraction directory.
- The AI model risk assessment badges read consistently: the `ok` grade now uses the same visual weight as the other grade badges, so the risk colour draws the eye rather than a solid-green "ok" outshouting a "caution" beside it.
- `THIRD_PARTY_LICENSES.md` now attributes grype and the `bomlens-deep-cve` opt-in image (Apache-2.0) added for `--deep-cve`, which had shipped without an entry.
- The downloadable CLI bundles (`bomlens-cli-linux.tar.gz`, `bomlens-cli-windows.zip`) now carry the host-side files `scan-sbom.sh` needs — `docker/lib/source-detect.sh` (sourced on the host) and `build-prep.sh` — so an extracted bundle runs standalone. A bundle was previously missing `source-detect.sh`, so even `scan-sbom.sh --help` exited before any scan; the release build now extracts each bundle and runs it as a gate so this class of packaging gap cannot ship again.
- Conformance no longer fails PURL coverage when there is nothing to measure. An SBOM whose only components are datasets (no packages) counted an empty denominator as 0% and failed an otherwise complete AI SBOM. (#457)
- The first-run download figure is now the measured one. Every surface said the scanner image is "about 3-4 GB", which is its uncompressed size on disk rather than what is transferred: the registry manifest puts the actual download at about 250 MB. The launchers, the desktop app and the docs now say 250 MB, and they add the part that was missing — the first scan of a project fetches a language image as well (0.6-1.7 GB, once per language). The AI model guide's comparison figure was corrected the same way (3.5 GB to download).
- Container start failures no longer leak Korean strings into the English UI. `lib/container.mjs` threw hardcoded Korean text that bypassed i18n, so an ordinary port conflict or start timeout produced `Startup failed: docker run 실패: ...` for a non-Korean user. Errors now carry a code that `i18n.mjs` translates, and a test asserts no Hangul in the English dictionary.
- `sbom-ui.bat` no longer closes its window silently. Any failure after the Docker check — port conflict, bad mount, container crash — used to vanish instantly with no message; every path now explains itself and holds the window, and the container exit code is reported.
- A stopped Docker engine is no longer reported as "Docker is not installed" by the Windows launchers, which sent users off to reinstall Docker they already had.
- `SBOM_UI_MOUNT_DIR` handling: a trailing backslash mangled the whole `-v` argument, and a path containing `&` was executed as a command rather than printed. Trailing separators are stripped and unsafe paths are rejected with an explanation.
- No timeouts existed on the desktop app's Docker calls, so a wedged daemon or a firewalled registry hung on a live-looking window forever. Status checks are now bounded and the pull aborts when it genuinely stops making progress (a stall timeout, not an absolute one, so a slow but healthy download is not killed).
- The desktop app falls back to known Docker install paths when `docker` is missing from `PATH`. Installing Rancher Desktop without restarting Explorer left the app reporting "Docker isn't installed" while the engine ran visibly in the tray.
- `check-setup.bat` and `bomlens.settings.example.txt` now ship in the Windows release zip. The launchers' own error messages tell users to double-click `check-setup.bat`, which was not in the archive.
## [v1.8.3] - 2026-07-20

### Added

- AI-model scans can now read a private or gated HuggingFace repository. Set `HF_TOKEN` (read scope; `HUGGING_FACE_HUB_TOKEN` is accepted as an alias) and `--model` resolves repositories that are not public yet — the case that matters when you are checking your own model before publishing it. The value is passed to the container by name only, so it never appears in the process list, the SBOM, or any report. The web UI inherits the variable from the environment that launched it rather than accepting a token over HTTP, and `/capabilities` exposes only a boolean saying whether one is present. (#434)
- The conformance report now says how to close each G7 gap, not just which elements are missing. For every advisory element that has an automated source and is absent, `_conformance.md` and `.html` print the CycloneDX fragment that would satisfy it plus a link to the authoritative documentation, and `_conformance.json` carries the same under an optional `guidance` key. The guidance registry lives in `docker/lib/g7-guidance.json` (override with `G7_GUIDANCE`), keyed by element id like the regulatory crosswalk, and is the single source the web UI now reads too. Passing and review-only elements are excluded, so a well-documented model adds no section at all. The AI compliance profile lists the same gaps with their reference links and points at the conformance report for the fragments. (#435)
- Every component in the generated SBOM now carries a `bomlens:licenseClass` property with its copyleft-strength class (`network-copyleft`, `strong-copyleft`, `weak-copyleft`, `permissive`, `uncategorized`), mirroring the classification the web UI shows, and the risk report gains a per-class count table plus the network/strong-copyleft components driving the exposure. Unknown licenses are never assumed permissive. A test guard keeps the UI and scanner classifications from silently diverging. (#420)

### Fixed

- An AI-model scan whose model could not be read no longer reports success. The OWASP generator swallows a failed HuggingFace fetch, logs a warning, and fills the model card with generic defaults (`transformer`, `text-generation`, string in and out), so a `401` — or an id that does not exist at all — produced exit 0, a full artifact set, and a conformance report reading `result=pass` with 19 G7 checks satisfied, for a model nobody could open. Since that fabricated card is not empty, the existing card-present gate let it through. BomLens now inspects the generator's own log, refuses the run, deletes the output, and says the values were placeholders rather than the model; a `401` or `403` gets a hint that differs by whether a credential was supplied. A pending organizational token produces exactly this case. (#438)
- The CLI completion summary now lists the artifacts actually on disk instead of one line per requested flag, so a step that failed to deliver no longer announces a file the user does not have. Running `--spdx` or `--all` against a pre-v1.8.0 scanner image was the common case: no SPDX step exists, none runs, and the summary still named an SPDX artifact. (#425)
- `--model` no longer ships an empty security report. Both guides and the web UI state that an AI-model scan skips it because a model has no package dependencies to match CVEs against, but the CLI's risk-report defaults re-enabled security for every mode, so Trivy ran against an ML-BOM and wrote a `_security.*` set containing nothing. (#426)

### Changed

- SPDX export moved out of the New scan form and into the results. The toggle asked users to decide, before any scan ran, whether they would need SPDX later, and answering wrong meant a full rescan. A scan now always writes CycloneDX, and the SBOM card in the Artifacts section offers "Export as SPDX 2.3", which converts the finished BOM and starts the download right away; the converted file joins the artifact list and the ZIP bundle. Both paths run the same conversion helper, so the result is identical to the CLI's `--spdx`, which is unchanged along with `--all`. Signing remains CLI-only, and the button is hidden where no converter is reachable. (#439)
- The New scan form now seeds the version field with `1.0.0` when the source states no version of its own, so a first-time user who accepts the autofilled project name and presses Run no longer bounces off version validation. A version the source does carry — a docker tag, a `name-1.2.3` file, SBOM metadata — still wins, and an edit is never overwritten. (#429)
- The New scan validation summary no longer tells you to enter a project name that is already filled. Since the inline messages identify the offending fields, the line by the Run button became a neutral pointer to them, and the Korean copy lost a translationese parenthetical. (#428)
- The components table now renders large SBOMs with recycled row chunks: the whole filtered set (up to the 2,000-row server cap) is reachable by plain scrolling, offscreen rows are replaced by measured spacers so the DOM stays small, and the "Show more" button is gone. (#421)
- A failed upload or token stash on the New scan form now shows a situation-specific message (file too large, server unreachable, server error, rejected input) in both languages instead of the raw exception text; the technical detail moves to fine print. (#414)
- The nightly "macOS real scan (Colima)" job was retired: its last 19 runs all failed deterministically at Colima startup (the hosted arm64 runner boots neither the vz nor the qemu backend), so the scan never actually ran. The evidence and the re-add condition are recorded in the workflow; macOS coverage remains a maintainer-run local check. (#422)

### CI

- Example scan jobs reclaim about 25 GB of runner disk before any image work, dropping preinstalled toolchains the project never uses. The dotnet, swift and rust examples pull a language SDK image on top of the scanner image and were intermittently exhausting the runner's free space, failing with "no space left on device" before an SBOM was written. (#430)
- The Dockerfile lint (hadolint) is now blocking at error level, and the external-link check's advisory status is documented inline. (#413)
- A Korean prose style gate now lints the public docs on every PR (`scripts/ko-style/`): translation-ese patterns and the repository's terminology decisions (디렉터리/배지 spellings, 컬럼→열, 리포트→보고서, no coined words), with a self-test proving the linter still detects violations. Applying it fixed six live violations. (#417)
- The SPDX checks the Windows verification round left to a human eye — the SPDX chip and the chip addressing the `.spdx.json` artifact — are now Playwright specs, now covering the on-demand export flow that replaced the scan-form toggle. (#419)

### Documentation

- The AI-model path is now visible from the entry points. The landing intro listed inputs as source, container, binary or a received SBOM — omitting firmware and AI models entirely — so a visitor looking for a G7 or EU AI Act SBOM tool found nothing on the front page. (#427)
- The AI model guide now says where `scan-sbom.sh` comes from. It opened with `docker pull` and then invoked the script without linking any installation page, which left a reader arriving from an external guide unable to run the first command. (#440)
- Documented the SPDX export toggle in the web UI reference pages. (#436)
- The README demo GIF is now reproducible: a tagged Playwright spec drives a stubbed scan through the walkthrough and the recording is made in the same pinned container as the guide screenshots. The previous hand recording predated the regulatory crosswalk, license classification and current New scan form, and rotted silently whenever the UI moved. (#424)
- Synced the docs site and README with features shipped across v1.5–v1.8 that were undocumented, thin, or inaccurate: the web UI upload step (Dependency-Track/TRUSCA), the Maven/Node full-graph opt-outs (`BOMLENS_MAVEN_FULL_GRAPH`, `BOMLENS_NODE_FULL_GRAPH`), the conformance spec-version overrides (`CYCLONEDX_SPEC_VERSIONS`, `AI_CYCLONEDX_SPEC_VERSIONS`, `SPDX_SPEC_VERSIONS`), the `ENRICH_EOL` and `STALENESS_ENRICH` variables, the AI compliance profile card and `_ai-profile.*` artifacts, and the `--ui --mount` host-folder option. Corrected the `--all` description, which omitted the `--spdx` it also implies, and the "(CLI only)" note on `--byte-stable`, which has a web UI toggle as well. (#409)
- Added a CI gate (`scripts/check-doc-env-coverage.sh`) that fails when a user-facing environment variable in `scan-sbom.sh --help` is documented in neither the CLI nor the Docker-image reference — the code-to-docs counterpart of the existing docs-to-code drift check. Applying it documented the previously missing `SBOM_AIBOM_IMAGE` override. (#410)
- Korean pages: fixed translationese and coined terms concentrated in the web UI reference and the vendored-OSS guide, unified three drifting notations (디렉터리, 배지, 보고서), and recorded the terminology decisions in the style guide. (#415)
- English pages: a native-quality pass fixed two real defects — firmware-guide links mislabeled "(Korean)" and stale tool version pins in the architecture page — plus literal collocations, run-on passages, and naming consistency. (#418)
- Guide screenshots were regenerated in the pinned Playwright container, so the conformance section and New scan form images match the shipped UI (regulatory crosswalk, AI compliance card, SPDX toggle). (#416)

## [v1.8.2] - 2026-07-15

### Changed

- Supplier-SBOM conformance no longer fails outright on `pkg:generic` or custom PURLs. These were a mandatory check, so a single untraceable component failed the whole verdict even when every other requirement was met — common for embedded and firmware supplier SBOMs. The `no-generic` check is now advisory (a warning, not folded into the recommended-coverage warnings), the count stays visible through a new `untraceableComponents` field and a report line, and the overall pass/fail is left to the remaining mandatory checks.

### Fixed

- The SPDX conformance transitive-dependency check now counts `DEPENDENCY_OF` relationships as well as `DEPENDS_ON`. Syft writes OS-package dependency edges in SPDX as the reverse relationship `DEPENDENCY_OF` (for example `NetworkManager-libnm DEPENDENCY_OF NetworkManager`), never `DEPENDS_ON`, while the same scan's CycloneDX carries `dependsOn`. The check only asks whether dependency edges exist, so it now accepts both directions; previously every Syft-generated SPDX submission received a false transitive failure despite a fully populated dependency graph. Both the SPDX JSON and Tag-Value paths are covered; the CycloneDX path is unchanged.
- Post-processing modes now fail closed when the finished SBOM never reaches the host. The host-output verification was gated on `--generate-only`, so the default path — including ANALYZE — printed "Analysis Complete!" over an empty folder when the `/host-output` mount did not reach the host (an output directory outside Docker Desktop file sharing, or under `/tmp` on Colima, where only the home directory is shared to the VM). Every post-processing mode writes the output file, so its absence now reports the failure in all modes.
- Source-tree enrichment is confined to source-scan modes. The vendored-OSS (SCANOSS) and CocoaPods steps read the mounted source root with no mode guard, and the web UI mounts its host directory for every mode, so an ANALYZE of a supplier SBOM could discover a stray `Podfile.lock` in that tree and merge unrelated components into the result. Both steps are now gated on the scan mode, so ANALYZE, MERGE, IMAGE, BINARY, ROOTFS, FIRMWARE, and AIBOM no longer scan a mounted source tree.
- Empty file components from SPDX conversion are dropped. Syft's SPDX-to-CycloneDX conversion turns each SPDX file entry into a `file` component with no name and no PURL — an unidentifiable row with no CVE match, license, or attribution. A supplier SPDX with a large file section added thousands of these, skewing the notice count and the UI inventory. A normalize filter now drops only components that are both a file and carry neither name nor PURL; real packages and named or PURL-bearing file components are untouched.

## [v1.8.1] - 2026-07-15

### Added

- Regulatory crosswalk on the AI SBOM conformance report: each G7 minimum element that maps to a regulation is linked to the documentation obligation it touches, so a reviewer can see which regulatory requirement a missing element concerns. Two frameworks are mapped — the EU AI Act's Annex IV technical documentation (Regulation (EU) 2024/1689, Article 11(1)) and the Korean AI Framework Act (제31/32/33·34/35조). It is informational only: it never changes a check's status or the overall result, and the report states that BomLens does not certify compliance with any regulation. The mapping lives in `docker/lib/regulation-crosswalk.json`, keyed by G7 element id and validated against the registry so it cannot drift silently.
- AI compliance profile: for an AI SBOM, a one-page profile (`{prefix}_ai-profile.{json,md,html}`) re-aggregates the G7 status by cluster, the regulatory crosswalk, and the components whose license is flagged for review (AI behavioral-use or non-commercial). It runs no scan, makes no compliance determination, and is a no-op for a non-AI SBOM.
- Web UI: the Conformance section now shows the regulatory crosswalk as a sub-block (per-framework present/gap/review with the no-certification disclaimer) and a compact AI compliance summary card, and the AI profile reports are listed and downloadable.

### Changed

- The repository and tool identifiers were renamed from sbom-tools to bomlens; references across the docs, configuration, and image names were updated.

## [v1.8.0] - 2026-07-13

### Added

- Components past their published end-of-life are now flagged, offline by default. A bundled endoflife.date snapshot is matched by PURL coordinate (accuracy-first closed mapping — an unmapped component is left untouched, never guessed), and the result is surfaced in the web UI results. A runtime or framework past EOL receives no upstream fixes, so this answers a supply-chain question distinct from CVEs.
- Component version currency: the same snapshot reports when a component is behind the newest patch of its own release line (offline, default on — a safe in-cycle upgrade signal). With `STALENESS_ENRICH=true`, deps.dev is queried per package (opt-in, default off) for the absolute newest version, releases-behind, and last-release date across npm, PyPI, Maven, Go, Cargo, NuGet, and RubyGems.
- Opt-in SPDX output: `--spdx` (env `GENERATE_SPDX`, included in `--all`) additionally exports the finished BOM as SPDX 2.3 JSON (`{prefix}_bom.spdx.json`) after every enrichment step, with its own signature under `--sign` and byte-stable output under `--byte-stable`. The web UI gains an "SPDX export" toggle. CycloneDX remains the working and upload format; CycloneDX-only data (vulnerabilities, `bomlens:*` properties) is not carried over.
- The web UI can scan directories outside the launch folder — including the running host OS. `scan-sbom.sh --ui --mount <dir>` (repeatable; `SBOM_UI_MOUNT_DIR` for the Windows launcher) mounts each directory read-only and the Directory path input offers them as scan locations. The desktop app adds an in-app folder picker that persists the mounts across restarts. Scanning a live `/` excludes `/proc`, `/sys`, `/dev`, and `/run`.
- The sidebar rail and the overview jump card now show the conformance coverage figure (G7 element coverage for AI SBOMs, passed/total format checks otherwise), like the component and vulnerability counts.
- THIRD_PARTY_LICENSES.md now records the web UI's bundled fonts (Inter and JetBrains Mono, both OFL-1.1) with the attribution the license requires.

### Changed

- Supplier-SBOM conformance now enforces two more submission requirements as mandatory checks: the spec version must be in the accepted range (CycloneDX 1.3–1.6 and SPDX 2.2–2.3, overridable via `CYCLONEDX_SPEC_VERSIONS`/`SPDX_SPEC_VERSIONS`; AI SBOMs also accept CycloneDX 1.7, which the AIBOM toolchain emits), and every PURL must follow the standard `pkg:type/name@version` shape — colon coordinates, a missing `pkg:` prefix, a missing version, or raw spaces now fail with the offending PURLs listed. Previously only PURL presence and the `pkg:generic` ban were enforced, so a schema-valid SBOM with malformed PURLs passed.
- Firmware CVE matching no longer bundles cve-bin-tool's ~1.5 GB NVD database, which could not be built reliably — cve-bin-tool's NVD `api2` fetch is rate-limited into multi-hour stalls (and blocked outright from cloud runner IPs), and its `json-mirror` source is dead. cve-bin-tool now only identifies firmware binaries; their CPEs are matched against a compact index (~130 MB) distilled at build time from the NVD data feeds (`fkie-cad/nvd-json-data-feeds`, a plain git clone with no rate limit or API key). The firmware image builds on standard cloud runners again — no NVD key, no BuildKit secret, and no self-hosted runner — while offline/air-gap matching and the security-report contract are unchanged.

### Fixed

- `scan-sbom.sh --ui` no longer requires a TTY, so the documented web UI entry point works from CI, pipes, and wrappers instead of dying with `the input device is not a TTY`.
- When a zip created by PowerShell `Compress-Archive` is rejected by the container's `unzip` (backslash-separated entries), the scan now explains the cause and suggests re-zipping with Explorer instead of printing a bare `unzip failed`.
- Web UI layout defects found in a full-screen visual audit: the new-scan settings panel fits one screen again (advanced options and upload are collapsed disclosures with an enabled-count badge), large dependency graphs snap to a legible zoom instead of rendering as a dot cloud (the snap handler was attached after the synchronous initial layout and never fired), small result tables no longer pad to an empty 256px box, the overview card grid no longer leaves a lopsided empty tail, and the security artifact card no longer shows two identical "JSON" chips.

## [v1.7.0] - 2026-07-08

### Added

- iOS apps are now supported: a CocoaPods `Podfile.lock` or a Swift Package Manager `Package.resolved` is read into the SBOM with the full transitive pod/package set, and — for CocoaPods — the dependency graph reconstructed from the lockfile. Resolution is lockfile-first, so it runs offline and needs neither the `pod` CLI nor macOS. (cdxgen's own CocoaPods path requires `pod`, which the Swift image does not carry, and it aborted the scan when a `Podfile` was present.)
- The web UI can upload the generated SBOM to a Dependency-Track or TRUSCA server (previously CLI-only). New scan has an optional Upload section for the destination, server URL, API token, and — for TRUSCA — the project id. The token is stashed single-use and the server URL and token are used for that run only, never stored.
- New scan exposes a "Reproducible output" toggle in the advanced options, surfacing the byte-stable mode that was previously CLI-only. When on, re-scanning the same source produces a byte-for-byte identical SBOM. The toggle is hidden for supplier-SBOM analysis and AI model scans, where it does not apply.

### Changed

- Best-effort post-processing steps (normalize, CPE and AIBOM enrichment, conformance, vendored-OSS suggestion) no longer swallow real failures. They kept the never-abort guarantee by ending in `|| true`, which also hid genuine errors; each step now logs a WARN and stamps `bomlens:pipeline-step-failed` on the SBOM when it fails, so a degraded run is visible instead of silently incomplete.

### Fixed

- Maven source scans no longer inflate the SBOM with the test and provided toolchain (junit, lombok, etc.). The scan is scoped to the deployable runtime set using cdxgen's resolved scope tags — compile and runtime dependencies are kept, test and provided ones are dropped — the Maven analogue of the Android and npm release-scope fixes. Set `BOMLENS_MAVEN_FULL_GRAPH=1` to keep the full graph.
- Android product-flavor projects now scope to the release runtime classpath instead of silently falling back to the full build + test graph. The release-config selection dropped every candidate when a project had no plain `releaseRuntimeClasspath` (only flavored variants such as `freeReleaseRuntimeClasspath`), so flavored apps were reported with their whole toolchain. It now prefers the plain classpath and otherwise takes the first flavored release variant.
- Node.js (npm) source scans no longer inflate the SBOM with the `devDependencies` tree (jest, eslint, the Babel toolchain, etc.). The scan is scoped to the deployed `dependencies`, so build and test tooling the app never ships is excluded — the npm analogue of the Android release-scope fix. Set `BOMLENS_NODE_FULL_GRAPH=1` to keep the dev + prod superset.
- Android (AGP) source scans no longer inflate the SBOM with the build and test toolchain. The scan is scoped to the deployable release runtime classpath, so only the components shipped in the APK are recorded.
- Firmware scans no longer silently report zero CVEs from a vulnerability database that lacks NVD data. The build gate now rejects a bundled CVE database without a real NVD advisory corpus instead of shipping it.
- Native Windows source scans work under Git for Windows: docker bind mounts and the Git Bash resolution in `scan-sbom.bat` were corrected so a Windows (MSYS) shell can run a scan instead of failing at container start.
- Windows web/desktop UI source scans resolve transitive dependencies again. The cdxgen (and firmware/AIBOM) sibling containers were bind-mounted by a Windows drive path (`C:/…`) that the in-container Linux docker CLI cannot consume, so the scan silently fell back to syft (direct dependencies only). The siblings now inherit the UI container's mounts with `--volumes-from`, so they run on every host OS — verified on Windows, where UI and CLI scans now produce identical SBOMs.
- Firmware security reports are no longer empty. The bundled Trivy could not decode the firmware SBOM's `firmware` root component type and failed the whole scan; Trivy is now retried on an input copy whose root type is coerced to one it accepts, so the vulnerability report is populated while the delivered SBOM keeps its accurate `firmware` type.

## [v1.6.0] - 2026-07-03

### Added

- AI SBOM conformance now covers the full G7 minimum-elements checklist: seven clusters rendered as 51 checks, each tagged as read from the SBOM, inferred from signals, or requiring human review. The web UI groups the results by cluster, and the AI model guide explains what the checklist is, its EU AI Act context, and how to read the report.
- The desktop app checks for a newer release on startup and offers the download page.
- The desktop app recovers without a relaunch: the Docker-missing and failure screens have retry buttons, a scanner container that dies after the UI loads is detected and reported, containers left behind by a crash are cleaned up on the next start, and a second launch focuses the running window instead of starting a duplicate.
- Desktop quality of life: the version is visible on the start screen and About panel, window size and position are remembered, startup progress is written to a log file, and the start screens support light mode, a language toggle, and per-OS Docker installation guidance.
- New scan prefills the project name and version from the scan source (git URL, Docker image tag, uploaded file name, or SBOM metadata), marks required fields, and validates them inline.
- The macOS installer is universal: it now runs on Intel Macs as well as Apple Silicon.
- The desktop installers are covered by the release's `SHA256SUMS.txt`, so downloads can be integrity-checked.

### Changed

- Advanced scan option labels lead with what they do ("Per-file license scan", "Detect copied-in open source", "More vulnerability advisories"); the tool names moved into the hints.
- The desktop app pulls the documented image tag (`ghcr.io/sktelecom/bomlens`) — the same image it used before, under its current name.
- Installer code signing and notarization turn on automatically once certificates are registered as CI secrets; installers remain unsigned until then.

### Fixed

- OS package CVE matching in SBOM security scans was restored.
- syft output is pinned to CycloneDX 1.6 because Trivy 0.70 cannot read 1.7; security scans of syft-generated SBOMs work again.
- A failed security scan is now marked as failed in the report instead of silently reporting zero findings.
- PyPI version ranges no longer duplicate the installed version as a lower bound.
- The `--deep-license` image builds and runs again.

## [v1.5.5] - 2026-07-01

### Fixed

- Maven and Gradle source scans now record their direct dependencies in the SBOM dependency graph. The root component previously carried an empty `dependsOn`, so tools reading the graph classified every direct dependency as transitive. npm was unaffected.

## [v1.5.4] - 2026-06-28

### Added

- The result Overview leads with the section jump cards and shows Security and License classification side by side; clicking a band opens that section pre-filtered.
- Licenses are graded by copyleft strength (network / strong / weak / permissive), with separate review-needed and uncategorized classes; an unrecognised license is never assumed permissive.
- The home screen is now Scan management: search past scans, filter by scan type, and see total / at-risk / project counts, with the at-risk card doubling as a filter.
- Global search across components and CVEs from the top bar.
- Re-scan: re-run a finished scan with the same target and options from the top bar.
- The SCANOSS client ships in the base image, so vendored open-source identification works out of the box (still opt-in at scan time).
- Running firmware and AI scans can be cancelled.

### Changed

- New scan and Recent moved into the top bar, so the left rail is purely the current scan's sections.
- New scan's advanced analysis toggles moved into their own Advanced scan options section, with clearer copy and SCANOSS free-tier guidance.
- Generated HTML reports were restyled to match the web UI.
- The scan progress bar follows the real pipeline stages, and the Scan management table columns are sortable.
- The dependency rail badge shows the direct/transitive split.

### Fixed

- A source scan that falls back to syft is labelled "Source" instead of "SBOM", and now says so when the fallback was caused by Docker running out of disk.
- Fonts are self-hosted so the desktop content-security policy keeps the intended typography.

## [v1.5.3] - 2026-06-27

### Added

- The dependency graph view was redesigned to read like a commercial graph explorer.
- License distribution is shown as proportional bars, with the charts animating in on first render.
- Each scan now shows how it compares to the previous run of the same project.

### Changed

- Interactive result cards lift on hover, with motion that honours the operating system's reduced-motion setting.

### Fixed

- `SECURITY_ENRICH=false` now reaches the post-process container, so the EPSS and CISA KEV opt-out works from the host CLI for air-gapped runs.
- `--analyze`/`--sbom` combined with `--model` is now rejected instead of silently running in ANALYZE mode.
- AI SBOM generation fails closed when the model card cannot be collected (offline, or an unknown/private model id) instead of writing an empty stub ML-BOM as a valid output.
- Supplier SBOM analysis now produces the conformance report for well-formed SPDX Tag-Value inputs; a zero-count grep had aborted the Tag-Value checks.
- Reopening a past scan from history no longer shows an empty run-log panel.
- A release stays a draft until the release gate verifies it, so it is never published before its entry points are checked.

### Documentation

- Corrected the supplier-SBOM conversion note (SPDX is converted to CycloneDX 1.6; CycloneDX inputs keep their original spec version), removed the unimplemented drag-resizable columns claim from the UI reference, fixed the Node.js lock-file guidance, and added page descriptions to five navigation pages.

## [v1.5.2] - 2026-06-26

### Added

- Per-run output isolation: each scan now lands in its own `{Project}_{Version}/` subfolder, so the files from one run stay together and the CLI never litters the source tree it scans. New `--output-dir`/`-o` and `--timestamp` flags choose the base directory and keep repeat runs side by side.
- Release gate: a release is created as a draft and only published after its recommended entry points are verified for that exact release — the desktop installers are attached and the documented first-scan command produces a valid SBOM on the actual published image.
- Onboarding CI gates that keep the docs and the tool in step: a doc/tool drift check (flags, environment variables, image names, the desktop download name), an internal-link check for the getting-started pages, machine UX checks (no silent error exits, parity between the setup scripts, a complete `--help`), a desktop-app boot smoke on Windows and macOS, and a walkthrough that runs the documented first-scan command on the published image.

### Changed

- Scan outputs default to a `{Project}_{Version}/` subfolder of the current directory instead of being written flat. Set `SBOM_OUTPUT_FLAT=1` for the previous flat layout.

### Fixed

- `--byte-stable` is now reproducible: it no longer resolves dependency licenses over the network, a lookup whose success varied between runs and made two otherwise-identical scans differ.
- Source scans no longer leave root-owned build files (for example `node_modules`) in the scanned project folder or the git/zip ingestion temp directory on Linux; the scanned tree is handed back to the host user.
- The README pointed at a renamed desktop installer; the download links now use `BomLens-Setup.exe` and `BomLens-Setup.dmg`.
- Documented the `--ref` alias for `--branch`.

## [v1.5.1] - 2026-06-26

### Added

- Desktop app firmware and AI-model scans: the desktop app now runs firmware and AI-model (AIBOM) scans by launching the matching scanner image as a sibling container, pulling it on first use.
- Source file tree without ScanCode: source scans emit a `_files.json` file inventory, and the web UI shows a source tree from it when no ScanCode result is present.
- SBOM conformance is now a first-class result section, with per-element G7 evidence, examples and guidance links.
- Determinate firmware CVE-database download progress: a real percentage bar during the cve-bin-tool database fetch, falling back to the previous approximation when a scan reports no progress.

### Changed

- Web UI design-language refresh: a redesigned visual language, a Recent-scans home, and neutralized report wording.
- Release assets are unified under the BomLens name (for example `BomLens-Setup.*`), and the release notes link to the documentation site.
- The AI-model scan form now explains the open-source Notice option.

### Fixed

- Firmware scans matched zero CVEs because the published firmware image shipped an empty cve-bin-tool database. The image now bundles a populated database with a runtime refresh, the build fails if the database ends up empty, and the database path matches the location cve-bin-tool actually uses.

## [v1.5.0] - 2026-06-25

### Added

- Redesigned web UI: a new shell with Overview, Components, Dependencies, Vulnerabilities, Licenses, AI (Models & datasets / G7), and Artifacts sections; a single-card New scan form; and local Recent scans (list, re-open, delete; newest 20 shown). Every navigation element is a real link, so the logo, New scan, sidebar sections, recent scans and jump cards open in a new tab (Cmd/Ctrl/middle click) via URL-hash routing.
- AI-model SBOM (AIBOM): generate a CycloneDX ML-BOM for a HuggingFace model id — with G7 minimum-element conformance — from the web UI's AI model input. Published as the new `bomlens-aibom` image (legacy alias `sbom-scanner-aibom`).
- EPSS exploit probability and CISA KEV (actively exploited) surfaced on vulnerabilities.
- Component detail: click a component row to see its PURL, source/download location, copyright, licenses and vulnerabilities.
- License explorer: click a license to list its components, with copyleft/reciprocal licenses highlighted.
- Vulnerability view: click the severity bar to filter, plus a search box; all result tables are drag-resizable.
- Firmware analysis: cve-bin-tool now matches CVEs online (the firmware image bundles the vulnerability DB), and an enrichment step fills CPEs and SPDX licenses for a curated whitelist of well-known OSS (busybox, dropbear, dnsmasq, …) so Trivy and the notice can use them. Compressed firmware images (`.img.gz`, `.tar.xz`, …) can be uploaded.
- Open-source notice: per-component source/download location and copyright line, plus an optional PDF rendering (`SBOM_PDF` build).
- SCANOSS: a token input for the OSSKB endpoint (the free anonymous endpoint is rate-limited), and a result note that distinguishes "search unavailable" from "nothing found".

### Changed

- Advanced scan options (deep license / SCANOSS) appear only for source scans; AI-model scans drop the deep-license toggle and the (always-empty) security report.
- G7 conformance moved under the AI group, with per-element "what it is / how to satisfy" guidance.
- The live run log now appears only on the Overview, not under every section.
- The scan banner and UI startup logs are unified to "BomLens".

### Fixed

- SCANOSS found nothing on uploaded/cloned sources because they extract under a dot-prefixed `.uploads` path that scanoss-py skips by default (`--all-hidden`).
- The firmware component merge hit the command-line length limit on large rootfs images (jq now reads arrays from files via `--slurpfile`).
- The dependency graph drew edgeless SBOMs (e.g. firmware) as overlapping dots — it now shows a note — and framed large graphs too far out to read.
- AI scans were labelled by the generator's `job-<timestamp>` instead of the model name.
- The scan done-event listed every artifact in the output folder instead of only the current scan's.
- Leaving a running scan no longer lets the backgrounded scan finish and hijack the screen (the live SSE stream is closed on navigation).

## [v1.4.0] - 2026-06-23

### Added

- Identify open source copied (vendored) into C/C++ source that has no package manager. `--identify-vendored` matches file fingerprints against the SCANOSS/OSSKB knowledge base and records copied-in open source as named components (name, version, PURL, and a CPE where one exists), so the security report can surface their CVEs. It is off by default, with a one-line suggestion shown automatically when a scan looks like C/C++ embedded source, and is available in the web UI under Advanced. Matches are reconciled against the package-manager scan, so enabling it on a managed project does not duplicate dependencies or inflate the vulnerability count. Hardened with an adversarial CLI + UI test campaign (CPE-grammar safety, large-tree handling, over-detection, injection). (#168, #169)

### Changed

- The published `bomlens` image now bundles the (MIT-licensed) SCANOSS client, so `--identify-vendored` works out of the box without a custom build. (#168)

## [v1.3.1] - 2026-06-22

### Added

- Server delivery SBOM: scan a server's layers separately (OS rootfs and application) and combine them with `--merge`, which merges several CycloneDX SBOMs into one; the web UI accepts a rootfs directory as input. (#161)

### Changed

- GHCR package names are unified under the `bomlens` brand; `sbom-generator` and `sbom-scanner` remain aliases of the same digest. (#156)
- The Android image pull defaults to the published `bomlens` name. (#157, #158)
- Documentation is restructured by intent with English as the canonical language, sidebar labels shortened, and the landing pages use the web UI demo gif. (#154, #155, #160)

### Fixed

- Source scans no longer leak `src@latest` as the root component name, which became a non-unique codelocation in some SBOM import platforms and blocked unrelated imports. The caller's project name is now passed to cdxgen and stamped into the root component, and the pipeline fails closed if stamping does not take. (#166)
- `--merge` preserves each input's dependency graph so the merged BOM stays CycloneDX-conformant. (#164)
- Follow-ups from the v1.3.0 verification pass (V13-1/2/3). (#159)
- Corrected the first-scan link in the Korean server-delivery guide and modeled static linking as a blind spot rather than a separate layer. (#162, #163)

## [v1.3.0] - 2026-06-14

### Added

- `--trusca <project_id>` (or `--upload-target trusca`) uploads the generated SBOM to TRUSCA's native ingest endpoint as an alternative to the default Dependency-Track upload. (#148, #149)
- Vulnerability rows in the web UI expand in place to show the CVSS score and vector, the full advisory description, and reference links — surfacing data already in the Trivy report without an extra fetch.
- The components table in the web UI can now sort by name, version, or type and filter by component type and license, alongside the existing search.
- The vulnerabilities table can be filtered by severity, and the summary tab shows a license distribution (component count per license, plus unlicensed).
- The dependency graph is now interactive: click a node to see its details (version, type, licenses, direct/indirect), and search to highlight matching packages.
- Documentation site: a Release notes link in the nav (pointing at GitHub Releases) and opt-in, cookieless analytics (GoatCounter) that stays off until a site code is configured.

### Changed

- Unified the web UI's empty, loading, and error states into shared primitives so every result view looks and behaves the same, and added a retry action to the dependency and source-tree views.

### Fixed

- Dependency graph node labels were unreadable in dark mode (fixed dark text on a dark canvas); graph colors now follow the light/dark theme tokens.
- Small dependency graphs no longer over-zoom into huge, overlapping labels; zoom is capped and node spacing widened so a handful of nodes stays readable.

## [v1.2.2] - 2026-06-13

### Added

- BomLens brand identity: aperture logo, app icons, and favicon across the docs site, web UI, and desktop app. (#125, #127, #128, #130)
- Rendered documentation site (sktelecom.github.io/bomlens) with sidebar navigation, search, and a one-click Windows download, replacing repo-only docs. (#112, #113, #114, #115, #116)
- New documentation pages on the site: use the Docker image directly, architecture, and the two contributing guides, each with an English translation. (#126)
- English translations for the five previously Korean-only guides. (#117)

### Changed

- Renamed the product display name to BomLens; technical identifiers and download URLs are unchanged. (#120)
- The web UI header shows the BomLens brand with an SBOM generator descriptor. (#124)
- The post-process image is co-published as `ghcr.io/sktelecom/bomlens`; `sbom-generator` and `sbom-scanner` remain aliases of the same digest. (#121, #122)
- Reworked the Korean guides for readability and kept the synced English pages aligned; wide architecture diagrams now stack vertically. (#123, #129)
- The docs home leads with a headline, a Get started primary button, and a product screenshot; the header brand links to the home page. (#131, #132)

### Fixed

- The desktop app startup screen background matches the web UI dark token. (#118)

## [v1.2.1] - 2026-06-12

### Security

- The web UI cleanup endpoint validates the provided token before removing staged uploads, and CI workflows run with least-privilege permissions. (#106)
- Pinned base image digests so the supply chain is verifiable (Scorecard pinned-dependencies). (#107)

### Fixed

- The NOTICE dedupes appended SPDX license texts and normalizes the Expat alias to MIT, so each license text appears once. (#108)
- The SBOM stamps `metadata.component` from the input project name and version instead of leaving it unset. (#108)
- Stabilized byte-stable SBOM output and coerced null components to empty arrays, preventing spurious diffs and parse failures. (#108)

## [v1.2.0] - 2026-06-11

### Added

- Web UI source scans (current directory, Git URL, ZIP upload) now resolve transitive dependencies through cdxgen language images, matching the CLI. The web UI previously used syft, which captured only directly declared dependencies; a Spring Boot sample went from 8 to 91 components. (#95)
- Scan results gained Components and Vulnerabilities tabs with searchable, sortable tables, next to the existing summary. (#96)
- Source scans now fetch dependency licenses (`FETCH_LICENSE`, on by default), so components and the NOTICE carry real license data instead of NOASSERTION. Set `FETCH_LICENSE=false` to skip the lookups. (#98)
- The NOTICE normalizes license aliases to SPDX ids, shows component copyright when present, and appends the SPDX standard full text of each used license from a bundled set (21 common licenses, offline). (#99)
- The security report surfaces CVSS, EPSS (exploit probability) and CISA KEV (known-exploited) signals, sorting findings KEV first, then by severity, then by EPSS. Set `SECURITY_ENRICH=false` for offline runs. (#100)
- Redesigned the post-scan artifact download experience with per-format chips and a bulk ZIP download. (#102)

### Changed

- Synced the user documentation, in-app help, and screenshots with the new features. (#101, #103)

### Fixed

- Removed the redundant maven pre-resolve step in build-prep that printed a spurious NoPluginFoundForPrefix error on every Java source scan, with no effect on the resulting SBOM. (#97)

## [v1.1.1] - 2026-06-09

### Added

- Desktop startup screen is now bilingual: it follows the system locale (Korean on Korean systems, English elsewhere) and falls back to English, matching the web UI. The `SBOM_LANG` environment variable forces a language (`SBOM_LANG=en` or `ko`).

### Changed

- The main `README.md` is unified to English, with English UI screenshots. The Korean documentation table and Korean guides are kept for Korean users; the Korean screenshots stay with the Korean docs.

## [v1.1.0] - 2026-06-02

### Added

- Electron desktop app (`electron/`) that wraps the web UI with no console window: it checks Docker, pulls the scanner image, runs the `MODE=UI` container, and opens the UI on double-click.
- Desktop installers (`SBOM-Generator-*.exe` / `.dmg`) are built in CI and attached to tagged GitHub Releases, so non-developers can download them directly. Unsigned for now, so Windows SmartScreen prompts to confirm.
- License-manager quickstart (`docs/notice-quickstart.md`) and a setup-check helper (`scripts/check-setup.bat` / `scripts/check-setup.sh`) that reports Docker, image, and port status in Korean.
- Windows verification assets: an automated smoke test (`tests/windows-smoke.ps1`) and a manual e2e checklist (`tests/windows-e2e-checklist.md`).
- Desktop-app packaging study (`docs/internal/desktop-app-study.md`).
- Screenshots and a flow diagram across the user guides.
- Firmware analysis (FIRMWARE mode): unpack a firmware image and produce an SBOM and risk report.
- Supplier SBOM validation and analysis (ANALYZE mode) for SBOMs you receive from third parties.
- End-to-end support for five input forms (source folder, GitHub URL, ZIP archive, Docker image, binary/RootFS) with a risk report emitted in every mode.
- Local web UI: launch a scan, stream live logs, and download results from the browser.
- Cosign signing of generated artifacts via `--sign`, with the key and password passed into the container at runtime.
- Multi-architecture Docker images, with architecture detected at runtime for Trivy and cosign.
- Governance and community-health documents: `CODE_OF_CONDUCT.md` and `SECURITY.md`.
- Korean documentation style guide, enforced by a doc-style check.

### Changed

- `scripts/sbom-ui.bat`: results go to a dedicated `%USERPROFILE%\sbom-output` folder, the scanner image is pre-pulled on first run with progress shown, and messages are in Korean.
- README routes first-time Windows users to the easiest path up front, and the license-manager quickstart leads with the desktop app and lists expected install and download times.
- Renamed the product to SBOM Generator; the post-process image is co-published as `ghcr.io/sktelecom/sbom-generator` (the legacy `sbom-scanner` name keeps working).
- Windows-friendly onboarding: a download-and-double-click web UI flow, plus consistent Windows guidance across the supplier docs.
- The Windows release archive now bundles both launchers and the host-mounted `build-prep.sh`, so it runs without the full repo.
- Reworked the scanner into a two-stage architecture (generate, then assess risk).
- Documentation refreshed to match the current product, including the web UI flow and the two core roles.

### Fixed

- Standard squashfs images now extract correctly during firmware unpacking.
- Detection of `.csproj`-only and `.gradle`-only projects (multi-glob matching bug).
- Generated artifacts are written as the host user so the Examples CI no longer fails on root-owned files.

## [v1.0.0] - 2026-02-19

### Added

- Initial public release of SBOM Tools.
- CycloneDX SBOM generation from source code for Java (Maven/Gradle), Python, Node.js, Ruby, PHP, Rust, Go, .NET, and C/C++.
- Open-source notice (고지문) and a Trivy-based security report alongside each SBOM.
- Docker image distribution via `ghcr.io/sktelecom/sbom-scanner`.
- GitHub Actions workflows for CI (ShellCheck, hadolint, integration and example tests), image publishing, and releases.

### Security

- No publicly known vulnerabilities have been reported or fixed in this project to date.

[Unreleased]: https://github.com/sktelecom/bomlens/compare/v1.19.7...HEAD
[v1.19.7]: https://github.com/sktelecom/bomlens/releases/tag/v1.19.7
[v1.19.6]: https://github.com/sktelecom/bomlens/releases/tag/v1.19.6
[v1.19.5]: https://github.com/sktelecom/bomlens/releases/tag/v1.19.5
[v1.19.4]: https://github.com/sktelecom/bomlens/releases/tag/v1.19.4
[v1.19.3]: https://github.com/sktelecom/bomlens/releases/tag/v1.19.3
[v1.19.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.19.2
[v1.19.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.19.1
[v1.19.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.19.0
[v1.18.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.18.0
[v1.17.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.17.0
[v1.16.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.16.1
[v1.16.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.16.0
[v1.15.16]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.16
[v1.15.15]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.15
[v1.15.14]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.14
[v1.15.13]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.13
[v1.15.12]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.12
[v1.15.11]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.11
[v1.15.10]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.10
[v1.15.9]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.9
[v1.15.8]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.8
[v1.15.7]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.7
[v1.15.6]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.6
[v1.15.5]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.5
[v1.15.4]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.4
[v1.15.3]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.3
[v1.15.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.2
[v1.15.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.1
[v1.15.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.15.0
[v1.14.5]: https://github.com/sktelecom/bomlens/releases/tag/v1.14.5
[v1.14.4]: https://github.com/sktelecom/bomlens/releases/tag/v1.14.4
[v1.14.3]: https://github.com/sktelecom/bomlens/releases/tag/v1.14.3
[v1.14.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.14.2
[v1.14.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.14.1
[v1.14.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.14.0
[v1.13.9]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.9
[v1.13.8]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.8
[v1.13.7]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.7
[v1.13.6]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.6
[v1.13.5]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.5
[v1.13.4]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.4
[v1.13.3]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.3
[v1.13.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.2
[v1.13.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.1
[v1.13.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.13.0
[v1.12.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.12.1
[v1.12.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.12.0
[v1.11.11]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.11
[v1.11.10]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.10
[v1.11.9]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.9
[v1.11.8]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.8
[v1.11.7]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.7
[v1.11.6]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.6
[v1.11.5]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.5
[v1.11.4]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.4
[v1.11.3]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.3
[v1.11.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.2
[v1.11.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.1
[v1.11.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.11.0
[v1.10.5]: https://github.com/sktelecom/bomlens/releases/tag/v1.10.5
[v1.10.4]: https://github.com/sktelecom/bomlens/releases/tag/v1.10.4
[v1.10.3]: https://github.com/sktelecom/bomlens/releases/tag/v1.10.3
[v1.10.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.10.2
[v1.10.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.10.1
[v1.10.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.10.0
[v1.9.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.9.0
[v1.8.3]: https://github.com/sktelecom/bomlens/releases/tag/v1.8.3
[v1.8.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.8.2
[v1.8.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.8.1
[v1.8.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.8.0
[v1.7.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.7.0
[v1.6.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.6.0
[v1.5.5]: https://github.com/sktelecom/bomlens/releases/tag/v1.5.5
[v1.5.4]: https://github.com/sktelecom/bomlens/releases/tag/v1.5.4
[v1.5.3]: https://github.com/sktelecom/bomlens/releases/tag/v1.5.3
[v1.5.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.5.2
[v1.5.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.5.1
[v1.5.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.5.0
[v1.4.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.4.0
[v1.3.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.3.1
[v1.3.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.3.0
[v1.2.2]: https://github.com/sktelecom/bomlens/releases/tag/v1.2.2
[v1.2.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.2.1
[v1.2.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.2.0
[v1.1.1]: https://github.com/sktelecom/bomlens/releases/tag/v1.1.1
[v1.1.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.1.0
[v1.0.0]: https://github.com/sktelecom/bomlens/releases/tag/v1.0.0
