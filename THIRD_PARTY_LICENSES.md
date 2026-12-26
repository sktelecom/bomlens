# Third-Party Licenses

> **한국어**: [THIRD_PARTY_LICENSES.ko.md](THIRD_PARTY_LICENSES.ko.md)

BomLens (Apache-2.0) keeps its own code in shell scripts and bundles several open-source tools into its Docker images to generate and analyze SBOMs. This document is the license inventory for the bundled tools and the distribution obligations that come with them.

## Compliance summary

- The BomLens shell scripts invoke the bundled tools as separate processes (exec) and do not modify their sources. The copyleft of GPL and AGPL tools therefore does not propagate to the Apache-2.0 code of BomLens (per the FSF reading: pipes, CLI calls, and exec make separate programs; bundling in a container is mere aggregation).
- The tool binaries are still redistributed inside the images, so the license texts and, for GPL tools, a path to the corresponding source are provided. The SPDX license texts (Apache-2.0, MIT, GPL-2.0, GPL-3.0, and others) ship inside the images at `/usr/local/lib/sbom/licenses/`, and each tool's source is available from the Source URL in the tables below.
- BomLens ships its own terms with every distribution. In the images they are at `/usr/local/lib/sbom/notices/`, holding `LICENSE`, `NOTICE`, and this document; in the release bundles they sit at the top of the extracted tree; in the desktop installer they are in the app's resources folder. Passing those files along when you redistribute an image or a bundle is what Apache-2.0 §4 asks for.
- No AGPL-licensed tool is included. Running the web UI (`--ui`) therefore does not trigger the AGPL §13 network clause.
- The GPL-licensed analysis tools live only in a separate opt-in image (`bomlens-firmware`). The tools installed into the base image (`bomlens`) and into the opt-in images `bomlens-aibom` and `bomlens-deep-cve` are permissive. The opt-in `bomlens-deep-license` image adds LGPL components (7-Zip on linux/amd64, intbitset, chardet); their source is inside that image, see [its section](#deep-license-image-ghcriosktelecombomlens-deep-license-contains-lgpl-opt-in).
- Every image, the base one included, is built on `python:3.12-slim` and therefore also contains Debian system packages under the GPL, the LGPL and other licenses. That is inherent to any Linux base image; there is no GPL-free one. See [Debian packages in every image](#debian-packages-in-every-image) below for what this means and where the source is.

## Base image — `ghcr.io/sktelecom/bomlens` (BomLens tools; see also the Debian base below)

| Tool | Purpose | License (SPDX) | Source |
|------|---------|----------------|--------|
| cdxgen (official language images) | SBOM generation from source | Apache-2.0 | https://github.com/CycloneDX/cdxgen |
| syft | SBOM for images, binaries, and directories | Apache-2.0 | https://github.com/anchore/syft |
| Trivy | Vulnerability scanning | Apache-2.0 | https://github.com/aquasecurity/trivy |
| trivy-db | Vulnerability database | Apache-2.0 | https://github.com/aquasecurity/trivy-db |
| cosign | SBOM signing | Apache-2.0 | https://github.com/sigstore/cosign |
| govulncheck | Go reachability of Go advisories (`--reachability`); one static executable built from `golang.org/x/vuln`, with the Go standard library compiled in. It reads the Go vulnerability database (vuln.go.dev, CC-BY-4.0) online, nothing is bundled | BSD-3-Clause | https://go.googlesource.com/vuln |
| scancode-toolkit | Detailed license detection. Not in this image; it ships only in the opt-in `bomlens-deep-license` image, see below | Apache-2.0 AND CC-BY-4.0 | https://github.com/aboutcode-org/scancode-toolkit |
| scanoss (scanoss.py) | Vendored open-source identification (bundled by default; disable with `SBOM_SCANOSS=false`) | MIT (the bundled `osadl-copyleft.json` dataset is CC-BY-4.0) | https://github.com/scanoss/scanoss.py |
| owasp-aibom-generator | AI model SBOM generation (opt-in `SBOM_AIBOM`, separate image `bomlens-aibom`; calls the HuggingFace API) | Apache-2.0 | https://github.com/GenAI-Security-Project/aibom-generator |
| picklescan | Pickle analysis for scanned AI model files — whether loading the weights would run code (always installed; pure Python, no network) | MIT | https://github.com/mmaitre314/picklescan |
| jq | SBOM post-processing helper | MIT (some components BSD, ICU, or Lucent) | https://github.com/jqlang/jq |
| Conan | Resolves the Conan dependency graph of a C/C++ source scan (`conan graph info`, recipes only; installed in its own environment at `/opt/conan`, see below) | MIT | https://github.com/conan-io/conan |

Data: NVD, the vulnerability source, is public domain and requires attribution to "NIST/NVD".

### Python packages installed with Conan

Conan and its dependencies are installed at image-build time into their own virtual environment at `/opt/conan`, from `docker/conan-requirements.txt`. Every version there is pinned with its file hashes, so the table below is exactly what the image carries. Each package's license text stays in the image in its `*.dist-info/` directory under `/opt/conan/lib/python3.12/site-packages/`, and the SPDX texts are also at `/usr/local/lib/sbom/licenses/`.

| Package | Version | License (SPDX) | Source |
|---------|---------|----------------|--------|
| conan | 2.34.0 | MIT | https://github.com/conan-io/conan |
| certifi | 2026.11.20 | MPL-2.0 (shipped unmodified in source form) | https://github.com/certifi/python-certifi |
| charset-normalizer | 3.5.3 | MIT | https://github.com/jawah/charset_normalizer |
| colorama | 0.4.6 | BSD-3-Clause | https://github.com/tartley/colorama |
| distro | 1.9.0 | Apache-2.0 | https://github.com/python-distro/distro |
| fasteners | 0.20 | Apache-2.0 | https://github.com/harlowja/fasteners |
| idna | 3.20 | BSD-3-Clause | https://github.com/kjd/idna |
| Jinja2 | 3.1.6 | BSD-3-Clause | https://github.com/pallets/jinja |
| MarkupSafe | 3.0.4 | BSD-3-Clause | https://github.com/pallets/markupsafe |
| patch-ng | 1.19.1 | MIT | https://github.com/conan-io/python-patch-ng |
| PyYAML | 6.0.4 | MIT | https://github.com/yaml/pyyaml |
| requests | 2.34.2 | Apache-2.0 | https://github.com/psf/requests |
| truststore | 0.10.5 | MIT | https://github.com/sethmlarson/truststore |
| urllib3 | 2.8.0 | MIT | https://github.com/urllib3/urllib3 |
| pip (the environment's own installer) | 25.0.1 (from the base image's Python) | MIT | https://github.com/pypa/pip |

### Bundled data snapshots

Three datasets are fetched once at image-build time and shipped inside the base image so the offline checks that read them need no network access at scan time. The build scripts that fetch them are deleted from the image afterwards, so the attribution is recorded here instead.

| Data | Bundled at | Source | License |
|------|-----------|--------|---------|
| End-of-life dates | `/usr/local/lib/sbom/eol-data.json`, `eol-purl-map.json` | [endoflife.date](https://endoflife.date), read from its public API | MIT |
| Malicious package advisories | `/usr/local/lib/sbom/malicious-index.json` | OSV bulk archives (`osv-vulnerabilities.storage.googleapis.com`). The `MAL-` records they carry are published by the OpenSSF Package Analysis project, [ossf/malicious-packages](https://github.com/ossf/malicious-packages) | Apache-2.0 (upstream advisory repository) |
| Go vulnerability reports | `/usr/local/lib/sbom/go-vulndb.zip` | The Go vulnerability database, [vuln.go.dev](https://vuln.go.dev) (`vulndb.zip`, its offline export), maintained by the Go security team at Google | [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/) ([terms](https://go.dev/security/vuln/database#license)) |

The Go vulnerability database export is bundled unmodified, as published, with its own modified date in `index/db.json`; the security report names it and that date when it was read. When that snapshot is older than `BOMLENS_GO_VULNDB_MAX_AGE_DAYS` days and the scan is not offline, a scan downloads the current export into a temporary folder and reads that instead. The other two datasets are not reproduced whole. Each is reduced to what the check actually reads (a product's end-of-life dates, or a PURL keyed to its advisory id), and the snapshot date travels with it, both in the bundled file and on every component the check flags (`bomlens:eol:source`, `bomlens:malicious:source`). None of these projects endorses or certifies BomLens, and the bundled data is provided as is.

The CPE applicability index (`/opt/cve-bin-tool-home/cpe_match.sqlite`, in the base image and the images built from it) comes from NVD rather than any of these, and its attribution and notices ship beside it as `CVE-DATA-NOTICE.txt`.

### Web UI npm packages

The web UI (`--ui`) is a React single-page application. npm package code is compiled into the build output, and that output is redistributed inside the base image and the desktop installer, so the copyright and permission notices MIT and ISC ask for have to travel with it.

The authoritative record is `third-party-licenses.txt`, generated at build time. It lists only the packages that actually reach the bundle and reproduces each one's license text in full. Open it at `/third-party-licenses.txt` in the web UI; inside the image it is at `/usr/local/lib/sbom-web/dist/third-party-licenses.txt`. It comes from the bundled module graph rather than the `package.json` declaration because the two differ: declared dependencies used only at build time (tailwindcss, typescript) never reach the distribution, and a package can be declared and installed yet dropped from the bundle because nothing imports it.

The 27 packages currently in the bundle are below. All are permissive; none is copyleft.

| Package | Purpose | License (SPDX) |
|---------|---------|----------------|
| react, react-dom, scheduler | UI rendering | MIT |
| @primer/react, @primer/primitives | Primer components and design tokens (theme, sizes, type) | MIT |
| @radix-ui/react-label, react-progress, react-slot, react-primitive, react-context, react-compose-refs | Accessible primitives | MIT |
| cytoscape, cytoscape-dagre, dagre, graphlib, lodash | Dependency graph rendering and layout | MIT |
| i18next, react-i18next, i18next-browser-languagedetector | English and Korean switching | MIT |
| class-variance-authority | Component variant definitions | Apache-2.0 |
| clsx, tailwind-merge | Class name composition | MIT |
| lucide-react | Icons | ISC |
| highlight.js | Syntax highlighting in the source viewer (grammars loaded on demand) | BSD-3-Clause |
| @fontsource/inter, @fontsource/jetbrains-mono, pretendard | Fonts (see the section below) | OFL-1.1 |

`@primer/octicons-react` (icons, MIT) is declared as well, and `@primer/react` brings these packages with it: @primer/behaviors, @primer/live-region-element, @github/relative-time-element, @github/mini-throttle, @tanstack/react-virtual, @tanstack/virtual-core, color2k, deepmerge, history, hsluv, lodash.isempty, lodash.isobject, react-intersection-observer and react-is (MIT); @lit-labs/react, @lit-labs/ssr-dom-shim and @oddbird/popover-polyfill (BSD-3-Clause); focus-visible (W3C). They reach the generated file when a screen starts using the component that needs them. @primer/react, @primer/live-region-element and @lit-labs/ssr-dom-shim ship no license file of their own, so their texts are carried in this repository under `docker/web/frontend/licenses/`, as for Pretendard.

`npm run notices:check` keeps the list from going stale by checking the generated file. CI fails when a bundled package declares no license, when no license text was found to reproduce, or when any copyleft license appears.

### Web UI components (adapted from shadcn/ui)

shadcn/ui is not a library you install; its component code is copied into the project. So it never appears in the npm dependency list even though the code is in this repository. The following seven files under `docker/web/frontend/src/components/ui/` are shadcn/ui components adapted to our design tokens and accessibility requirements.

| Files | Origin |
|-------|--------|
| `badge.tsx`, `button.tsx`, `card.tsx`, `input.tsx`, `label.tsx`, `progress.tsx`, `tabs.tsx` | shadcn/ui (MIT, Copyright (c) 2023 shadcn), https://github.com/shadcn-ui/ui |

Those seven carry the upstream MIT notice alongside our own copyright line, and each is tagged `SPDX-License-Identifier: Apache-2.0 AND MIT`. The MIT text ships inside the images at `/usr/local/lib/sbom/licenses/MIT.txt`.

`barlist.tsx`, `select.tsx`, `state.tsx`, and `switch.tsx` in the same directory were written here and are Apache-2.0 only. `switch.tsx` follows shadcn/ui's visual proportions (track and thumb sizes) but is implemented separately as a native checkbox.

### Web UI fonts

The web UI (`--ui`) bundles three typefaces for consistent typography and for offline and desktop (Electron) operation. The font files (woff2) are compiled into the web SPA at build time and ship with the base image; no external font CDN is called.

| Font | Purpose | License (SPDX) | Source |
|------|---------|----------------|--------|
| Inter | Body and UI typeface (Latin) | OFL-1.1 | https://github.com/rsms/inter |
| JetBrains Mono | Code and monospace typeface | OFL-1.1 | https://github.com/JetBrains/JetBrainsMono |
| Pretendard | Body and UI typeface (Hangul) | OFL-1.1 | https://github.com/orioncactus/pretendard |

The SIL Open Font License 1.1 requires attribution, and both fonts are bundled unmodified:

- Inter: Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter)
- JetBrains Mono: Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono)
- Pretendard: Copyright 2021 Kil Hyung-jin (https://github.com/orioncactus/pretendard), with Reserved Font Name 'Pretendard'. Includes Source Sans Pro: Copyright 2014-2021 Adobe (http://www.adobe.com/), with Reserved Font Name 'Source'.

The full OFL-1.1 text is available as `OFL.txt` in each repository listed under Source. The Pretendard npm package ships no license file of its own, so its text is carried in this repository at `docker/web/frontend/licenses/pretendard.txt` and reproduced in the web UI's generated `third-party-licenses.txt`.

### Vendored open-source identification and the OSSKB API (opt-in)

`--identify-vendored` bundles only the `scanoss.py` client (MIT). The client is part of the default build; to leave it out, build with `docker build --build-arg SBOM_SCANOSS=false`. The SCANOSS Engine (GPL-2.0) that performs the matching is **not** included; the client sends the fingerprints to a SCANOSS engine elsewhere. That is why, unlike the GPL tools in the firmware image, this can sit in the base image (MIT). The engine is chosen this way: with `SCANOSS_API_URL` set, that engine; with only `SCANOSS_API_KEY` set, the SCANOSS commercial service (`api.scanoss.com`); with neither, the public OSSKB API (`api.osskb.org`), which the Software Transparency Foundation has suspended with no restart date, so such a scan finds nothing. A `scanoss.json` settings file in the scanned folder or the working folder is not read, so it cannot change the engine. The bundled `osadl-copyleft.json` dataset is CC-BY-4.0 data rather than code and requires attribution only.

The public OSSKB API (operated by the Software Transparency Foundation) is suspended at present. If it resumes, using it comes with these terms:

- What leaves the machine is **file fingerprints (hashes)**, not source code.
- The returned data may be used **for software identification only**; redistributing OSSKB data or caching it into a separate database is **prohibited**. BomLens emits results only as SBOM components for that one scan, which stays within this scope.
- The service is free and best-effort, and it is **rate-limited**. The exact limits are not published and are discretionary under the terms ("STF may limit the number or frequency of transactions per user through the OSSKB"). A scan looks up a fingerprint per file, so repeatedly scanning a large source tree will be throttled; this is meant for one-off identification. For bulk, repeated, or organization-wide use, set `SCANOSS_API_KEY` for the SCANOSS commercial service, and for air-gapped environments set `SCANOSS_API_URL` to a self-hosted engine (with `SCANOSS_API_KEY` if it needs one).
- Results are provided as identification hints that need human review; accuracy is not warranted.
- Terms: https://www.softwaretransparency.org/terms

## Firmware image — `ghcr.io/sktelecom/bomlens-firmware` (contains GPL, opt-in)

This is a separate opt-in image that isolates the heavy unpacking and binary-analysis tools together with their GPL components.
Build: `docker build --build-arg SBOM_FIRMWARE=true -t bomlens-firmware ./docker`.

The versions below match the build ARG defaults in `docker/Dockerfile` (pinned for supply-chain hygiene; overridable through the ARG).

| Tool | Pinned version (ARG) | Purpose | License (SPDX) | Copyleft | Source |
|------|----------------------|---------|----------------|----------|--------|
| unblob | 26.3.30 (`UNBLOB_VERSION`) | Primary firmware unpacker | MIT | permissive | https://github.com/onekey-sec/unblob |
| cve-bin-tool | 3.4 (`CVE_BIN_TOOL_VERSION`) | Identifies stripped binaries and their CVEs | **GPL-3.0** | strong | https://github.com/intel/cve-bin-tool |
| ubi_reader | 0.8.14 (`UBI_READER_VERSION`) | UBI and UBIFS extraction | **GPL-3.0** | strong | https://github.com/onekey-sec/ubi_reader |
| sasquatch | `sasquatch-v4.5.1-6` (`SASQUATCH_VERSION`) | Reads vendor squashfs variants standard unsquashfs refuses | GPL-2.0 | strong | https://github.com/onekey-sec/sasquatch |
| jefferson | 0.4.7 (pip, pulled in by unblob) | JFFS2 extraction | MIT | permissive | https://github.com/onekey-sec/jefferson |

Debian packages installed on top, with the versions measured in the published image:

| Package | Version | Purpose | License (SPDX) |
|---------|---------|---------|----------------|
| squashfs-tools (unsquashfs) | 1:4.6.1-1 | Fallback for standard squashfs extraction | GPL-2.0+ |
| binutils | 2.44-3 | `readelf` for the ELF component identification pass | GPL-3.0+ |
| e2fsprogs | 1.47.2-3+b11 | ext filesystem extraction | GPL-2.0 |
| cpio | 2.15+dfsg-2 | Archive extraction | GPL-3.0+ |
| cabextract | 1.11-2 | Windows installer container extraction | GPL-2.0+ |
| lzop, lz4, liblzo2-2 | 1.04-2, 1.10.0-4, 2.10-3+b1 | Compression codecs invoked by the unpackers | GPL-2.0+ |
| p7zip / 7zip, unar | (apt distribution version) | 7z and vendor container formats | LGPL-2.1+ and others |

For all of these the corresponding source is the Debian source package; see [Debian packages in every image](#debian-packages-in-every-image).

The unpacking chain in `scan-firmware.sh` is unblob, then unsquashfs for a file
`file` reports as squashfs, then 7z for the container formats Windows deliveries
arrive in, then binwalk. A second pass opens filesystem images that were carved
out but not extracted, trying unsquashfs and then sasquatch.

### Fallback tools not installed in the image

- binwalk: the PyPI `binwalk` 2.x distribution is broken (`binwalk.core` is missing), so it is not installed in the image. `scan-firmware.sh` uses a working `binwalk` from the PATH as the last fallback, but standard squashfs is already handled a step earlier by unsquashfs.

### GPL source code for the firmware tools

Every GPL tool in the firmware image is fetched at a pinned version from a public repository or package registry. **The GPL license texts (GPL-2.0, GPL-3.0) are distributed inside the image at `/usr/local/lib/sbom/licenses/`.** Source code for exactly the version installed in the image is available from the Source URL in the table above, at the matching tag or release, and the firmware image carries the location of this document in the `com.sktelecom.sbom.gpl-source-offer` label.

Tools installed from Debian packages rather than from a pinned upstream release — squashfs-tools, e2fsprogs, p7zip, unar, cpio, cabextract and the rest — are covered by [Debian packages in every image](#debian-packages-in-every-image) below, because for a Debian binary the corresponding source is the Debian source package, not the upstream tag.

## deep-cve image — `ghcr.io/sktelecom/bomlens-deep-cve` (permissive, opt-in)

This is a separate opt-in image for `--deep-cve`. It uses the CPE matcher in grype to find NVD-only Maven CVEs that Trivy misses. The vulnerability database is large (about 1.8 GB), so it is kept out of the base image and pulled when needed.
Build: `docker build --build-arg SBOM_DEEP_CVE=true -t bomlens-deep-cve ./docker`.

The version below matches the build ARG default in `docker/Dockerfile` (pinned; overridable through the ARG).

| Tool | Pinned version (ARG) | Purpose | License (SPDX) | Copyleft | Source |
|------|----------------------|---------|----------------|----------|--------|
| grype | v0.120.1 (`GRYPE_VERSION`) | CPE-based NVD CVE matching | Apache-2.0 | permissive | https://github.com/anchore/grype |

Data: the grype vulnerability database baked into the image at build time is assembled by Anchore from public vulnerability sources — NVD (public domain), GitHub Security Advisories (CC-BY-4.0), and distribution security databases (each under its own terms). Automatic updates are off (`GRYPE_DB_AUTO_UPDATE=false`). A scan downloads a newer database only when the bundled one is older than `BOMLENS_GRYPE_DB_MAX_AGE_DAYS` days and the scan is not offline.

## deep-license image: `ghcr.io/sktelecom/bomlens-deep-license` (contains LGPL, opt-in)

This is a separate opt-in image for `--deep-license`. It adds scancode-toolkit, which reads license and copyright statements from the project's own files. scancode and the native libraries it needs are large, so they are kept out of the base image.
Build: `docker build --build-arg SBOM_DEEP_LICENSE=true -t bomlens-deep-license ./docker`.

The versions below match the build ARG defaults in `docker/Dockerfile` (pinned; overridable through the ARG).

| Tool | Pinned version (ARG) | Purpose | License (SPDX) | Copyleft | Source |
|------|----------------------|---------|----------------|----------|--------|
| scancode-toolkit | 32.5.0 (`SCANCODE_VERSION`) | License and copyright detection in source files | Apache-2.0 (code) AND CC-BY-4.0 (detection data) | permissive | https://github.com/aboutcode-org/scancode-toolkit |
| chardet | 6.0.0.post1 (`CHARDET_VERSION`) | Character encoding detection (a scancode dependency), pure Python | LGPL-2.1-or-later | weak (LGPL) | https://github.com/chardet/chardet |
| intbitset | 4.1.2 (`INTBITSET_VERSION`) | Compiled integer-set extension (a scancode dependency) | LGPL-3.0-or-later | weak (LGPL) | https://github.com/inveniosoftware-contrib/intbitset |
| extractcode-7z | 16.5.210531 (`EXTRACTCODE_7Z_VERSION`, linux/amd64) | Prebuilt 7-Zip (p7zip 16.02) used by scancode to extract archives | Apache-2.0 (package); 7-Zip is LGPL-2.1-or-later, its RAR code also under the unRAR restriction | weak (LGPL) | https://github.com/aboutcode-org/scancode-plugins |

Data: scancode's license and copyright detection data is bundled unmodified under CC-BY-4.0 (https://creativecommons.org/licenses/by/4.0/legalcode). Copyright (c) nexB Inc. and others. All rights reserved. ScanCode is a trademark of nexB Inc.

### Python packages installed with scancode-toolkit

pip resolves the rest of scancode-toolkit's dependencies when the image is built, so their exact versions follow the build. The table below is the resolution at the time of writing; for the image you hold, the record is its own package list and the CycloneDX SBOM attested to it:

```bash
docker run --rm --entrypoint python3 ghcr.io/sktelecom/bomlens-deep-license:latest -m pip list
```

Each package's license text stays in the image in its `*.dist-info/` directory under `/usr/local/lib/python3.12/site-packages/`.

| License (SPDX) | Packages |
|----------------|----------|
| Apache-2.0 | commoncode, container-inspector, cyseq, extractcode, fasteners, ftfy, importlib-metadata, license-expression, parameter-expansion-patched, plugincode, pygmars, pymaven-patch, requests, saneyaml, spdx-tools, typecode |
| Apache-2.0 OR BSD (used under Apache-2.0) | cryptography, packaging, packvers |
| Apache-2.0 AND BSD-3-Clause AND MIT | debian-inspector |
| MIT | attrs, banal, beartype, beautifulsoup4, binaryornot, charset-normalizer, dparse2, fingerprints, html5lib, jaraco.functools, javaproperties, jsonstreams, more-itertools, normality, packageurl-python, pdfminer.six, pefile, pip-requirements-parser, pkginfo2, pluggy, pyparsing, PyYAML, six, soupsieve, toml, uritools, urllib3, urlpy, wcwidth, xmltodict, zipp |
| MIT-0 | cffi |
| BSD-2-Clause | boolean.py, Pygments |
| BSD-3-Clause | click, colorama, dockerfile-parse, idna, Jinja2, lxml, MarkupSafe, multiregex, ply, pycparser, rdflib, semantic-version, webencodings |
| BSD-3-Clause AND public domain | pyahocorasick |
| PSF-2.0 | typing_extensions |
| MPL-2.0 | certifi; publicsuffix2 (MIT AND MPL-2.0). Both are shipped unmodified in source form |
| GPL-3.0-or-later OR MIT (used under MIT) | gemfileparser2 |
| Artistic-1.0-Perl OR GPL-2.0-or-later (used under Artistic-1.0-Perl) | text-unidecode |
| LGPL | chardet, intbitset (see the table above) |

On linux/amd64 two more scancode plugins carry prebuilt native libraries, with their license files under each package's `licenses/` directory: extractcode-libarchive (libarchive 3.5.1 with bzip2, expat, libb2, lz4, xz, zlib and zstd; BSD-2-Clause and other permissive terms, zstd used under BSD-3-Clause) and typecode-libmagic (libmagic from file 5.39 and zlib; BSD-2-Clause and other permissive terms). On linux/arm64 these packages, and extractcode-7z, carry no binaries.

The image adds these Debian packages to the base: libarchive13t64 (BSD-2-Clause and other permissive terms), libxml2 (MIT) and libicu (Unicode-3.0). Their source is the Debian source package; see [Debian packages in every image](#debian-packages-in-every-image).

### LGPL components and their source

7-Zip (linux/amd64), intbitset and chardet are redistributed unmodified. chardet ships as Python source. The 7-Zip executable runs as a separate process, and intbitset is an extension module loaded at run time, so either can be replaced with your own build. Their license texts ship inside the image at `/usr/local/lib/sbom/licenses/`.

The source for 7-Zip and intbitset is inside the image, under `/usr/share/bomlens/sources/`:

- `p7zip-16.02/`: the upstream p7zip 16.02 source, the Debian security patches and the AES patch that the Homebrew p7zip 16.02 formula applies (the build named in the plugin's own `INSTALL_RECEIPT.json`), and a README with the build steps.
- `intbitset-4.1.2/`: the source distribution of the installed intbitset version, from PyPI.

Each file is checked against a pinned sha256 when the image is built, and the build fails if the installed 7-Zip or intbitset is not the version the bundled source is for.

## Android SDK image — built by you, not published

cdxgen publishes no Android-SDK-bearing image and marks Android as having no transitive support, so an Android project cannot be delegated to it. `docker/android/Dockerfile` adds an Android SDK platform on top of cdxgen's java image, one image per `compileSdk`.

**We do not publish this image.** The Android SDK is not open source, and its terms permit copying only for backup and bar redistribution except where a third-party licence requires otherwise ([§3.4](https://developer.android.com/studio/terms); §3.5 limits that exception to the SDK's open-source components). Putting the image in a public registry would hand the SDK to everyone who pulls it, which is what that clause names. So each user builds it once and accepts Google's terms directly, the same as installing Android Studio:

```bash
docker build --build-arg ANDROID_API=35 -t bomlens-android-sdk35 docker/android
```

`bomlens.sh` detects the project's `compileSdk` and prints this command when the matching image is missing. `ANDROID_IMAGE_PREFIX` points it at an image built elsewhere — including the `ghcr.io/sktelecom/bomlens-android-sdk<API>` images published up to v1.9.0, before this was decided. Those are left in place so scans on released versions keep working; nothing new is pushed to them.

The image holds no BomLens code, so it is not covered by our Apache-2.0 grant. What it contains:

| Component | Source | Terms |
|-----------|--------|-------|
| cdxgen java image (`cdxgen-temurin-java21`, digest-pinned) | https://github.com/CycloneDX/cdxgen | Apache-2.0 |
| Android SDK command-line tools, platform-tools, `platforms;android-<API>`, `build-tools;<API>.0.0` | Installed by `sdkmanager` from https://dl.google.com/android/repository/ | Android Software Development Kit License Agreement, https://developer.android.com/studio/terms |

The SDK terms also grant only a non-sublicensable licence to use the SDK for developing Android applications (§3.1), which is a further reason the image cannot be handed on: we have nothing to sublicense.

Each SDK component carries its own `NOTICE.txt` inside the image (under `/opt/android-sdk/`), which is where the third-party notices for the SDK's own contents live. The `/opt/android-sdk/licenses/` files are acceptance markers written by `sdkmanager`, not licence texts.

## Desktop installer — Electron and Chromium

The desktop installer (`BomLens-Setup.exe`, `BomLens-Setup.dmg`) packages the app with an Electron runtime, so it redistributes Electron and the Chromium build inside it.

| Component | License (SPDX) | Notice file |
|-----------|----------------|-------------|
| Electron | MIT | `LICENSE.electron` |
| Chromium and its bundled third-party code | BSD-3-Clause and many others | `LICENSES.chromium.html` |

Chromium's third-party set includes LGPL-2.1-or-later components, FFmpeg among them. Electron ships FFmpeg as a separate shared library (`libffmpeg.dll` on Windows, `libffmpeg.dylib` on macOS) rather than statically linked, which is what the LGPL's relinking clause asks for.

BomLens's own terms travel with the installer as well: `LICENSE`, `NOTICE` and this document are placed in the app's resources folder (`electron/electron-builder.yml`).

## Web UI: license obligation data

The web UI's Licenses section shows what each well-known license asks of a redistributor (keep the notice, disclose source, share alike). That list is derived from the `conditions` field of the license data published by choosealicense.com (`github/choosealicense.com`), under the MIT License. It is a documentation aid, not legal advice.

```
Copyright (c) GitHub, Inc. and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## Debian packages in every image

Every BomLens image is built on `python:3.12-slim`, a Debian-based image. Alongside the tools listed above it therefore contains Debian system packages, and most of them are copyleft: of the 128 packages in the base image, more than a hundred carry GPL or LGPL terms. bash, coreutils, grep, sed, gzip, findutils, wget and tar are GPL-3.0-or-later; git and mawk are GPL-2.0; the GNU C library is LGPL-2.1-or-later. No GPL-free Linux base image exists — Alpine ships BusyBox under GPL-2.0, and every glibc-based image ships LGPL — so this is a property of container images generally rather than a choice made here.

BomLens applies no patches to any of these packages. It installs them with `apt-get` and invokes them as separate processes, so the corresponding source is the unmodified Debian source package.

To list every package and its exact version in an image you hold:

```bash
docker run --rm --entrypoint dpkg-query ghcr.io/sktelecom/bomlens:latest \
  -W -f='${Package} ${Version} ${Architecture}\n'
```

Each package's license and copyright statement is preserved inside the image at `/usr/share/doc/<package>/copyright`.

### Source for the Debian packages

Corresponding source for any version listed is available from Debian's source archive:

```
https://snapshot.debian.org/
```

Use `snapshot.debian.org` rather than `deb.debian.org`: it is addressable by exact version and keeps historical versions, so these directions stay valid for images built at any date. Equivalently, from inside the image:

```bash
apt-get source <package>=<version>
```

### Written offer (GPL-2.0 components)

For any component in these images licensed under version 2 of the GNU General Public License, SK Telecom Co., Ltd. offers, valid for three years from the date you obtained the image, to give any third party a complete machine-readable copy of the corresponding source code, for a charge no more than the cost of physically performing the distribution. Request it by opening an issue at https://github.com/sktelecom/bomlens/issues.

---

*This document is a general compliance summary, not legal advice. The licenses of record are the LICENSE files in each upstream project.*
