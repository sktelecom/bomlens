---
description: The code signing policy for the BomLens Windows installer, the people who approve a signing request, and what BomLens sends over the network.
---

# Code signing policy

The installers are not signed yet. Free code signing of the Windows installer through SignPath.io, with a certificate by SignPath Foundation, has been applied for.

Once signing is in place, releases of the Windows installer are signed under the following policy. The file to be signed is `BomLens-Setup.exe`. Each release is built from this repository by a workflow that runs on GitHub-hosted runners, and every signing request needs an approver's manual approval before the file is signed.

## Team roles

- Committers and reviewers: [haksungjang](https://github.com/haksungjang)
- Approvers: [haksungjang](https://github.com/haksungjang)

Committers can change the source without a separate review. Changes proposed by anyone who is not a committer are reviewed by a team member before they are merged. An approver decides, for each release, whether the installer is signed.

## Privacy policy

BomLens runs on your machine. No feature of BomLens sends your source code, SBOMs or scan results to a server operated by this project, and BomLens has no telemetry or usage analytics. The scanner container reads what you point it at and writes its results to the folder you chose.

BomLens does contact other services, listed below. Where a request carries identifiers, the list says which ones.

### Requests made by default

- Update check (desktop app). When it starts, the installed desktop app asks the GitHub releases API (`api.github.com`) for the latest release and compares the version number. The request carries no data about you or your scans. GitHub receives it like any other web request, so it sees your IP address. A failed request is ignored, and the packaged app has no setting to turn the check off.
- Scanner image. The scanner image is downloaded from `ghcr.io` the first time, and an image that is already present is refreshed in the background. A source scan also pulls the language images it needs from `ghcr.io`. The web UI reads the manifest of an opt-in image from `ghcr.io` to show its download size. `SBOM_PULL=never` stops the downloads, and `SBOM_IMAGE_TAR` installs the image from a file.
- Vulnerability database. The security report uses Trivy, which downloads its vulnerability database (about 1.5 GB) and, when it reads jar files, its Java index database during a scan, and keeps them in the cache folder (`SBOM_TRIVY_CACHE`). The matching against them runs inside the container. `TRIVY_SKIP_DB_UPDATE=true` and a mounted database let a scan run offline, and `TRIVY_DB_REPOSITORY` and `TRIVY_JAVA_DB_REPOSITORY` point to mirrors.
- Exploit signals. The security report looks up the CVE ids it found at FIRST.org (EPSS) and downloads the CISA known exploited vulnerabilities list (KEV). The CVE ids of the findings are the only identifiers sent. `SECURITY_ENRICH=false` turns both lookups off.
- Go vulnerability database. The image holds a snapshot. A scan downloads a newer one from `vuln.go.dev` only when the snapshot is older than 7 days (`BOMLENS_GO_VULNDB_MAX_AGE_DAYS`) and the scan is not offline.
- Dependency resolution in source scans. Resolving the dependencies of a source project and reading crate licenses make the scan container request packages and package metadata from the package registries your project already uses, and a Swift project from the repositories it names, mostly on GitHub. Pod licenses are read from the CocoaPods CDN (`cdn.cocoapods.org`, `COCOAPODS_CDN_URL` for a mirror). `FETCH_LICENSE=false` turns off the license lookups, and `--detection static` reads lock files instead of building.
- Licenses in a scan read from a lock file. When a source scan reads a lock file instead of building (`--detection auto` with a `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock` or `gradle.lockfile` that covers the whole tree), it asks deps.dev for the licenses the lock file lacks, sending each component's ecosystem, name and version. `FETCH_LICENSE=false`, `LICENSE_REGISTRY=false`, `--byte-stable` or `--detection build` turns it off.
- Web UI lookup. The CVE and package lookup screen in the web UI and the desktop app asks OSV.dev when you use it. It sends the advisory id, or the ecosystem, package name and version you typed. `EXTERNAL_LOOKUP=false` turns it off.
- Source match review. When you open an item in the web UI's source match review, it downloads the matched open source file to show beside yours, from the match service (`api.osskb.org` by default), the component's release archive or its GitHub repository. Those hosts, and any host they redirect to, learn which file you are looking at; your code is not sent. `BOMLENS_FETCH_ORIGINALS=false` or `EXTERNAL_LOOKUP=false` turns it off.

### Requests made only when you turn a feature on

- `--license-registry` and `STALENESS_ENRICH=true` send the ecosystem, name and version of components to deps.dev.
- `--resolve-purl` sends the package identifiers found in the SBOM you submitted for checking to deps.dev. Namespaces listed in `PURL_RESOLVE_IGNORE` are left out.
- `--identify-vendored` sends file fingerprints (hashes) of C and C++ source files to a SCANOSS engine: the one at `SCANOSS_API_URL` when it is set, the SCANOSS commercial service when only `SCANOSS_API_KEY` is set, and otherwise the public OSSKB service, which is suspended, so that scan finds nothing. The files themselves are not sent. A `scanoss.json` settings file in the scanned folder or the working folder is not read, so it cannot change where the fingerprints and the key go.
- `--model <owner/name>` and `--resolve-models` read model metadata from the Hugging Face hub (with `--model`, also the hub's own file-security scan results, `ENRICH_HF_SECURITY=false` skips them), and `--model` with a Figshare item reads the item from the Figshare API. `--verify-weights` also downloads the pickle-format weight files from the hub.
- `--git` on the command line and the web UI's GitHub URL clone the repository address you give.
- `--upload-target`, `--trusca` and the web UI upload step send the finished SBOM to the Dependency-Track or TRUSCA server whose address (`API_URL`) you give.
- `--deep-cve`, `--deep-license` and the other opt-in images are pulled from `ghcr.io`. `--deep-cve` also updates the grype database when it is older than 7 days (`GRYPE_DB_UPDATE_URL` points to a mirror). `SECURITY_NVD_VERIFY=true` also queries the NVD API.
- `--reachability` makes govulncheck read the Go vulnerability database from `vuln.go.dev`.

For the full option list, see the [CLI reference](cli.md), and for the design behind it, see [Local-first by design](../concepts/local-first.md).

## Installation and removal

The Windows installer lets you choose the installation folder. The repository defines no custom installer steps, so BomLens makes no firewall or registry changes of its own. To remove BomLens, uninstall it from Windows Settings, then delete the settings folder `%APPDATA%\sbom-generator-desktop` if you want to remove the data the app kept. The scanner images stay in Docker until you remove them. For the commands, see [Removing it](../start/troubleshooting.md#removing-it) in Troubleshooting.
