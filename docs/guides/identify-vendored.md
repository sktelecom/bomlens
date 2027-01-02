---
description: Identify open source copied (vendored) into C/C++ embedded source that has no package manager, so a normal BomLens scan that finds almost nothing turns into a real component list with versions and CVEs.
---

# Identify copied-in open source (C/C++)

Use this when you scan a C/C++ embedded source tree and BomLens finds almost nothing.

The public OSSKB service is suspended, with no restart date. With neither `SCANOSS_API_KEY` nor `SCANOSS_API_URL` set, the fingerprints are still sent to that public host and the scan finds nothing. With only a key, the SCANOSS commercial service is used. For a self-hosted engine, set `SCANOSS_API_URL`; [a match server for a team](match-server.md) says how to run one. A `scanoss.json` settings file in the scanned source or the working folder is not read, so it cannot change the endpoint. See [Endpoint and limits](#endpoint-and-limits).

## When you need it

A normal scan reads a package manager (npm, Maven, pip, Go, Conan, and so on) to learn what open source a project uses. C/C++ embedded firmware usually has no package manager: the open source is copied straight into the source tree (called *vendored* source, for example a copy of openssl, zlib, or liblfds under `third_party/`). cdxgen cannot name those files, so the SBOM comes back almost empty, with each file listed as an unidentified `pkg:generic` entry.

Some copies cdxgen does name: a library folder with a version header it recognizes, such as `third_party/zlib-1.2.13` with its `zlib.h`, comes back as a component marked `cdx:vendored`. cdxgen names it after the folder (`zlib-1.2.13`) under `pkg:generic`, and lists the same folder again, without a version, when it is a CMake subproject. A source scan corrects both: the version suffix is dropped from the name (`zlib`), the project's upstream repository purl is set from the same table firmware scans use (`pkg:github/madler/zlib@v1.2.13`, marked `bomlens:purlSource = upstream-map`, with the old name and purl kept in `bomlens:originalName` and `bomlens:originalPurl`), and the unversioned CMake entry is folded into it when both name the same project and state no different version, with its licence, CPE, evidence and dependencies. Another component for the same release of the same repository, however its name or version is spelled, is folded in too, and dependencies and other references move with it. One from another ecosystem, owner or download address, or for part of the repository, stays. A project not in the table, or a component whose CPE names another vendor or product, keeps its `pkg:generic` purl.

A copy without a license file is left out of cdxgen's list in a tree with a `CMakeLists.txt` at its root. A source scan adds it, marked `bomlens:source = cmake-subproject`, when all of these hold:

- The folder has C/C++ files and its own `CMakeLists.txt` with a `project()` call.
- The folder's name and place say it is another project. A name that ends with a version (`zlib-1.2.13`) counts under `third_party/`, `external/`, `vendor/` or a similar folder, or anywhere when the name is in the table. A name without a version (`zlib`) counts only when it is in the table and the folder is under one of those folders, so `libs/zlib` is not added.
- `project()` names the same project as the folder. Case, punctuation and a leading `lib` do not matter, and a name the release is known to use counts as the same (`googletest-distribution` for `googletest`).

A copy is not added when the SBOM already has a component for the same folder, for a copied library around it, or for the same release of the same package. A package of the same name from another ecosystem or owner, such as `pkg:npm/zlib`, does not count. The same release in several folders is one component with every path.

Other CMake subprojects are not listed, since they can be your own code. Folders that do not ship, such as `tests/` and `examples/`, and files a symlink takes out of the source folder are not read.

`ENRICH_UPSTREAM_PURL=false` turns off the correction of names and purls and the folding of duplicates. A copy without a license file is still added, with a `pkg:generic` purl such as `pkg:generic/zlib@1.2.13#third_party/zlib-1.2.13`.

When the program ships on a Linux device, carry what you find here into the declaration for the device scan, as the [Linux device SBOM guide](linux-device.md#source-and-build-output) shows.

When a C/C++ scan comes back almost empty, BomLens prints a one-line hint suggesting this option, and the web UI shows the same hint after the scan. You do not need to recognize the situation yourself.

![Result banner suggesting identify-vendored for a sparse C/C++ scan](../images/web-ui-vendored-banner-en.png)

`--identify-vendored` matches the file fingerprints of your sources against the knowledge base of a SCANOSS engine and records each match as a real component (name, version, PURL), so the copied-in open source shows up in the SBOM and, where the library has known CVEs, in the security report.

## What is sent

The SCANOSS engine you set receives a fingerprint of each file: its hash, its size and its path relative to the scanned folder, and, with partial matching on, a fingerprint per group of lines. The source text is not sent, so your source code never leaves the machine. The supplier can run this in their own environment before any contract.

## On a package-managed project

This option is for source with no package manager. If your project uses npm, Maven, pip, Go, and so on, the normal scan already resolves your dependencies and you do not need it. If you turn it on anyway, BomLens reconciles the results: dependency and build directories (`node_modules`, `vendor`, `dist`, and the like) are skipped, and any match whose name a package-manager component already carries is dropped in favor of that authoritative identity. A package-manager component that has no version, no CPE and only a `pkg:generic` purl (a name cdxgen read from a CMake file) is not authoritative: a match of the same name fills it in place with its version, purl and CPE (and its licence, when the component has none of its own), and the component keeps its identifier, scope, evidence and references. It is left as it is when a versioned copy of the same library, found in the same folder, is already listed. So enabling it on a managed project does not duplicate known dependencies or inflate the vulnerability count. At most it adds genuinely copied-in source the package manager could not see.

Matches are recorded read-only, tagged with their source and confidence. To confirm, exclude or correct them, use the review described in [Reviewing the matches](#reviewing-the-matches) or [Reviewing in the web UI](#reviewing-in-the-web-ui). A decision is applied on the next scan or written to a reviewed SBOM.

## Prerequisites

The published `bomlens` image already includes the SCANOSS client, so no extra setup is needed. An image you build yourself includes it by default (`SBOM_SCANOSS=true`); only a build with `--build-arg SBOM_SCANOSS=false` lacks it.

## Run it

```bash
./scripts/bomlens.sh --project trelay --version 26.4.0 --target ./src \
  --identify-vendored --all --generate-only
```

In the web UI or desktop app, open **Result quality** and turn on **Detect copied-in open source**. The on-screen label differs from this guide's title, but it is the same feature (it runs SCANOSS). The option appears only for a source scan (current directory, git URL, or ZIP upload) when the image supports it.

If you are on Windows and new to the command line, follow the desktop-app steps in [Quick start without the command line](../start/no-cli.md) first.

![The Result quality group with the Detect copied-in open source toggle](../images/web-ui-identify-vendored-en.png)

## What you get

- Copied-in open source appears in the SBOM as named components with versions, each tagged `vendored` (a `bomlens:layer=vendored` property).
- Components that map to a known product get a CPE, so the Trivy security report lists their CVEs. For example a vendored `openssl 1.1.1w` shows up with its advisories.
- Niche libraries with no entry in the vulnerability databases (for example `liblfds`, `libaes`, `djbdns`) are still identified by name and version; they simply have no CVEs to report, which is a limit of the public data, not of the scan.

By default only full-file matches become components. Partial matches are asked for with `SCANOSS_SNIPPETS=true` (Also find partial matches in the web UI) and reach the SBOM only through a review decision, see [Reviewing the matches](#reviewing-the-matches).

![Components table with vendored components tagged, with their version and license](../images/web-ui-vendored-badge-en.png)

## Install the match database

`--install-match-db` installs a match database on this computer as Docker volumes, and `--remove-match-db` removes it. Both run on their own: they need no `--project` or `--version`, and combining them with scan or UI options is an error.

No release of the database and the match engine image is published yet, so the download stops with an error for now. Until one is, install from a folder with `--match-db-from`, with the engine image already loaded. [A match server for a team](match-server.md) says how to load the image.

```bash
./scripts/bomlens.sh --install-match-db                # latest release, file edition, with the line index
./scripts/bomlens.sh --install-match-db --no-match-index  # the database without the line index
./scripts/bomlens.sh --remove-match-db
```

The install downloads the latest release into a staging volume, checks the signature of its `SHA256SUMS` and then the hash of every file, unpacks it into a new volume with no network, and starts the match engine once on that volume to ask about a few files the bundle names. The database counts as installed only after that answer is right. A bundle that fails any check is not installed, and what was installed before it stays as it was. The database and the line index are two bundles, installed one after the other: when the index fails, the new database stays installed without it.

To install without a download, fetch the bundle folder on a computer that has internet and copy it over. The folder holds `SHA256SUMS`, `SHA256SUMS.sigstore.json`, `manifest.json` and the data files. Give it with `--match-db-from`; a folder with `file`, `full` or `index` subfolders of that kind works too, and the option can be repeated. The full edition is installed this way only.

```bash
./scripts/bomlens.sh --install-match-db --match-db-from /media/usb/match-db-2027.01
```

The install needs about 32 GB free in Docker's storage, counted from the real 2027.01 bundles: the file edition is a 0.8 GB archive that unpacks to 19.8 GB, the line index a 1.2 GB archive that unpacks to 8.6 GB, and 1 GiB is kept as margin. The line index is installed with the database unless you add `--no-match-index`, and the room for it is not counted when it is already installed in that version or the release has none. The full edition (16.6 GB archive, 65.5 GB unpacked, from a folder only) needs about 93 GB with the index. An update keeps the installed version until the new one works, so it needs that much free in addition to the installed version. When there is not enough space, the command stops before it unpacks anything and says how many GB it needs and how many are free. Running `--remove-match-db` first frees the installed version, and the install then needs no more than a first one, at the cost of having no database if the update then fails.

Installing the version that is already installed does nothing, and installing an older version than the installed one prints a warning. The line index must have the same version as the database. A folder without an index bundle installs the database only, and the command says so and exits 0; a folder that holds only the index adds it to the installed database. With `--no-match-index` an index that is already installed stays as it is. When the index fails its checks, the new database stays installed and usable, and the command exits with an error so that you can run it again for the index. The commands need a rootful Docker engine: rootless Docker and Podman are refused with the reason. `BOMLENS_MATCH_ENGINE_IMAGE` sets the engine image, for a copy on an internal registry.

## Scan with the local match engine

With `--identify-vendored` and none of `SCANOSS_API_URL` and `SCANOSS_API_KEY` set, a scan that finds an installed match database starts a match engine on it, asks it about the file fingerprints, and removes it when the scan ends. Nothing is sent over the network. The choice is made in this order:

1. `SCANOSS_API_URL` set: that address only. No local engine starts, and a failing address is never replaced by another.
2. Only `SCANOSS_API_KEY` set: the SCANOSS commercial service, as before.
3. Neither set and a finished database installed: the local engine. The full edition is preferred over the file edition, and the newest version over older ones.
4. Neither set and no database: the scan goes on as before, with one line on how to install the database.

Each scan gets its own engine and its own Docker network (`bomlens-match-engine-<run id>` and `bomlens-match-<run id>`), with no published port, a read-only root and a read-only database volume. Only the container that runs the identification joins the network, and it keeps its access to the internet. The engine holds the database volume while the scan runs, so `--remove-match-db` reports it as in use instead of deleting it. An engine and network that a killed scan left behind are removed by the next scan that uses the local engine, never those of a scan that is still running.

The engine must answer a check query before the scan container starts. When it does not (no engine image that can be pulled, an engine that stops, a database that was removed during the start, a database that cannot be read), the scan still finishes. The result records the identification as not done (`bomlens:scanoss:status` is `unavailable`), never as an empty result. Rootless Docker and Podman do not run the local engine; the scan says why.

The line index that is installed with the database is used when it has the version of the database; the scan says so when there is none or it does not fit. A `SCANOSS_VERSION_INDEX` that you set is used instead. The file edition holds no partial-match data, so `SCANOSS_SNIPPETS=true` does not apply to it and the scan uses whole files only. Set `BOMLENS_MATCH_ENGINE=off` to never start the local engine; any other value except an empty one is an error.

The web UI and the desktop app start the local engine in the same way for a source scan with **Detect copied-in open source**, when neither an address, a key in the environment nor a key typed on the screen is given. The screen says where the fingerprints will go, and why, when the option is turned on. The web UI's container needs the Docker socket for this, as for its other separate containers; without it, the scan is as it was. Over a plain TCP connection to the Docker engine the local engine is not started: with an installed database the result records the identification as not done, and without one the scan is as it was. The engine and its network belong to the scan and are removed when it ends, is cancelled or fails, and when the web UI stops. A stop (`docker stop`, or quitting the desktop app) removes the engines of all running scans at once; Docker allows 10 seconds by default, and the desktop app waits up to 10 seconds. One that a stop or a kill cut short is removed when the same web UI container starts again, and by the next web UI or command line scan once that web UI container is gone. `bomlens.sh --ui`, `bomlens-ui.bat` and the desktop app pass `BOMLENS_MATCH_ENGINE` and `BOMLENS_MATCH_ENGINE_IMAGE` to the web UI by name. A scan that runs inside the web UI's container cannot mount the line index, so it asks a short container of the same image that has no network, a read-only file system and the index volume mounted read only; the scan passes it the match result and hashes of the matched files and lines, never the source, and gets the versions back. When that fails, the scan log says so once and the versions are as the engine gives them. A scan that runs in a separate container (with deep CVE matching) mounts the index itself. After a scan with the local database, the screen fetches no original from a match service and sends no key; where the match names no other source, it says so.

## Endpoint and limits

The public OSSKB API has been suspended by the Software Transparency Foundation. The endpoint is chosen from the environment only. With neither `SCANOSS_API_KEY` nor `SCANOSS_API_URL` set and no installed match database, the fingerprints are still sent to that public host, so the scan finds nothing and the result is marked as not completed. With only `SCANOSS_API_KEY` set, the SCANOSS client uses the SCANOSS commercial service (`api.scanoss.com`). For a self-hosted engine or another endpoint, set `SCANOSS_API_URL`, and `SCANOSS_API_KEY` if it needs one:

```bash
SCANOSS_API_URL=https://your-scanoss-endpoint \
SCANOSS_API_KEY=your-key \
./scripts/bomlens.sh --project trelay --version 26.4.0 --target ./src --identify-vendored --all --generate-only
```

The key is never sent to the public OSSKB host, whatever port, case, percent-encoding or trailing dot its address has. When the engine redirects the scan to another host, the key is not sent there either. Separately, when `SCANOSS_API_URL` names the public service, the scan tells you to remove that setting to use the SCANOSS commercial service with the key. That advice appears when the address reads as the public host the way the client reads it.

A `scanoss.json` settings file in the scanned folder or the working folder is not read, so the scanned source cannot change where the fingerprints and the key go. `SCANOSS_SCAN_URL`, which the SCANOSS client also reads, is not used, by the scan or by the download of originals; set `SCANOSS_API_URL`.

In the web UI and desktop app, only the token can be entered on the screen, so a self-hosted engine must already be set as `SCANOSS_API_URL` in the environment of the web UI (see below). A token alone is enough to scan with the SCANOSS commercial service. To use one, turn on **Detect copied-in open source**, paste the token into the field that appears below the toggle, and run again. The token is used for that scan and for downloading the originals of its matches, and goes only to the host the scan used. It is kept in the web UI's memory and never stored or logged.

After the web UI restarts, or for a scan run without a token, downloads of originals use `SCANOSS_API_KEY` from the environment of the web UI, if it is set.

The endpoint URL (`SCANOSS_API_URL`) and the reporting threshold (`SCANOSS_MIN_FILES`) have no field on the screen. `bomlens.sh --ui`, `bomlens-ui.bat` and the desktop app pass `SCANOSS_API_URL` and `SCANOSS_API_KEY` from their own environment to the web UI, by name, so the key does not appear on a command line. A desktop app started by clicking sees only variables set for the whole login session (see [Company network](company-network.md)). Set `SCANOSS_MIN_FILES` in the environment of a CLI scan.

Version precision is approximate. A file match reports the release where that file content first appeared, so different files of the same library can resolve to slightly different versions and a copied-in library may be reported a point release off. Treat the version (and any CVEs derived from it) as a starting point for review, not a final verdict.

Attribution can also point at the wrong project. A file that many projects copy (for example zlib's `deflate.c`) may match a downstream project that vendored it rather than the canonical upstream. To cut that noise, BomLens reports a library only when at least two files agree on it (configurable with `SCANOSS_MIN_FILES`; set `1` to keep every match) and resolves the version and PURL from the consensus across those files, so scattered one-off fork matches are dropped and a library split across forks collapses to a single component. This helps but does not fully fix it: a real copy can still be reported under another name, and its CVEs missed. It is a ranking and coverage limit of the knowledge base. For higher-fidelity attribution, point `SCANOSS_API_URL` at a SCANOSS commercial or self-hosted endpoint. Files that build tools copy unchanged into every project (Autoconf, Automake, Libtool and gettext files such as `compile`, `depcomp`, `missing`, `install-sh`, `ltmain.sh` and `INSTALL`) and the unchanged GNU licence texts (`COPYING`, `COPYING.LIB`) are never counted, even with `SCANOSS_MIN_FILES=1`: they do not name a component, give it a version or a licence, or appear in the match review. The list is in `docker/lib/build-tool-files.json`.

Separately, scanning source that is itself published in a public repository will match that repository (your own first-party files can match your own public project). This does not occur for the intended case of private supplier source.

Results are a best-effort estimate that benefits from human review. See the OSSKB terms and license notes (the public service is suspended) in [THIRD_PARTY_LICENSES.md](https://github.com/sktelecom/bomlens/blob/main/THIRD_PARTY_LICENSES.md).

## Reviewing the matches

The `SCANOSS_` settings below work with `bomlens.sh --identify-vendored` and when `identify-vendored.sh` is run directly. On Windows they were checked with `bomlens.bat` and the web UI against a stand-in endpoint, not the real service. The web UI has its own option, described below. With partial matching on, line fingerprints are sent to the endpoint in addition to file hashes; the source text is not.

`docker/lib/snippet-review.py` turns the raw match result into a review queue. Set `SCANOSS_RAW_OUT=<file>` to keep the raw result of a scan, then:

```bash
python3 docker/lib/snippet-review.py page  scan-raw.json --root <your source> [--origin <release sources>] > review.html
python3 docker/lib/snippet-review.py queue scan-raw.json --decisions snippet-decisions.json
```

These scripts are in a clone of the repository and in the scanner image (`/usr/local/lib/sbom/`), not in the CLI archive. Without a clone, run them in the image, with the working folder mounted:

```bash
docker run --rm -v "$PWD:/work" -w /work --entrypoint python3 ghcr.io/sktelecom/bomlens:<version> \
  /usr/local/lib/sbom/snippet-review.py page scan-raw.json --root <your source> > review.html
```

`scan-raw.json` and `--root` are paths under the current folder, which is mounted at `/work`.

Matches are grouped by the source they came from, so one decision covers every file of a group. Groups that need a decision are listed first: a partial copy (11 lines or more and 40% or more of the file), a file that several sources claim, a source with no license found, or files that match different versions. Whole files from one licensed source are confirmed by evidence, and small partial matches (10 lines or fewer) are shown for reference only. Neither is hidden: the list has tabs for items to decide, decided, auto-confirmed and reference, and a box that searches by name or file.

The page is the review screen of the web UI in one HTML file, with the match result and the file texts inside it. It needs no server and loads nothing from the network. The scanner image carries the script and stylesheet the page is made of; from a checkout, build them once with `npm run build` in `docker/web/frontend` (`page` finds that build by itself), or set `BOMLENS_REVIEW_BUNDLE` to the folder that holds `review.js` and `review.css`. A `BOMLENS_REVIEW_BUNDLE` that is set but incomplete is an error, and without any bundle `page` stops and says so. A web UI scan with Also find partial matches writes the page next to its results (`_vendored_review.html` and `.ko.html`); a CLI scan does not, so make it yourself from the match result you kept with `SCANOSS_RAW_OUT`. `--lang en|ko` picks the language of a page you make yourself.

The page keeps your decisions in the browser it is opened in, under a key made from the matches in its queue, so closing it and opening the same file again continues where you stopped. The English and Korean pages of a scan, and any two scans with identical matches, share one set of decisions, which relies on the browser giving all files opened from disk one shared storage; in some browsers each file has its own storage, so download the decisions file from one page and load it into the other. Drafts made in the hand-written page of earlier releases are not carried over to this page. A set the browser already holds is used instead of `--decisions`, which only starts a browser that holds none. A browser that does not let a page from disk keep anything says so as soon as the page opens, and asks before the page is closed; when the browser's storage fills up later, the page says that instead and keeps the decisions until it is closed. "Decisions file" in the header downloads the decisions for `apply-bom` and `SCANOSS_DECISIONS`, and loads a decisions file made elsewhere. `--decisions <file>` starts the page with the decisions of an earlier file. With `--root` the page shows your source tree and, for the selected file, the whole file with the matched regions highlighted. With `--origin` (the folder holding the release sources a knowledge base was built from) it shows the source tree of the original release and the whole original file beside yours. It never downloads an original file: without `--origin`, and for a scan against a public service, which sends only hashes, it shows the source address and the line numbers the service returned. It cannot write the reviewed SBOM either; "Make reviewed SBOM" there shows the command to run in the scan's results folder, with the decisions file saved there as `snippet-decisions.json`; it runs `apply-bom` in the scanner image, with the command written out for macOS and Linux, Git Bash (`MSYS_NO_PATHCONV=1`), PowerShell and Command Prompt. The command names the reviewed file with `--out`, which is written only when the run succeeds, so a failed run leaves an earlier reviewed SBOM as it was. The page names the image of the release that wrote it.

The keys are those of the web UI screen, listed under "Reviewing in the web UI" below; `?` shows them. Every saved decision carries the reviewer's name. An item marked later stays in the list to decide with a mark, the mark is kept in the decisions file, and `queue`, `apply` and the web UI treat the item as still waiting. Download the decisions file, then set `SCANOSS_DECISIONS=<file>` on the next scan: code decided to be your own, a coincidence or already declared leaves the list, a corrected version replaces the detected one, and every group that still needs a decision is marked `bomlens:review=pending` rather than dropped. A decision records the hash and region of the files it covered, so a file that changed goes back to the queue.

### When one file matches several sources

If the matched lines of one file overlap between two or more sources, the page shows one contest for that file instead of one group per source. It lists the candidates with their versions, licenses, the obligation class of each license (strong copyleft, weak copyleft, permissive, unknown), the share matched and the lines, and shows each candidate's original beside your file. You pick the source the code was taken from (keys `1` to `9`), or mark it as your own code (`o`), a coincidence (`x`) or later (`l`). A choice always asks for a reason. When the candidates carry different obligations, the page says so, and a choice that lands on a weaker obligation than another candidate is marked `needs_sample` in the decisions file and reported by `apply`, so that a second person can look at it. Sources that match different regions of one file are a combination, not a contest, and stay as separate groups.

The system does not pick an origin by itself. The oldest release is not used either: it is not a reliable sign of where a supplier took the code from. Until a decision exists, `apply` keeps every candidate in the SBOM with `bomlens:review=pending` and `bomlens:contested=pending`. After a decision, the chosen source stays, the others are recorded on it as `bomlens:alsoMatched` (they do not become components), and a source whose every file went to another source is left out. A source that still has files of its own stays.

A decision is keyed by the hash of the matched lines, so it survives a moved or renamed file and edits elsewhere in the file. It records the chosen source and the other candidates. When a later scan finds the chosen source gone, or a new candidate with a different obligation, the decision no longer applies and the contest returns to the queue.

Partial copies only reach the SBOM through a decision: accepting one adds the component even though the scan's own list did not carry it. Snippet matching is off by default; set `SCANOSS_SNIPPETS=true` to ask for it. A long copy needs a decision even inside a large file (50 lines or more, or 11 lines and 40% of the file), and many small matches from one source count together.

With your own knowledge base, a line index of the same releases narrows the version of a partial copy. The engine names one file and the releases that hold exactly that file; the index lists every release whose file of that path holds the most of the copied lines. It stores a hash per line and no source text.

The index also corrects the version of files copied whole. The engine names an early release that holds each file, so the version it gives is usually too early. With `SCANOSS_VERSION_INDEX` set, the component takes the release that holds the most of its matched files, whether or not `SCANOSS_SNIPPETS` is set. When several releases tie, the component has no version and lists them in `bomlens:versionCandidates`, and its CPE is left out so no vulnerability is matched against a guessed release. Naming the release in review sets the version and brings the CPE back. A component the index holds none of the matched files of keeps the engine's version, and so does a whole-file match that only a review decision adds. The index holds C and C++ sources only.

```bash
# kb.csv: component,version,tarball, in release order per component, with the engine's component names
python3 docker/lib/snippet-versions.py build --kb kb.csv --out versions.sqlite3
SCANOSS_SNIPPETS=true SCANOSS_VERSION_INDEX=versions.sqlite3 SCANOSS_RAW_OUT=raw.json bash docker/lib/identify-vendored.sh <source-dir> vendored.json 1.0
```

When more than one release fits, a partial copy accepted from review has no version and lists them in `bomlens:versionCandidates`. A file renamed or moved between releases is not followed.

### What a real scan returns

A scan against the public service names one best match per file, so a contest appears only when the scan returns several matches for the same lines. The best match is not always where the code was taken from. In a test with public zlib sources, the service named a downstream project, whose license text carries a GPL clause, for zlib's own `adler32.c` and `crc32.c`, and a fork for a file that joined zlib's two files. A whole-file match whose license carries a copyleft obligation is therefore never confirmed on its own: the page asks you to check that the source is where the code was taken from. The scan reports the hash of your file as `source_hash` and the hash of the matched file in the knowledge base as `file_hash`; the page keys decisions on your own file. Give `apply` the same source tree (`--root`) that built the page, or none at all; a decision also records the scan's own hash of your file, so both ways match.

## Reviewing in the web UI

On the new scan screen, turn on "Detect copied-in open source" and then "Also find partial matches". When the scan matched anything, the result overview shows how many sources are waiting for a decision and why, and "Start review" ("Continue review" once a decision is saved) opens the review screen. "Source match review" in the left menu opens the same screen, with a counter of the waiting sources.

The screen has five lists: to decide, check again, decided, confirmed by evidence and for information. Search by name or file, filter by reason and sort by matched lines, files or name. For the chosen item it shows why it needs a decision, the decision buttons, and tabs for the code comparison, the files, the source tree and the history. A file that several sources claim has a table of the candidates; keys `1` to `9` switch the comparison, and `Enter` chooses the compared candidate as the origin, asking for the reason. The history tab lists the item's decisions, newest first, with the reviewer and time: the one in force is marked "Current", earlier ones "Replaced", and a decision that asks for a second look "Needs a second look".

In the code comparison, long lines wrap, at spaces first, so all of the text is in view; the "Long lines" control above the code switches between "Wrap lines" (the default) and "Scroll sideways", and the choice holds while you review. With "Scroll sideways" every line stays on one row, both sides are as wide as the longest line, and the original lies to the right of yours: scroll the code box, or click it and use the arrow keys. Lines that match only tint their line number, and a line that differs from the original is tinted across and marked. A long run of identical lines inside a matched region is folded, with a few lines kept beside each difference; the button on the fold shows how many lines it hides and opens them, and "Show whole file" opens every fold. A thin map beside the code's scrollbar shows where the matched regions lie and which one is chosen; a click on it moves the comparison there.

![Source match review: the list with its state tabs, and the code comparison with differing lines tinted, a folded identical stretch and the section map](../images/web-ui-match-review-en.png)

The "Source tree" tab shows your source tree. It marks the item's matched files with their match share and highlights the file being compared, and a click on a matched file opens the comparison of that file. The original release's tree is shown next to it when the scan has one, which a web UI scan does not. Going to the comparison and back leaves the tree as you had it.

### The original file beside yours

A scan from the web UI sends only fingerprints, so the results folder holds no original file. When you open an item, the screen downloads the matched file and shows it beside yours, with the differing lines marked. It tries the address the match service gave, then the release archive of the component, then the file at the matched version in its GitHub repository, and shows a file only when its content is exactly the matched one.

These outside servers learn which file you asked for: the match service named in the result, the server named in the component's address, and GitHub, as well as any server one of these redirects to. `SCANOSS_API_KEY` goes only to the host it belongs to: the host of `SCANOSS_API_URL`, or the SCANOSS commercial service when only the key is set. It is not sent to the public OSSKB service or to any other host. When that host redirects to another host, the key is not sent there; a redirect to another address on the same host keeps it. A result whose address points at the suspended public service cannot get its originals from there; scan again with an engine set. Your own code is not sent. Only https addresses on the public internet are used, and `HTTPS_PROXY` and `NO_PROXY` apply. The downloaded file is kept in the results folder and is not part of the download bundle.

When the original cannot be downloaded, the screen says why, offers "Try again" where another attempt can succeed, and gives the source address, the original file name and line numbers instead. An engine may refuse file downloads without a key, and then the original comes from the component's own addresses and is not available for every match. To switch downloading off, start the web UI with `BOMLENS_FETCH_ORIGINALS=false` (`EXTERNAL_LOOKUP=false` switches it off too).

To compare side by side without downloading from the screen, get that release's sources yourself and build the review page from the match result a web UI scan with Also find partial matches keeps in its results folder. For a CLI scan, keep the match result with `SCANOSS_RAW_OUT=<file>` and use that file:

```bash
python3 docker/lib/snippet-review.py page <results folder>/{Project}_{Version}_vendored_raw.json \
  --root <your source> --origin <release sources> > review.html
```

Each decision is saved in the results folder as soon as you make it. The reviewer name is asked once and kept in your browser. A decision that needs a reason or another value asks for it first. `u` takes back the last decision. A later scan written to the same folder keeps the saved decisions, and an item whose matched files changed moves to "Check again".

Keys: `j` and `k` move in the list, `n` and `p` between matched regions, `[` and `]` between files. `a` adds third-party code, `o` marks your own code, `x` a coincidence, `l` later, `d` already declared under another name, `v` corrects the version. `/` goes to the search box and `?` lists the keys.

To decide several items at once, tick the box in front of their rows in "To decide" or "Check again". Shift-click ticks or unticks the rows in between, and "Select all shown" ticks every row the search and filters leave in the list. A bar above the list then offers coincidence, our own code (one reason, or where the original code is, saved with every item), later and add as third-party code. A file that several sources claim, whose candidates carry different license obligations, is left out and the bar says how many, because those need a choice one by one. The confirmation says how many other items the decision does not apply to (a file with several sources cannot be added as third-party code), and, for coincidence and our own code, how many of the items it will save are copyleft. One save covers at most 200 items, in one go and with a Cancel button; the rest stay ticked. Each item is saved as its own decision. After the last one, the list's foot reads "Decided N items" with Undo, which takes back exactly those decisions, and only while they are still the last ones saved. The `u` key still undoes one decision at a time. If a save fails, the rest stay ticked and the screen says how many were saved. Ticks are dropped when you change the tab.

![Source match review with every row ticked: the bar above the list shows the count, the items left out and the Decide selected menu](../images/web-ui-match-review-bulk-en.png)

"Make reviewed SBOM" writes `{Project}_{Version}_bom.reviewed.json` with the saved decisions applied. The scan's SBOM and reports are not rebuilt, and the copy is not signed. Items still waiting are marked pending. The reviewed SBOM records the decision and its reason on each component it keeps (the `bomlens:review` property), so read the reasons before you share that file.

Under "Decisions file" you can download the decisions for the command line, load a decisions file made elsewhere (its entries are added to the saved ones), and download the offline review page described above. That page quotes your source files. It keeps its decisions only in the browser that opened it from disk, so download its decisions file and load it here to bring them into the scan. Neither the page nor the source text kept for the comparison is part of the download bundle.

### Carrying decisions over from an earlier scan

When you scan the next version of a project, the review starts with no decisions. If an earlier scan of the same project name has saved decisions, a line above the list says how many of them can be carried over: those that still hold, and, when there are any, those that need another look because the matched files changed. "Carry over" adds the ones that still hold to this scan's decisions, each completed again against the sources as they are now.

- Items that need another look are not carried. They stay where they are in this scan. When none of the earlier decisions still holds but some need another look, the line says so and has no "Carry over" button.
- An item you have already decided or marked later in this scan is left as it is. Pressing the button twice adds nothing the second time.
- A carried decision keeps its original reviewer and time, and its History tab says "Carried over from" the earlier scan. Right after a carry, "Undo all" in the foot of the list takes back exactly the carried decisions, as long as they are still the last ones saved.
- Nothing is carried until you press the button. "Not now" (or "Close note", when there is nothing to carry) puts the line away until you close that browser tab.

The source is the most recent scan of the same project name that is older than this one and has saved decisions, by the time of its SBOM and then its id. It is searched among all scans in the results folder. Because each carry makes this scan hold decisions too, the next version takes from this one, so decisions are carried from version to version and you press the button once per new scan. The screen reads only scans the server lists in the same results folder.

The offline review page has no carry-over, because it cannot see other scans. To bring decisions into it, load a decisions file with "Decisions file" instead.

A scan made with an earlier version has no data for the screen. It opens the review page in a new tab; apply the downloaded decisions file on the overview, where a file you apply replaces the one applied before.

To correct the version of whole-file matches and list the releases a partial match fits, start the web UI with a line index you built: `SCANOSS_VERSION_INDEX=./index.sqlite3 ./scripts/bomlens.sh --ui`. `bomlens-ui.bat` and the desktop app do not pass it.
