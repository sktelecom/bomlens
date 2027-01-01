---
description: The result manifest (bomlens-result.json) every scan writes, for a program that runs the BomLens image as its scan engine.
---

# Engine contract

A program that runs the BomLens image as its scan engine reads `bomlens-result.json`, written to the output folder by every scan. It says how the run ended, which steps ran, were turned off, could not run or failed, and which file in the folder plays which role, so the program does not parse the log or guess file names.

The format is checked against [`schemas/engine-result-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/engine-result-1.json) by `tests/test-engine-contract.sh` in CI. This page describes contract version `1.7.0`, which v1.19.1 writes. v1.19.0 writes `1.6.0`, and earlier releases older versions: they do not have the [source match review](#source-match-review) of this page (the `vendored.raw`, `match-review.*` and `sbom.cyclonedx.reviewed` output roles, `sensitive` on outputs, `match_decisions` on the `vendored` step) or the [review mode](#review-mode) with its `match-*` steps and the `no_match` reason. A program tells which it got from `contract.version`.

## The file

`bomlens-result.json` has a fixed name, so give each scan its own output folder. A manifest left in the folder by an earlier run is removed when the run starts, before anything else is checked, and the new one is written when the run ends, also when it stops early on an error. A folder with no manifest after the run means the engine was killed before it could write one.

The scan's exit code is unchanged by the contract. A run that produced its SBOM exits 0 even when a step failed along the way; the manifest is where that failure is reported. There are two exceptions. A `--component-versions` file that is refused: every file is still written, and the run exits 1, since the versions it was given were not applied. And a `--components` file (or `sbom-declared.cdx.json`) that is refused: unlike `--component-versions`, the run stops at once, before the SBOM is normalized, signed or uploaded, and exits 1, since an SBOM without the declared components is not the one that was asked for. The SBOM written up to that point is renamed to `{Project}_{Version}_bom.refused.json`, so a step that picks up `_bom.json` cannot take the incomplete one.

| Field | Meaning |
|---|---|
| `contract` | `name` is `bomlens-engine`, `version` the contract version (semantic versioning, separate from the BomLens version) |
| `engine` | `version` is the BomLens version built into the image. `image` and `image_digest` repeat `BOMLENS_IMAGE_REF` and `BOMLENS_IMAGE_DIGEST` when the caller passes them; the image cannot see its own reference |
| `input` | `kind` (`source`, `image`, `sbom`, `binary`, `rootfs`, `firmware`, `ai-model`, `dataset`, or `unknown` for another mode; `sbom` for a [review](#review-mode) too), the `MODE` it ran in, `target` (the image reference for an image scan; paths are not recorded), and for an image scan `image` (below) |
| `run` | `status`, `reason`, `started_at`, `ended_at` (UTC), `exit_code` |
| `steps[]` | one entry per step, in the order they were recorded; a step is recorded when it ends (below) |
| `tools` | tool name and version: the generator recorded in the SBOM, syft, and Trivy when the vulnerability scan ran |
| `engines` | the vulnerability engines whose results this run produced (`trivy`, `grype`, `cve-bin-tool`, `yocto`, `go-vulndb`) |
| `data_sources.trivy_db` | the Trivy database's schema version, `updated_at` and `downloaded_at`, when the vulnerability scan ran |
| `data_sources.go_vulndb` | the Go vulnerability database's `updated_at`, when it was read |
| `outputs[]` | `role`, `path` (relative to the output folder), `sha256` and `bytes` of each file the run wrote, and `sensitive: true` on the files of the [match review](#source-match-review) that quote the scanned sources or hold what a person wrote (the field is absent on every other output) |
| `caller_config` | a source scan run from the execution plan or the CLI with a settings file mounted into stage 1: what stage 1 did with each (see [Caller configuration](#caller-configuration)); an image scan given registry credentials: what it did with them ([registry credentials](#registry-credentials)). Absent when no settings file was mounted |

## Run status

| `run.status` | When |
|---|---|
| `succeeded` | exit code 0, and every recorded step `ok`, `disabled`, or `skipped` because it had nothing to read (`no_input`) |
| `succeeded_degraded` | exit code 0, and at least one step `failed` or `degraded`, or `skipped` for any other reason (a step that was asked for and could not run: its tool not installed, its input over a limit, its image unavailable). The SBOM is valid; read `steps[]` to decide whether the failed step matters to you |
| `failed` | the run exited with a non-zero code (`reason` is `exit_code`) |
| `cancelled` | the run was stopped by a signal (exit code 130 or 143) |

`run.reason` is `null` for `succeeded`, `step_failed_or_degraded` for `succeeded_degraded`, `exit_code` for `failed` and `cancelled` for `cancelled`.

A failed vulnerability scan never yields `succeeded`. Trivy writes an empty result with a `ScanError` when its database cannot be read; the manifest reports that as `scan-security` `failed`, with Trivy's message in `detail`, so "no vulnerabilities" and "the scan did not run" stay apart. When Trivy cannot match only the operating-system packages (for a Red Hat release its database has no CPE entry for), the other components are scanned without them: `Results` holds their findings and `ScanError` has `Scope: "os-packages"` and the number of OS packages not checked. The step is still `failed`, because the OS packages were not checked.

## Steps

Every step that applies to the scan's mode is recorded, also when it did not run. A step that does not apply to the mode at all (CPE enrichment of an AI model) is left out.

| `status` | Meaning |
|---|---|
| `ok` | ran and completed |
| `degraded` | ran, but with less than it needed (for example, the offline end-of-life data was missing) |
| `failed` | ran and failed; the SBOM is still written. Most post-process steps also add their name to the SBOM's `bomlens:pipeline-step-failed` property; the manifest is the complete record |
| `skipped` | could not run: its tool is not in the image, or its input is missing |
| `disabled` | a setting turned it off |

<!-- reasons:begin -->
| `reason` | Meaning |
|---|---|
| `failed` | the step returned an error |
| `timeout` | the step ran out of time |
| `not_installed` | the tool it needs is not in this image |
| `too_large` | the input was over the step's size limit |
| `fallback` | a simpler method was used instead (the SBOM came from the manifest-only fallback, direct dependencies only, or a Poetry project with no `poetry.lock` was resolved only in part: ranged or table dependencies left out, or the pins' own dependencies not resolved), or the step ran without the image it needs (`--deep-license` when the scancode image could not be pulled, `--deep-cve` when the grype image could not be pulled) |
| `unavailable` | the data the step reads was not available |
| `budget_exhausted` | the step stopped at its work limit |
| `no_input` | there was nothing for the step to read (no source tree, no signing key) |
| `no_components` | the source declares dependencies (a manifest or lock file lists some) but the SBOM has no component; `detail` names the manifests and the resolver steps that failed, if any. Recorded on `generate` |
| `not_applied` | a settings file the caller mounted into stage 1 was not applied, and the caller asked for every one to be. Recorded on `caller-config`, and on `vendored` when the source match was given a decisions file and did not apply it |
| `no_match` | no decision of the decisions file holds for an item of the scan, so there was nothing to apply. Recorded on `match-apply` ([review mode](#review-mode)); the run is `succeeded_degraded` |
<!-- reasons:end -->

No step reports `budget_exhausted` yet; it is reserved for a work limit a later release records.

Each step also has `stage` (1 for the SBOM a language image generated before this container started, 2 otherwise), `started_at`, `ended_at`, an optional `detail` of up to 500 characters, and for some steps `counts` (`generate` records `components`, the generator's top-level entries with files included, so it is not the software component count of the closing summary; it also records `unresolved` when it left out packages the generator saw but could not name, which `detail` then says). The `started_at` and `ended_at` of every step, `generate` included, are the times the container that writes the manifest recorded, which is the stage 2 container. For a source scan they do not cover the stage 1 container (the language image), so the time stage 1 took is not in the manifest: the engine runner reports it as `stages.stage1` (`started_at`, `ended_at`) in its result. In `POSTPROCESS` mode `generate` also has `input_fingerprint`, `reused`, `reuse_unsafe` and, after an execution plan, `plan_mismatch` (see [Input fingerprint](#input-fingerprint)). When the source match was given a decisions file (`SCANOSS_DECISIONS`), `vendored` has `match_decisions`: the `sha256`, the size in `bytes` and whether the decisions were applied (`applied`), not the file's content (see [Decisions](#decisions)). When they were not applied (`applied: false`), the step is `degraded` with `not_applied`, even when the match itself ran, and `detail` is `decisions not applied`, or `match service unavailable; decisions not applied` when the match service could not be used. Without a decisions file the field is absent. A [review](#review-mode) records the decisions file it read the same way on its `match-*` step, with `applied` true when the step used it. The manifest does not record the address of the match service; the raw result `vendored.raw` that `BOMLENS_KEEP_MATCHES` keeps is the service's answer as it came, and its `file_url` values can name that address.

<!-- steps:begin -->
| Step | What it does |
|---|---|
| `plan` | write the execution plan (`MODE=PLAN`, below) |
| `caller-config` | a `POSTPROCESS` run with `BOMLENS_REQUIRE_CALLER_CONFIG` set in stage 1: whether every settings file the caller mounted was applied (see [Caller configuration](#caller-configuration)); `stage` is 1; `failed` (`not_applied`) with the files in `detail`, and the run then exits 1. Not recorded without that setting |
| `generate` | produce the SBOM (stage 1 for a source scan, where the language image ran first); `degraded` (`failed`) when a step inside generation failed (a syft pass of a firmware scan, a resolver step of a source scan) and recorded itself only in the SBOM's `bomlens:pipeline-step-failed`, with those steps named in `detail`; when a firmware syft pass is among them and the amd64 image ran under emulation on an ARM host, `detail` also says so, and on an arm64 host names the `linux/arm64` image to use instead. The label of a post-process step (a step of its own in this table) is never counted here, even from an SBOM an earlier run left |
| `os-licenses` | an image or root filesystem scan: the licenses of Debian packages from Trivy, which reads the license names, common-licenses references and license text in the copyright files syft leaves as a hash; `counts` gives `replaced` and `hashes_dropped`, `degraded` (`unavailable`) when Trivy could not read the target or gave no Debian package a license, `skipped` (`not_installed`) without Trivy, `disabled` with `BOMLENS_OS_LICENSES=false` |
| `vendored` | identify open source copied into the sources (`--identify-vendored`) |
| `suggest-vendored` | suggest that identification when a C/C++ project scanned near-empty |
| `cocoapods` | add CocoaPods dependencies from `Podfile.lock` |
| `cocoapods-licenses` | fill the pods' licenses from the CocoaPods trunk podspecs, after `cocoapods` merged pods; `counts` gives `candidates`, `filled`, `no_answer`, `not_found`, `other_source`, `lookup_failed`, `budget_reached`; `degraded` (`unavailable`) when the trunk did not answer some or all lookups, (`budget_exhausted`) when the lookup ran out of time, with the number of pods left with no license in `detail`, `skipped` (`not_installed`) without python3, `failed` when the lookup stopped, `disabled` with `FETCH_LICENSE=false` or `--byte-stable` |
| `stamp-metadata` | set the root component to the project name and version; for an image, binary or firmware scan, keep the scanned artifact as a `bomlens:scan-target` component the root depends on; for an SBOM read from a Yocto build directory, give the image a bom-ref, the version when the build wrote none, the `--license` and an edge to every installed package; the run stops if this fails |
| `declared-components` | a source scan: add the components listed in `--components` files or `sbom-declared.cdx.json`; a Yocto build: apply the `--components` files to the packages of each recipe named in `bomlens:yocto-recipe`; a root filesystem, firmware or container image scan: add the components listed in `--components` files, reading each `bomlens:artifact` from the delivered filesystem; recorded only when there is a file to read, with the number of components marked `bomlens:declared` in `counts`; `failed` when a file is refused, with the reason in `detail`, and the run then exits 1 |
| `declared-links` | a root filesystem, firmware or container image scan with `--components`: link each declared ELF program to the packages that own the libraries it loads |
| `delivered-files` | a root filesystem, firmware or container image scan: list the ELF programs and libraries no package owns in `{Project}_{Version}_components.template.cdx.json` |
| `docmeta` | record the document's author, tool and lifecycle phase |
| `license-registry` | ask the package registry for missing licences and check a single strong-copyleft or non-commercial one (`--license-registry`); `counts` gives `candidates`, `filled`, `superseded`, `confirmed`, `no_answer`, `not_found`, `non_standard`, `lookup_failed`, `budget_reached`, `excluded` |
| `component-versions` | a firmware, root filesystem or binary scan: fill the versions given with `--component-versions`, record the reasons given as `bomlens:versionReason`, and write the components still missing a version and a reason to `_component-versions.template.csv`; `failed` when the file is refused, with the reason in `detail`, and the run then exits 1 |
| `normalize` | normalize licences, PURLs and duplicates |
| `enrich-cpe` | add CPE identifiers |
| `upstream-purl` | a firmware, root filesystem or binary scan, or the records of a Yocto build: set the upstream source repository purl from the mapping table; `disabled` with `ENRICH_UPSTREAM_PURL=false` |
| `java-fingerprint` | a source, root filesystem or binary scan with `BOMLENS_JAVA_FINGERPRINT_DB` set: add the libraries found from class fingerprints |
| `vendored-subprojects` | a source scan of a tree with a `CMakeLists.txt` at its root: add the open source copied into it that cdxgen does not list, marked `bomlens:source=cmake-subproject`. Runs with `ENRICH_UPSTREAM_PURL=false` too |
| `vendored-upstream` | a source scan in which cdxgen found open source copied into C/C++ sources: drop the version suffix from its name, set the upstream repository purl from the same table as `upstream-purl`, and fold the duplicate CMake subproject entry and any other component for the same release into it. Not run with `ENRICH_UPSTREAM_PURL=false` |
| `enrich-os-context` | record the operating system packages' distribution |
| `enrich-distro-supplier` | record the distribution as the OS packages' supplier |
| `enrich-maven-cpe` | add CPEs for Maven components |
| `enrich-github-cpe` | add CPEs for components named by GitHub repository |
| `enrich-interpreter-cpe` | add CPEs for language runtimes |
| `enrich-eol` | mark end-of-life versions (offline data) |
| `enrich-malicious` | mark known malicious packages (offline data) |
| `enrich-staleness` | measure how far behind each version is (opt-in, online) |
| `declared-sources` | apply the dataset sources an AI declaration names |
| `declared-service` | apply the AI service an AI declaration describes |
| `assess-ai-risk` | assess the AI model's risk |
| `resolve-models` | read each Hugging Face model the code references from the hub and link its model SBOM (`--resolve-models`) |
| `resolve-purl` | look each PURL up in its package repository (`--resolve-purl`) |
| `describe-input` | record the supplier SBOM's own format and tool (`--analyze`) |
| `conformance` | check the SBOM against the minimum elements |
| `deep-license` | detect licences in the source files with scancode (`--deep-license`) |
| `source-file-tree` | record the scanned tree's file list |
| `source-snapshot` | keep the scanned files' content for the file viewer |
| `generate-notice` | write the open-source notice |
| `match-cpe` | a firmware, root filesystem or binary scan, or a Yocto SPDX 2.2 archive, with `--security`: match the CPEs of components that have no package PURL against the NVD CPE index bundled in the image; `counts` gives `offered`, `components` and `cves`, `skipped` (`not_installed`) in an image without the index, `disabled` without `--security` or with `CVE_BIN_TOOL_MODE=components-only` |
| `reachability` | a Go source or Go executable scan: judge with govulncheck whether the code each Go advisory names is reached (`--reachability`, `REACHABILITY=true`); `counts` gives `exploitable`, `not_affected` and `components`; `skipped` (`unavailable`) when the Go vulnerability database could not be read, (`no_input`) when the SBOM has no Go component or stage 1 left no govulncheck output for this run, (`too_large`) when the source tree has more than 20 Go modules, `degraded` (`unavailable`) when a Go module builds for none of GOOS linux, darwin and windows and is not judged, (`not_installed`) in an image without govulncheck; `disabled` without the option |
| `scan-security` | match vulnerabilities with Trivy |
| `deep-cve` | with `--security`: match the components that carry a CPE, and the extra CPEs in `bomlens:cpeAlternates`, against NVD with grype (`--deep-cve`, the deep-cve image); `skipped` (`not_installed`) when asked for in an image without grype, `skipped` (`fallback`) when the CLI ran it without the deep-cve image, because that image could not be pulled or the scanner image is a local build, a version before 1.13.2 or not a BomLens image name (`detail` says which; a kept image that has grype, built with `SBOM_DEEP_CVE=true`, runs the match and records its real outcome), `disabled` when not asked for, without `--security`, and in a firmware or AI model scan. A grype database older than `BOMLENS_GRYPE_DB_MAX_AGE_DAYS` days (7) is updated first; when it cannot be, it is read as it is and the step is `degraded` (`unavailable`) with its age in `detail`. When grype fails, `detail` carries the end of its error output |
| `go-vulndb` | with `--security`: match `pkg:golang` components against the Go vulnerability database snapshot in the image (or `BOMLENS_GO_VULNDB_PATH`) and add the findings no engine already reported (by CVE, GHSA or GO id); `counts` gives `components`, `findings` and `already_reported`; `skipped` (`no_input`) with no Go module that has a version it can read, or when the security scan stopped before the match (`detail` says why, for one that Trivy is not in the image), `skipped` (`not_installed`) with no snapshot, `failed` when the database cannot be read or the security scan failed before the match, `degraded` (`unavailable`) when the database read is older than `BOMLENS_GO_VULNDB_MAX_AGE_DAYS` (7) days (a bundled snapshot that old is first replaced by a download unless the scan is offline; `detail` gives the age and why it was not replaced), `disabled` with `BOMLENS_GO_VULNDB=false` or without `--security` |
| `generate-risk-report` | write the risk report |
| `model-security` | check an AI model file for unsafe content |
| `verify-weights` | check that a model's published weights match their hashes |
| `enrich-aibom` | add details read from the model's hub page |
| `sign` | sign the SBOM with cosign (`--sign`) |
| `match-apply` | `MODE=REVIEW`: write the scan's SBOM with the decisions applied, and the items left; `counts` gives `decisions`, `matched`, `left_out`, `pending` and `components`; `skipped` (`no_match`) when no decision holds for the scan |
| `match-state` | `MODE=REVIEW`: write the state of every item for the decisions; `counts` gives `decide`, `auto`, `reference`, `decided`, `recheck` and `total` |
| `match-validate` | `MODE=REVIEW`: check every entry of the decisions file; `counts` gives `entries`, `invalid` and `file_errors` (1 when the file itself is not UTF-8, not JSON or not a list, else 0), and `detail` then names the code (`the decisions file is not valid: not_json`) |
| `match-carry` | `MODE=REVIEW`: carry an earlier scan's decisions; `counts` gives `usable`, `needs_recheck`, `already_decided`, `carried` and `not_carried` |
<!-- steps:end -->

## Output roles

The `vendored.raw`, `match-review.*` and `sbom.cyclonedx.reviewed` roles are new in contract `1.7.0` (v1.19.1).

| `role` | File |
|---|---|
| `sbom.cyclonedx` | `_bom.json` |
| `sbom.cyclonedx.reviewed` | `_bom.reviewed.json`, the SBOM with the decisions of a [source match review](#source-match-review) applied |
| `sbom.spdx` | `_bom.spdx.json` |
| `sbom.spdx3` | `_bom.spdx3.json`, the SPDX 3.0.1 AI document. The `--spdx3` copy, `_bom.spdx-3.0.json`, is `other` |
| `vulnerabilities.trivy` | Trivy's own result. This is `_security.json` when nothing changed it, and `_security_trivy.json` (Trivy's result kept apart) when another engine added results or a finding was put under another id or moved to `Advisories` (see [the security report](../guides/reports.md)) |
| `vulnerabilities.all` | `_security.json`, Trivy's result with the other engines' results merged in, and findings filed under a distribution advisory number reported under their CVE or in the top-level `Advisories` list |
| `vulnerabilities.other` | another engine's result (`_security_grype.json`, `_security_cvebintool.json`, `_security_yocto.json`, `_security_govulndb.json`) |
| `license-scan.scancode` | `_scancode.json` |
| `vendored.cyclonedx` | `_vendored.cdx.json` |
| `vendored.raw` | `_vendored_raw.json`, the raw result of the source match: every scanned path, also those with no match, and the hashes of the matched lines of the scanned code, but no file text; sensitive |
| `match-review.queue` | `_vendored_review.json`, the items a person decides on; sensitive |
| `match-review.page` | `_vendored_review.html` and `_vendored_review.ko.html`, the offline review pages with the queue and the file texts inside; sensitive |
| `match-review.texts` | `_vendored_texts.json`, the text of the scanned files the queue points to; sensitive |
| `match-review.originals` | `_<md5>_match_originals.json`, open source files fetched for the review, one file per content hash; sensitive |
| `match-review.counts` | `_match_counts.json`, how many items are left after the decisions |
| `match-review.state` | `_match_state.json`, the state of every item for a decisions file; sensitive |
| `match-review.validation` | `_match_validation.json`, every entry of a decisions file checked |
| `match-review.carry` | `_match_carry.json`, what the decisions of an earlier scan do for this one; sensitive |
| `vex.reachability` | `_reachability.cdx.json` (`--reachability`) |
| `conformance` | `_conformance.json` |
| `input-description` | `_input.json` |
| `plan` | `bomlens-plan.json`, the execution plan, when the run was given one (see [Execution plan](#execution-plan)) |
| `events` | `bomlens-events.jsonl` (`BOMLENS_EVENTS=file`) |
| `other` | any other file the run wrote (reports, sidecars) |

## Source match review

This comes with contract `1.7.0` in v1.19.1 (v1.19.0 writes `1.6.0`). A v1.19.0 source scan with `IDENTIFY_VENDORED` and `BOMLENS_KEEP_MATCHES=true` already writes `_vendored_raw.json` and the review files, but its manifest lists them as `other`, without these roles or `sensitive`.

A source scan with the match of vendored code (`IDENTIFY_VENDORED`) and `BOMLENS_KEEP_MATCHES=true` keeps its raw result and writes the files of a review: the queue of what a person has to decide, and the text of the files it quotes. A person's decisions go in a third file. With none of those options on, a run writes none of these files and the manifest has no `match-review` role, no `vendored.raw` and no `sensitive` field, exactly as before.

The files of the roles `vendored.raw`, `match-review.queue`, `.texts`, `.originals`, `.page`, `.state` and `.carry` list or quote the scanned sources (`vendored.raw` lists every scanned path and holds hashes of the matched lines), quote the original files of open source projects, or hold what a person wrote (the reasons and the reviewers of decisions). Their outputs carry `"sensitive": true`, and a caller that hands on a result must leave them out of any download or bundle it offers to a wider audience than the people who review. A reader takes the field from the manifest. A reader that cannot tell treats these seven roles as sensitive, and the runner also treats a file with one of these names as sensitive whatever role the manifest gives it (`_vendored_raw.json`, `_vendored_review.json`, `_vendored_texts.json`, `_match_originals.json`, `_vendored_review.html`, `_vendored_review.ko.html`, `_match_state.json`, `_match_carry.json`, `_match_decisions.json`), so a manifest of an earlier engine is covered too. `match-review.counts` and `match-review.validation` carry only numbers, indexes and codes. `sbom.cyclonedx.reviewed` is not sensitive, but it records each decision and its reason in the `bomlens:review` property of the component (`<decision>: <reason>`), on purpose: a reason must not contain internal details, because it is copied into the reviewed SBOM. The web UI refuses the same files in `GET /file` (the list `REVIEW_PRIVATE_FILES` in `docker/web/server.py`; a test compares it with the roles). The two review pages are the exception: the web UI serves them on purpose, under their own content security policy.

### Documents

[`schemas/match-review-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/match-review-1.json) has one definition per role, in `$defs`. The version of a document is its schema id and its manifest role, not a field of the file; `schema` in the files is the version of the file's own layout (`1`).

| Role | Definition | Content |
|---|---|---|
| `match-review.queue` | `queue` | `items`: one entry per source component (`kind: group`) and one per file that two or more sources claim (`kind: contest`), each with `key`, `name`, `tier`, `reasons` and its `files`; `tree`, `originTrees` and `name` |
| `match-review.texts` | `texts` | `texts`: the text of each file by a 24-digit hexadecimal key. Optional: a review works without it, and a file whose text is left out says why in the queue (`textOmitted`, `originOmitted`: `no_source`, `unreadable`, `file_too_large`, `total_limit`, `no_original`). The whole file is bounded at 64 MiB of source text and one file at 4 MiB |
| `match-review.counts` | `counts` | `decide`, `auto`, `reference`, `decided`, `total`, `recheck` and `reasons`. An empty object means the counts could not be made |
| `match-review.state` | `state` | `counts`, `tabs` and `items`: for each item its `id`, `key`, `kind`, `tier`, `state` (`decided`, `recheck`, `decide`, `auto`, `reference`), the `decision` that stands for it and the `previous` decision that no longer holds, with what changed |
| `match-review.validation` | `validation` | `ok`, `entries` (for every entry of the file its `index`, `ok` and `reason`) and `applies`, and `file_error` when the file itself is not UTF-8 (`not_utf8`), not JSON (`not_json`) or not a list (`not_a_list`), with no entries |
| `match-review.carry` | `carry` | `usable`, `needsRecheck`, `alreadyDecided`, `entries`, the decisions to carry, each marked with `carried_from`, and `notCarried`, every entry of the earlier file that was not carried, as `{index, reason}` with its position in that file. A decision that was made in this scan has no `carried_from`, so a caller tells carried decisions from the ones made in this scan by that field |

An item is in one of three tiers. `auto`: every file is a whole-file match from one source with a license that carries no copyleft obligation. `decide`: a partial copy of 11 lines or more and 40% or more of the file (or 50 lines or more), files that several sources claim, a license nobody found, versions that disagree, or a copyleft license. `reference`: small partial matches, shown and never asked for.

### Decisions

[`schemas/match-decisions-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/match-decisions-1.json) describes the decisions file: a JSON list of entries, in the order they were made. Of two entries about one item, the later one stands, and a later `later` entry cancels what stood before it. The order is part of the meaning, so a store that keeps decisions must keep the order. An entry with the same content as the one that already stands last for its item adds nothing and may be left out. A source scan given a decisions file records its sha256 and size, and whether it applied it, as `match_decisions` on the `vendored` step, so a store can tell which file a result used.

An entry holds `decision` and the item it is about, `component` (the purl, or the lower-case name when the source has none) or `contest` (`contest:` and 24 hexadecimal digits of the sha256 of the sorted `rkey` values of its files). The kinds and what each needs:

| `decision` | Meaning | Required |
|---|---|---|
| `add` | the match is right and the component belongs in the SBOM | `component`, `reason` |
| `ours` | the code is the scanned project's own | `reason` (where the code comes from), and `component` or `contest` |
| `coincidence` | the match is by chance | `component` or `contest` |
| `declared` | the component is already declared under another name | `component`, `declared_as` |
| `version` | the component is in the SBOM at the version given | `component`, `version` |
| `origin` | which source a contested file comes from | `contest`, `choice` (the purl or name of the source), `reason` |
| `later` | to come back to; the item still waits | `component` or `contest` |

A text that is only blank does not count as given. Blank is a fixed set of characters, the same in the engine (`BLANK_CHARS` in `docker/lib/snippet-review.py`) and in the schema, which writes it out as a character class: space, tab, line feed, carriage return, vertical tab, form feed, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and U+3000. Any other character, such as a zero-width space or U+FEFF, counts as text. The reason of a decision is copied into the reviewed SBOM (`bomlens:review`), so it must not contain internal details. The other fields are optional: `reviewer`, `at` (a time of the decision, kept by whoever stores the file), `files`, and for `origin` the fields `others` and `needs_sample` (a boolean; another type makes the entry `malformed`) that the engine fills in. The limits are 1000 characters for `component` and `choice`, 100 for `contest`, 2000 for `reason`, 500 for `declared_as`, 200 for `version`, `reviewer` and `carried_from`, 40 for `at`, and 20000 entries for each of `files` and `others`.

A field this schema does not list is ignored, not refused: it does not make the entry or the file invalid, and later versions can add fields. The engine does not read it, and `resolve` and `carry` leave it out of the entries they return, and `merge` keeps it on the entries already in the file and drops it from the new entries it adds; a store that keeps its own copy of the file keeps it as it is. A field of a known name with a value of the wrong type is not ignored: the entry is refused as `malformed`.

`files` pins a decision to the files it was made for, as a list of `{key, alt}`. `key` is the sha256 of the matched lines when the source was at hand during the scan, else `<file hash>:<lines>`. `alt` is `<source_hash>:<lines>`, the scan's own hash of the file, which needs no source folder. A decision with no `files` holds for the item whatever files it matches: it holds while `component` (or `contest`) names it. A decision with `files` holds only while the item's files have the same set of `key` values, or all have an `alt` and the set of `alt` values is the same. Otherwise the item is in the state `recheck`, and the state names the files that were added (`newFiles`) and how many are gone (`missingFiles`). A decision for a contest holds while the chosen source is still a candidate and no candidate with another kind of license obligation has joined.

The reasons in `notCarried` are fixed codes. `invalid`: the entry is not a complete decision (see the codes below). `no_match`: it names no item of this scan. `later`: a `later` mark carries nothing. `superseded`: a later entry of the earlier file stands for the item. `needs_recheck`: it names an item but no longer covers it, because the files changed. `already_decided`: this scan has a decision for the item. `marked_later`: this scan only marked the item `later`, which counts for nothing. `ambiguous`: two items share the entry's key and the entry is pinned to the other one. The codes follow what the counters count, item by item: `needsRecheck` counts the items whose earlier decision is listed as `needs_recheck`, `alreadyDecided` those listed as `already_decided` whose decision still held, and `usable` the carried entries. An entry that names several items gets the first applicable of `needs_recheck`, `already_decided`, `marked_later`, `superseded`, `ambiguous`. Every entry of the earlier file is in `entries` or in `notCarried`; one carried entry can stand for several items.

The engine refuses an entry for one of these reasons, given as `reason` in the validation and in the messages of the commands. Every entry is checked; the first error does not stop the check.

| Code | The entry is refused because |
|---|---|
| `malformed` | it is not an object, or a field of a known name has a value of the wrong type |
| `unknown_decision` | `decision` is not one of the seven kinds |
| `missing_target` | it names no item (`component` or `contest`), or an `origin` has no `contest` |
| `missing_reason` | `add`, `ours` or `origin` has no `reason` |
| `missing_version` | `version` has no `version` |
| `missing_declared_as` | `declared` has no `declared_as` |
| `missing_choice` | `origin` has no `choice` |
| `too_long` | a text is over its limit |
| `too_many_pins` | `files` or `others` holds more than 20000 entries |

### Review mode

`MODE=REVIEW` comes with contract `1.7.0` in v1.19.1.

`MODE=REVIEW` runs one action of a review on the files of a finished scan, with no network and no source tree: the engine runner's `run_match_review` runs it ([engine runner](engine-runner.md#running-a-match-review)). It writes no SBOM of its own and runs none of the scan's steps.

| Variable | Meaning |
|---|---|
| `BOMLENS_REVIEW_ACTION` | `apply`, `state`, `validate` or `carry` |
| `BOMLENS_REVIEW_PREFIX` | the prefix of the output names, the scan's `{Project}_{Version}` (a letter or digit, then up to 200 letters, digits, `.`, `_` or `-`) |
| `BOMLENS_REVIEW_INPUT_DIR` | the folder of the inputs, an absolute path with no `.` or `..` part (`/review-in` by default). Mount it read-only |
| `BOMLENS_REVIEW_SOURCE_ID` | `carry`: the id of the earlier scan, written as `carried_from` (1 to 200 letters, digits, `.`, `_`, `:` or `-`) |

The engine reads only these names in the input folder: `bom.json` (the scan's `sbom.cyclonedx`), `vendored_raw.json` (`vendored.raw`), `vendored_review.json` (`match-review.queue`), `decisions.json` (the decisions file) and `previous-decisions.json` (an earlier scan's decisions file). A folder that is a symbolic link, is reached through one or holds one is refused, and so is an input that is not a regular file, a decisions file over 8 MiB and another input over 256 MiB. No path for a file is taken from the environment.

| Action | Reads | Writes | Step |
|---|---|---|---|
| `apply` | `bom.json`, `vendored_raw.json`, `decisions.json` | `_bom.reviewed.json` (`sbom.cyclonedx.reviewed`) and `_match_counts.json` (`match-review.counts`) | `match-apply` |
| `state` | `vendored_review.json`, and `decisions.json` when there is one | `_match_state.json` (`match-review.state`) | `match-state` |
| `validate` | `decisions.json`, and `vendored_review.json` when there is one (for `applies`) | `_match_validation.json` (`match-review.validation`) | `match-validate` |
| `carry` | `vendored_review.json`, `previous-decisions.json`, and `decisions.json` when there is one | `_match_carry.json` (`match-review.carry`) | `match-carry` |

The documents are the ones of [documents](#documents), and the outputs are marked `sensitive` as there. A step that ran is `ok`; for `validate` that is so also when entries are refused, which the document lists. `apply` with no decision that holds for the scan writes nothing and is `skipped` with `no_match`, so the run is `succeeded_degraded`. `validate` reports a decisions file that is not UTF-8, not JSON or not a list with `file_error` in its document, and the step is `ok`. A missing or refused input, a decisions file that is not a list (for the other actions), or a command that fails is a `failed` step and a `failed` run; an unknown action fails the run with no step. Every output is written with mode `0600`: the reviewed SBOM carries the reasons of the decisions, and the other documents the decisions. The log names a decision that is not complete by count only, not by its text, and a component a decision leaves out by the decision only, not by its reason or declared name. The input kind is `sbom`.

## Package identifiers

Operating system packages in `bom.json` carry PURLs in the form Trivy and the purl-spec use, so they join the same packages from a Trivy scan or a supplier SBOM:

- deb: the epoch is an `epoch` qualifier, not part of the version (`pkg:deb/debian/bsdutils@2.38.1-5?arch=amd64&distro=debian-12&epoch=1`).
- apk: `distro` is the release id (`distro=3.20.10`).
- deb, rpm, apk: no `upstream` qualifier; the source package is in the `aquasecurity:trivy:SrcName` property (with `SrcVersion`, `SrcRelease`, `SrcEpoch`), which is what Trivy matches distribution advisories on.
- Qualifiers are sorted by name.

A change to this form is a major version change (see below).

## Image scans

In `IMAGE` mode syft reads the image first, and Trivy reads it again for the licenses of Debian packages (`os-licenses`), as does the file view. Those later reads take the image by the digest syft read, `<repository>@sha256:...`, so a tag that moves between the two reads cannot give them a different image. `input.image` records it:

```json
"image": {
  "reference": "alpine:3.20",
  "source": "registry",
  "digest": "sha256:45e09956dc667c5eff3583c9d94830261fb1ca0be10a0a7db36266edf5de9e1d",
  "platform": "linux/arm64/v8",
  "index_digest": "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
}
```

| Field | Meaning |
|---|---|
| `reference` | the image reference as given (`TARGET_IMAGE`) |
| `source` | where syft read it: `registry` (the `registry:` scheme, or a plain name with no Docker socket), `daemon` (`docker:` and `podman:`), `archive` (`docker-archive:`, `oci-archive:`, `oci-dir:`), `other` (`containerd:`), or `null` when the run stopped before syft read the image. With the socket, syft reads a plain name from the daemon and falls back to the registry when the daemon cannot give it the image, and its record does not name which it used. It is then told from the record: a Docker Hub repository digest written in full (`index.docker.io/...`) means `registry`, a listed tag means `daemon`, and anything else is `unknown` |
| `digest` | for `registry`, the manifest digest of the image read, one platform; for `daemon` and `unknown`, the repository digest recorded for that repository, which for a multi-platform image is the digest of its index and names the same content in the daemon and in the registry. `null` for an archive, which is read as it is, and when no digest could be resolved: a repository with no repository digest (an image built locally and never pushed), a name that is not a plain image name, or a syft source record that could not be written. The later reads then use the reference as given, and the log says so |
| `platform` | `os/architecture[/variant]` of the image read, or `null`. The variant is syft's `architectureVariant`, or else the `variant` in the image config (Docker writes `v8` for arm64 images) |
| `index_digest` | `registry` only, present when the reference named an image index (manifest list) whose digest differs from `digest` |
| `read_error` | present only when syft could not read the image, and says why, as told from syft's error: `registry-auth-denied` (the registry refused access or asked for a login: check the credentials), `registry-tls` (the registry's TLS certificate is not trusted: behind a proxy that inspects TLS, or for a registry with its own CA, give the CA bundle in `BOMLENS_EXTRA_CA_CERTS`), `registry-unreachable` (the registry did not answer: check the host name, the network and the proxy), `image-not-found` (no image has that name or tag), `archive-unreadable` (an archive that is not there or not in that format), `read-failed` (any other error). The run is `failed` |

An image in a registry that needs a login takes its credentials as a Docker config file ([registry credentials](#registry-credentials)).

## Execution plan

The [engine runner](engine-runner.md) is a Python package that does what this section describes on Kubernetes.

A source scan runs in two containers: stage 1 resolves the dependencies in a cdxgen language image, stage 2 is this image in `POSTPROCESS` mode. A program that runs the containers itself (a Kubernetes Job, a hardened Docker runner) asks BomLens what to run with `MODE=PLAN`: mount the source read-only at `/src` and an output folder at `/host-output`, and the image writes `bomlens-plan.json` there and copies the files stage 1 mounts into `bomlens-plan/`: `build-prep.sh`, `identify-conda.py` and `read-python-venv.py`, each a `plan-file` mount, read-only at `/tmp/build-prep.sh`, `/tmp/identify-conda.py` and `/tmp/read-python-venv.py`. Nothing is scanned. The format is [`schemas/engine-plan-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/engine-plan-1.json).

```bash
docker run --rm -v "$PWD/src:/src:ro" -v "$PWD/out:/host-output" \
  -e MODE=PLAN -e PROJECT_NAME=app -e PROJECT_VERSION=1.0 -e HOST_OUTPUT_DIR=/host-output \
  -e BOMLENS_IMAGE_REF=ghcr.io/sktelecom/bomlens:<version> -e BOMLENS_IMAGE_DIGEST=sha256:... \
  ghcr.io/sktelecom/bomlens:<version>
```

| Field | Meaning |
|---|---|
| `status` | `ok`, or `unsupported` with `reason` and `detail` (`android-sdk-image`: the Android SDK image is built by you and not published; `no-pinned-digest`: `docker/lib/cdxgen-images.json` records no digest for the stage 1 image) and no stages |
| `input.detected_ecosystem` | the language detection result that chose the stage 1 image |
| `output_file` | the SBOM file name stage 1 writes and stage 2 reads |
| `input_fingerprint` | what stage 1 reads, as sha256 values (see [Input fingerprint](#input-fingerprint)); the same value as in the `generate` stage, and here also when there are no stages |
| `stages[]` | `generate` (stage 1) and `postprocess` (stage 2), in order |

Each stage gives `image` and `image_digest` (stage 1 is always pinned by digest; stage 2 repeats `BOMLENS_IMAGE_REF` and `BOMLENS_IMAGE_DIGEST`), `user`, `entrypoint`, `args`, `workdir`, `env` (names and values to set), `env_passthrough` (names to pass from your own environment when set), `network` (whether it needs to reach the package registries), `env_from_stage1` (stage 2: the names you set from how stage 1 ended, such as `BOMLENS_STAGE1_EXIT`, each with what to give), `env_from_caller` (names you set from your own setup, each with what to give), `on_exit` and `on_kill` (stage 1: what to do after it ends or is killed, in words), `resources` (stage 1: `memory_min`, the memory it needs, `4g`) and `mounts`. A mount has a `role` (`source`, `output`, `plan-file` with a `source` path inside the output folder, the optional `guard-state`, an optional cache (`cache-maven`, `cache-gradle`), an optional settings file (`maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `gradle-init`, `npm-userconfig`), the user's own Maven local repository and Gradle folders, optional and read-only (`maven-repository`, `gradle-cache`, `gradle-wrapper`), or the optional `trivy-db`), a `target` and a `mode`. Mount a Trivy cache folder that holds a database (`db/trivy.db`) as `trivy-db`, read-only: with `GENERATE_SECURITY=true` (stage 2's report options are yours to set, as in the image reference), stage 2 then reads that database as it is, with no download, no update and no write, so it runs with no network and a read-only root. A `trivy-db` mount with no database fails `scan-security` with that reason; a database older than `BOMLENS_TRIVY_DB_MAX_AGE_DAYS` days (7, counted from `UpdatedAt` in `db/metadata.json`, when the database was built) records it as `degraded` (`unavailable`). Pass a value that fits how often you refresh the database. The source is writable in stage 1 only: the resolvers write lock files there, and stage 1 puts the tree back as it was when it finishes. A stage 1 that is killed (out of memory, a timeout) cannot; mount a folder of your own as `guard-state` and set `BOMLENS_GUARD_ID` to a unique id per scan, and after a kill run the same stage 1 again with `BOMLENS_GUARD_RESTORE_ONLY=1` to restore the source. Pass `HOST_UID` and `HOST_GID` to both stages so the files they write belong to your user rather than root. When the container runs in a user namespace that maps its uid 0 to another host user (a rootless engine or userns-remap), the stages skip this chown and leave ownership as the engine maps it; under a rootless engine that is the user running it. Stage 2 also runs as any user (`user` is `null`, so you choose) with a read-only root filesystem, given a writable `$TMPDIR` (default `/tmp`, a tmpfs) and an output folder that user can write; a home it cannot write is replaced with a folder in `$TMPDIR`, unless something is mounted under it. Without a `trivy-db` mount Trivy downloads its database there, several hundred MB, which a memory-backed tmpfs counts as memory: mount `trivy-db`. Stage 1 runs as root: the resolvers install packages and write into the source. Stage 1's `env` also keeps the Go caches under `/tmp/sbomhome` (`GOPATH=/tmp/sbomhome/go`, `GOMODCACHE=/tmp/sbomhome/go/pkg/mod`, `GOCACHE=/tmp/sbomhome/go-build`), so `go mod tidy` runs with a read-only root filesystem and a writable `/tmp`, where the image's default `/go/pkg` cannot be created. A Go toolchain that `go.mod` asks for is downloaded into `GOMODCACHE`, which counts against a memory-backed `/tmp`. There is no Go cache mount role; mount a folder of your own at `/tmp/sbomhome/go` if you want the module cache kept between scans. `cache-maven` is a `.m2`-shaped folder (the Maven repository in `repository/`, and a `settings.xml` there is read when no `maven-settings` is mounted), and `cache-gradle` is a Gradle user home. Mount folders of the engine's own there, not a user's `~/.m2` or `~/.gradle`: root-owned files there would break that user's own builds, and with `HOST_UID` and `HOST_GID` stage 1 hands what it wrote in these two mounts back to that user, except in a mount where a chown from inside the container has no effect (such as the Colima share on macOS); it tests this with a scratch file before walking the mount. Mount the user's settings files read-only under their own roles, which sit outside the cache folders, so no mount point is created inside them: Maven reads `maven-settings` and `maven-settings-security` in place of the cache's own, and Gradle reads the Gradle ones in place: stage 1 gives Gradle a user home of the scan's own under `$TMPDIR` (`/tmp`) whose settings files link to the mounted ones and whose other entries, apart from the daemon's folder (`daemon`, kept in the scan's home), link to `cache-gradle`, so downloads still go into `cache-gradle` and the mounted files are not copied there. The scan's home keeps its own `caches` folder and its own `caches/<Gradle version>` folders, and links every other entry of `cache-gradle`'s `caches` and of each version folder there (`modules-2`, `transforms-*`, `caches/<version>/transforms` and the like, as they are when the scan starts). Some entries stay in the scan's home. The build cache (`caches/build-cache-*`) starts empty on every scan, also for a build with `org.gradle.caching=true`. The configuration cache key (`caches/<version>/cc-keystore`) is made again on every scan; Gradle does not reuse a configuration cache entry from another scan in any case, as each scan's home has another path. With a mounted init script, the build and init scripts Gradle compiles (`caches/<version>/groovy-dsl`, `caches/<version>/kotlin-dsl` and `caches/jars-*`) stay there too, so they are compiled again on every scan, for the project's own build scripts too; with only `gradle.properties` mounted they are linked. A data folder Gradle makes beside them during the scan is copied into `cache-gradle` at the end, when that has none by then. A settings file `cache-gradle` already has is used instead of the mounted one, and `init.d` gets the scripts from both. The scan's home goes when stage 1 ends. Use the Gradle settings roles together with `cache-gradle`. The CLI mounts `${XDG_CACHE_HOME:-~/.cache}/bomlens/m2` and `.../bomlens/gradle` (`%LOCALAPPDATA%\bomlens\cache` on Windows) as the caches, and `~/.m2/settings.xml`, `~/.m2/settings-security.xml`, `~/.gradle/gradle.properties`, `~/.gradle/init.gradle`, `~/.gradle/init.gradle.kts` and `~/.gradle/init.d` read-only when they exist. `maven-repository` is a user's Maven local repository (the `<localRepository>` in `~/.m2/settings.xml`, else `~/.m2/repository`), mounted read-only at `/bomlens-settings/m2/repository`, as the CLI does when the folder exists. For a tree with a `pom.xml`, stage 1 gives it to Maven as `-Dmaven.repo.local.tail` (Maven 3.9 or later; nothing is written there) and to cdxgen as `MAVEN_CACHE_DIR`, and runs Maven offline (`-o`) only when the repository it would download from does not answer; an empty mount is not used. Set `BOMLENS_MAVEN_USER_REPOSITORY=false` to have it ignore the mount. `gradle-cache` is a user's Gradle dependency cache, the folder that holds `modules-2` (`$GRADLE_USER_HOME/caches`, else `~/.gradle/caches`), and `gradle-wrapper` the wrapper distributions beside it (`wrapper/dists`); mount them read-only, as the CLI does when they exist. Stage 1 reads `gradle-cache` as Gradle's read-only dependency cache and runs Gradle `--offline` only when none of the build's repositories answers; offline, it copies the wrapper's distribution from `gradle-wrapper` into `cache-gradle` when that has none. Set `BOMLENS_GRADLE_USER_CACHE=false` to have it ignore them. It also runs with a read-only root filesystem given a writable `/tmp`, where `HOME` points (Gradle's files go there when the account's `~/.gradle` cannot be written).

Stage 2's image is the one you name in `BOMLENS_IMAGE_REF`, whatever options you give stage 2. `DEEP_CVE=true` needs grype and `DEEP_LICENSE=true` needs scancode, which only the `bomlens-deep-cve` and `bomlens-deep-license` images have, so run stage 2 on that image and name it in `BOMLENS_IMAGE_REF`. Neither image has both tools: to have both, first remove an earlier `<prefix>_scancode.json` from the output folder, then run `/usr/local/lib/sbom/deep-license.sh /src /host-output/<prefix>_scancode.json` in the deep-license image (entrypoint `bash`, the same mounts, `HOST_UID` and `HOST_GID` so the file is yours), then stage 2 on the deep-cve image with `DEEP_LICENSE=true` and that script's exit code as `BOMLENS_DEEP_LICENSE_RC`, and optionally when it started and ended as `BOMLENS_DEEP_LICENSE_STARTED` and `BOMLENS_DEEP_LICENSE_ENDED` (`YYYY-MM-DDTHH:MM:SSZ`). When the output folder is inside the source tree, set `DEEP_LICENSE_EXCLUDE` to its folder name (folder names separated by spaces, left out at any depth) so the licence scan does not read the results. The script removes its output file when it does not finish (any exit code other than 0 or 6), and stage 2 keeps the file only for 0 and 6, removing it otherwise, and records the `deep-license` step from the code. The CLI does this with both options. On an image without the tool, the result manifest records the step (`deep-cve` or `deep-license`) as `skipped` (`not_installed`) and the run as `succeeded_degraded`. `SECURITY_NVD_VERIFY=true` with `DEEP_CVE=true` reads `NVD_API_KEY` in stage 2, which the plan lists in `env_passthrough` by name only.

Set `CDXGEN_IMAGE_PREFIX` for `MODE=PLAN` to name the stage 1 image from a registry mirror (for example `registry.example/mirror/cdxgen/`, in place of `ghcr.io/cdxgen/`); the digest stays the published one, so the mirror must hold the same image with the same digest: a pull-through cache, or a copy of every platform (`skopeo copy --all`, `crane copy`). A mirror filled with `docker pull`, `docker tag` and `docker push` holds one platform under another digest, and pulling the plan's `image@image_digest` from it fails with "manifest unknown".

Set `CYCLONEDX_SPEC_VERSION` (`1.6`, the default, or `1.7`; the CLI's `--spec-version`) for `MODE=PLAN` to plan a CycloneDX 1.7 SBOM. The plan gives it to stage 1 as the last argument of `build-prep.sh` and to stage 2 as `CYCLONEDX_SPEC_VERSION` in its `env`, so the stage 2 fallback (syft) writes the same version and stage 2 raises an SBOM written at 1.4, 1.5 or 1.6 to 1.7 (1.3 and older keep their version). It is part of the input fingerprint (`CDX_SPEC_VERSION`). Any other value stops `MODE=PLAN` with a non-zero exit.

`MODE=PLAN` exits 0 when it wrote a plan, `ok` or `unsupported`; an `unsupported` plan records the `plan` step as `skipped` in the result manifest, so the run reads `succeeded_degraded`. It refuses an empty source (usually a mount that did not reach the container) with a non-zero exit. Before writing, it removes an earlier plan and an earlier run's stage 1 outputs from the output folder, since stage 2 cannot tell a fresh SBOM from a leftover one. Stage 1 images are pinned for the cdxgen tag this BomLens release was tested with; overriding `CDXGEN_TAG` makes the language images `unsupported` (`no-pinned-digest`). The same holds for a `CDXGEN_JAVA_IMAGE` that names an image outside the pinned set. A Java source gets the pinned Java image its Gradle toolchain and wrapper version call for (Java 8, 11, 17, 21, 24 or 25; see [Java (Gradle)](ecosystems.md#java-gradle)). A caller running the plan gets no rerun in another Java image when Gradle fails for want of the toolchain's JDK.

A plan's stage 1 does not run govulncheck, so Go source reachability is not judged on this path: with `REACHABILITY=true`, stage 2 records the `reachability` step as `skipped` (`no_input`).

Run stage 2 whatever stage 1's exit code, and pass that code as `BOMLENS_STAGE1_EXIT`, `true` in `BOMLENS_STAGE1_OOM` when the stage 1 container was killed for memory, and the stage 1 log saved in the output folder as `BOMLENS_STAGE1_LOG` (a file name). When stage 1 failed or left no SBOM, stage 2 scans the source with syft instead (direct dependencies only), records the reason in `bomlens:sbom-tool-degraded` (`oom`, `disk-space`, `tls-trust`, `registry-auth`, `npmrc-refused`, `network`, `cdxgen-crash`, `cdxgen-unavailable`), and the result manifest records `generate` as `degraded` (`fallback`), the same as the CLI. For an `unsupported` plan, where no stage 1 ran, pass `BOMLENS_STAGE1_EXIT=127` (or `BOMLENS_STAGE1_REASON=cdxgen-unavailable`) with no SBOM: the reason is then `cdxgen-unavailable`. `tls-trust` means a package registry's TLS certificate was not trusted and `registry-auth` that a registry refused the login (HTTP 401 or 403); the stage 1 log decides both, ahead of `network`. `npmrc-refused` means cdxgen refused the package install of a folder without a lock file because the project's `.npmrc` sets a value cdxgen refuses there, such as a proxy, CA, `strict-ssl` or `prefix` value; the stage 1 log decides it ahead of the other reasons it reads. It is about the project's own `.npmrc`, not the caller's `npm-userconfig` file, whose refusal is reported in `caller_config` ([npm user config](#npm-user-config)).

## Caller configuration

A caller that mounts settings files into stage 1 (the roles `maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `gradle-init` and `npm-userconfig`) learns from `caller_config` in the result manifest what stage 1 did with each, so a file that was missing or not used does not show up only as an SBOM with fewer components. Stage 1 writes the record to `bomlens-stage1-config.json` in the output folder; stage 2 reads it into the manifest and removes the file. Stage 2 reads it only when it is given `BOMLENS_STAGE1_EXIT` and not `BOMLENS_STAGE1_REUSED`; a record of an earlier stage 1 is removed unread. `MODE=PLAN` removes one left in the output folder.

```json
"caller_config": {
  "required": false,
  "entries": [
    {"role": "maven-settings", "status": "applied", "reason": null},
    {"role": "maven-settings-security", "status": "not_found", "reason": null},
    {"role": "gradle-properties", "status": "ignored", "reason": "already-present"},
    {"role": "gradle-init", "path": "init.d/repos.gradle", "status": "applied", "reason": null}
  ]
}
```

Two settings, named in the `env_from_caller` of both stages, go with it. Give both stages the same values:

- `BOMLENS_CALLER_CONFIG_ROLES`: the roles you mounted, separated by spaces. A role named there whose file stage 1 cannot find is recorded as `not_found`; without it, only the files stage 1 finds are recorded.
- `BOMLENS_REQUIRE_CALLER_CONFIG=true` (or `1`): stage 1 stops with exit code 78 as soon as a file is known not to be applied, before the resolvers run when it can tell then, and stage 2 records the `caller-config` step as `failed` (`not_applied`), runs no manifest-only fallback and exits 1. Without it nothing stops, and `required` is `false`.

The record is stage 1's own report, and the build writes into the same folder, so stage 2 takes `required` from its own environment as well as from the record. With `BOMLENS_REQUIRE_CALLER_CONFIG` set for stage 2 and a role named in `BOMLENS_CALLER_CONFIG_ROLES` or a record present, the run also fails with `not_applied` when stage 1 did not run here (`detail` "the record of a reused stage 1 cannot be checked" with `BOMLENS_STAGE1_REUSED`, "stage 1 did not run" without `BOMLENS_STAGE1_EXIT` or with `BOMLENS_DETECTION=static`), when stage 1 wrote no record, when the record is not valid, when it says `"required": false` (it is then left out of the manifest), and when it leaves out a role named in `BOMLENS_CALLER_CONFIG_ROLES` (`<role>: not reported` in the step's `detail`). With no role named and no record there is nothing to check, and the run is as without the setting. A restore-only run of stage 1 (`BOMLENS_GUARD_RESTORE_ONLY`) writes no record and enforces nothing. A stage 1 that ran the build could still have rewritten the record with other values: the record says what the build left, not what an outside check saw.

`entries[]` has one entry per file, in the order stage 1 met them: `role`, `status`, `reason` (`null` or one of the values below), and for a file of the `gradle-init` folder `path` (`init.d/<name>`). Only the `*.gradle` and `*.gradle.kts` files of that folder are listed, as Gradle runs only those; a folder inside it is skipped. A reader takes a status or reason it does not know as not applied.

| `status` | Meaning | `reason` |
|---|---|---|
| `applied` | stage 1 used it: Maven's are given to every Maven stage 1 runs, Gradle's are linked into the scan's own Gradle user home before the first Gradle run, the npm user config is given to npm and pnpm (`NPM_CONFIG_USERCONFIG`) | |
| `not_used` | the tree has no build that reads it; not a failure, also with `BOMLENS_REQUIRE_CALLER_CONFIG` | `no-gradle-build`: no root `build.gradle(.kts)` or `settings.gradle(.kts)`, or `BOMLENS_BUILD_TOOL=maven`; `no-maven-build`: no `pom.xml` in the tree, or Gradle chosen over Maven for a root with both; `no-npm-build`: no `package.json` in the tree (outside `node_modules`) |
| `not_found` | named in `BOMLENS_CALLER_CONFIG_ROLES`, and there is no file at the role's target | `empty-folder`: `gradle-init` holds no `*.gradle` or `*.gradle.kts` file |
| `unreadable` | at the target, but not a file stage 1 can read | `not-a-file` (`not-a-folder` for `gradle-init`), `no-read-permission` |
| `ignored` | found and readable, but not used | `already-present`: the Gradle user home has its own file of that name, which is used instead; `home-not-writable`; `link-failed`: the scan's Gradle home could not be made or could not link the file; `not-reached`: stage 1 stopped before its Gradle step; `project-npmrc-insecure-registry`, `project-npm-unresolved`, `project-pnpm-tls`, `project-pnpm-unverified`, `no-ca-bundle`: the project's npm or pnpm settings, or the image, leave the npm user config unused ([npm user config](#npm-user-config)) |
| `refused` | its content was refused by a check, and stage 1 did not use it. Only `npm-userconfig` reports it, and `registry-auth` in an image scan ([npm user config](#npm-user-config), [registry credentials](#registry-credentials)) | `npmrc-unscoped-token`, `npmrc-strict-ssl-off`, `npmrc-tls-override`, `npmrc-registry-insecure`, `npmrc-proxy`, `npmrc-registry-invalid`, `npmrc-auth-invalid`, `npmrc-unsupported-key`; the `registry-auth-*` reasons |
| `not_mounted` | never reached stage 1. The engine runner records it when stage 1 did not start | `mount-problem`: a role mounted from a Kubernetes Secret, when the platform gave stage 1 up because its volumes were not set up (the Secret or its key may be missing); `stage1-not-started` for the other roles and other start errors; `plan-unsupported` (no stage 1 ran) |

A caller that runs the containers itself records `not_mounted` the same way: write the record (`{"version": 1, "required": <bool>, "entries": [...]}`) to the output folder before stage 2 when stage 1 could not start. Stage 2 keeps only the fields and values above.

### npm user config

The `npm-userconfig` role is an npm user config file (the `.npmrc` a user keeps in the home folder), mounted read-only at `/bomlens-settings/npm/npmrc`, for a project that resolves packages from a registry that needs a login. Stage 1 checks the file, and when it is accepted sets `NPM_CONFIG_USERCONFIG` to its path. npm reads it there: build-prep's own npm runs, and the npm installs cdxgen runs, which inherit the variable. pnpm documents that it reads the file `NPM_CONFIG_USERCONFIG` names for its credentials when `PNPM_CONFIG_NPMRC_AUTH_FILE` is not set. Stage 1 sets nothing for Yarn, and this page does not describe what Yarn reads. The file is not copied, so it reaches neither a cache mount nor the source tree.

The project's own `.npmrc` and `pnpm-workspace.yaml` are not checked, and npm and pnpm still read them, but while the npm user config is applied their TLS and proxy settings do not apply, on every scan and whatever the files say. npm ranks its environment (`npm_config_*`) above the project's `.npmrc`, and pnpm ranks `pnpm_config_*` above the project's `.npmrc` and `pnpm-workspace.yaml`. For both, stage 1 sets `strict-ssl` to `true`; `proxy`, `https-proxy` and (for pnpm) `http-proxy` to `null`, which has them take the proxy from `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` as without a setting; and `noproxy` (pnpm's `noProxy`) to `NO_PROXY`, or to `.invalid`, which matches no host, when `NO_PROXY` is empty. For npm it also sets `cafile` to a copy of the CA bundle the scan trusts (the one `BOMLENS_EXTRA_CA_CERTS` extends, else the image's system bundle, with `NODE_EXTRA_CA_CERTS` added), which npm uses in place of a project's `ca` or `cafile`. pnpm takes `cafile` only from `.npmrc` files, not from its environment, so a project's `ca` or `cafile` cannot be replaced for pnpm.

With that environment in place, stage 1 asks npm what it resolves: in the scan root and in every folder of the tree (outside `node_modules` and `.git`) that holds a `.npmrc`, `npm config list --json` reports the settings npm reads there, the project's `.npmrc`, the npm user config, the image's own and the `npm_config_*` environment, after npm's own unquoting, escapes and `${VAR}` expansion. pnpm cannot be asked the same way: the image's `pnpm` is a corepack shim that downloads pnpm before it runs. So for a tree pnpm may install (it has a `pnpm-lock.yaml`, a `pnpm-workspace.yaml` or a `node_modules/.pnpm`, or a `package.json` mentions pnpm), stage 1 reads the project's `.npmrc` and `pnpm-workspace.yaml` files itself, and only in their plainest form: a `pnpm-workspace.yaml` may hold only a `packages:` list of plain entries, and a `.npmrc` only `key=value` lines of printable ASCII with no `\`, `{`, `}`, `?` or `$` (and no quote in the key), besides blank lines and comments. The npm user config is not used, and is recorded as `ignored`, when one of these holds:

- `project-npmrc-insecure-registry`: npm resolves a `registry` or `@scope:registry` over `http://` for a host the npm user config holds credentials for (where npm would send them unencrypted), or, for a tree pnpm may install, a plain line or a `pnpm_config_*` variable names such a host so.
- `project-npm-unresolved`: npm does not report the settings it resolves (it fails, or prints something other than JSON).
- `project-pnpm-tls`: for a tree pnpm may install, a plain line sets `ca` or `cafile`, also for one registry (`//host/:ca`, `//host/:cafile`), or `pnpm_config_ca` or `pnpm_config_cafile` is set.
- `project-pnpm-unverified`: for a tree pnpm may install, a `.npmrc` or `pnpm-workspace.yaml` holds anything beyond those plain forms (a flow mapping, a quoted or complex key, an escape, `${...}`, any other setting).
- `no-ca-bundle`: the image has no CA bundle to give npm.

The settings npm reports are read and never logged. The log names the project's TLS and proxy keys it finds, never their values; when the file is used, it is recorded as `applied`.

Stage 1 may still run the project's own build code, as it does for Maven and Gradle builds, and that code can read the mounted file. cdxgen runs npm, pnpm and yarn installs with `--ignore-scripts` (and pnpm with `--ignore-pnpmfile`), but a Rush project's `rush install` and a build tool of another ecosystem in the same tree are not held back. Mount only credentials meant for the scan of that project.

A credential in the file must name the registry it is for, as a `//host/` key: `//npm.example.com/:_authToken`, `//npm.example.com/:_auth`, `//npm.example.com/:username` and `//npm.example.com/:_password` (a port and path may follow the host, as in `//npm.example.com:8443/repo/:_authToken`); `email` and `always-auth` may be scoped the same way. npm sends such a credential only to that registry, whatever registry the project's own `.npmrc` names. Besides these the file may set `registry` and `@scope:registry` (an `https://` URL with no login in it) and settings that change only how npm resolves: `always-auth`, `email`, `fetch-retries`, `fetch-retry-factor`, `fetch-retry-mintimeout`, `fetch-retry-maxtimeout`, `fetch-timeout`, `maxsockets`, `prefer-offline`, `prefer-online`, `legacy-peer-deps`, `strict-peer-deps`, `auto-install-peers`, `engine-strict`, `audit`, `fund`, `update-notifier`, `progress`, `loglevel`, `save-exact`, `save-prefix`, and `strict-ssl=true`. Lines end at a CR or an LF, as npm reads them, and blank lines and comments (`;`, `#`) are skipped. Any other line refuses the whole file: the role is recorded as `refused` with the reason of the first kind below that the file holds, the file is not used, and the log names the reason alone, never a key or a value.

| `reason` | The file holds |
|---|---|
| `npmrc-unscoped-token` | `_authToken`, `_auth`, `username` or `_password` without a `//host/` prefix, which npm would send to whichever registry the project names |
| `npmrc-strict-ssl-off` | `strict-ssl` set to anything but `true` |
| `npmrc-tls-override` | `ca`, `cafile`, `cert` or `key`. Give a CA bundle for a proxy that inspects TLS as `BOMLENS_EXTRA_CA_CERTS` instead |
| `npmrc-proxy` | `proxy`, `https-proxy`, `http-proxy`, `noproxy` or `no-proxy`. Give the proxy as `HTTPS_PROXY` and `NO_PROXY` instead |
| `npmrc-registry-insecure` | a `registry` or `@scope:registry` over `http://`, which would send the credentials unencrypted |
| `npmrc-registry-invalid` | a `registry` or `@scope:registry` that is not an `https://` URL, holds a login, or names an environment variable |
| `npmrc-auth-invalid` | a `//host/:_auth` that is not base64 of `user:password` with both parts non-empty, which npm and pnpm cannot use |
| `npmrc-unsupported-key` | any other key, a `[section]`, a key that names an environment variable (`${...}`), a line with a byte outside printable ASCII and tab (a byte order mark at the start of the file aside), or a `//host/` key other than those above (such as `certfile`) |

With `BOMLENS_REQUIRE_CALLER_CONFIG` a refused file stops stage 1 (exit code 78) and fails the run, as any file that was not applied does. A value may name an environment variable (`//npm.example.com/:_authToken=${NPM_TOKEN}`), which npm fills in from stage 1's environment; stage 1 is given only the variables its plan lists, so put the token in the file itself.

The saved stage 1 log is the caller's to write (`BOMLENS_STAGE1_LOG`), so masking it is too; the [engine runner](engine-runner.md#the-stage-1-log) masks it before writing it. The CLI masks the copy it keeps the same way.

### Registry credentials

An image scan (`MODE=IMAGE`) of an image in a registry that needs a login takes the credentials as a Docker config file, `config.json`, whose path is given in `BOMLENS_REGISTRY_AUTH_FILE`. The [engine runner](engine-runner.md#registry-credentials-for-an-image-scan) mounts its `registry-auth` role read-only at `/bomlens-settings/registry/config.json` and sets the variable; no credential is ever in the environment. The engine checks the file before it reads the image. When it is accepted, syft's read of the image and Trivy's (`os-licenses`) are each started with `DOCKER_CONFIG` set to the file's folder, and both read `config.json` there and nothing else in that folder. No other step is given `DOCKER_CONFIG`, so the vulnerability scan, the lookups of the enrichment steps and anything else that reaches the network never send the credentials. The file stays mounted, read-only, for the whole run, since a mount cannot be taken away while the container runs; no step of an image scan runs code from the image, and the engine copies the file nowhere.

The outcome is in `caller_config`, as one entry with the role `registry-auth`:

```json
"caller_config": {
  "required": false,
  "entries": [
    {"role": "registry-auth", "status": "applied", "reason": null, "hosts": ["index.docker.io", "registry.example.com"]}
  ]
}
```

`hosts`, present when the file is applied, lists the registry hosts it holds a credential for: the `auths` keys without their scheme and path, in lower case. syft and Trivy look up Docker Hub's credentials under the key `https://index.docker.io/v1/`, the one `docker login` writes, and not under `index.docker.io`; both are recorded as `index.docker.io`. No user name or credential is written to the manifest, the log or an output. `applied` means the file was given to syft and Trivy; whether the registry took the login shows in `input.image.read_error` (`registry-auth-denied`) when it did not. `not_found` is a path with no file, and `unreadable` one that is not a file (`not-a-file`) or cannot be read (`no-read-permission`). Keys are compared whatever their case, as syft and Trivy read them. An `auths` entry counts when it holds `auth` (base64 of `user:password`), `username` and `password`, `identitytoken` or `registrytoken`; an empty entry is skipped.

| `reason` (`refused`) | The file |
|---|---|
| `registry-auth-file-name` | is not named `config.json`, the only name syft and Trivy read in the folder `DOCKER_CONFIG` names |
| `registry-auth-too-large` | is over 1 MiB |
| `registry-auth-not-json` | is not one JSON object |
| `registry-auth-key-conflict` | has two keys in one object that differ only in case, or the same key twice. syft and Trivy match a key to a field whatever its case and take the last of two, or merge two objects, so the file would not be read as checked |
| `registry-auth-key-non-ascii` | has an object key with a non-ASCII character. Go matches some of them (such as `ſ` and the Kelvin sign) to ASCII letters, so such a key could be read as a field |
| `registry-auth-creds-store` | sets `credsStore`, under any spelling of the key (`CredsStore` too) |
| `registry-auth-cred-helpers` | sets `credHelpers`, under any spelling of the key |
| `registry-auth-no-auths` | has no `auths` object, or an empty one. A `.dockercfg` file, the key of a `kubernetes.io/dockercfg` Secret, has the hosts at the top and is refused this way |
| `registry-auth-host-invalid` | has an `auths` key that is not a registry host (`[scheme://]host[:port][/path]`) |
| `registry-auth-auth-invalid` | has an `auth` that is not base64 of `user:password` with both parts non-empty |
| `registry-auth-no-credentials` | has no `auths` entry with a credential |

`credsStore` and `credHelpers` name credential helper programs (`docker-credential-<name>`) that syft and Trivy would run to get the credentials. The image has none, and a scan does not run a program a file names, so such a file is refused whole rather than used in part. Write the credentials into `auths` instead, as `docker login` does when no helper is set up, and as a `kubernetes.io/dockerconfigjson` Secret holds them.

A file that is not applied is reported, and the image is then read without credentials, which a registry that needs a login refuses. With `BOMLENS_REQUIRE_CALLER_CONFIG=true` (or `1`) the run stops before syft runs: the `caller-config` step is `failed` (`not_applied`, with a `detail` such as `registry-auth: refused (registry-auth-creds-store)`), `required` is `true` and the run exits 1. With the setting and an applied file, `caller-config` is `ok`.

With the Docker socket mounted (a CLI scan), syft reads a plain image name from the daemon, which pulls with its own login, and the file applies only to reads from the registry. The engine runner mounts no socket, so its image scans always read from the registry.

## Input fingerprint

The plan's `generate` stage has `input_fingerprint`: a sha256 over the whole source tree and what stage 1 runs with. When it is the same as the `sha256` of an earlier scan whose stage 1 exited 0, you may skip stage 1 and give stage 2 that scan's stage 1 outputs instead: the SBOM (`output_file`, and `_conda.cdx.json` when there was one) in the output folder, its exit code as `BOMLENS_STAGE1_EXIT` and its log as `BOMLENS_STAGE1_LOG`, with `BOMLENS_STAGE1_REUSED=1`. Reuse only a stage 1 that exited 0; a failed one is run again. Stage 2 always runs: the licence scan of the source files, the registry lookups, the version age and the vulnerabilities depend on the files and on the day, not only on stage 1, so `--deep-license` can stay on.

The fingerprint errs on the side of not reusable: when a check cannot tell whether stage 1 would give the same result, `reusable` is `false`.

```json
{"algorithm": "bomlens-input-1", "sha256": "9e61...", "reusable": true, "reasons": [],
 "components": [{"kind": "file", "name": ".", "sha256": "a729...", "count": 1840}, ...]}
```

| Field | Meaning |
|---|---|
| `algorithm` | `bomlens-input-1`. Compare it along with `sha256`: two values from different algorithms never match |
| `sha256` | the fingerprint, or `null` when `reusable` is `false` |
| `reusable` | whether stage 1's result for this input can be reused at all |
| `reasons` | why not, when `reusable` is `false` (below); one entry per reason |
| `components` | each input, as `kind` (`file`, `engine`, `image`, `setting`), `name` and `sha256`. A value is only ever given as its sha256 |

The components, sorted by kind and name:

- `file`: the source tree as one component, named `.`. Stage 1 runs cdxgen over the whole tree with no type filter, and cdxgen reads many kinds of file (its own `.cdxgenrc`, archives, installed package metadata, build files of many tools), so every file counts except any folder or file named `.git` (a worktree's `.git` file names an absolute path). Nothing else is skipped: `node_modules`, `vendor`, virtual environments, hidden folders and the non-shipped folders are hashed too. Its `sha256` is taken over one line per file, `<path><TAB><mode><TAB><sha256 of the content>`, with paths relative to the source and sorted byte by byte (`LC_ALL=C`). `<mode>` is `755` when the file can be executed and `644` otherwise (a change of the mode alone changes the value; build-prep no longer depends on it for `./gradlew`, which it runs through a shell, `bash` when its first line names bash and `sh` otherwise, when it cannot be executed), with an `l` in front for a link, so a link and a copy differ. `count` is the number of files. A change to any file, a README or a source file as much as a lock file, changes the value; a change to `.git` does not. A link is followed to a regular file inside the source. A path that cannot be hashed (an unreadable file or folder, a link that is broken or leads outside the source, a folder link, a FIFO, socket or device, a name with a tab or line break) is also listed as its own `file` component with `sha256` `null`, and the tree's `sha256` is then `null`. A tree with an installed pnpm `node_modules` (made of folder links) or a virtual environment (whose links lead outside the source) is therefore not reusable. The walk stops after `BOMLENS_FINGERPRINT_MAX_FILES` entries, files and folders counted together (200000), or after `BOMLENS_FINGERPRINT_TIMEOUT` seconds (300); the component then has `truncated: true` and `sha256` `null`. The whole computation, the checks below included, is stopped 30 seconds after that limit, and the fingerprint is then the not-reusable value with `unhashable-input` and no components. The checks read at most 4 MiB of a file; a manifest, lock file or Go source over that cannot be judged and makes the value `unhashable-input` (it is still hashed in full). In the result manifest of a CLI source scan, the run's own output folder is left out of the walk when it is inside the source (the default), since it holds this run's results, but the value is then not reusable (`unhashable-input`, with the folder listed with `sha256` `null`): stage 1 ran before the folder was cleaned and may have read an earlier run's files there. Put the output folder outside the source (`--output-dir`) to get a reusable value on the CLI path.
- `engine`: the files stage 1 runs from BomLens, as the sha256 of their content: `build-prep.sh`, `identify-conda.py` and `read-python-venv.py`, and the file that sets stage 1's arguments and environment, `make-plan.sh` in a plan. In the result manifest of a CLI source scan that file is `bomlens.sh` instead, and `build-prep.sh`, `identify-conda.py` and `read-python-venv.py` are the CLI's own copies it mounted, so a CLI value is comparable only with other CLI values.
- `image`: `stage1`, the stage 1 image's digest, and `bomlens`, `BOMLENS_IMAGE_DIGEST` (`null` when it is not passed; the files it would cover are already `engine` components). A CLI scan records the digest the stage 1 image was pulled at; a locally built image has none.
- `setting`: `detected_ecosystem`, `PROJECT_NAME`, `PROJECT_VERSION`, `FETCH_LICENSE`, `HOST_GOTOOLCHAIN`, `CDX_SPEC_VERSION` (stage 1's `--spec-version`), and the build-prep options `BOMLENS_KEEP_BUILD_OUTPUT`, `BOMLENS_MAVEN_FULL_GRAPH`, `BOMLENS_MAVEN_INCLUDE_PROVIDED`, `BOMLENS_ANDROID_FULL_GRAPH`, `BOMLENS_ANDROID_R8`, `BOMLENS_GRADLE_FULL_GRAPH`, `BOMLENS_GRADLE_USER_CACHE`, `BOMLENS_NODE_FULL_GRAPH`, `BOMLENS_NODE_INSTALLED_LOCK`, `BOMLENS_PHP_FULL_GRAPH`, `BOMLENS_INCLUDE_NON_SHIPPED`, `BOMLENS_INCLUDE_DEV_DEPENDENCIES`, `BOMLENS_NO_COPYRIGHT`, `BOMLENS_NO_CARGO_LICENSE`, `BOMLENS_NO_AI_USAGE`, `BOMLENS_AI_USAGE_TIMEOUT`, `BOMLENS_PREP_TIMEOUT`, `BOMLENS_LICENSE_PROBE_TIMEOUT`, `BOMLENS_LICENSE_FETCH_TIMEOUT`, `BOMLENS_BUILD_TOOL`, `BOMLENS_MAVEN_ARGS`, `BOMLENS_MAVEN_USER_REPOSITORY`, `BOMLENS_MAVEN_PROBE_TIMEOUT` and `BOMLENS_PYTHON_VENV`, as the sha256 of the value (of an empty value when unset). `FETCH_LICENSE` and `HOST_GOTOOLCHAIN` are the values in the stage 1 `env`. `MODE=PLAN` reads the build-prep options from its own environment, so give it the same values you give the stages; the plan's stage 2 `env_passthrough` lists them too.

Not components: absolute paths, the time, the scan id, the proxy settings (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and the lower-case forms), `GOPROXY`, `GOSUMDB`, `TRIVY_*`, `CDXGEN_IMAGE_PREFIX` (a mirror serves the same digest), `HOST_UID`/`HOST_GID`, and `SRC_TREE_EXCLUDE`, which only stage 2 reads. Stage 1's fixed arguments and environment are covered through the `engine` file that defines them.

Two things stay the caller's responsibility:

- What you mount into stage 1 besides the source is not covered: the `cache-maven` and `cache-gradle` mounts, and what they hold, such as a Maven `settings.xml` or a Gradle `init.d` script or `gradle.properties`, and the settings file mounts (`maven-settings`, `maven-settings-security`, `gradle-properties`, `gradle-init-script`, `gradle-init-script-kts`, `gradle-init`) and the user's Maven local repository and Gradle folders (`maven-repository`, `gradle-cache`, `gradle-wrapper`). Change those and the same fingerprint can stand for a different result.
- With `FETCH_LICENSE=true` cdxgen looks the licences up online. The fingerprint has the setting but still counts the result as reusable, on the assumption that the licence metadata of a published version rarely changes.

The checks below ask whether an identical tree would still give a different stage 1 result, because a resolver asks the registry again. Go, Maven and Gradle are resolved from the root over the whole tree, so they are judged everywhere (Go leaves out what the go tool does: `testdata`, `vendor` and names starting with `.` or `_`). For the other languages the folders a source scan skips (`node_modules`, `vendor`, `.venv`, `site-packages`, and the non-shipped folders unless `BOMLENS_INCLUDE_NON_SHIPPED=1`) are not judged, though they are hashed.

Decide on reuse from the result manifest, not only from the plan: store a stage 1 for reuse only when the `input_fingerprint` in its result manifest is `reusable`. Stage 2 adds `stage1-degraded` there when stage 1 came out short although it exited 0.

<!-- fingerprint-reasons:begin -->
| `reasons` | Meaning |
|---|---|
| `no-lockfile` | a manifest that declares a dependency has no lock file in its own folder: Node.js `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` or `bun.lockb`; Python `poetry.lock`, `uv.lock` or `Pipfile.lock`; Rust `Cargo.lock`; Go `go.sum` (every `go.mod` with a `require` needs its own); Ruby `Gemfile.lock`; PHP `composer.lock`; Swift `Package.resolved` or `Podfile.lock`. A lock in a folder above covers only a declared workspace member: npm, yarn, pnpm or bun `workspaces` (or `pnpm-workspace.yaml`), and Cargo `[workspace] members`. Gradle: every build script (and every project `settings.gradle` includes, when the root declares dependencies in `subprojects {}` or `allprojects {}`) needs its own `gradle.lockfile` with at least one `group:artifact:version=` entry (one with only `empty=` lines locks nothing), and the file counts only when locking is on (`lockAllConfigurations()` or `activateDependencyLocking()`, comments aside): in the project's own build file, or for a subproject inside the root's `subprojects {}` or `allprojects {}` block. Locking at the top of the root build file locks the root project only. .NET: a project needs its own `packages.lock.json` or `obj/project.assets.json`, or a `paket.lock` above it, and a tree with .NET projects and none of these anywhere is `no-lockfile`. A `requirements*.txt` (or a `.txt` under `requirements/`) counts as locked only in pip's hash-checking mode: every requirement `name==version` with `--hash`, and no include (`-r`, `-c`), editable, URL, path or `${VARIABLE}` requirement. No other lock covers it, since stage 1 installs it with pip from the registry |
| `unpinned-versions` | Maven, in addition to `registry-resolution` (below): an element of the tree's own poms holds, as written, a version range, a `-SNAPSHOT`, `LATEST` or `RELEASE`. Properties are not expanded, so a version set through a property is not judged here; the tree is not reusable either way. .NET: a floating or range version (`*`, `[1.0,2.0)`, an MSBuild `$(property)`) in a project, `.props` or `.targets` file. Versions in the poms of the dependencies themselves are not visible and are not checked |
| `registry-resolution` | stage 1 resolves again from the registry although the tree has not changed. Maven: any `pom.xml`, since no lock covers the transitive graph and a range in a dependency's own pom cannot be seen. Node.js: a root `package.json` with no `package-lock.json` (a yarn, pnpm or bun project, or one with only `npm-shrinkwrap.json`) that is not a workspace root, unless `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1` or `BOMLENS_NODE_FULL_GRAPH=1`, because the production filter has npm resolve it; and an npm lock that does not match its `package.json` (the dependency specs in the lock's entry for it, or with lockfile version 1 every dependency name, differ). Ruby: a `Gemfile.lock` whose `DEPENDENCIES` lacks a gem the `Gemfile` names. Swift: a `Package.resolved` that does not pin every remote package `Package.swift` names. Go: a `.go` file imports a module the `go.mod` does not require, so `go mod tidy` adds its newest version. An import counts as covered when a required module path is a prefix of it (a `/vN` major version after the prefix does not count); an import that a required path covers by prefix but that lives in a separate, unrequired module is not detected |
| `unsupported-ecosystem` | the language is not one stage 1 resolves reproducibly: `unknown`, a Conan or vcpkg manifest anywhere, a Modelica library (`package.mo`), or a Swift project with only an Xcode project |
| `plan-unsupported` | the plan's `status` is `unsupported` |
| `stage1-degraded` | in the result manifest only: the stage 1 SBOM records a failed step (`bomlens:pipeline-step-failed`) or a fallback (`bomlens:sbom-tool-degraded`), or `generate` is `degraded` or `failed` |
| `unhashable-input` | an input could not be hashed: a file or folder that cannot be read, a link that is broken or leads outside the source, a folder link (cdxgen may follow it), a FIFO, socket or device, a path with a tab or line break, a walk stopped at its file count or time limit, a CLI output folder inside the source (or a flat output into it), or a file a requirements file includes that is missing or outside the source |
| `unknown-stage1-image` | the result manifest does not know the stage 1 image's digest: the CLI's stage 1 image has no RepoDigest (a locally built one), or a stage 2 run with no plan was not told |
<!-- fingerprint-reasons:end -->

When the plan is `unsupported` there are no stages, and the fingerprint is only in the plan's top-level `input_fingerprint`, with `plan-unsupported`.

In a `POSTPROCESS` run the result manifest's `generate` step has the fingerprint stage 2 computes again from the source with its own code; a file in the output folder is never taken as it is.

- After an execution plan (`bomlens-plan.json` in the output folder, written for the same `output_file`), stage 2 takes stage 1's image digest, settings and `--spec-version` from the plan, or the digest from `BOMLENS_STAGE1_DIGEST` when you pass it, and hashes the `engine` files from the `bomlens-plan/` copies. The value then equals the plan's, and `plan_mismatch` is `false`. When it differs (the source changed after the plan, or the plan is a leftover from another scan), the step has the computed value and `plan_mismatch: true`. Stage 2 writes into the output folder, so keep it outside the source; one inside it changes the tree.
- After a CLI source scan, stage 2 uses what the CLI passes on: the stage 1 image's RepoDigest (`BOMLENS_STAGE1_DIGEST`), the sha256 of the files it ran (`BOMLENS_STAGE1_PREP_SHA256`, `BOMLENS_STAGE1_CONDA_SHA256`, `BOMLENS_STAGE1_VENV_SHA256` and `BOMLENS_STAGE1_CLI_SHA256`), and the output folder to leave out (`BOMLENS_FINGERPRINT_EXCLUDE`, a path relative to the source).

`reused` is `true` when you passed `BOMLENS_STAGE1_REUSED=1`. `reuse_unsafe` is `true` when you did so although the fingerprint is not `reusable`, is missing, or does not match the plan's: the SBOM may not be the one stage 1 would give now.

`algorithm` changes when the kinds or the list of components change, or when the same input would give a different `sha256`. A new reason does not change it. A fingerprint for image input is not part of this version.

## Restricted networks

What a scan reaches over the network, and the setting for each. The execution plan lists these names in `env_passthrough`, so a caller passes on the ones it has set.

| What | Stage | Setting |
|------|-------|---------|
| Proxy | 1, 2 | `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` (and the lower-case forms) |
| Proxy that inspects TLS (re-signs HTTPS with its own CA) | 1, 2 | `BOMLENS_EXTRA_CA_CERTS`, the path of the proxy's CA bundle (PEM) inside the container. It is in both stages' `env_passthrough`, but the plan has no mount for it: mount the file yourself, read-only, at the path you set (the CLI uses `/bomlens-ca/extra.pem`). Each stage adds it to the system bundle, Node.js and a copy of the JDK trust store, under `/tmp` |
| Package registries (pip, npm, Maven and so on) | 1 | through the proxy; each package manager's own mirror settings work as usual |
| Licences looked up by cdxgen | 1 | `FETCH_LICENSE=false` turns it off |
| CocoaPods trunk podspecs (pod licences) | 2 | the plan passes stage 1's `FETCH_LICENSE` to stage 2, and `false` turns it off; `COCOAPODS_CDN_URL` points at a mirror |
| Trivy vulnerability database | 2 | the `trivy-db` mount (no network at all); or `TRIVY_DB_REPOSITORY` and `TRIVY_JAVA_DB_REPOSITORY` for a mirror. Trivy reads any other `TRIVY_*` variable set in the container (the CLI passes on all it has) |
| EPSS and CISA KEV | 2 | off in the plan (its stage 2 `env` sets `SECURITY_ENRICH=false`); the CLI and the image alone have them on. `EPSS_API` and `KEV_URL` point at a mirror |
| deps.dev (licence registry, version age) | 2 | off unless asked for (`LICENSE_REGISTRY`, `STALENESS_ENRICH`); `LICENSE_REGISTRY_API` points at a mirror |
| PURL repository check | 2 | off unless asked for (`PURL_RESOLVE`) |
| Hugging Face hub (models the code references) | 2 | off unless asked for (`MODEL_RESOLVE`); `HF_ENDPOINT` points at a mirror, `HF_TOKEN` reads private models |
| SCANOSS (vendored code identification) | 2 | off unless asked for (`IDENTIFY_VENDORED`); `SCANOSS_API_URL` points at a self-hosted endpoint |
| NVD (checking deep CVE matches) | 2 | off unless asked for (`SECURITY_NVD_VERIFY` with `DEEP_CVE`) |

End-of-life and malicious-package data are bundled in the image and need no network.

## Progress events

Set `BOMLENS_EVENTS=file` to have the run write one JSON object per line to `bomlens-events.jsonl` in the output folder as it goes, or `BOMLENS_EVENTS=stderr` to write them to stderr, where they share the stream with warnings and the bundled tools' own messages: read only the lines that start with `{"v":1`. Use them to show progress while the run is going; the result manifest is the final record, and where the two differ the manifest wins. Each line follows [`schemas/engine-event-1.json`](https://github.com/sktelecom/bomlens/blob/main/schemas/engine-event-1.json):

```json
{"v":1,"seq":12,"ts":"2026-10-11T03:04:05Z","type":"step.end","step":"normalize","stage":2,"status":"ok","reason":null}
```

| `type` | When |
|---|---|
| `run.start` | the run began |
| `step.start` | a step began (`step`, `stage`) |
| `step.end` | a step ended, with `status`, `reason` and `detail` as in the manifest. A step that was turned off or could not run has an end without a start |
| `run.end` | the run ended, with the manifest's `run.status`. A run that is stopped (`cancelled`) can leave a step with a start and no end |

`seq` rises by one per event, so a reader can tell a lost or reordered line. The file is listed in the manifest's `outputs` with the role `events`, and the manifest appears only once the events are complete. An events file left by an earlier run in the folder is removed when a run starts.

## Versioning

The contract version changes on its own schedule, not with each BomLens release.

- Major: a field, step id, output role or status value is removed, renamed, or changes meaning, or a change makes the same input produce a different package PURL (one with a package ecosystem type, such as `pkg:npm` or `pkg:deb`) or licence id, or reports a failure as success.
- Minor: a new optional field, step id, reason, output role or status detail, or a PURL added or replaced on a component that had no package PURL (none, `pkg:generic`, `pkg:opkg`), as firmware, root filesystem and binary scans do. A reader ignores values it does not know.
- Patch: no change a reader can see in the fields above.

Properties named `bomlens:*` in the SBOM, and the human-readable reports, are not part of the contract and can change in any release.
