---
description: How to read and interpret the open-source notice, the security report, and the open-source risk report that BomLens produces.
---

# What the reports mean

This page explains how to read and interpret BomLens reports after a scan. For how to produce them, see [Generating reports](../guides/reports.md).

## What the notice handles

The open-source notice (NOTICE) groups components by license. Beyond that grouping, it also handles the following.

- It normalizes license names to SPDX identifiers. For example, "Apache License, version 2.0" is normalized to `Apache-2.0`. Entries that were duplicated because the same license was written differently are merged into one.
- When the scan tool could not name a license and left it as `CUSTOM` with the license file text attached (common for Go modules whose LICENSE file rewrites the copyright lines), the text itself is checked against the wording of major licenses (`MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`, `ISC`) and the SPDX identifier is recovered. A text that stays ambiguous is kept as `CUSTOM` rather than guessed.
- If the SBOM has a copyright value, it is shown per component.
- The full SPDX standard texts of 21 major open-source licenses (`Apache-2.0`, `MIT`, `BSD-3-Clause`, the `GPL`/`LGPL` families, and so on) are bundled at the end of the notice. This satisfies the obligation of licenses that require the full text, without separate collection. The bundled originals are in `docker/lib/licenses/*.txt`.

## Priority signals (CVSS, EPSS, CISA KEV)

Severity alone makes it hard to decide what to fix first. To help with that, the security report shows three more signals beyond severity. The Markdown and HTML table columns are `Severity | KEV | CVSS | EPSS | CVE | Package | Installed | Fixed`, plus `Introduced by` in the Markdown and HTML tables when the SBOM records which direct dependency brings each package in.

- **CVSS**: the technical severity score of the vulnerability (0–10). The V3 score is used first, falling back to V2 if absent.
- **EPSS**: the probability of real-world exploitation within the next 30 days (0–1). Queried from FIRST.org; a higher score means a greater chance of being used in an attack.
- **CISA KEV**: whether it is on the "known exploited vulnerabilities" list maintained by the US CISA. If it is, the HTML report marks it with a ⚠️ badge.

The table puts KEV-listed items at the top, then sorts by severity, and finally by EPSS descending. Working top-down naturally addresses the highest-risk items first. This is specific to the static report file; the [web UI's vulnerabilities table](../reference/ui.md#result-sections) opens sorted by severity then CVSS instead, and lets you re-sort by any column, including EPSS.

EPSS and KEV require external API lookups. On an air-gapped network, set `SECURITY_ENRICH=false` to omit the two columns and still generate the rest of the report.

## Outbound-license conflicts

The license classification above labels each component's copyleft strength on its own. Whether that strength is actually a problem depends on the license *you* distribute under, which a source scan cannot infer, so you declare it with `--license <spdx-id>` (or the web UI's Outbound license field), and each dependency is then judged against it.

- `Cannot be met`: the dependency's terms cannot be satisfied while shipping under your declared license.
- `Depends on how you ship`: permitted, but the obligations turn on how you link or distribute. A person has to look.
- `Cannot judge`: the license was not recognised, or you declared none.

A license carrying an exception clause (the classpath exception being the common one) never lands in the first bucket: that clause exists precisely to permit the combination.

When a Debian package's copyright file names several licenses, they usually belong to different files and all apply, so the least compatible one decides (a license with no rule makes the package `unknown`), and the SBOM still lists each as its own entry. Debian's `MIT-X11` license is classed as permissive. Several licenses on a Maven package are still read as a choice.

Declare nothing and the check does not run, so the report simply omits the section rather than printing a clean bill nobody checked. It is a documentation aid, not a legal determination: see the [CLI reference](../reference/cli.md) for the flag and [Web UI](../reference/ui.md) for where the verdicts appear.

## Known-malicious packages

A vulnerability says an honest package has a flaw. A malicious package is a different thing: it was published to attack whoever installs it: a typosquat of a name you meant to type, a release pushed from a hijacked maintainer account, a payload that runs during installation. BomLens flags these separately from the vulnerability table, because the response is different. You remove the package, and you rotate any credential the build could reach; there is no version to upgrade to.

- Matching is by PURL, never by name. These packages are deliberately named to resemble real ones, so a name match is exactly the wrong tool.
- The data is a bundled snapshot of the malicious-package advisories OSV publishes (the ones carrying a `MAL-` id), so the check runs offline like the EOL flag. Set `ENRICH_MALICIOUS=false` to skip it.
- Most advisories name no versions, which means every published version of that package is malicious. When an advisory does name versions, only those are flagged. When it gives a version range and the component's version cannot be compared with it, the component is not flagged and carries `bomlens:malicious:rangeUnknown` (`true`) with the advisory id and snapshot date instead, so check that version against the advisory yourself.
- Each flagged component carries the advisory id and the snapshot date (`bomlens:malicious:id`, `bomlens:malicious:source`). The date matters: this is a fast-moving area, so a clean result means "not in this snapshot", not "safe today".
- A third state exists beyond "flagged" and "not in this snapshot": the snapshot itself was missing from the scanner image (an opt-out build), in which case the check did not run at all and the SBOM's `metadata.properties` carries `bomlens:malicious-check-unavailable` with the reason, rather than a clean-looking result with no explanation.

## Component end-of-life (EOL)

BomLens also flags whether each component's release cycle has reached its upstream end-of-life. This is a supply-chain risk separate from CVEs: a runtime or framework past its support date gets no more upstream security fixes, so a Critical or High reported later has no patch to apply.

- The dates come from a snapshot of endoflife.date bundled into the scanner image, so the check runs offline with no network call and works air-gapped. The source and snapshot date are recorded on each flagged component (`bomlens:eol:source`).
- Coverage follows endoflife.date, which tracks runtimes, major frameworks, operating systems and databases (spring-boot, express, django, nodejs, python, php, nginx, openssl, ubuntu, debian, and so on). Most smaller libraries are not tracked, and a component with no mapping is left unknown rather than guessed.
- Same third state as the malicious-package check above: if the bundled dataset itself is missing from the image, the SBOM's `metadata.properties` carries `bomlens:eol-check-unavailable` with the reason, so an empty EOL section reads as "never checked" rather than "checked, all current".
- In the web UI, the "Needs attention" rows on the Overview count the components past end of life and say how many of them are also vulnerable. An EOL component gets no upstream patch for its CVEs, so that is the set to act on, and the row opens Components with the end-of-life filter already applied. The Components table adds an "End of life" badge, with the EOL date where known, and an "End of life" filter.
- It is on by default and adds no delay because it is offline. To turn it off, set `ENRICH_EOL=false`. AI/ML model scans skip it, since they have no runtime or framework components.

## Version currency

Sitting on a supported release cycle is not the same as running its latest version, so BomLens also flags whether a component has fallen behind. This works in two layers.

- The offline layer is on by default, alongside the EOL check. The same endoflife.date snapshot records the latest patch of each release cycle, so BomLens can tell offline whether the installed version trails the newest patch within its own cycle. That is a safe, in-cycle upgrade found with no network call, exactly like the EOL check. A component that is behind carries `bomlens:currency:outdated=true`, with the target patch in `bomlens:currency:latestPatch`. It runs inside the EOL step, so `ENRICH_EOL=false` turns it off as well, and AI/ML model scans skip it.
- The deps.dev layer is opt-in. Set `STALENESS_ENRICH=true` to look each component up on deps.dev, Google's public package metadata, and record the absolute newest version (`bomlens:staleness:latest`), how many releases the installed one is behind (`bomlens:staleness:releasesBehind`), and when the newest version shipped (`bomlens:staleness:lastReleased`). This makes one network call per component, so it trades the scan's offline determinism for freshness. It does not suit an air-gapped run, which is why it is off by default. It is best-effort and time-bounded, so a failed lookup never aborts the scan. The supported ecosystems are npm, PyPI, Maven, Go, Cargo, NuGet and RubyGems. Whether a project is still actively maintained is not part of this release; it is planned for a later release.
- In the web UI, the Overview adds a "Needs attention" row for components behind their latest version, which opens Components with the outdated filter applied, and the Components table marks a component that is not on its latest version and adds an "Outdated" filter. With the deps.dev layer on, each such component also shows how many releases it is behind and its last-release date.

## Interpreting results & follow-up

| Severity | Meaning | Recommended action |
|----------|---------|--------------------|
| **Critical** | immediately exploitable, severe | upgrade to the `Fixed` version as the top priority |
| **High** | high risk | plan a patch in the short term |
| **Medium / Low** | limited impact | handle during regular maintenance |
| **Unknown** | severity not assessed | check the CVE directly and classify |

- If the report's `Fixed` column has a version, raising the dependency to that version or higher resolves it. This is the fastest first response.
- To fail a build on a Critical finding, see the gate example in [CI/CD integration](../guides/ci-cd.md).
- BomLens can read a supplier's VEX (`--vex`) and write reachability VEX for Go (`--reachability`). Triage beyond that, such as judging false positives (no real impact), approving exceptions and history management, belongs in a vulnerability management system. Upload the SBOM to a vulnerability management system (Dependency-Track, TRUSCA, etc.) to handle it.

## The open-source risk report

The open-source risk report aggregates vulnerabilities by severity with recommended response deadlines (Critical 7 days, High 30 days). It includes a license summary, and for a supplier SBOM it adds the format conformance result.

The license summary also classifies components by copyleft strength, with the same rules the web UI uses. Each component in the SBOM carries a `bomlens:licenseClass` property holding one of `network-copyleft` (AGPL), `strong-copyleft` (GPL), `weak-copyleft` (LGPL, MPL, EPL, and, for a dataset or AI model, CC-BY-SA), `permissive` (MIT, Apache-2.0, BSD, and plain CC-BY) or `uncategorized`, and the report shows a per-class count plus the components that drive the copyleft exposure. A license the tool does not recognize is never assumed permissive; it stays `uncategorized` for a human to review.

## Related

- [Generating reports](../guides/reports.md)
- [Artifacts reference](../reference/artifacts.md)
- [How BomLens works](architecture.md)
