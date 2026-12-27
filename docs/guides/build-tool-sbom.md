---
description: Check and analyze an SBOM your build already made, with --analyze or the SBOM upload in the web UI. Covers the CycloneDX Maven and Gradle plugins, Yocto and AOSP m sbom, and what each output includes.
---

# How do I analyze an SBOM my build tool made?

A build that writes its own SBOM can hand it to `--analyze` like any other received SBOM, or upload it under **SBOM upload** in the desktop app or the web UI. BomLens checks and analyzes the components the file lists. It does not resolve the project again, and it does not remove components from the file, so the reports cover what the build tool put in. The checks and the reports are the same as for a supplier's SBOM ([Supplier SBOM validation guide](supplier-sbom.md)).

## Maven (CycloneDX Maven plugin)

Run the plugin in the project folder, then analyze the file it writes to `target/bom.json`:

```bash
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
./scripts/bomlens.sh --project my-app --version 1.0.0 \
  --analyze target/bom.json --generate-only
```

By default the plugin keeps `provided` dependencies (Lombok, for example). A BomLens source scan of the same project leaves them out ([Java (Maven)](../reference/ecosystems.md#java-maven)), so the two component counts can differ. To leave them out of the plugin's output too, set `<includeProvidedScope>false</includeProvidedScope>` in the plugin's `<configuration>`.

## Gradle (CycloneDX Gradle plugin)

Add the plugin to the `plugins` block of `build.gradle` (`id 'org.cyclonedx.bom' version '<version>'`), run its task, then analyze the result. Version 2.x of the plugin writes it to `build/reports/bom.json`:

```bash
./gradlew cyclonedxBom
./scripts/bomlens.sh --project my-app --version 1.0.0 \
  --analyze build/reports/bom.json --generate-only
```

By default the plugin includes the test configurations, so JUnit and the other test libraries are in its output, while a BomLens source scan of the same project lists the runtime dependencies. In plugin versions 1.x and 2.x, `cyclonedxBom { includeConfigs = ["runtimeClasspath"] }` limits the output to the runtime classpath. Later versions changed some setting names, so check the plugin's documentation for the version you use.

## Yocto

A Yocto build writes SPDX itself. The [Yocto build SBOM guide](yocto.md) covers which file to pass and how it is read.

## Android (AOSP `m sbom`)

An AOSP build makes an SPDX 2.3 JSON document with `m sbom` after `lunch`. ci.android.com also publishes this file, `sbom.spdx.json`, with each build's artifacts. Pass it like any SPDX file:

```bash
./scripts/bomlens.sh --project my-device --version 1.0.0 \
  --analyze sbom.spdx.json --generate-only
```

The conformance check, the component list and the license notice work, with these limits:

- Only part of the packages remain after reading. The document is converted with `syft convert`, which drops every package that a file in the document names with a `GENERATED_FROM` relationship. In an AOSP document those are the in-tree copies of each project, the prebuilt binaries and the platform package. The upstream project packages remain, so the component list has about one entry per upstream project. In one public AOSP build, 425 of the 853 packages remained. The `STATIC_LINK` relationships are not carried over either, so the converted SBOM has no dependency links.
- The packages carry no purl, so Trivy cannot look any of them up. Most CPEs in an AOSP document sit on the packages that are dropped, and most are written as `cpe22Type` references, which the conversion does not carry over (the conformance check counts them, in the original document). A received SBOM is also not matched against the bundled CPE index ([Security vulnerability report](reports.md#security-vulnerability-report---security)). By default the security report therefore lists these components under "Components that could not be checked" rather than reporting them as clean.
- With no purl, the conformance check fails the PURL coverage row.

Related pages: [Supplier SBOM validation guide](supplier-sbom.md), [Input scenarios guide](by-input.md#an-existing-sbom), [Company network](company-network.md).
