---
description: Check and analyze an SBOM your build already made, with --analyze or the SBOM upload in the desktop app or the web UI. Covers the CycloneDX Maven and Gradle plugins, Yocto and AOSP m sbom, and what each output includes.
---

# How do I analyze an SBOM my build tool made?

A build that writes its own SBOM can hand it to `--analyze` like any other received SBOM, or upload it under **SBOM upload** in the desktop app or the web UI. BomLens checks and analyzes the components the file lists. It does not resolve the project again and does not filter the components by scope, so the reports cover what the build tool put in. An SPDX file is converted to CycloneDX first, and the conversion can drop packages ([Android](#android-aosp-m-sbom) shows a case). Normalization still removes duplicate entries and file entries with neither a name nor a purl. The checks and the reports are the same as for a supplier's SBOM ([Supplier SBOM validation guide](supplier-sbom.md)).

## Maven (CycloneDX Maven plugin)

Run the plugin in the project folder, then analyze the file it writes to `target/bom.json`. As in the [Input scenarios guide](by-input.md#common-setup), `$SBOM` holds the path to `bomlens.sh`:

```bash
SBOM=/path/to/bomlens/scripts/bomlens.sh
cd /path/to/my-app
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
$SBOM --project my-app --version 1.0.0 \
  --analyze target/bom.json --generate-only
```

By default the plugin keeps `provided` and `system` dependencies (Lombok, for example, is `provided`). A BomLens source scan of the same project leaves both out ([Java (Maven)](../reference/ecosystems.md#java-maven)), so the two component counts can differ. To leave them out of the plugin's output too, set `<includeProvidedScope>false</includeProvidedScope>` and `<includeSystemScope>false</includeSystemScope>` in the plugin's `<configuration>`.

## Gradle (CycloneDX Gradle plugin)

Add the plugin to the `plugins` block of `build.gradle` (`id 'org.cyclonedx.bom' version '2.3.1'`), run its task, then analyze the result. With this version the plugin writes it to `build/reports/bom.json`. Later versions may write it elsewhere; use the path the task prints.

```bash
cd /path/to/my-app
./gradlew cyclonedxBom
$SBOM --project my-app --version 1.0.0 \
  --analyze build/reports/bom.json --generate-only
```

In plugin versions 1.x and 2.x the output includes the test configurations by default, so JUnit and the other test libraries are in it, while a BomLens source scan of the same project lists what the runtime classpath resolves ([Java (Gradle)](../reference/ecosystems.md#java-gradle)). In those versions, `cyclonedxBom { includeConfigs = ["runtimeClasspath"] }` limits the output to the runtime classpath. Later versions changed some setting names, so check the plugin's documentation for the version you use.

## Yocto

A Yocto build writes SPDX itself. The [Yocto build SBOM guide](yocto.md) covers which file to pass and how it is read.

## Android (AOSP `m sbom`)

An AOSP build makes an SPDX 2.3 JSON document with `m sbom` after `lunch`. ci.android.com also publishes this file with build artifacts: we downloaded it as `sbom/sbom.spdx.json` from one `aosp_cf_x86_64_only_phone-userdebug` build of the `aosp-android-latest-release` branch. Pass it like any SPDX file:

```bash
$SBOM --project my-device --version 1.0.0 \
  --analyze sbom.spdx.json --generate-only
```

The conformance check, the component list and the license notice work, with these limits:

- Only part of the packages remain after reading. The document is converted with `syft convert`. In our measurement with the converter in the image, it dropped every package that a file in the document names with a `GENERATED_FROM` relationship. In an AOSP document those are the in-tree copies of each project, the prebuilt binaries and the platform package. The upstream project packages remain, so the component list has about one entry per upstream project. In one public AOSP build, 425 of the 853 packages remained. The `STATIC_LINK` relationships were not carried over either, so the converted SBOM had no dependency links.
- The packages carry no purl, so Trivy cannot look any of them up. Most CPEs in an AOSP document sit on the packages that are dropped, and most are written as `cpe22Type` references, which the converter did not carry over in our measurement (the conformance check counts them, in the original document). A received SBOM is also not matched against the bundled CPE index ([Security vulnerability report](reports.md#security-vulnerability-report---security)). By default the security report therefore lists these components under "Components that could not be checked" rather than reporting them as clean.
- With no purl, the PURL coverage row fails with the default and `skt-submission` profiles. The `bsi-tr-03183-2` profile reports it as a warning.

Related pages: [Supplier SBOM validation guide](supplier-sbom.md), [Input scenarios guide](by-input.md#an-existing-sbom), [Company network](company-network.md).
