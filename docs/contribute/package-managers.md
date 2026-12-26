---
description: Add support for a new programming language or package manager to BomLens, step by step.
---

# Adding a package manager

This guide walks through adding support for a new programming language or package manager, step by step.

## Before you start

Check the following before adding a new language or package manager.

- cdxgen support: check the [cdxgen supported project types](https://github.com/CycloneDX/cdxgen#supported-project-types). If an official cdxgen language image exists, adding it to the routing table is enough.
- syft support: if you need binary or image analysis, check the [syft supported ecosystems](https://github.com/anchore/syft#supported-ecosystems).
- Need for a custom analyzer: consider a custom analysis script only when neither tool supports the ecosystem.

Source scanning is a two-stage design that routes to per-language official cdxgen images rather than using a single image. See [Architecture](../concepts/architecture.md) for the full picture.

## Steps

### 1. Add language detection and image routing

`docker/lib/source-detect.sh` is the shared detection logic used by both the CLI and the web UI. Modify two functions.

- `detect_lang()` adds a rule that detects the language from the project's manifest files. Kotlin, for example, is detected by `build.gradle.kts`, but it is already covered by the `java` branch.
- `img_for_lang()` adds the official cdxgen image that corresponds to the detected language.

```bash
# img_for_lang() example: add a new language entry
newlang) echo "${p}cdxgen-debian-newlang:$CDXGEN_TAG" ;;
```

Then record the image in two files.

- `docker/lib/cdxgen-images.json` holds the digest of every image `img_for_lang()` can return. The execution plan (`MODE=PLAN`) names each stage 1 image by that digest, and a language with no entry is reported as unsupported (`no-pinned-digest`). Add the image name to `digests` with any placeholder value, then run `scripts/update-cdxgen-digests.sh`, which reads the real digests for the tag in `CDXGEN_TAG` from ghcr.io. `tests/test-engine-contract.sh` reads the language names from `img_for_lang()` itself and fails when the new language's image has no digest in the file.
- `docker/lib/image-sizes.json` holds the unpacked size of each image in MB. The disk checks and the size note use it, and an image that is not listed gets neither. CI does not require the entry, but add it so users get the warning.

### 2. Update build-prep.sh if dependency preparation is needed

If cdxgen cannot resolve transitive dependencies in the ecosystem without a lock file, add preparation logic to `docker/lib/build-prep.sh`, which creates lock files right before cdxgen runs. Rust (`cargo generate-lockfile`) and Go (`go mod tidy`, with `go mod download` as the fallback) are existing precedents. Write the preparation as best-effort so it never fails the scan.

Run each command through `prep_step <label> <timeout> <command>`. The label is recorded in the SBOM property `bomlens:prep-step-applied` and, when the step fails, in `bomlens:pipeline-step-failed`. Two more places need the label.

- Give it a screen name in `docker/web/frontend/src/lib/pipelineSteps.ts` and in both locale files, `src/locales/en/common.json` and `src/locales/ko/common.json`. The test in `pipelineSteps.test.ts` reads every `prep_step` label in `build-prep.sh` and fails when one has no screen name.
- If the step resolves dependencies, add the label to `resolutionSteps` in `docker/lib/completeness-reasons.json`, so the result completeness grade takes its failure into account.

### 3. Add an example project

Add an example project under the `examples/` directory.

```
examples/<language>/
├── README.md              # Example description
├── build.gradle.kts       # Build file
├── gradle.lockfile        # Lock file (recommended)
└── src/main/kotlin/
    └── Main.kt
```

cdxgen reads exact versions from lock files, so an example with one gives a complete result. Without one, dependency detection is incomplete. `tests/check-examples-sync.sh` requires the lock file for Node.js, Go, Rust and PHP.

Register the example in two more places. `tests/check-examples-sync.sh` runs in CI and fails when either is missing.

- the example-to-manifest map in `examples/test-all.sh`, which has one `"<directory>:<manifest>"` entry per example;
- the directory structure block under "Example directory structure" in [Supported ecosystems](../reference/ecosystems.md).

### 4. Add a test

There is no per-language test file to create. Add a new numbered block to `tests/test-scan.sh`, following an existing one (the Java Maven block, Test 3, is a good template): create the fixture project, run the scan with `run_scan_with_logs`, locate the BOM with `find_bom_file`, and assert on it with `jq` or with `assert_bom_sane` / `assert_spdx_sane` / `assert_root_has_direct_deps`. Each block's `print_test` label is hand-numbered ("Test N/15"), so renumber the labels after inserting one. The `--help` text has no count, and the summary counts the results itself.

If the case doesn't fit the source-scan pattern, add a standalone `tests/test-<name>.sh` script instead and wire it into `ci.yml` (per-PR) or `nightly.yml` (slow or network-dependent). See the [testing guide](testing.md#writing-tests) for the full explanation and examples of both paths.

### 5. Update the documentation

After adding a new language, update the following documents.

- `README.md`: add it to the supported language list.
- [Supported ecosystems](../reference/ecosystems.md): add a section for the new language (follow the format of the existing ones), and add a row to the table under [Files required for detection](../reference/ecosystems.md#files-required-for-detection):

```markdown
| Kotlin | `build.gradle.kts` | `gradle.lockfile` |
```

- [Docker image reference](../reference/docker-image.md): add the new image to the table of per-language image sizes.

Korean pages (`*.ko.md`) mirror the English ones, so update both.

### 6. Submit a PR

Submit a PR following the [contributing guide](https://github.com/sktelecom/bomlens/blob/main/CONTRIBUTING.md). Include the following in the PR description.

- The name of the language or package manager you added
- Test run results (screenshot or log)
- A sample of the generated SBOM output

## Example: a language the Java branch already covers (Kotlin)

No change to detection or routing is needed for Kotlin; only the example, the test and the docs are. Kotlin uses the Gradle build system and runs on the JVM, so it reuses the `java` branch of `detect_lang()` (which detects `*.gradle.kts`) and the Java image choice as is (by `jvmToolchain(N)` and the wrapper version, see [Java (Gradle)](../reference/ecosystems.md#java-gradle)). For a language that does need the steps above, look at how Swift or Modelica were added.

### How to generate a Gradle lock file

```bash
cd examples/<language>

# Add dependency locking to build.gradle.kts
cat >> build.gradle.kts << 'EOF'
dependencyLocking {
    lockAllConfigurations()
}
EOF

# Generate the lock file
./gradlew dependencies --write-locks
```

### Expected SBOM output (partial components)

```json
{
  "components": [
    {
      "type": "library",
      "name": "kotlin-stdlib",
      "version": "1.9.21",
      "purl": "pkg:maven/org.jetbrains.kotlin/kotlin-stdlib@1.9.21"
    }
  ]
}
```

Kotlin shares the Maven ecosystem, so its PURL uses the `pkg:maven/` prefix.

## Checklist

Confirm every item before submitting a PR that adds a new language.

- [ ] Detection rules and image routing are added to `docker/lib/source-detect.sh`.
- [ ] The new image has its digest in `docker/lib/cdxgen-images.json` (`scripts/update-cdxgen-digests.sh`) and its size in `docker/lib/image-sizes.json`.
- [ ] If transitive dependency preparation is needed, it is in `docker/lib/build-prep.sh`, run through `prep_step`, with a screen name in `pipelineSteps.ts` and both locale files, and listed in `resolutionSteps` if it resolves dependencies.
- [ ] An example project exists under `examples/<language>/`, with a lock file where the ecosystem has one.
- [ ] The example is in the map in `examples/test-all.sh` and in the directory list of Supported ecosystems (`tests/check-examples-sync.sh` passes).
- [ ] A test block is added to `tests/test-scan.sh` (or a standalone `tests/test-<name>.sh` if the case doesn't fit the source-scan pattern).
- [ ] `./tests/test-engine-contract.sh` (fails when the new image has no digest) and the full `./tests/test-scan.sh` run pass.
- [ ] The supported language list in `README.md` is updated.
- [ ] Supported ecosystems has a section and a row in the detection table, and the Docker image reference lists the new image.
- [ ] The Korean pages are updated to match.

## Related

- [Contributing](https://github.com/sktelecom/bomlens/blob/main/CONTRIBUTING.md)
- [Architecture](../concepts/architecture.md)
- [Testing guide](testing.md)
