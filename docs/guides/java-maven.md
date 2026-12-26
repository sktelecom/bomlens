---
description: Scan a Java project that builds with Maven. Choosing between Maven and Gradle, using a private repository and settings.xml, proxies and company CA certificates, and what to check when the dependency list looks short.
---

# How do I scan a Java project that builds with Maven?

A Maven scan resolves the dependency tree by running Maven in a container, so it needs the same network access and credentials your own build has. Without them the result holds only what `pom.xml` writes down, and the scan still ends normally. This page covers what to set up and what to check.

## How do I run the scan?

In the desktop app or the web UI, add the project folder and run the scan. On the command line:

```bash
./scripts/bomlens.sh --project "MyApp" --version "1.0.0" --target ./my-maven-project --generate-only
```

On Windows, in PowerShell or a command prompt: `scripts\bomlens.bat --project MyApp --version 1.0.0 --target .\my-maven-project --generate-only`.

The first Java scan downloads a Java image of about 3.8 to 5.6 GB (see [Disk use and cleanup](../reference/docker-image.md#how-much-disk-do-the-images-take)). It stops before the download when the engine does not have that much free space plus 2 GB; `BOMLENS_SKIP_DISK_CHECK=1` scans anyway. Give the Docker engine about 4 GB of memory, or the build step can be killed and the result falls back to direct dependencies.

## What if the folder has both pom.xml and build.gradle?

By default such a folder is read as a Gradle project. To read it with Maven, use `--build-tool maven` (or `BOMLENS_BUILD_TOOL=maven`). In the web UI and the desktop app, a folder with both files shows the Build tool for Maven and Gradle files choice on the New scan form. The scan log names the tool it used, and the SBOM records it in `bomlens:build-tool-choice`. The two tools can resolve different sets of dependencies, so compare the component counts before you pick one.

## How do I activate a Maven profile or pass other Maven arguments?

Give them with `--maven-args` (or `BOMLENS_MAVEN_ARGS` in the environment):

```bash
./scripts/bomlens.sh --project MyApp --version 1.0.0 --maven-args "-Pprod -Dfoo=bar" --generate-only
```

The arguments are added to the ones BomLens passes to Maven itself and reach cdxgen's Maven runs and the Maven steps BomLens runs in the project. The one Maven that downloads a newer Maven outside the project does not get them (a `-pl` or `-P` names nothing there). The scan log shows each `-D` property by name only, because a value can be a secret. A profile that adds or removes dependencies changes the SBOM the same way. These are accepted: `-P` (`--activate-profiles`), `-pl` (`--projects`), `-am`, `-amd`, `-N`, `-D<name>[=<value>]` without a space or quote in the value, `-o`, `-U` and `-nsu`.

The scan stops before it starts, with a message that names the part to fix, when the value holds:

- a shell character such as `;`, `|`, `&`, `$`, a backtick, a quote, `<`, `>` or `*`. The value never goes through a shell;
- a goal or phase (`clean`, `install`) or any other option;
- `-s`, `-gs`, `-t`, `-f` or `-l`, because the scan sets Maven's settings, toolchains, pom and log itself (private repositories go through your settings file, see below);
- a `-D` name that moves a folder the scan manages: `maven.repo.local` and the other `maven.repo.*` names, `maven.home`, `settings.*` and `user.*`;
- a `-D` name that sets what the goals the scan runs write, skip or include: `mdep.*`, `cyclonedx.*`, `quarkus.dependency.sbom.*`, `quarkus.analytics.*`, `skip`, `includes`, `excludes`, `outputEncoding`, `outputFile`, `outputType`, `outputName`, `outputFormat`, `outputDirectory`, `outputAbsoluteArtifactFilename`, `appendOutput`, `artifact`, `schemaVersion`, `projectType`, `scope`, `verbose`, `tokens`, `sort`, `silent`, the scope filters (`includeScope`, `excludeScope`, `include*Scope`, `excludeTransitive`) and the include and exclude filters (`include*` and `exclude*` for types, classifiers, artifact ids and group ids, `excludeTestProject`, `includeLicenseText`, `includeBomSerialNumber`, `skipNotDeployed`). cdxgen puts your arguments after its own, so these would send the dependency list elsewhere or skip it. Ordinary project properties such as `-DskipTests` and `-Drevision=1.2` are accepted.

The value is checked before the scan looks for Docker, so the message appears even when no engine is running. A message never prints a `-D` value.

## Which Java version does a Maven scan use?

The Java 21 image, almost always. `java.version`, `maven.compiler.release`, `maven.compiler.source`, `maven.compiler.target` and a compiler plugin's `<release>`, `<source>` and `<target>` name the Java version the code is compiled for, not the JDK Maven itself runs on. Dependency resolution runs without them, so a project that compiles for Java 8 resolves on Java 21. A Java 8 image would break the Maven extensions and plugins that need Java 11 or later, and it is another download of 3.8 to 5.6 GB. A Maven build is not run again on another JDK if it fails, as a Gradle build is.

The image changes in two cases, both read from the root `pom.xml`:

- A compiler value above 21. The scan takes the smallest image with that JDK or a newer one: 25 gives the Java 25 image, 22 gives Java 24. The highest value counts.
- A Java version the build requires that Java 21 does not satisfy. These are the `<requireJavaVersion><version>` of the Maven Enforcer plugin (a bare version such as `17` is a minimum, so it admits 21; `[17,18)` does not) and the `<jdk><version>` of the Maven Toolchains plugin (a bare version means exactly that version). Both accept Maven version ranges, with exclusive bounds and unions (`[11,17),[21,)`). The scan takes an image whose JDK every such requirement admits and that is not below the compiler values, the one closest to 21 (the lower one on a tie). For the Enforcer an image JDK counts as a recent patch release of its version (`17.0.99` for Java 17), so `(,17]` does not admit the Java 17 image, while `(21,)` and `[21.0.5,)` admit Java 21. For the Toolchains plugin it counts as the version itself, as `toolchains.xml` lists it. `1.8` reads as 8.

The images are the ones in the [Java (Gradle) table](../reference/ecosystems.md#java-gradle). A scan that moves off Java 21 prints an `[INFO]` line, such as `The Maven build (pom.xml) asks for Java [17,18); using the cdxgen Java 17 image.` When no image fits, or a requirement cannot be read, the scan stays on Java 21 and says so in one `[INFO]` line. `${property}` values of the same pom are resolved. `CDXGEN_JAVA_IMAGE` still wins.

Only the root `pom.xml` is read: not its parent POM, its modules or its profiles. The Enforcer and Toolchains plugins count only when they are in `<build><plugins>`; a plugin that is only in `<pluginManagement>` is not active. The compiler values count from both places, and only for the `maven-compiler-plugin`. A folder with both `pom.xml` and `build.gradle` is read as Gradle (see above), so its pom is not consulted unless you choose `--build-tool maven`. In a multi-module build, put the requirement in the root pom or name the image yourself. A Java toolchain declared by a Gradle build in the same folder is read first.

## How do I scan a multi-module build?

Scan the top-level folder, the one whose `pom.xml` is the parent POM and lists the `<modules>`. A module that depends on another module of the same build (`web` on `core`, say) is read from the build itself, so the scan needs no repository that holds `core`. The scan does not build the modules, so the log notes that it did not fetch the jars of those modules, and the result is still graded complete.

A module folder scanned on its own lacks its parent POM, which sits one folder up (Maven's default `<relativePath>` is `../pom.xml`). Unless a repository holds that parent, Maven cannot read the module, and the SBOM lists only the dependencies written in the module's `pom.xml`. The log says `pom.xml names the parent POM ... outside the scanned folder`, and the completeness result is partial with the fix: scan the top-level folder.

## Can it find libraries in jars that carry no metadata?

A jar that was renamed, repackaged into a war or copied without its `pom.properties` names nothing. With a database of class fingerprints, BomLens compares the classes in jar, war and ear files (including the jars nested inside them) with the classes of published releases and lists the libraries it finds. This is off by default, and no database is published: you build one from the libraries you want to look for.

The result is candidate detection only. It says a library is present, gives the versions as a list of candidates, and no vulnerability is matched from it. A component carries a `version` only when exactly one candidate is left and nothing casts doubt on it. See [Artifacts](../reference/artifacts.md#libraries-found-from-class-fingerprints) for what is recorded.

To build a database, list every release of each library in a tab-separated file with the header line `groupId`, `artifactId`, `version`, `released`, then run two steps:

```bash
python3 docker/lib/javafp.py fetch --releases releases.tsv --cache ./jfp-cache
python3 docker/lib/javafp.py index --releases releases.tsv --cache ./jfp-cache --out java-fingerprints.db
```

`fetch` downloads each jar from Maven Central (change it with `--repository`), with four downloads at a time (`--workers` changes it) and three retries per jar (`--retries`), and keeps the fingerprints in the cache, so a later run downloads only the releases you added. `--keep-jars` keeps the jars too. `index` writes the database. Versions are reported only for a library whose releases were all fetched.

Then name the database in the scan:

```bash
BOMLENS_JAVA_FINGERPRINT_DB=./java-fingerprints.db ./scripts/bomlens.sh --project "MyApp" --version "1.0.0" --target ./app.war --generate-only
```

It applies to source, root filesystem, binary and firmware scans from the command line. It is not read by scans started from the web UI. A library is not added again when the SBOM already names it (by group and artifact name, or by name alone for a Java component with no group).

## Can it find more CVEs for older libraries?

`--deep-cve` also matches Maven components against the NVD by CPE, in the opt-in `bomlens-deep-cve` image, for advisories only the NVD lists. A finding matched by CPE is marked version-unverified unless `SECURITY_NVD_VERIFY=true` (it needs `NVD_API_KEY`) checks it against the NVD version range. See [Notice and security reports](reports.md#deep-cve-matching---deep-cve).

## Does my private repository work?

Yes, if the credentials are in your Maven settings. BomLens passes these files into the scan read-only, only the ones that exist, and never logs their contents:

| Tool | Files read from your home folder |
|------|----------------------------------|
| Maven | `.m2/settings.xml`, `.m2/settings-security.xml` |
| Gradle | `.gradle/gradle.properties`, `.gradle/init.gradle`, `.gradle/init.gradle.kts`, `.gradle/init.d/` |

The CLI, `--ui` and the desktop app all do this. The double-click `bomlens-ui.bat` does not pass these files or your Maven local repository, so on Windows use the desktop app or `bomlens.bat` when the build needs them. A `settings.xml` that holds your mirror address and server credentials is used as it is. If your passwords are encrypted, `settings-security.xml` must be next to it. A Maven scan logs `maven: using the mounted settings.xml` when it found one.

A project you have built on this machine resolves even when the scan cannot reach your repository. BomLens also mounts your Maven local repository read-only (the `<localRepository>` in `settings.xml`, else `~/.m2/repository`), and Maven reads it after BomLens's own repository without writing to it. When the repository Maven would download from does not answer, Maven runs offline (`-o`) and the log says so in one line. This needs Maven 3.9 or later; offline, a project's `mvnw` that runs an older Maven is replaced by the image's Maven. It also needs `maven-dependency-plugin` and Maven's plugin prefix data in your repository: if you have only run `mvn package`, or only used a Maven older than 3.9, run `mvn dependency:tree` once with Maven 3.9 or later first. Set `BOMLENS_MAVEN_USER_REPOSITORY=false` to leave it out. The details are in [Ecosystems](../reference/ecosystems.md#java-maven).

Three things to check when a private dependency is still missing:

- The mirror address in `settings.xml` must be reachable from inside a container. An address that only works through your VPN client or as `localhost` does not.
- A dependency that could not be downloaded appears in the scan log as `Could not find artifact ...`. When a dependency preparation step failed, the file `{Project}_{Version}_cdxgen.log` is kept next to the results.
- Compare the component count with what `mvn dependency:tree` shows on your machine. A far lower number means resolution failed.

## What if I am behind a proxy?

Image downloads are made by the Docker engine, so set the proxy in Docker Desktop or Rancher Desktop, not in your shell. Inside the scan, `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` from your environment are passed on. When the proxy inspects HTTPS and re-signs it with a company CA, give BomLens that CA as a PEM file:

```bash
SBOM_EXTRA_CA_CERTS=/path/to/company-ca.pem ./scripts/bomlens.sh --project MyApp --version 1.0.0 --target ./my-maven-project --generate-only
```

The file is added to the system store, Node.js and the Java trust store of the scan containers. A scan that fails with `PKIX path building failed` or `certificate signed by unknown authority` prints a `[WARN]` line that names this option. How to set it for the desktop app, `bomlens-ui.bat` and `bomlens.bat` is in [Company network](company-network.md#how-do-i-trust-my-company-ca). The CA also has to be trusted by Docker Desktop or Rancher Desktop for the image download itself.

For the full Maven behavior, such as test scope, parent POM licenses and Maven 3.10, see [Ecosystems](../reference/ecosystems.md#java-maven).
