#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-maven-build-env.sh: No-Docker checks for what a Maven source scan takes
# from its caller and from its pom.xml.
#
#   - BOMLENS_MAVEN_ARGS (--maven-args): which values are accepted and which
#     are refused, that the check in source-detect.sh (the CLI and the plan)
#     and the copy in build-prep.sh (stage 1) give the same answer, that the
#     CLI stops with a message that says what to fix, and that the accepted
#     arguments reach MAVEN_ARGS, MVN_ARGS and the jar fetch's command line
#     next to the ones build-prep.sh adds.
#   - The cdxgen Java image of a Maven project, from what its root
#     pom.xml asks for (maven_java_pick, _java_choose in source-detect.sh).
#
# The scan that shows a profile changing the SBOM needs the cdxgen image and
# the network; it is the "maven profile" part of tests/test-e2e.sh, on the
# fixture tests/fixtures/maven-profile.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
check() {  # <label> <got> <want>
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "got [$2], expected [$3]"; fi
}

unset CDXGEN_JAVA_IMAGE CDXGEN_IMAGE_PREFIX BOMLENS_INCLUDE_NON_SHIPPED BOMLENS_MAVEN_ARGS
# shellcheck source=../docker/lib/source-detect.sh
. "$LIB/source-detect.sh"

echo "== BOMLENS_MAVEN_ARGS: accepted and refused values =="
# build-prep.sh is mounted alone into stage 1, so it keeps its own copy of the
# check; both are run on every value and must agree.
sed -n '/^maven_args_problem() {$/,/^}$/p' "$LIB/build-prep.sh" > "$WORK/prep-check.sh"
[ -s "$WORK/prep-check.sh" ] || fail "could not extract maven_args_problem from build-prep.sh"
prep_problem() { sh -c '. "$1"; maven_args_problem "$2"' _ "$WORK/prep-check.sh" "$1"; }

accept() {  # <value>
    local a b
    a="$(maven_args_problem "$1")"; b="$(prep_problem "$1")"
    if [ -z "$a" ] && [ -z "$b" ]; then pass "accepted: $1"
    else fail "accepted: $1" "source-detect said [$a], build-prep said [$b]"; fi
}
refuse() {  # <value> <text the message holds>
    local a b
    a="$(maven_args_problem "$1")"; b="$(prep_problem "$1")"
    if [ -n "$a" ] && [ "$a" = "$b" ]; then
        case "$a" in *"$2"*) pass "refused: $1" ;; *) fail "refused: $1" "message [$a] lacks [$2]" ;; esac
    else fail "refused: $1" "source-detect said [$a], build-prep said [$b]"; fi
}
accept ""
accept "-Pprod"
accept "-P prod"
accept "-Pa,b,!c"
accept "-P-legacy"
accept "--activate-profiles prod"
accept "-Pprod -Dskip.tests=true -DskipFoo"
accept "-pl :core,app -am"
accept "-o -U -nsu"
accept "-Dmy.url=https://repo.example/x"
accept "  -Pprod   -Dfoo=bar  "
# The scan owns these.
refuse "-s /etc/maven/settings.xml" "refused"
refuse "-s/etc/maven/settings.xml" "refused"
refuse "--settings /x" "refused"
refuse "-gs /x" "refused"
refuse "-f other/pom.xml" "refused"
refuse "-t toolchains.xml" "refused"
refuse "-l build.log" "refused"
refuse "-Dmaven.repo.local=/tmp/repo" "-Dmaven.repo.local"
refuse "-Dmaven.repo.local.tail=/tmp/repo" "-Dmaven.repo.local.tail"
refuse "-Dsettings.security=/x" "-Dsettings.security"
refuse "-Dmaven.home=/x" "-Dmaven.home"
refuse "-Duser.home=/x" "-Duser.home"
# Shell syntax and everything else that is not a profile or a property.
refuse "-Pprod;id" "character"
refuse "-Pprod && id" "character"
refuse "-Pprod | id" "character"
refuse '-Pprod`id`' "character"
refuse '-Pprod$(id)' "character"
refuse '-Dx="a b"' "character"
refuse "-Dx='a'" "character"
refuse "-Pprod > out" "character"
refuse "-P*" "character"
refuse "-Pprod
-U" "character"
refuse "clean" "goals and phases"
refuse "-Pprod install" "argument 2 is not an option"
refuse "-X" "not accepted"
refuse "--fail-never" "not accepted"
refuse "-P" "needs a value"
refuse "-P -U" "needs a value"
refuse "-pl" "needs a value"
refuse "-D" "not accepted"
refuse "-D=x" "needs a property name"
refuse "-Dna@me=x" "character that is not allowed"
# Goals the scan runs write, format and skip through these (cdxgen appends the
# user's arguments after its own options, so they would win).
for n in mdep.skip mdep.outputFile mdep.copyPom mdep.useRepositoryLayout mdep.includeScope mdep.excludeTransitive \
    cyclonedx.skip cyclonedx.skipAttach cyclonedx.skipNotDeployed quarkus.dependency.sbom.schema-version quarkus.analytics.disabled \
    skip includes excludes outputEncoding \
    outputFile outputType outputName outputFormat outputDirectory outputAbsoluteArtifactFilename appendOutput artifact schemaVersion projectType \
    scope verbose tokens sort silent includeScope excludeScope includeCompileScope includeProvidedScope includeRuntimeScope includeSystemScope \
    includeTestScope excludeTransitive includeTypes excludeTypes includeClassifiers excludeClassifiers includeArtifactIds excludeArtifactIds \
    includeGroupIds excludeGroupIds excludeTestProject includeLicenseText includeBomSerialNumber skipNotDeployed; do
    refuse "-D$n=x" "-D$n"
    refuse "-D$n" "-D$n"
done
refuse "-Pprod -DoutputFile=/tmp/x" "-DoutputFile"
refuse "-Dmdep.skip=true" "-Dmdep.skip"
# Ordinary project properties stay.
accept "-DskipTests"
accept "-Drevision=1.2"
accept "-Dmaven.test.skip=true -DskipITs=true -Dsonar.host.url=https://s.example"
accept "-Dproject.build.outputTimestamp=2026-01-01 -DoutputTimestamp=1"
accept "-Dprofile.name=outputFile"
accept "-Dquarkus.profile=prod -Dquarkus.platform.version=3.15.1"
# A message never holds a -D value (it can be a secret).
refuse_quiet() {  # <value> <secret that must not appear in the message>
    local a b
    a="$(maven_args_problem "$1")"; b="$(prep_problem "$1")"
    case "$a$b" in *"$2"*) fail "no secret in the refusal of: $1" "[$a] [$b]" ;; *) [ -n "$a" ] && pass "no secret in the refusal of: $1" || fail "refused: $1" ;; esac
}
refuse_quiet "-Dpassword=hunter2 -s x" hunter2
refuse_quiet "-Dpassword=hunter2 clean" hunter2
refuse_quiet "-Dpassword=hunter2 -X" hunter2
refuse_quiet "-DoutputFile=hunter2" hunter2
refuse_quiet "-Dmaven.repo.local=hunter2" hunter2
refuse_quiet "-Dna@me=hunter2" hunter2
refuse_quiet "-D=hunter2" hunter2
refuse_quiet "-P -Dpassword=hunter2" hunter2
refuse_quiet "-Dpassword=hunter2 -pl" hunter2
refuse_quiet "-Dpassword=hunter2 --fail-never=hunter2" hunter2
refuse_quiet "-Dpassword=hunter2 -Pa;b" hunter2

echo "== the CLI stops on a refused value =="
mkdir -p "$WORK/cli"
printf '<project/>\n' > "$WORK/cli/pom.xml"
cli_refusal() {  # <label> <env assignment, or "env"> <value>
    local out rc
    out="$(cd "$WORK/cli" && env "$2" bash "$ROOT_DIR/scripts/bomlens.sh" --project p --version 1 --maven-args "$3" --generate-only 2>&1)"; rc=$?
    check "$1: --maven-args '$3' exits 1" "$rc" "1"
    case "$out" in
        *"--maven-args (BOMLENS_MAVEN_ARGS) was not accepted:"*"Give profiles and properties only"*) pass "$1: the message names the option and what to give: $3" ;;
        *) fail "$1: the message names the option and what to give: $3" "$out" ;;
    esac
    case "$out" in *ocker*) fail "$1: no Docker message before the refusal: $3" "$out" ;; *) pass "$1: no Docker message before the refusal: $3" ;; esac
}
for v in 'a;b' '-s /etc/x' 'clean' '-Dmaven.repo.local=/x' '$(id)' '-DoutputFile=/tmp/x' '-Dmdep.skip=true'; do
    cli_refusal "engine as it is" "X_UNUSED=1" "$v"
    # The value is checked before anything that needs Docker: with no engine
    # to reach, the user still sees the refusal and not a Docker error.
    cli_refusal "no engine" "DOCKER_HOST=unix://$WORK/no-such-docker.sock" "$v"
done
out="$(cd "$WORK/cli" && DOCKER_HOST="unix://$WORK/no-such-docker.sock" bash "$ROOT_DIR/scripts/bomlens.sh" --project p --version 1 --maven-args '-Dpassword=hunter2 clean' --generate-only 2>&1)"
case "$out" in *hunter2*) fail "the CLI message holds no -D value" "$out" ;; *) pass "the CLI message holds no -D value" ;; esac
out="$(cd "$WORK/cli" && DOCKER_HOST="unix://$WORK/no-such-docker.sock" BOMLENS_MAVEN_ARGS='-Pa;b' bash "$ROOT_DIR/scripts/bomlens.sh" --project p --version 1 --generate-only 2>&1)"; rc=$?
check "BOMLENS_MAVEN_ARGS in the environment is refused the same way" "$rc" "1"
case "$out" in *"was not accepted:"*) pass "and says why, with no engine" ;; *) fail "environment refusal message" "$out" ;; esac
case "$(bash "$ROOT_DIR/scripts/bomlens.sh" --help 2>&1)" in
    *"--maven-args <args>"*) pass "--help lists --maven-args" ;; *) fail "--help lists --maven-args" ;; esac

echo "== the plan stops on a refused value =="
mkdir -p "$WORK/plan-src" "$WORK/plan-out"
printf '<project/>\n' > "$WORK/plan-src/pom.xml"
out="$(BOMLENS_MAVEN_ARGS='-Pa;b' bash "$LIB/make-plan.sh" "$WORK/plan-src" "$WORK/plan-out" x_bom.json 2>&1)"; rc=$?
check "make-plan.sh exits 1 for a refused value" "$rc" "1"
case "$out" in *"[plan] BOMLENS_MAVEN_ARGS was not accepted:"*) pass "make-plan.sh says why" ;; *) fail "make-plan.sh says why" "$out" ;; esac
[ ! -e "$WORK/plan-out/bomlens-plan.json" ] && pass "no plan is written" || fail "a plan was written for a refused value"

echo "== the accepted arguments reach every Maven build-prep.sh runs =="
# The block that reads BOMLENS_MAVEN_ARGS, run on its own: it must put the
# arguments in MAVEN_ARGS and MVN_ARGS beside what the mounted settings add,
# and leave MAVEN_USER_ARGS for the jar fetch's command line.
{
    echo 'log() { echo "[build-prep] $*"; }'
    sed -n '/^maven_args_problem() {$/,/^}$/p' "$LIB/build-prep.sh"
    sed -n '/^MAVEN_USER_ARGS=""$/,/^fi$/p' "$LIB/build-prep.sh"
    echo 'echo "ARGS=$MAVEN_ARGS"; echo "MVN=$MVN_ARGS"; echo "USER=$MAVEN_USER_ARGS"; echo "NOUSER=$MAVEN_ARGS_NO_USER"'
} > "$WORK/prep-block.sh"
run_block() {  # <BOMLENS_MAVEN_ARGS> [MAVEN_ARGS] [MVN_ARGS]
    BOMLENS_MAVEN_ARGS="$1" MAVEN_ARGS="${2:-}" MVN_ARGS="${3:-}" sh "$WORK/prep-block.sh" 2>&1
}
out="$(run_block "-Pextra  -Dfoo=bar" "-s /s.xml" "-s /s.xml")"
case "$out" in *"ARGS=-s /s.xml -Pextra -Dfoo=bar"*) pass "MAVEN_ARGS keeps the earlier arguments and adds the user's" ;; *) fail "MAVEN_ARGS" "$out" ;; esac
case "$out" in *"MVN=-s /s.xml -Pextra -Dfoo=bar"*) pass "MVN_ARGS (cdxgen's Maven) gets them too" ;; *) fail "MVN_ARGS" "$out" ;; esac
case "$out" in *"USER=-Pextra -Dfoo=bar"*) pass "MAVEN_USER_ARGS holds them for the jar fetch" ;; *) fail "MAVEN_USER_ARGS" "$out" ;; esac
case "$out" in *"extra arguments from BOMLENS_MAVEN_ARGS: -Pextra -Dfoo ("*) pass "the log line says what was added, -D by name only" ;; *) fail "log line" "$out" ;; esac
out="$(run_block "-Pextra -Dtoken=hunter2 -Dx=a=b -DskipTests")"
log_lines="$(printf '%s\n' "$out" | grep '^\[build-prep\]')"
case "$log_lines" in *hunter2*|*"a=b"*) fail "the log holds no -D value" "$log_lines" ;; *"-Pextra -Dtoken -Dx -DskipTests"*) pass "the log holds no -D value" ;; *) fail "the log line" "$log_lines" ;; esac
case "$out" in *"USER=-Pextra -Dtoken=hunter2 -Dx=a=b -DskipTests"*) pass "the value itself still reaches Maven" ;; *) fail "the value reaches Maven" "$out" ;; esac
case "$(run_block "-Pa -Dtoken=hunter2 clean")" in *hunter2*) fail "a refusal logged by stage 1 holds no -D value" ;; *) pass "a refusal logged by stage 1 holds no -D value" ;; esac
out="$(run_block "-Pa;b")"
case "$out" in *"WARN: BOMLENS_MAVEN_ARGS is refused and not used"*"USER="*) pass "stage 1 drops a refused value and says so" ;; *) fail "stage 1 refused value" "$out" ;; esac
printf '%s\n' "$out" | grep -qx 'ARGS=' && printf '%s\n' "$out" | grep -qx 'MVN=' \
    && pass "nothing of a refused value reaches MAVEN_ARGS or MVN_ARGS" || fail "a refused value reached MAVEN_ARGS" "$out"
case "$(run_block "-o")" in *"ARGS=-o"*) pass "-o in the arguments is seen by the offline check (it reads MAVEN_ARGS)" ;; *) fail "-o" ;; esac
grep -q 'run_supervised_timeout "\$PREP_TIMEOUT_DEFAULT" "\$@" -q -B --fail-never \$MAVEN_SETTINGS_ARGS \$MAVEN_USER_ARGS' "$LIB/build-prep.sh" \
    && pass "the jar fetch's command line carries MAVEN_USER_ARGS (an older mvnw ignores MAVEN_ARGS)" \
    || fail "the jar fetch's command line does not carry MAVEN_USER_ARGS"
case " $BUILD_PREP_ENV_NAMES " in *" BOMLENS_MAVEN_ARGS "*) pass "BOMLENS_MAVEN_ARGS is passed to stage 1" ;; *) fail "BOMLENS_MAVEN_ARGS is not in BUILD_PREP_ENV_NAMES" ;; esac
grep -q '"BOMLENS_MAVEN_ARGS"' "$ROOT_DIR/runner/src/bomlens_runner/plan.py" \
    && pass "the runner lets stage 1 ask for BOMLENS_MAVEN_ARGS" || fail "plan.py does not list BOMLENS_MAVEN_ARGS"

# The Maven that fetches a newer Maven runs outside the project, where a
# user's -pl or -P names nothing and would fail it: it gets no user argument,
# on its command line or in MAVEN_ARGS, and keeps the settings arguments.
{
    echo 'log() { echo "[build-prep] $*"; }'
    echo 'run_supervised_timeout() { shift; "$@"; }'
    echo 'sha512_tool() { echo sha512sum; }'
    echo 'maven_offline() { return 1; }'
    echo 'curl() { return 1; }'
    sed -n '/^maven_fetch_fallback() {$/,/^}$/p' "$LIB/build-prep.sh"
    sed -n '/^maven_args_problem() {$/,/^}$/p' "$LIB/build-prep.sh"
    sed -n '/^MAVEN_USER_ARGS=""$/,/^fi$/p' "$LIB/build-prep.sh"
    echo 'MAVEN_SETTINGS_ARGS="-s /s.xml"; MAVEN_ARGS="${MAVEN_ARGS:+$MAVEN_ARGS }$MAVEN_SETTINGS_ARGS"'
    echo 'MAVEN_DEPENDENCY_PLUGIN=dep:plugin; MAVEN_FALLBACK_VERSION=9.9.9; MAVEN_FALLBACK_URL=none; MAVEN_FALLBACK_SHA512=0; PREP_TIMEOUT_DEFAULT=5'
    echo 'maven_fetch_fallback || true'
} > "$WORK/prep-fallback.sh"
mkdir -p "$WORK/fakebin" "$WORK/fakehome"
cat > "$WORK/fakebin/mvn" <<'MVN'
#!/bin/sh
echo "cwd=$(pwd)" >> "$FAKE_MVN_LOG"
echo "MAVEN_ARGS=${MAVEN_ARGS:-}" >> "$FAKE_MVN_LOG"
echo "ARGV=$*" >> "$FAKE_MVN_LOG"
MVN
chmod +x "$WORK/fakebin/mvn"
rm -f "$WORK/mvn-calls.log"
(cd "$WORK/cli" && PATH="$WORK/fakebin:$PATH" HOME="$WORK/fakehome" FAKE_MVN_LOG="$WORK/mvn-calls.log" \
    BOMLENS_MAVEN_ARGS="-pl :core -Pextra -Dfoo=bar" MAVEN_ARGS="-B" MVN_ARGS="" sh "$WORK/prep-fallback.sh" >/dev/null 2>&1)
calls="$(cat "$WORK/mvn-calls.log" 2>/dev/null)"
case "$calls" in *"ARGV="*) pass "the fallback ran its Maven" ;; *) fail "the fallback did not run mvn" "$calls" ;; esac
case "$calls" in *"-pl"*|*"-Pextra"*|*"-Dfoo"*) fail "the fallback's Maven got a user argument" "$calls" ;; *) pass "the fallback's Maven gets no user argument, on its command line or in MAVEN_ARGS" ;; esac
case "$calls" in *"ARGV="*"-s /s.xml"*) pass "and keeps the settings arguments" ;; *) fail "the fallback lost the settings arguments" "$calls" ;; esac
case "$calls" in *"cwd=$WORK/cli"*) fail "the fallback ran inside the project" "$calls" ;; *) pass "and runs outside the project" ;; esac
case "$calls" in *"MAVEN_ARGS=-B"*) pass "the caller's own MAVEN_ARGS is kept" ;; *) fail "the caller's MAVEN_ARGS was lost" "$calls" ;; esac

echo "== the Java image of a Maven project =="
IMG="ghcr.io/cdxgen"
img_of() { img_for_lang java "$WORK/proj"; }
pom() {  # pom <properties xml> [<build xml> [<extra xml>]]: a root pom.xml
    rm -rf "${WORK:?}/proj" && mkdir -p "$WORK/proj"
    printf '<project xmlns="http://maven.apache.org/POM/4.0.0">\n<modelVersion>4.0.0</modelVersion>\n<groupId>x</groupId><artifactId>y</artifactId><version>1</version>\n<properties>%s</properties>\n<build>%s</build>\n%s\n</project>\n' \
        "$1" "${2:-}" "${3:-}" > "$WORK/proj/pom.xml"
}
want() {  # <description> <jdk>: the image chosen for $WORK/proj
    local name
    case "$2" in 11|17) name="cdxgen-java$2" ;; *) name="cdxgen-temurin-java$2" ;; esac
    check "$1" "$(img_of)" "$IMG/$name:$CDXGEN_TAG"
}
note_has() {  # <description> <text>
    case "$(java_image_note "$WORK/proj")" in *"$2"*) pass "$1" ;; *) fail "$1" "note: $(java_image_note "$WORK/proj")" ;; esac
}
quiet() {  # <description>: the image is Java 21 and the scan prints no note
    want "$1" 21
    [ -z "$(java_image_note "$WORK/proj")" ] && pass "$1: no note" || fail "$1: prints a note" "$(java_image_note "$WORK/proj")"
}
enforcer() {  # <version text>: a build section with the enforcer's requireJavaVersion
    printf '<plugins><plugin><artifactId>maven-enforcer-plugin</artifactId><executions><execution><configuration><rules><requireJavaVersion><version>%s</version></requireJavaVersion></rules></configuration></execution></executions></plugin></plugins>' "$1"
}
toolchain() {  # <version text>: a build section with the toolchains plugin's jdk
    printf '<plugins><plugin><artifactId>maven-toolchains-plugin</artifactId><configuration><toolchains><jdk><version>%s</version></jdk></toolchains></configuration></plugin></plugins>' "$1"
}
# The compiler values name the bytecode target, not the JDK Maven runs on.
pom '<maven.compiler.source>1.8</maven.compiler.source><maven.compiler.target>1.8</maven.compiler.target>'
quiet "source/target 1.8 stays on Java 21"
pom '<maven.compiler.release>11</maven.compiler.release>'
quiet "maven.compiler.release 11 stays on Java 21"
pom '<maven.compiler.release>17</maven.compiler.release>'
quiet "maven.compiler.release 17 stays on Java 21"
pom '<java.version>1.8</java.version>'
quiet "java.version 1.8 stays on Java 21"
pom '<java.version>17</java.version>'
quiet "java.version 17 stays on Java 21"
pom '' '<plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><source>8</source><target>8</target></configuration></plugin></plugins>'
quiet "a plugin's <source>/<target> 8 stays on Java 21"
pom '<jdk.level>11</jdk.level>' '<plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><release>${jdk.level}</release></configuration></plugin></plugins>'
quiet "a plugin <release> given as a property (11) stays on Java 21"
# Above 21 the compiler needs a newer JDK than Maven's default.
pom '<maven.compiler.release>25</maven.compiler.release>'
want "release 25 goes to the Java 25 image" 25
note_has "and the note says Maven asked for it" "The Maven build (pom.xml) asks for Java 25; using the cdxgen Java 25 image."
pom '<java.version>22</java.version>'
want "java.version 22 takes the next image up (24)" 24
pom '' '<plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><release>24</release></configuration></plugin></plugins>'
want "a plugin <release> 24 goes to the Java 24 image" 24
pom '<maven.compiler.release>30</maven.compiler.release>'
want "a release above every image (30) keeps the Java 21 image" 21
note_has "and the note says no image fits it" "No cdxgen Java image fits what the Maven build (pom.xml) asks for (release 30); using the cdxgen Java 21 image."
# The enforcer's requireJavaVersion: a bare version is a minimum, else a range.
pom '' "$(enforcer '17')"
quiet "enforcer 17 (a minimum) admits 21"
pom '' "$(enforcer '[17,)')"
quiet "enforcer [17,) admits 21"
pom '' "$(enforcer '1.8')"
quiet "enforcer 1.8 (a minimum) admits 21"
pom '' "$(enforcer '[17,18)')"
want "enforcer [17,18) goes to the Java 17 image" 17
note_has "and the note says what asked" "The Maven build (pom.xml) asks for Java [17,18); using the cdxgen Java 17 image."
pom '' "$(enforcer '[1.8,9)')"
want "enforcer [1.8,9) goes to the Java 8 image" 8
# An image JDK J is the version J.0.99 for the enforcer, a recent patch release.
pom '' "$(enforcer '(,17]')"
want "enforcer (,17] does not admit the Java 17 image (17.0.99 is above 17); Java 11 is the closest that fits" 11
pom '' "$(enforcer '(,17.0.99]')"
want "enforcer (,17.0.99] admits the Java 17 image" 17
pom '' "$(enforcer '(21,)')"
quiet "enforcer (21,) admits 21 (21.0.99 is above 21)"
pom '' "$(enforcer '[21.0.5,)')"
quiet "enforcer [21.0.5,) admits 21 (a recent patch)"
pom '' "$(enforcer '[17,17.0.5)')"
want "enforcer [17,17.0.5) admits no recent patch, so no image fits and Java 21 stays" 21
note_has "and says so" "No cdxgen Java image fits what the Maven build (pom.xml) asks for ([17,17.0.5)); using the cdxgen Java 21 image."
pom '' "$(enforcer '(,21)')"
want "enforcer (,21) excludes 21 and goes to the closest, Java 17" 17
pom '' "$(enforcer '[21]')"
want "enforcer [21] (exactly 21) is not met by 21.0.99 or any image, so Java 21 stays" 21
note_has "and says so" "asks for ([21]); using the cdxgen Java 21 image."
pom '' "$(enforcer '[11,17),[21,)')"
quiet "a union that admits 21 stays on Java 21"
pom '' "$(enforcer '[11,17),[24,)')"
want "a union that does not admit 21 takes the closest image it admits (24)" 24
pom '' "$(enforcer '[17,18),[25,)')"
want "a tie in distance from 21 takes the lower image (17)" 17
pom '' "$(enforcer '[ 17 , 18 )')"
want "blanks inside a range are ignored" 17
pom '' "$(enforcer '[22,23)')"
want "an unsatisfiable range keeps Java 21" 21
note_has "and says so in one line" "No cdxgen Java image fits what the Maven build (pom.xml) asks for ([22,23)); using the cdxgen Java 21 image."
pom '' "$(enforcer '(,17),(18,)')"
want "an exclusive bound: (,17),(18,) admits 21" 21
pom '' "$(enforcer 'abc')"
want "a version that cannot be parsed keeps Java 21" 21
note_has "and says so" "has a Java version requirement that cannot be read (abc); using the cdxgen Java 21 image."
pom '' "$(enforcer '[17')"
note_has "an unclosed range cannot be read" "cannot be read ([17)"
pom '' "$(enforcer '${undefined.version}')"
note_has "an undefined property in the version cannot be read" 'cannot be read (${undefined.version})'
pom '<min.java>[17,18)</min.java>' "$(enforcer '${min.java}')"
want "a version given as a property of the pom resolves" 17
# The toolchains plugin's jdk: a bare version is that version exactly.
pom '' "$(toolchain '17')"
want "toolchains jdk 17 (exactly 17) goes to the Java 17 image" 17
pom '' "$(toolchain '21')"
quiet "toolchains jdk 21 stays on Java 21"
pom '' "$(toolchain '1.8')"
want "toolchains jdk 1.8 goes to the Java 8 image" 8
pom '' "$(toolchain '[17,18)')"
want "toolchains jdk [17,18) goes to the Java 17 image" 17
pom '' "$(toolchain '[17,)')"
quiet "toolchains jdk [17,) admits 21"
pom '' "$(toolchain '22')"
want "toolchains jdk 22 (no image) keeps Java 21" 21
note_has "and says so" "No cdxgen Java image fits what the Maven build (pom.xml) asks for (22)"
# A compiler value and a requirement together.
pom '<maven.compiler.release>11</maven.compiler.release>' "$(enforcer '[17,18)')"
want "target 11 with enforcer [17,18) goes to Java 17" 17
pom '<maven.compiler.release>8</maven.compiler.release>' "$(enforcer '(,17.0.99]')"
want "target 8 with enforcer (,17.0.99] goes to Java 17 (the closest to 21)" 17
pom '<maven.compiler.release>18</maven.compiler.release>' "$(enforcer '(,17.0.99]')"
want "target 18 with enforcer (,17.0.99] fits no image and keeps Java 21" 21
note_has "and the note names both" "(,17.0.99], release 18)"
pom '<maven.compiler.release>25</maven.compiler.release>' "$(enforcer '[17,)')"
want "target 25 with enforcer [17,) goes to Java 25" 25
pom '<maven.compiler.release>25</maven.compiler.release>' "$(enforcer '[17,18)')"
want "target 25 with enforcer [17,18) fits no image and keeps Java 21" 21
pom '<maven.compiler.release>25</maven.compiler.release>' "$(toolchain '17')"
want "target 25 with toolchains jdk 17 fits no image and keeps Java 21" 21
pom '<maven.compiler.release>21</maven.compiler.release>'
quiet "release 21 stays on the Java 21 image"
pom '<note>nothing about Java</note>'
quiet "a pom that gives no Java release keeps the Java 21 image"
printf '<project/>\n' > "$WORK/proj/pom.xml"
want "an empty project element keeps the Java 21 image" 21
pom '<!-- <maven.compiler.release>25</maven.compiler.release> -->' "<!--
$(enforcer '[17,18)')
-->"
want "values inside XML comments are not read" 21
pom '<maven.compiler.release>${undefined.property}</maven.compiler.release>'
want "a property the pom does not define is not read" 21
pom '' '' '<profiles><profile><id>new</id><properties><maven.compiler.release>25</maven.compiler.release></properties><build>'"$(enforcer '[17,18)')"'</build></profile></profiles>'
want "a profile's own properties are not read (only the root pom's)" 21
# Only active plugins count: the enforcer and toolchains plugins in
# <pluginManagement> alone are not run; the compiler plugin's configuration
# counts from both places, and only for maven-compiler-plugin.
managed() { printf '<pluginManagement>%s</pluginManagement>' "$1"; }
pom '' "$(managed "$(enforcer '[17,18)')")"
quiet "an enforcer only in pluginManagement is not active"
pom '' "$(managed "$(toolchain '17')")"
quiet "a toolchains plugin only in pluginManagement is not active"
pom '' "$(enforcer '[17,18)')$(managed "$(enforcer '[11,12)')")"
want "an enforcer in plugins counts, the managed one does not" 17
pom '' "$(managed '<plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><release>25</release></configuration></plugin></plugins>')"
want "the compiler plugin's configuration counts from pluginManagement" 25
pom '' '<plugins><plugin><configuration><release>25</release></configuration><artifactId>maven-compiler-plugin</artifactId></plugin></plugins>'
want "the artifactId can come after the configuration" 25
pom '' '<plugins><plugin><artifactId>maven-compiler-plugin</artifactId><executions><execution><configuration><target>25</target></configuration></execution></executions></plugin></plugins>'
want "an execution's compiler configuration counts" 25
pom '' '<plugins><plugin><artifactId>maven-antrun-plugin</artifactId><configuration><target>25</target><source>25</source></configuration></plugin></plugins>'
quiet "another plugin's <target> and <source> are not compiler values"
pom '' '<plugins><plugin><artifactId>maven-javadoc-plugin</artifactId><configuration><release>25</release></configuration></plugin><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><release>11</release></configuration></plugin></plugins>'
quiet "only the compiler plugin's own value counts when plugins sit side by side"
pom '' '<plugins><plugin><artifactId>maven-compiler-plugin</artifactId><dependencies><dependency><artifactId>maven-antrun-plugin</artifactId></dependency></dependencies><configuration><release>25</release></configuration></plugin></plugins>'
want "a dependency's artifactId inside the plugin is not the plugin's" 25
# CDATA reads as its text.
pom '<maven.compiler.release><![CDATA[25]]></maven.compiler.release>'
want "<![CDATA[25]]> reads as 25" 25
pom '' "$(enforcer '<![CDATA[[17,18)]]>')"
want "a CDATA range reads as the range" 17
pom '' '<plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><release><![CDATA[ 24 ]]></release></configuration></plugin></plugins>'
want "CDATA with blanks reads as its text" 24
# A folder with a Gradle build and a pom.xml is read as Gradle unless
# BOMLENS_BUILD_TOOL=maven (build-prep.sh decides the same way).
pom '' "$(enforcer '[17,18)')"
printf 'plugins { id("java") }\n' > "$WORK/proj/build.gradle.kts"
want "pom.xml and build.gradle.kts: read as Gradle, the pom is not consulted" 21
BOMLENS_BUILD_TOOL=maven want "BOMLENS_BUILD_TOOL=maven consults the pom" 17
BOMLENS_BUILD_TOOL=gradle want "BOMLENS_BUILD_TOOL=gradle does not" 21
BOMLENS_BUILD_TOOL=auto want "BOMLENS_BUILD_TOOL=auto does not" 21
[ -z "$(java_image_note "$WORK/proj")" ] && pass "and prints no note" || fail "Gradle read prints a pom note"
case "$(BOMLENS_BUILD_TOOL=maven java_image_note "$WORK/proj")" in *"asks for Java [17,18)"*) pass "with maven the note is the Maven one" ;; *) fail "maven note" ;; esac
rm -f "$WORK/proj/build.gradle.kts"
printf "plugins { id 'java' }\n" > "$WORK/proj/build.gradle"
want "pom.xml and build.gradle: read as Gradle" 21
BOMLENS_BUILD_TOOL=maven want "build.gradle with BOMLENS_BUILD_TOOL=maven consults the pom" 17
rm -f "$WORK/proj/build.gradle"
want "the same pom alone is read" 17
pom '<maven.compiler.release>25</maven.compiler.release>' '' '<modules><module>app</module></modules>'
mkdir -p "$WORK/proj/app"
printf '<project><build>%s</build></project>\n' "$(enforcer '[17,18)')" > "$WORK/proj/app/pom.xml"
want "multi-module: the root pom decides (25), a module's own enforcer range is not read" 25
pom '<note>none</note>' '' '<modules><module>app</module></modules>'
mkdir -p "$WORK/proj/app"
printf '<project><build>%s</build></project>\n' "$(enforcer '[17,18)')" > "$WORK/proj/app/pom.xml"
want "multi-module: a root pom with no answer keeps Java 21 even if a module asks for 17" 21
pom '' "$(enforcer '[17,18)')"
check "CDXGEN_JAVA_IMAGE still wins over the pom" \
    "$(CDXGEN_JAVA_IMAGE=registry.example/jdk:1 img_for_lang java "$WORK/proj")" "registry.example/jdk:1"
check "the Java 11 image comes from CDXGEN_IMAGE_PREFIX too" \
    "$(CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ img_for_lang java "$WORK/proj")" "registry.example/mirror/cdxgen/cdxgen-java17:$CDXGEN_TAG"
check "without a scanned folder, java stays on the Java 21 image" "$(img_for_lang java)" "$IMG/cdxgen-temurin-java21:$CDXGEN_TAG"
# A Gradle toolchain is read first and Gradle behaves as before.
pom '' "$(enforcer '[11,12)')"
printf 'java { toolchain { languageVersion = JavaLanguageVersion.of(17) } }\n' > "$WORK/proj/build.gradle.kts"
want "a Gradle toolchain (17) is read before the pom (enforcer [11,12))" 17
note_has "and its note is the Gradle one" "The Gradle build declares a Java 17 toolchain"
rm -f "$WORK/proj/build.gradle.kts"
# A pom link is not followed.
pom '<note>x</note>'
printf '<project><properties><maven.compiler.release>25</maven.compiler.release></properties></project>\n' > "$WORK/real.xml"
rm -f "$WORK/proj/pom.xml"; ln -s "$WORK/real.xml" "$WORK/proj/pom.xml"
want "a pom.xml that is a symbolic link is not read" 21

echo ""
echo "maven build env tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
