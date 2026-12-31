#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# normalize-sbom.sh — make a CycloneDX SBOM deterministic (byte-stable).
#
# Usage: normalize-sbom.sh <sbom.json> [--stable]
#   (no flag)  sort components only (stable ordering, timestamps preserved)
#   --stable   also pin metadata.timestamp and drop random serialNumber so that
#              identical inputs produce byte-identical output (CI diff / reproducibility)
set -e

SBOM="$1"
# The container's scan mode (the MODE environment variable entrypoint.sh runs
# under), read before $MODE below is reused for this script's own flag.
SCAN_MODE="${MODE:-}"
MODE="${2:-}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -z "$SBOM" ] || [ ! -f "$SBOM" ]; then
    echo "[normalize] SBOM file not found: $SBOM" >&2
    exit 1
fi

if ! jq empty "$SBOM" 2>/dev/null; then
    echo "[normalize] WARN: $SBOM is not valid JSON; skipping normalization" >&2
    exit 0
fi

TMP="$(mktemp)"

# Always: coerce a missing/null components field to an empty array. cdxgen emits
# components:null when it cannot resolve any component (e.g. a swift tree with no
# Package.resolved), which is spec-invalid — CycloneDX requires components to be an
# array. Apply this first so every later step receives an array.
NULL_FIX='(.components) |= (if type=="array" then . else [] end)'

# Always, first: a value of a received document without the CycloneDX shape
# (a metadata, root component or components entry that is not an object, or a
# properties, licenses or hashes value that is not a list of objects) is left
# out (received-shape.jq), so every later step reads objects and lists there.
# The log names each value and where it was. A well-formed document is
# unchanged.
SHAPE_DEF="$(cat "$SCRIPT_DIR/received-shape.jq")
"
SHAPE_NOTE="$(jq -r "$SHAPE_DEF"'shape_note' "$SBOM" 2>/dev/null)" || SHAPE_NOTE=""
[ -z "$SHAPE_NOTE" ] || echo "[normalize] WARN: $SHAPE_NOTE" >&2

# Always: take the user and password out of a URL in any string of the SBOM
# (scheme://user:password@host/ becomes scheme://host/). A lock file or a
# registry setting can carry them, and they would be copied into purls,
# externalReferences and properties. http, https and ftp lose any user part
# (a token alone is a credential there); other schemes lose it only when it
# has a password, so git+ssh://git@host/ stays. The percent-encoded form in a
# purl repository_url qualifier is handled too.
URL_CRED_FIX='walk(if type=="string" and (contains("@") or contains("%40")) then
    gsub("(?<s>(?i:https?|ftp)://)[^/?#\\s]+@"; .s)
    | gsub("(?<s>[A-Za-z][A-Za-z0-9+.-]*://)[^/?#\\s:@]+:[^/?#\\s]*@"; .s)
    | gsub("(?<s>(?i:https?)%3A%2F%2F)(?:(?!%2F)[^/\\s@])+%40"; .s)
    else . end)'

# Always: drop empty file components. syft's SPDX->CycloneDX conversion turns each
# SPDX file entry into a CycloneDX component of type "file" with NO name and NO
# purl — an unidentifiable noise row (no CVE match, no license, no attribution).
# A supplier SPDX with a large file section (e.g. a 5804-package rootfs SBOM)
# inflates the component set with thousands of these (~5956 on one real input),
# skewing the NOTICE component count and the UI inventory. Drop only components
# that are BOTH a file AND carry neither name nor purl — real packages (which
# always have a name or purl) and named file components are untouched.
DROP_EMPTY_FILES='(.components) |= (if type=="array" then map(select((.type != "file") or ((.name // "") != "") or ((.purl // "") != ""))) else . end)'

# Always: drop the file entry syft writes for a binary it identified. A binary
# found by its signature (syft:package:type=binary) comes with a second component
# of type "file" for the same path, with no purl and no version, so the binary is
# listed twice and the copy can never be matched. Drop a nameless-identity file
# component whose path ends where one of a binary package's location paths ends
# (the two paths are written from different roots), and move its hashes to the
# package when that package has none and this is its only such file.
BINARY_FILE_DEDUP='(if (.components | type) == "array" then
    def _same($a; $b): ($a | ltrimstr("/")) as $x | ($b | ltrimstr("/")) as $y
        | $x != "" and $y != "" and ($x == $y or ($x | endswith("/" + $y)) or ($y | endswith("/" + $x)));
    def _base: split("/") | last;
    def _isbin: any((.properties // [])[]; .name == "syft:package:type" and .value == "binary");
    def _locs: [ (.properties // [])[] | select((.name // "") | test("^syft:location:[0-9]+:path$")) | .value ]
        + [ (.evidence.occurrences // [])[] | .location // empty ];
    def _isfile: .type == "file" and ((.purl // "") == "") and ((.version // "") == "") and ((.name // "") != "");
    # Paths that end the same way share their last segment, so the binary
    # packages are indexed by the last segment of each location once, and a
    # file entry is compared only with the few binaries filed under its own
    # name. Comparing every file with every component made a 60,000-component
    # root filesystem take hours.
    .components as $all
    | [ range(0; $all | length) | select($all[.] | _isbin) ] as $binIdx
    | (reduce $binIdx[] as $i ({}; reduce ($all[$i] | _locs[]) as $p (.;
          ($p | _base) as $k | .[$k] = ((.[$k] // []) + [$i])))) as $byBase
    | [ range(0; $all | length) as $i | $all[$i] | select(_isfile) | .name as $n
        | [ ($byBase[$n | _base] // [])[] | . as $b | select(any($all[$b] | _locs[]; _same(.; $n))) ] | unique
        | select(length > 0) | {i: $i, owners: .} ] as $dups
    | if ($dups | length) == 0 then . else
        (reduce $dups[] as $d ({}; .[$d.i | tostring] = true)) as $dropIdx
        | (reduce $dups[] as $d ({}; reduce $d.owners[] as $b (.; .[$b | tostring] = ((.[$b | tostring] // []) + [$d.i])))) as $mineOf
        | (reduce $dups[] as $d ({}; ($all[$d.i]["bom-ref"] // null) as $r | if $r then .[$r] = true else . end)) as $refs
        | .components = [ range(0; $all | length) as $i | $all[$i]
            | if $dropIdx[$i | tostring] then empty
              elif _isbin and ((.hashes // []) | length) == 0 then
                  ($mineOf[$i | tostring] // []) as $mine
                  | if ($mine | length) == 1 and (($all[$mine[0]].hashes // []) | length) > 0
                    then .hashes = $all[$mine[0]].hashes else . end
              else . end ]
        | if (.dependencies | type) == "array" then
            .dependencies |= [ .[] | select($refs[.ref // ""] | not)
                | if (.dependsOn | type) == "array" then .dependsOn |= map(select($refs[.] | not)) else . end ]
          else . end
      end
  else . end)'

# Always: strip a redundant " : <version>" suffix a supplier SBOM sometimes bakes
# into the component name itself (observed in supplier-provided SPDX input,
# e.g. PackageName "uuid : 3.4.0" with PackageVersionInfo "3.4.0" — the same
# value twice, once as the real .version field and once appended to .name).
# Trivy's SBOM scanner keys its npm/pypi/go vulnerability matchers off the
# component name, not just purl; a name of "uuid : 3.4.0" instead of "uuid"
# makes every CVE for that package invisible to `trivy sbom` even though the
# purl and version are both correct. Only strip when the trailing segment
# after " : " is an EXACT match for .version — a coincidental colon in a real
# name (e.g. "Bouncy Castle: C# API") won't match unless it happens to equal
# the version string too, so this can't misfire on legitimate names.
NAME_VERSION_DEDUP='(.components) |= (if type=="array" then map(
    (.name // "") as $n | (.version // "") as $v
    | if ($n != "" and $v != "" and ($n | test(" : "))) then
        ($n | split(" : ")) as $parts
        | if ($parts[-1:] | first) == $v and ($parts | length) > 1 then
            .name = ($parts[0:-1] | join(" : "))
          else . end
      else . end
  ) else . end)'

# Always: drop .NET Framework base assemblies read from packages.config or a
# Reference element. They ship with the framework and are not NuGet packages, but
# the reader lists them as pkg:nuget/System with no version, which then matches
# unrelated advisories and cannot be resolved. Closed name list, and only an
# entry with no version at all: a System.* package that has a version is a real
# NuGet package and stays. Names that are also real NuGet packages (System.Net.Http,
# System.IO.Compression, System.Management, System.Security, Microsoft.CSharp)
# are left out of the list, since a versionless one may be a package whose version
# the reader could not fill in. Not applied to a supplier SBOM under analysis.
DOTNET_BASE_ASSEMBLIES='["System","System.Core","System.Data","System.Data.DataSetExtensions","System.Xml","System.Xml.Linq","System.Web","System.Drawing","System.Configuration","System.Numerics","System.Runtime.Serialization","System.ServiceModel","System.Transactions","System.Windows.Forms","System.Deployment","System.Messaging","System.EnterpriseServices"]'
DOTNET_BASE_FIX='(if (.components | type) == "array" then
    '"$DOTNET_BASE_ASSEMBLIES"' as $base
    | def _drop: (.purl // "") as $p | ((.version // "") == "")
        and ($p | test("^pkg:nuget/[^@?#]+@?$"))
        and (($p | sub("^pkg:nuget/"; "") | sub("@$"; "") | ascii_downcase) as $n | any($base[]; ascii_downcase == $n));
    ([ .components[] | select(_drop) | .["bom-ref"] // empty ]) as $refs
    | .components |= map(select(_drop | not))
    | if ($refs | length) > 0 and (.dependencies | type) == "array" then
        .dependencies |= [ .[] | select((.ref // "") as $r | $refs | index($r) | not)
            | if (.dependsOn | type) == "array" then .dependsOn |= map(select(. as $d | $refs | index($d) | not)) else . end ]
      else . end
  else . end)'

# A supplier SBOM under analysis (ANALYZE) is judged as delivered: a versionless
# entry there is a finding of the check, not something to tidy first.
if [ "$SCAN_MODE" = "ANALYZE" ]; then DOTNET_BASE_FIX='.'; fi

# Always: sort components deterministically by purl (fallback name@version).
SORT_FILTER='(.components) |= (if type=="array" then sort_by(.purl // ((.name // "") + "@" + (.version // ""))) else . end)'

# Always: surface the delivered filename as bsi:component:filename. BSI TR-03183-2
# section 5.2.2 (the CRA field guideline) makes the actual filename a required
# per-component field, and the conformance report scores it. syft already records
# where each component was found, in a syft:location:N:path property, but at a
# tool-specific key the conformance check does not read. Copy the basename of the
# first such path to the BSI-conventional key so a value we ALREADY have counts
# toward the field, instead of asking the user to add it by hand.
#
# The catch: syft's location path is where a component was FOUND, which equals the
# component's own file only for a real artifact (a scanned .so / .jar / .deb), not
# for a manifest-declared one — a GitHub Action found in ci.yml, an npm dep found
# in package-lock.json. Writing "ci.yml" as actions/checkout's filename would be a
# wrong value, not a measurement. So the basename is taken ONLY when it looks like
# a distributable artifact: it must end in a known artifact extension (optionally
# followed by a numeric soversion, e.g. libssl.so.3). A manifest path (.yml,
# package-lock.json, requirements.txt, pom.xml, …) has no such extension and is
# skipped, staying a review item rather than being filled with a guess. Scoped:
#   - only when no bsi:component:filename already exists (never overwrite);
#   - basename via the last "/"-segment (rindex), matching how syft writes paths;
#   - only when that basename matches ARTIFACT_EXT_RE.
#
# cdxgen has no location property at all, so the syft path above is a no-op for
# every cdxgen-backed source scan (Maven, npm, PyPI, ...). For those, fall back to
# building the filename from the purl instead, but only where the ecosystem's own
# packaging convention makes it a fact, not a guess:
#   - Maven: purl carries group/artifact/version/type explicitly, and the Maven
#     repository layout names the file <artifact>-<version>[-<classifier>].<type>
#     deterministically (type defaults to "jar" when the purl omits it). This is
#     the only cdxgen-sourced ecosystem currently covered.
#   - npm: an installed dependency is a directory (node_modules/<name>), not a
#     single file, so there is no filename to report and this stays unfilled.
#   - PyPI: a wheel's real filename encodes the platform/ABI tag (e.g.
#     "-cp311-cp311-manylinux...whl"), which the purl does not carry. Guessing
#     it would be a wrong value, so this stays unfilled too.
#   - Left unfilled here shows up as a genuine "source-unavailable" gap rather
#     than a fabricated one.
ARTIFACT_EXT_RE='\\.(jar|war|ear|aar|so|a|dll|dylib|deb|rpm|apk|whl|egg|gem|nupkg|tgz|crate|ko|node|pyd|exe|bin)(\\.[0-9]+)*$'
MAVEN_PURL_RE='^pkg:maven/[^/]+/[^@]+@[^?]+'
FILENAME_FILTER='(.components) |= (if type=="array" then map(
    if (.properties? // []) | any(.name == "bsi:component:filename") then .
    else ( [ (.properties? // [])[]
             | select((.name | type=="string") and (.name | test("^syft:location:[0-9]+:path$")))
             | .value ]
           | map(select(type=="string" and (. != "")))
           | (.[0] // "") ) as $p
      | if $p == "" then
          ( (.purl // "") ) as $purl
          | if ($purl | test("'"$MAVEN_PURL_RE"'")) then
              ($purl | capture("^pkg:maven/(?<grp>[^/]+)/(?<art>[^@]+)@(?<ver>[^?]+)(\\?(?<qs>.*))?$")) as $m
              | ( ( ($m.qs // "") | if test("(^|&)type=") then capture("(^|&)type=(?<t>[^&]+)").t else "jar" end ) ) as $ext
              # Maven repository layout inserts the classifier (sources, javadoc,
              # a shaded/uber-jar suffix, ...) between version and extension when
              # the artifact carries one: <artifact>-<version>-<classifier>.<type>.
              | ( ( ($m.qs // "") | if test("(^|&)classifier=") then ("-" + capture("(^|&)classifier=(?<c>[^&]+)").c) else "" end ) ) as $clf
              | .properties = ((.properties // []) + [{name:"bsi:component:filename", value: ($m.art + "-" + $m.ver + $clf + "." + $ext)}])
            else .
            end
        else ($p | (if test("/") then .[(rindex("/")+1):] else . end)) as $base
          | if ($base != "") and ($base | test("'"$ARTIFACT_EXT_RE"'"))
            then .properties = ((.properties // []) + [{name:"bsi:component:filename", value:$base}])
            else .
            end
        end
    end) else . end)'

# Python range-lower-bound de-duplication. For a requirements.txt range dep like
# `flask>=2.0`, cdxgen (after build-prep runs `pip install`) emits TWO components:
# the manifest range LOWER BOUND (Flask@2.0, evidence technique=manifest-analysis,
# carrying a cdx:pypi:versionSpecifiers property) AND the actually-installed version
# (Flask@3.1.3, technique=instrumentation, no specifier). The lower bound is a
# CONSTRAINT, not an installed artifact: it is orphaned from the dependency graph
# yet still gets CVE-matched, so the same package appears at two versions and the
# old lower bound draws phantom vulnerabilities. Drop the lower bound when an
# installed sibling (same name, no specifier) exists. Scoped to pkg:pypi so
# ecosystems where multiple versions of one package legitimately coexist
# (npm/maven diamond deps) are untouched; the $used graph guard keeps any component
# that is actually referenced. Also strips the dropped refs from the dependency graph.
# `UNKNOWN` is not a version. syft writes it where it recognised a component but
# could not read what release it is — a kernel module with no version in its
# modinfo, a Go binary built without module metadata. Carried through, it reads as
# an answer: the conformance check that measures name-and-version coverage counts
# the component as versioned, so a scan that knows the release of none of its 3,575
# kernel modules reports full coverage for them. Anything that compares versions
# has the same problem, since `UNKNOWN` compares as a string like any other.
#
# The field is removed and the component marked with the grade the rest of the
# pipeline already uses for this: present, version not established. Nothing is
# lost — the component still ships, and the identifiers it does carry (the purl
# and CPE never contain the placeholder) are untouched.
UNKNOWN_VERSION_FIX='
(.components) |= (if type=="array" then map(
  if ((.version // "") | ascii_downcase) == "unknown"
  then del(.version)
       | (if any(.properties[]?; .name == "bomlens:evidenceGrade")
          then . else .properties = ((.properties // [])
            + [{name: "bomlens:evidenceGrade", value: "presence-only"}]) end)
  else . end)
else . end)'

# An OS package's epoch:version-release EVR string is not a version any language
# ecosystem's own manifest ever produces (semver, PEP 440, RubyGems, etc. have no
# digit-colon epoch prefix — a colon there is exclusively an rpm/dpkg convention).
# Seen in the wild on a package manager bundled inside a distro's runtime package
# (e.g. a Node.js RPM that also owns the npm CLI it ships): a directory-based
# catalog pass can misattribute the OWNING RPM's EVR to a component it identified
# by ITS OWN package.json/purl one directory below, so a component with a clean
# `pkg:npm/...` purl carries the runtime RPM's `1:20.19.5-1.module+el9...` as its
# .version instead of its own. Feeding that string to a vulnerability matcher is
# worse than feeding it nothing — it compares a real package against a version it
# never shipped, which can miss a genuine match or fabricate one. Scoped tightly:
# only a purl outside the OS package families (rpm/deb/apk/alpm, which legitimately
# use an epoch) with a version starting `<digits>:` triggers this — a real
# ecosystem version never takes that shape, so this cannot misfire on one. As with
# UNKNOWN above, the fabricated value is dropped rather than guessed at, and the
# raw string is kept in a property so the misattribution is auditable, not silent.
VERSION_EVR_CONTAMINATION_FIX='
(.components) |= (if type=="array" then map(
  (.version // "") as $v
  | (.purl // "") as $p
  | if ($v != "" and ($v | test("^[0-9]+:"))
        and $p != "" and ($p | test("^pkg:(rpm|deb|apk|alpm)/") | not))
    then
      del(.version)
      | .properties = (((.properties // []) | map(select(.name != "bomlens:versionContaminated")))
          + [{name: "bomlens:versionContaminated", value: $v}])
      | (if any(.properties[]?; .name == "bomlens:evidenceGrade")
         then . else .properties = ((.properties // [])
           + [{name: "bomlens:evidenceGrade", value: "presence-only"}]) end)
    else . end
) else . end)'

PYRANGE_DEDUP='
  ( [ .components[]?
      | select(((.purl // "") | startswith("pkg:pypi/"))
               and (((.properties // []) | any(.name=="cdx:pypi:versionSpecifiers")) | not))
      | (.name // "" | ascii_downcase) ] | unique ) as $installed
  | ( [ .dependencies[]? | (.ref, (.dependsOn[]?)) ] | unique ) as $used
  | ( [ .components[]?
        | select(((.purl // "") | startswith("pkg:pypi/"))
                 and ((.properties // []) | any(.name=="cdx:pypi:versionSpecifiers"))
                 and ((.name // "" | ascii_downcase) as $nm | ($installed | index($nm)) != null)
                 and ((.["bom-ref"] // .purl // "") as $r | ($used | index($r)) == null))
        | (.["bom-ref"] // .purl) ] | unique ) as $drop
  | .components |= map(select((.["bom-ref"] // .purl // "") as $r | ($drop | index($r)) == null))
  | (if (.dependencies|type)=="array" then
        .dependencies |= ( map(select((.ref // "") as $r | ($drop | index($r)) == null))
                           | map(.dependsOn |= (if type=="array" then map(select(. as $d | ($drop|index($d))==null)) else . end)) )
     else . end)'

# A requirements.txt line with no version (`flask`) leaves a second pypi entry
# besides the installed one (`flask@3.1.3`): the manifest entry has a purl and
# bom-ref without a version, no versionSpecifiers property and no place in the
# dependency graph. Once pip has installed the package, the installed entry says
# the same thing with the version, so the manifest entry is dropped. Names are
# compared the way PEP 503 does (case-insensitive, runs of - _ . are one). A
# versionless entry with no installed sibling stays, and so does one the graph
# refers to.
PYUNPINNED_DEDUP='
  def pep503: (. // "" | ascii_downcase | gsub("[-_.]+"; "-"));
  ( [ .components[]?
      | select(((.purl // "") | startswith("pkg:pypi/")) and ((.version // "") != ""))
      | (.name | pep503) ] | unique ) as $installed
  | ( [ .dependencies[]? | (.ref, (.dependsOn[]?)) ] | unique ) as $used
  | ( [ .components[]?
        | select(((.purl // "") | startswith("pkg:pypi/"))
                 and ((.version // "") == "")
                 and ((.name | pep503) as $nm | ($installed | index($nm)) != null)
                 and ((.["bom-ref"] // .purl // "") as $r | ($used | index($r)) == null))
        | (.["bom-ref"] // .purl) ] | unique ) as $drop
  | .components |= map(select((.["bom-ref"] // .purl // "") as $r | ($drop | index($r)) == null))'

# cdxgen can emit spec-invalid swift PURLs: pkg:swift REQUIRES a namespace
# (e.g. pkg:swift/github.com/apple/swift-log@1.0.0), but the root component and
# first-party modules come out as pkg:swift/<name>@<ver> with no namespace. A
# single invalid PURL on the root component makes strict parsers (Trivy) reject
# the WHOLE SBOM ("failed to parse PURL: namespace is required"), so the security
# scan silently produces an empty report. Drop only those invalid purls (the
# component name/version are retained); valid namespaced swift purls are untouched.
PURL_FIX='(.metadata.component) |= (if (has("purl") and (.purl|test("^pkg:swift/[^/]+@"))) then with_entries(select(.key!="purl")) else . end) | (.components) |= (if type=="array" then map(if (has("purl") and (.purl|test("^pkg:swift/[^/]+@"))) then with_entries(select(.key!="purl")) else . end) else . end)'

# cdxgen lists a resolved Swift package again from the import statements and
# from the checked-out copy's own Package.swift: a pkg:generic entry with no
# version, and a purl-less entry with version "unspecified". Both name a package
# that Package.resolved already gave a namespaced pkg:swift purl and (usually) a
# license, so they only inflate the count and lower the license and purl
# coverage. A component is dropped only when all of these hold: exactly one
# namespaced pkg:swift component has its name (two packages sharing a name in
# different namespaces make the match ambiguous, so nothing is dropped), it has
# no version, it has a bom-ref or purl to identify it, and it carries nothing but
# the bookkeeping properties cdxgen adds to such copies (no license, evidence,
# hashes, or other properties, which would mark a first-party target). Dependency
# edges of a dropped copy are merged into the kept package and every edge that
# named it points at the kept one. Platform modules (Foundation, XCTest) and the
# root are left alone.
SWIFT_DUP_FIX='def swift_ref: (.["bom-ref"] // .purl // "");
  def swift_ns: ((.purl // "") | test("^pkg:swift/[^/]+/"));
  ( [ .components[]? | select(swift_ns) ] | group_by(.name // "")
    | map(select(length == 1 and ((.[0].name // "") != "") and (.[0] | swift_ref) != "") | {((.[0].name)): (.[0] | swift_ref)})
    | add // {} ) as $keep
  | ( [ .components[]?
        | select( (swift_ns | not)
                  and (swift_ref != "")
                  and ((.name // "") as $n | $n != "" and $keep[$n] != null)
                  and (((.version // "") == "") or (.version == "unspecified"))
                  and (((.purl // "") == "") or (.purl == ("pkg:generic/" + .name)))
                  and ((.licenses // []) | length == 0)
                  and (.evidence == null)
                  and ((.hashes // []) | length == 0)
                  and ((.properties // []) | all(.name | test("^(cdx:swift:|internal:|cdx:license:|bomlens:licenseClass$)"))) )
        | {(swift_ref): $keep[.name]} ] | add // {} ) as $drop
  | if ($drop | length) == 0 then . else
      .components |= map(select(swift_ref as $r | ($drop | has($r)) | not))
      | (if (.dependencies|type)=="array" then
          .dependencies |= ( map(.ref as $r | .ref = ($drop[$r // ""] // $r)
                                 | .dependsOn = ((.dependsOn // []) | map($drop[.] // .)))
            | group_by(.ref)
            | map(.[0] + {dependsOn: (map(.dependsOn) | add | unique) })
            | map(.ref as $r | .dependsOn |= map(select(. != $r))) )
         else . end)
    end'

# Make vendored (SCANOSS-identified) components reachable by the security scan.
# SCANOSS labels C/C++ matches with pkg:github/<owner>/<repo> PURLs, which Trivy
# does NOT use for CVE matching — it matches OS/language PURLs and CPEs. Without a
# CPE these components are identified but carry no vulnerabilities, breaking the
# identify->CVE chain. For components SCANOSS already gave a cpe we leave it alone;
# otherwise we look the version-stripped PURL coordinate up in vendored-purl-map.json
# and synthesize a cpe:2.3 (NVD). Coordinates not in the map (niche libraries with
# no NVD record) keep their PURL and are simply identified, not vuln-matched.
#
# The version goes verbatim into the CPE's version field, so it MUST be CPE-safe:
# a `:` (field separator), space, or wildcard (`*`/`?`) in the version would shift
# or break the 13-field cpe:2.3 grammar and could make Trivy reject the whole SBOM
# (the same failure class as the swift-purl bug above). SCANOSS versions are
# attacker-influenceable (they come from the matched upstream), so only synthesize
# a CPE when the version matches a conservative token; otherwise leave the
# component identified-only (PURL kept, no CPE) rather than emit a malformed one.
VMAP_JSON='{}'
[ -f "$SCRIPT_DIR/vendored-purl-map.json" ] && VMAP_JSON=$(cat "$SCRIPT_DIR/vendored-purl-map.json")
VENDORED_CPE_FIX='(.components) |= (if type=="array" then map(
  if ( ((.properties // []) | map(select(.name=="bomlens:identifiedBy" and .value=="scanoss")) | length) > 0 )
     and (.cpe == null) and (.purl != null)
     and ((.version // "") | test("^[A-Za-z0-9][A-Za-z0-9_.+-]*$"))
  then
    ( .purl | split("@")[0] | split("?")[0] ) as $coord
    | ($vmap[$coord]) as $m
    | (if ($m != null)
        then . + { cpe: ("cpe:2.3:a:" + $m.cpe_vendor + ":" + $m.cpe_product + ":" + .version + ":*:*:*:*:*:*:*") }
        else . end)
  else . end
) else . end)'

# Make OS packages (deb/apk/rpm) matchable by the Trivy security scan. Distro
# advisories (Debian security tracker, Alpine secdb, RPM OVAL) are keyed by the
# SOURCE package name (libssl3 -> openssl), but Trivy only reads the source name
# from its own aquasecurity:trivy:SrcName property — it ignores the `upstream`
# purl qualifier syft emits, and it has no name fallback. On any third-party
# CycloneDX SBOM the OS result therefore comes out with the distro and packages
# fully recognized yet ZERO vulnerabilities, silently (verified against Trivy
# 0.70 and 0.72: distroless debian-12 image scan finds 42 CVEs, the same
# packages via syft SBOM find 0; adding SrcName restores all 42). Synthesize
# the Src* properties from the purl: source name from the `upstream` qualifier
# (percent-decoded; falls back to the package name — dpkg/apk omit the source
# field when it equals the binary name), source version from upstream's
# embedded `@version` when present, else the component version. deb splits
# [epoch:]version[-release] like dpkg; apk keeps the version whole; rpm parses
# the source-RPM filename (name-version-release.src.rpm). Components that
# already carry SrcName (Trivy-generated SBOMs via ANALYZE) are left untouched.
OS_SRC_FIX='
def hexnib: if . >= 97 then . - 87 else . - 48 end;
def pdecode: gsub("%(?<h>[0-9A-Fa-f]{2})"; (.h | ascii_downcase | explode | map(hexnib) | [.[0] * 16 + .[1]] | implode));
def vr_split: . as $v | ($v | rindex("-")) as $i
  | if $i == null then {v: $v, r: ""} else {v: $v[0:$i], r: $v[($i + 1):($v | length)]} end;
def epoch_split: if test("^[0-9]+:") then capture("^(?<e>[0-9]+):(?<rest>.*)$") else {e: null, rest: .} end;
def src_props($sn; $sv; $sr; $se):
  [{name: "aquasecurity:trivy:SrcName", value: $sn},
   {name: "aquasecurity:trivy:SrcVersion", value: $sv}]
  + (if ($sr // "") != "" then [{name: "aquasecurity:trivy:SrcRelease", value: $sr}] else [] end)
  + (if $se != null then [{name: "aquasecurity:trivy:SrcEpoch", value: $se}] else [] end);
(.components) |= (if type=="array" then map(
  (.purl // "") as $p
  | (($p | capture("^pkg:(?<t>deb|apk|rpm)/") | .t) // null) as $ptype
  | if ($ptype != null) and ((.name // "") != "") and ((.version // "") != "")
       and (((.properties // []) | any(.name == "aquasecurity:trivy:SrcName")) | not)
    then
      (($p | capture("[?&]upstream=(?<u>[^&#]+)") | .u | pdecode) // null) as $up
      | (($p | capture("[?&]epoch=(?<e>[0-9]+)") | .e) // null) as $qe
      | (if $ptype == "apk" then
           .properties = ((.properties // [])
             + src_props((if $up then ($up | split("@")[0]) else .name end); .version; ""; null))
         elif $ptype == "rpm" and ($up != null)
              and (($up | endswith(".src.rpm")) or ($up | endswith(".nosrc.rpm"))) then
           ($up | if endswith(".nosrc.rpm") then .[0:(length - 10)] else .[0:(length - 8)] end) as $srpm
           | ($srpm | vr_split) as $nv_r
           | ($nv_r.v | vr_split) as $n_v
           | if $nv_r.r != "" and $n_v.r != "" and $n_v.v != "" then
               .properties = ((.properties // []) + src_props($n_v.v; $n_v.r; $nv_r.r; $qe))
             else
               ((.version | epoch_split) as $es | ($es.rest | vr_split) as $vr
                | .properties = ((.properties // []) + src_props(.name; $vr.v; $vr.r; ($qe // $es.e))))
             end
         else
           (if $up then ($up | split("@")) else [.name] end) as $us
           | (($us[1] // .version) | epoch_split) as $es
           | ($es.rest | vr_split) as $vr
           | .properties = ((.properties // []) + src_props($us[0]; $vr.v; $vr.r; ($qe // $es.e)))
         end)
    else . end
) else . end)'

# OS package PURLs in the form Trivy and the purl-spec use (os-purl-form.jq):
# a deb epoch as a qualifier, apk distro as the bare release id, qualifiers
# sorted, and the syft `upstream` qualifier dropped from a component whose
# source package OS_SRC_FIX above has already kept in
# aquasecurity:trivy:SrcName (which is what Trivy matches on). A component
# without SrcName (nested, or with no version) keeps its upstream. Applied to
# every deb, rpm and apk PURL in the document.
OS_PURL_FORM="$(cat "$SCRIPT_DIR/os-purl-form.jq")"'
(.. | objects | select((.purl? | type) == "string" and (.purl | test("^pkg:(deb|rpm|apk)/"; "i"))))
  |= ((if (.properties | type) == "array"
       then any(.properties[]; type == "object" and .name == "aquasecurity:trivy:SrcName")
       else false end) as $src
      | .purl |= os_purl_form($src))'

# Fill component.supplier from what the generator already read out of the
# package's own metadata, and from nothing else. CycloneDX's supplier is the
# organisation or person that supplied the component; cdxgen and syft put the
# same answer in other fields: publisher (a Maven POM's <organization>, an npm
# package's publisher), authors[] (PyPI, RubyGems, Composer author metadata) or
# the legacy author string. Taken in that order, the first one present becomes
# supplier.name. Every "<...>" is dropped, and so is a "(...)" or "[...]" that
# holds only an email address or a URL (the email and URL of an npm-style
# "Name <email> (url)"); other brackets, as in "Example (Holdings), Inc.", stay.
# An unclosed "(" followed by an email or URL is dropped to the end. An email
# address or a URL (http://, https://, ftp://, www.) anywhere else is dropped
# too, so "Alice <a@x.org>, Bob <b@y.org>" reads "Alice, Bob", "Jane Doe
# jane@example.org" reads "Jane Doe", and a value that is only an email address
# or only a URL is not used. Spaces around "," and ";" are tidied, and the
# separator is kept. Several author names are joined. bomlens:supplierSource names
# the field it came from. A component that already has a supplier is never
# touched, and one with none of these fields stays without a supplier: a name
# is never derived from a purl namespace, a download URL or a guess. Nested
# components[].components get the same rule.
#
# Not applied to distribution and firmware packages (pkg:deb, pkg:rpm, pkg:apk,
# pkg:alpm, pkg:opkg, pkg:generic) or an operating-system component: syft puts
# the package's Maintainer in publisher, which is usually one person's name
# rather than who supplied the package, and the distribution is not guessed in
# its place. Not applied to a supplier's own SBOM (ANALYZE), a document under
# review whose supplier fields are left as the supplier wrote them, or to a
# merge of SBOMs (MERGE), whose inputs were each normalized when they were made.
SUPPLIER_FIX='(
  def supplier_clean:
    if type == "string" then
      "[^\\s,;<>()\\[\\]]" as $t
      | "(?:\($t)+@\($t)+\\.\($t)+|\\b(?:https?|ftp)://\($t)*|\\bwww\\.\($t)+)" as $addr
      | gsub("<[^>]*>"; "") | gsub("<[^>]*$"; "")
      | gsub("\\(\\s*" + $addr + "\\s*\\)"; ""; "i")
      | gsub("\\[\\s*" + $addr + "\\s*\\]"; ""; "i")
      | gsub("\\(\\s*" + $addr + "[^)]*$"; ""; "i")
      | gsub($addr; ""; "i")
      | gsub("\\(\\s*\\)|\\[\\s*\\]"; "")
      | gsub("\\s+"; " ")
      | [ scan("[^,;]*[,;]?") | select(. != "")
          | {t: (sub("[,;]$"; "") | sub("^ +"; "") | sub(" +$"; "")),
             s: (if test("[,;]$") then .[-1:] else "" end)}
          | select(.t != "") ]
      | . as $p
      | [ range(0; $p | length) as $i
          | $p[$i].t + (if $i < ($p | length) - 1 then $p[$i].s + " " else "" end) ]
      | join("")
    else "" end;
  def supplier_fill:
    if type == "array" then map(
      (if (.supplier // {}) != {}
          or ((.purl // "") | type == "string" and test("^pkg:(deb|rpm|apk|alpm|opkg|generic)/"))
          or (.type == "operating-system")
       then .
       else
         ((.publisher // "") | supplier_clean) as $pub
         | ([ (.authors // [])[]? | (.name? // "") | supplier_clean | select(. != "") ]
             | reduce .[] as $a ([]; if any(.[]; ascii_downcase == ($a | ascii_downcase)) then . else . + [$a] end)) as $auth
         | ((.author // "") | supplier_clean) as $legacy
         | (if $pub != "" then [$pub, "publisher"]
            elif ($auth | length) > 0 then [($auth | join(", ")), "authors"]
            elif $legacy != "" then [$legacy, "author"]
            else null end) as $pick
         | if $pick == null then .
           else .supplier = {name: $pick[0]}
             | .properties = (((.properties // []) | map(select(.name != "bomlens:supplierSource")))
                 + [{name: "bomlens:supplierSource", value: $pick[1]}])
           end
       end)
      | (if (.components | type) == "array" then .components |= supplier_fill else . end)
    ) else . end;
  .components |= supplier_fill
)'
case "$SCAN_MODE" in
    ANALYZE|MERGE) SUPPLIER_FIX='.' ;;
esac

# Always: normalize component license aliases to SPDX ids. cdxgen records some
# licenses as non-SPDX free text ("Expat license", "Apache License 2.0"); the v1.3
# web UI surfaces (license filter, distribution card, dependency tree) read these
# raw, so the same license splits into several buckets. normalize() (shared with
# generate-notice.sh) maps only recognized aliases — a non-alias string and a
# valid-but-wrong upstream id (e.g. cdxgen mislabeling a package 0BSD) are left
# as-is rather than guessed. Free text that maps to a single SPDX id is promoted
# from .license.name / .expression to a proper .license.id; the source url is kept.
# When the name is an explicit placeholder (cdxgen's Go resolver emits "CUSTOM"
# for any LICENSE file that deviates from its template, e.g. pflag's
# two-copyright-line BSD-3-Clause) and the entry carries the license text, the
# text itself is classified by clause wording (identify_license_text). The
# embedded text is kept as the evidence for the promotion; the stale
# cdx:license:* properties describing the unidentified state are dropped, same
# as the name-alias promotion drops them.
NORMALIZE_DEF="$(cat "$SCRIPT_DIR/spdx-normalize.jq")"
# The license steps below (LICENSE_FIX, LICENSE_REVIEW_FIX, LICENSE_CLASS_FIX,
# LICENSE_CONFLICT_FIX) read every component at any depth: a component nested
# under another one (a received SBOM, a merge, a container or firmware layer)
# has its license normalized, flagged for review, classified and judged like a
# top-level one, as enrich-cpe.sh and
# enrich-malicious.sh walk components. Only an array .components is descended
# into, and a non-object entry is left as it is.
EACH_COMPONENT_DEF='def each_component_any_depth(f):
    if type == "array"
    then map(if type != "object" then .
             else (f | if (.components | type) == "array" then .components |= each_component_any_depth(f) else . end)
             end)
    else . end;'
LICENSE_FIX='(.components) |= each_component_any_depth(
  if (.licenses|type)=="array" then
    .licenses |= map(
      if (has("expression") and (.expression|type)=="string") then
        (normalize(.expression)) as $n |
        (if $n == .expression then .
         elif ($n | test("\\s")) then {expression:$n}
         else {license:{id:$n}} end)
      elif ((.license|type)=="object" and (.license.id == null) and ((.license.name // null) != null)) then
        (normalize(.license.name)) as $en |
        if ($en != .license.name) and ($en | test("\\s")) then {expression:$en}
        else
        .license |= (normalize(.name) as $n |
          if $n != .name then ({id:$n} + (if .url then {url:.url} else {} end))
          elif (.name | test("^(custom|unknown|noassertion)$"; "i"))
               and ((.text.content // "") != "") then
            (identify_license_text(.text.content)) as $tid |
            (if $tid != "" then
               ({id:$tid} + (if .url then {url:.url} else {} end) + {text:.text})
             else . end)
          else . end)
        end
      else . end
    )
  else . end
)'

# Tag components whose declared license needs human review (AI behavioral-use /
# non-commercial / no-derivatives, or a proprietary or commercial license) with a bomlens:licenseReview property, so the web UI can badge
# them from structural data. Uses the SAME classifier as the NOTICE's review
# section (license-flags.jq), so badge and notice never disagree. Runs after
# LICENSE_FIX so normalized .license.id is in place; permissive/copyleft are not
# flagged (license_flag returns "" → no property added).
LICENSE_FLAGS_DEF="$(cat "$SCRIPT_DIR/license-flags.jq")"
LICENSE_REVIEW_FIX='(.components) |= each_component_any_depth(
  ([ (.licenses // [])[] | (.license.id // .license.name // .expression // "") | license_flag(.) ]
    | map(select(. != "")) | (.[0] // "")) as $flag
  | if $flag != "" then
      .properties = (((.properties // []) | map(select(.name != "bomlens:licenseReview")))
        + [{name:"bomlens:licenseReview", value:$flag}])
    else . end
)'

# Stamp every component with its copyleft-strength class as a
# bomlens:licenseClass property (network-copyleft / strong-copyleft /
# weak-copyleft / permissive / uncategorized), using the SAME classifier the
# web UI computes from (license-flags.jq mirrors licenses.ts), so the SBOM a
# supplier submits, the risk report and the UI badge never disagree. When a
# component carries several licenses the strongest class wins (licenses.ts
# TIER_RANK precedence); no license info means "uncategorized", never
# permissive. Runs after LICENSE_FIX so normalized .license.id is in place.
# Any previous bomlens:licenseClass is replaced and the property is appended
# at a fixed position, so re-runs and --byte-stable output stay byte-identical.
# Orthogonal to bomlens:licenseReview: a component can carry both.
LICENSE_CLASS_FIX='(.components) |= each_component_any_depth(
  .properties = (((.properties // []) | map(select(.name != "bomlens:licenseClass")))
    + [{name:"bomlens:licenseClass", value: component_license_class}])
)'

# In an iOS project (Swift Package Manager or CocoaPods components present) the
# gems a Gemfile.lock lists are the build tooling (fastlane, cocoapods, xcodeproj
# and what they pull in), not code that ships in the app. Mark them
# bomlens:dependency-role=build-tool so a report can keep them apart from the
# app's own dependencies. Nothing is dropped, and a project with no Swift or
# CocoaPods component is left alone: a Ruby gem there is an ordinary dependency.
BUILD_TOOL_FIX='(([ (.components // [])[] | (.purl // "") | select(test("^pkg:(swift|cocoapods)/")) ] | length) > 0) as $ios
  | if $ios and ((.components | type) == "array") then (.components) |= map(
      if ((.purl // "") | test("^pkg:gem/")) then
        .properties = (((.properties // []) | map(select(.name != "bomlens:dependency-role")))
          + [{name:"bomlens:dependency-role", value:"build-tool"}])
      else . end)
    else . end'

# Stamp each component with how its license sits against the project's OUTBOUND
# license (bomlens:licenseConflict + :why), using the rules in license-compat.json.
# Unlike licenseClass, which labels one component in isolation, a conflict only
# exists relative to what the project is distributed under — so this runs only
# when metadata.component carries a license (declared by the SBOM being analyzed,
# or set through PROJECT_LICENSE at scan time). With no outbound license nothing
# is stamped at all: an absent property means "not assessed", never "clean".
# Verdicts: compatible / conditional / incompatible / unknown. Advisory only —
# a documentation aid, not a legal determination.
# Properties are replaced and appended at a fixed position so re-runs and
# --byte-stable output stay byte-identical.
# Components nested in another component are stamped too, at any depth
# (each_component_any_depth above).
COMPAT_FILE="$SCRIPT_DIR/license-compat.json"
if [ -f "$COMPAT_FILE" ]; then
    COMPAT_JSON="$(cat "$COMPAT_FILE")"
else
    COMPAT_JSON='{}'
fi
LICENSE_CONFLICT_FIX='(
  ([ (.metadata.component.licenses // [])[]
     | (.license.id // .license.name // .expression // "") | select(. != "") ] | first // "") as $outbound
  | if $outbound == "" or ($compat.matrix == null) then .
    else (.components) |= each_component_any_depth(
      (component_license_conflict($outbound; $compat)) as $c
      | .properties = (((.properties // [])
          | map(select(.name != "bomlens:licenseConflict" and .name != "bomlens:licenseConflict:why")))
          + [{name:"bomlens:licenseConflict", value: $c.verdict},
             {name:"bomlens:licenseConflict:why", value: $c.why}])
    )
    end)'

if [ "$MODE" = "--stable" ]; then
    # Reproducible build: pin every timestamp (metadata + annotations + tools),
    # drop random serial number. cdxgen also embeds a human-readable build date
    # inside metadata annotations — normalize that to keep output byte-stable.
    # cdxgen further leaks the random name of the temp virtualenv it builds to
    # resolve python deps (cdxgen-venv-XXXXXX) into component evidence values, so
    # the same input yields a different byte stream each run; pin that suffix too.
    jq -S --argjson vmap "$VMAP_JSON" --argjson compat "$COMPAT_JSON" "
        ${LICENSE_FLAGS_DEF}
        ${NORMALIZE_DEF}
        ${SHAPE_DEF}
        ${EACH_COMPONENT_DEF}
        shape_view
        | ${NULL_FIX}
        | ${URL_CRED_FIX}
        | ${VERSION_EVR_CONTAMINATION_FIX}
        | ${DROP_EMPTY_FILES}
        | ${BINARY_FILE_DEDUP}
        | ${NAME_VERSION_DEDUP}
        | ${DOTNET_BASE_FIX}
        | ${PYRANGE_DEDUP}
        | ${PYUNPINNED_DEDUP}
        | ${SWIFT_DUP_FIX}
        | ${PURL_FIX}
        | ${VENDORED_CPE_FIX}
        | ${OS_SRC_FIX}
        | ${OS_PURL_FORM}
        | ${LICENSE_FIX}
        | ${LICENSE_REVIEW_FIX}
        | ${LICENSE_CLASS_FIX}
        | ${BUILD_TOOL_FIX}
        | ${LICENSE_CONFLICT_FIX}
        | ${SUPPLIER_FIX}
        | ${FILENAME_FILTER}
        | ${SORT_FILTER}
        | walk(if type==\"object\" and has(\"timestamp\") then .timestamp = \"1970-01-01T00:00:00Z\" else . end)
        | walk(if type==\"string\" then gsub(\"cdxgen-venv-[A-Za-z0-9]+\"; \"cdxgen-venv\") else . end)
        | (if (.annotations|type)==\"array\" then
              .annotations |= map(if (.text|type)==\"string\"
                  then .text |= gsub(\"created on [A-Za-z0-9, :]+ with cdxgen\"; \"created on (normalized) with cdxgen\")
                  else . end)
           else . end)
        | del(.serialNumber)
    " "$SBOM" > "$TMP"
else
    jq -S --argjson vmap "$VMAP_JSON" --argjson compat "$COMPAT_JSON" "${LICENSE_FLAGS_DEF} ${NORMALIZE_DEF} ${SHAPE_DEF} ${EACH_COMPONENT_DEF} shape_view | ${NULL_FIX} | ${URL_CRED_FIX} | ${UNKNOWN_VERSION_FIX} | ${VERSION_EVR_CONTAMINATION_FIX} | ${DROP_EMPTY_FILES} | ${BINARY_FILE_DEDUP} | ${NAME_VERSION_DEDUP} | ${DOTNET_BASE_FIX} | ${PYRANGE_DEDUP} | ${PYUNPINNED_DEDUP} | ${SWIFT_DUP_FIX} | ${PURL_FIX} | ${VENDORED_CPE_FIX} | ${OS_SRC_FIX} | ${OS_PURL_FORM} | ${LICENSE_FIX} | ${LICENSE_REVIEW_FIX} | ${LICENSE_CLASS_FIX} | ${BUILD_TOOL_FIX} | ${LICENSE_CONFLICT_FIX} | ${SUPPLIER_FIX} | ${FILENAME_FILTER} | ${SORT_FILTER}" "$SBOM" > "$TMP"
fi

# jq 1.8 writes the bare text <skipped: too deep> for anything nested deeper
# than it can print and still exits 0, which leaves a file that is not valid
# JSON. If the rewrite is not readable back, keep the document as it was.
if [ ! -s "$TMP" ] || ! jq empty "$TMP" >/dev/null 2>&1; then
    rm -f "$TMP"
    echo "[normalize] ERROR: $SBOM is nested deeper than jq can write (256 levels); normalization would have replaced the deep part with \"<skipped: too deep>\". The SBOM is left as it was." >&2
    exit 1
fi

mv "$TMP" "$SBOM"
echo "[normalize] normalized: $SBOM (mode=${MODE:-sort-only})"
