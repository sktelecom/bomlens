#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# enrich-maven-cpe.py — attach an NVD-matchable cpe:2.3 to maven components so a
# CPE-aware scanner (grype) can find their NVD-only CVEs.
#
# Usage: enrich-maven-cpe.py <sbom.json>   (CycloneDX JSON, edited in place)
#
# Why: maven libraries carry a PURL (pkg:maven/group/artifact@version) but no CPE.
# Trivy/OSV/grype match maven against GitHub Security Advisory, which lacks the
# NVD-only CVEs of older Apache libraries (pdfbox 1.8.7, poi 3.6, tomcat 7.0.50).
# Those CVEs live in NVD, keyed by CPE (e.g. cpe:2.3:a:apache:pdfbox). A scanner
# can only reach them if the component carries the right CPE. grype's own CPE
# generation is unusable here — it packs the whole coordinate into vendor:product
# ("org.apache.pdfbox:pdfbox"), which never matches NVD's "apache:pdfbox".
#
# What it does: derive vendor:product from the maven groupId and attach
# cpe:2.3:a:<vendor>:<product>:<version>. Two sources, accuracy first:
#   1. A curated map (MAVEN_CPE_MAP) for well-known groups whose CPE cannot be
#      derived mechanically — each entry verified against NVD. Spring is
#      vmware:spring_framework, Jackson's product is the artifact not the group
#      tail, org.json is stleary:json-java. Guessing these would inject wrong CVEs.
#   2. A reverse-domain rule for 2+ segment groups (vendor = 2nd segment,
#      product = last segment when it names the artifact's project, else the
#      artifactId): org.apache.pdfbox -> apache:pdfbox, com.google.guava ->
#      google:guava, org.apache.httpcomponents.client5/httpclient5 ->
#      apache:httpclient5. A single-segment group is map-only.
# Every maven component that ends up with a cpe also gets package-style
# candidates (vendor = groupId, product = artifactId, target_sw = maven), the
# shape recent NVD records use for maven packages. They go into
# bomlens:cpeAlternates next to the curated alternates; see package_cpes().
#
# A pre-existing cpe is left alone UNLESS it is a mechanical copy of the maven
# groupId/artifactId into vendor:product (some generators do this as a fallback
# when they have no real CPE dictionary match, e.g. "org.apache.pdfbox:pdfbox" or
# "com.zaxxer.HikariCP:HikariCP" -- the coordinate glued in verbatim, never a
# looked-up vendor). That narrow, structurally-certain shape is replaced by
# derive_cpe(); any other pre-existing cpe -- including one already set to a
# MAVEN_CPE_MAP vendor, which never has this shape -- is never touched. See
# _is_mechanical_maven_cpe(). Best-effort, idempotent, and a no-op when the SBOM
# has no maven components. Toggle: ENRICH_MAVEN_CPE (default on); the entrypoint
# skips it for AI SBOMs.
#
# A second mechanical shape covers multi-module projects (netty, istack, jna):
# the artifactId is "<last groupId segment>-<submodule>" (io.netty / netty-buffer)
# and some generators build vendor as "<groupId>.<submodule>" (io.netty.buffer) --
# still nothing but the coordinate glued back together, this time per submodule.
# Left as-is it defeats derive_cpe()'s umbrella cpe:2.3:a:netty:netty for every
# submodule, so NVD-only Netty CVEs (which NVD files once under netty:netty, not
# per submodule) never match. See _is_submodule_mechanical_cpe().
#
# NOTE: attaching the CPE is only half the path — a CPE-matching engine (grype
# with GRYPE_MATCH_JAVA_USING_CPES) must run to turn it into findings, and its
# results should be version-filtered against NVD to drop the loose-version
# false-positives grype emits on tomcat modules. Those live in the security step.
import json
import re
import sys

# Curated groupId -> (vendor, product_source) or (vendor, product_source,
# alternates). Verified against NVD. product_source: a literal string, or the
# sentinel "@artifact" meaning "use the component's artifactId as the product"
# (Jackson: fasterxml:jackson-databind).
#
# alternates, when present, is a tuple of extra (vendor, product_source) pairs
# for a project NVD has filed under more than one CPE vendor over its history
# -- a rename or corporate acquisition, where NVD keeps assigning the vendor
# current at each CVE's disclosure date rather than backfilling old ones to
# the new name. A CycloneDX component carries exactly one cpe field, so the
# primary entry above still drives that field; the alternates are attached
# separately (bomlens:cpeAlternates), and scan-nvd-cpe.py passes them to grype
# as extra CPEs of the same component (syft:cpe23 properties in a temporary
# copy of the SBOM), since a single cpe:2.3 string cannot express more than
# one vendor:product.
MAVEN_CPE_MAP = {
    "com.fasterxml.jackson.core": ("fasterxml", "@artifact"),
    "com.fasterxml.jackson.dataformat": ("fasterxml", "@artifact"),
    # Spring Framework spans three NVD CPE vendors across its corporate history
    # (SpringSource -> acquired by VMware in 2009 -> spun off as Pivotal in
    # 2013 -> reabsorbed into VMware in 2019); NVD assigns whichever vendor was
    # current at each CVE's disclosure date, never backfilling. Confirmed via
    # direct grype CPE lookups: springsource:spring_framework and
    # pivotal_software:spring_framework each carry CVEs vmware:spring_framework
    # alone does not.
    "org.springframework": ("vmware", "spring_framework", (
        ("pivotal_software", "spring_framework"),
        ("springsource", "spring_framework"),
    )),
    # Same split, minus the SpringSource-era name (verified absent).
    "org.springframework.security": ("vmware", "spring_security", (
        ("pivotal_software", "spring_security"),
    )),
    "org.springframework.boot": ("vmware", "spring_boot"),
    "commons-beanutils": ("apache", "commons_beanutils"),
    "commons-fileupload": ("apache", "commons_fileupload"),
    "commons-collections": ("apache", "commons_collections"),
    "org.json": ("stleary", "json-java"),
    # Jackson 3 moved to the tools.jackson.* groupIds; the project and its NVD
    # vendor (FasterXML) are unchanged, and the product is still the artifact.
    "tools.jackson": ("fasterxml", "@artifact"),
    # The generic rule (vendor = 2nd segment, product = last segment when the
    # artifactId starts with it, else the artifactId) only holds when NVD's own
    # CPE reuses those names. These groups
    # need an explicit override because NVD's product (or vendor) differs from
    # what the rule would derive — each verified against NVD's own cpeMatch
    # data, not guessed.
    "log4j": ("apache", "log4j"),  # single-segment group: the generic rule needs 2+ segments, so this old-style Log4j 1.x groupId gets no CPE without an override
    "org.apache.pdfbox": ("apache", "pdfbox"),  # fontbox, xmpbox, preflight are PDFBox subprojects that NVD files under apache:pdfbox (e.g. CVE-2018-8036 in fontbox's AFMParser); the rule would derive apache:fontbox
    "org.apache.sshd": ("apache", "mina_sshd"),  # rule would derive apache:sshd; NVD files it under mina_sshd
    "org.apache.xmlgraphics": ("apache", "batik"),  # rule would derive apache:xmlgraphics; this groupId is Batik's, and NVD's product is batik
    "com.h2database": ("h2database", "h2"),  # rule would derive h2database:h2database; NVD's product is h2 (the artifactId, not the groupId tail)
    "rhino": ("mozilla", "rhino"),  # single-segment group, map-only like log4j above
    "net.sourceforge.nekohtml": ("cyberneko_html_project", "cyberneko_html"),  # rule would derive sourceforge:nekohtml
    "org.owasp.antisamy": ("antisamy_project", "antisamy"),  # rule would derive owasp:antisamy
    "org.postgresql": ("postgresql", "postgresql_jdbc_driver"),  # rule would derive postgresql:postgresql
    "org.quartz-scheduler": ("softwareag", "quartz"),  # rule would derive quartz-scheduler:quartz-scheduler
    "org.codehaus.woodstox": ("fasterxml", "woodstox"),  # the pre-rename groupId; NVD files Woodstox CVEs under the current fasterxml vendor regardless of which groupId a given release used
    "org.xerial.snappy": ("xerial", "snappy-java"),  # rule would derive xerial:snappy; NVD's product is the artifactId snappy-java
    "com.mchange": ("mchange", "c3p0"),  # rule would derive mchange:mchange; NVD's product is the artifactId c3p0
    "io.opentelemetry.instrumentation": ("linuxfoundation", "opentelemetry_instrumentation_for_java"),  # rule would derive opentelemetry:instrumentation
    "io.undertow": ("redhat", "undertow"),  # rule would derive undertow:undertow; NVD files it under redhat
    "org.eclipse.angus": ("eclipse", "angus_mail"),  # rule would derive eclipse:angus (missing the _mail suffix NVD's product carries)
    "org.bouncycastle": ("bouncycastle", "bc-java"),  # the modern (post-rename) Bouncy Castle groupId; rule would derive bouncycastle:bouncycastle
    "bouncycastle": ("bouncycastle", "bouncy-castle-crypto-package"),  # the legacy (pre-rename) groupId, single-segment so map-only; covers releases up to 1.35, distinct from bc-java above
    # org.mortbay.jetty is Jetty's pre-Eclipse-Foundation groupId (6.x era).
    # The generic rule already derives mortbay:jetty correctly for it -- this
    # entry exists only to attach the eclipse:jetty alternate, since NVD filed
    # at least one Jetty 6.x CVE (CVE-2009-5045) under the current Eclipse
    # vendor even though the release predates the foundation's involvement.
    "org.mortbay.jetty": ("mortbay", "jetty", (
        ("eclipse", "jetty"),
    )),
    # org.apache.activemq is shared by two different NVD products: Artemis
    # (artifactIds prefixed "artemis-") and Classic ActiveMQ (everything
    # else -- activemq-client, activemq-broker, the legacy activeio-core,
    # etc.). The generic rule already derives apache:activemq correctly for
    # the Classic side; this entry exists only to route the artemis-*
    # artifacts to apache:artemis instead. See the artifact_prefix branch in
    # derive_cpe() -- "" is the fallback for every artifactId that matches no
    # more specific prefix. A value of None means "no curated entry for these
    # artifacts": they fall back to the generic rule.
    "org.apache.activemq": {
        "artemis-": ("apache", "artemis"),
        "": ("apache", "activemq"),
    },
    # tomcat-embed-core carries the embedded Tomcat server (connectors,
    # Catalina) that NVD files under apache:tomcat. The other embed artifacts
    # (tomcat-embed-el, -websocket, -jasper) are separate libraries, so they
    # get no curated entry (None) and fall back to the generic rule; most
    # Tomcat server CVEs do not apply to them.
    "org.apache.tomcat.embed": {
        "tomcat-embed-core": ("apache", "tomcat"),
        "": None,
    },
    # NVD files the Java library under apache:thrift, with the other language
    # bindings; the rule would derive apache:libthrift, which has no records.
    "org.apache.thrift": {
        "libthrift": ("apache", "thrift"),
        "": None,
    },
    # Spring Cloud projects are separate NVD products with their own version
    # lines. Without this entry the org.springframework prefix would match
    # their versions against Spring Framework's CVEs.
    "org.springframework.cloud": {
        "spring-cloud-config": ("vmware", "spring_cloud_config"),
        "spring-cloud-function": ("vmware", "spring_cloud_function"),
        "spring-cloud-gateway": ("vmware", "spring_cloud_gateway"),
        "spring-cloud-netflix": ("vmware", "spring_cloud_netflix"),
        "": None,
    },
}

# Versions with a CPE-unsafe shape are left alone: a ':' (cpe field separator),
# whitespace, or a wildcard would shift or break the 13-field cpe:2.3 grammar.
_CPE_SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")

# Splits a cpe:2.3 string on unescaped ':' (a field may carry an escaped '\:').
_CPE_FIELD_SPLIT = re.compile(r"(?<!\\):")
_CPE_UNESCAPE = re.compile(r"\\(.)")


def _cpe_vendor_product(cpe):
    """Return (vendor, product) from a cpe:2.3:a:vendor:product:... string, or
    None if it does not look like a well-formed cpe:2.3 URI."""
    parts = _CPE_FIELD_SPLIT.split(cpe)
    if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return parts[3], parts[4]


def _cpe_norm(s):
    """Undo cpe:2.3 backslash-escaping and lowercase, for text comparison."""
    return _CPE_UNESCAPE.sub(r"\1", s).lower()


def _is_mechanical_maven_cpe(cpe, group, artifact):
    """True when a pre-existing cpe's vendor:product is nothing but the maven
    groupId and/or artifactId copied in verbatim, e.g. vendor=<group> (the whole
    dotted string), vendor=<artifact>, or vendor=<group>+<artifact> concatenated
    -- always paired with product=<artifact>. That shape is a generator's
    fallback when it has no real CPE dictionary match, not a vendor lookup, so
    it carries no more information than an absent cpe and is safe to replace
    with derive_cpe(). Anything else (a real vendor token, however unusual) is
    left alone -- including any cpe already set to a MAVEN_CPE_MAP vendor, which
    by construction never has this shape.
    """
    parsed = _cpe_vendor_product(cpe)
    if not parsed:
        return False
    vendor, product = _cpe_norm(parsed[0]), _cpe_norm(parsed[1])
    na = _cpe_norm(artifact)
    if product != na:
        return False
    ng = _cpe_norm(group)
    return vendor in (ng, na, ng + "." + na, ng + na)


def _is_submodule_mechanical_cpe(cpe, group, artifact):
    """True when a pre-existing cpe's vendor is "<groupId>.<submodule>" and the
    artifactId is exactly "<last groupId segment>-<submodule>" -- e.g. group
    io.netty / artifact netty-buffer / vendor io.netty.buffer. Requires an exact
    reconstruction (last segment + "-" + submodule == artifactId), so a group
    whose last segment does not prefix the artifactId this way never matches.
    Distinct from _is_mechanical_maven_cpe(): that one is the whole
    groupId/artifactId glued in; this one is the groupId with the shared project
    prefix stripped from the artifactId's tail, applied per submodule. Left
    unmatched: extra classifier segments (netty-transport-native-epoll ->
    io.netty.transport-native-epoll.linux-x86_64) and dash-to-dot rewrites
    (swagger-core-jakarta -> io.swagger.core.v3.swagger-core.jakarta) -- both
    still mechanical, but not safe to reconstruct with one exact-match rule.
    """
    parsed = _cpe_vendor_product(cpe)
    if not parsed:
        return False
    vendor, product = _cpe_norm(parsed[0]), _cpe_norm(parsed[1])
    na = _cpe_norm(artifact)
    if product != na:
        return False
    ng = _cpe_norm(group)
    if not vendor.startswith(ng + "."):
        return False
    submodule = vendor[len(ng) + 1:]
    last_segment = ng.rsplit(".", 1)[-1]
    return na == last_segment + "-" + submodule


def _parse_maven(purl):
    """pkg:maven/<group>/<artifact>@<version> -> (group, artifact, version)."""
    m = re.match(r"pkg:maven/([^/]+)/([^@]+)@(.+)$", purl)
    if not m:
        return None
    group, artifact, version = m.group(1), m.group(2), m.group(3).split("?", 1)[0]
    return group, artifact, version


def _cpe_string(vendor, product, version, target_sw="*"):
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:{target_sw}:*:*"


# A groupId or artifactId used verbatim as a cpe:2.3 vendor/product. In the
# formatted-string binding '.', '-' and '_' stand unescaped next to letters and
# digits; anything else would need a backslash escape, so such a coordinate is
# left out of the package-style candidates rather than emitted half-escaped.
_CPE_SAFE_COORD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# groupId parents that are shared hosting namespaces, not a project: a parent
# candidate there (com.github, org.webjars, net.sourceforge) would be a vendor
# shared by unrelated projects, so it is not emitted.
_HOSTING_SEGMENTS = {"github", "gitlab", "bitbucket", "sourceforge", "webjars",
                     "googlecode", "codeberg", "sf", "jitpack"}


def _is_hosting_namespace(parent_parts):
    """True for a two-segment groupId parent whose second segment is a
    code-hosting or repackaging namespace (com.github, io.github, org.gitlab,
    net.sourceforge, org.webjars, com.googlecode)."""
    return len(parent_parts) == 2 and parent_parts[1] in _HOSTING_SEGMENTS


# At most this many package-style candidates per component: each one is an
# extra CPE grype searches, so the list stays short.
_MAX_PACKAGE_CPES = 2


def package_cpes(group, artifact, version):
    """Package-style cpe:2.3 candidates for a maven coordinate, the shape recent
    NVD records use for maven packages: vendor = the groupId, product = the
    artifactId, target_sw = maven, e.g.
    cpe:2.3:a:com.fasterxml.jackson.core:jackson-databind:<v>:*:*:*:*:maven:*:*.
    A second candidate uses the groupId's parent (org.xerial for
    org.xerial.snappy) when the groupId has 3+ segments and the parent is not
    a shared hosting namespace (com.github, org.webjars), since NVD sometimes
    files a package under a shorter groupId than the one it ships with.
    Lowercased like NVD's own CPEs. [] when the version or a coordinate cannot
    be written into a cpe:2.3 string unescaped."""
    if not _CPE_SAFE_VERSION.match(version):
        return []
    if not _CPE_SAFE_COORD.match(group) or not _CPE_SAFE_COORD.match(artifact):
        return []
    g, a = group.lower(), artifact.lower()
    vendors = [g]
    parts = g.split(".")
    if len(parts) >= 3 and not _is_hosting_namespace(parts[:-1]):
        vendors.append(".".join(parts[:-1]))
    return [_cpe_string(v, a, version, "maven") for v in vendors][:_MAX_PACKAGE_CPES]


def _segment_names_artifact(segment, artifact):
    """True when the groupId's last segment names the artifact's project: the
    artifactId starts with that segment (pdfbox / pdfbox-app, netty /
    netty-common, guava / guava, struts / struts2-core, derby / derbyclient).
    Then the segment is the project name NVD uses as product. Otherwise the
    segment is a packaging detail (client5 for httpclient5, core for
    jackson-databind, inject for guice) and the artifactId is the better
    product."""
    return artifact.lower().startswith(segment.lower())


def derive_cpe(purl):
    """Return (cpe, alt_cpes): an NVD-matchable cpe:2.3 string (or None if we
    cannot map it safely) and a list of additional cpe:2.3 strings for a
    project NVD splits across more than one CPE vendor (see MAVEN_CPE_MAP's
    alternates), followed by the package-style candidates of package_cpes().
    alt_cpes is always [] when derive_cpe returns None."""
    parsed = _parse_maven(purl)
    if not parsed:
        return None, []
    group, artifact, version = parsed
    if not _CPE_SAFE_VERSION.match(version):
        return None, []

    vendor = product = None
    alt_specs = ()
    # 1. Curated map (longest groupId prefix wins, so *.security beats *). These
    # override the generic rule where it is known wrong (spring -> vmware, Jackson
    # product = artifact, org.json -> stleary:json-java).
    curated = False
    for prefix in sorted(MAVEN_CPE_MAP, key=len, reverse=True):
        if group == prefix or group.startswith(prefix + "."):
            entry = MAVEN_CPE_MAP[prefix]
            if isinstance(entry, dict):
                # A groupId shared by more than one NVD product, split by
                # artifactId prefix (e.g. org.apache.activemq's artemis-*
                # artifacts vs everything else). Longest prefix wins; ""
                # is the catch-all for whatever matches no specific prefix.
                # None (or no matching prefix) falls back to the generic rule.
                entry = next((entry[art_prefix]
                              for art_prefix in sorted(entry, key=len, reverse=True)
                              if artifact.startswith(art_prefix)), None)
            if entry is not None:
                vendor, src = entry[0], entry[1]
                product = artifact if src == "@artifact" else src
                alt_specs = entry[2] if len(entry) > 2 else ()
                curated = True
            break
    if not curated:
        # 2. Generic reverse-domain rule for 2+ segment groups (parts[1]:parts[-1]):
        # org.apache.pdfbox -> apache:pdfbox, com.google.guava -> google:guava,
        # io.netty -> netty:netty (2-segment, where parts[1] == parts[-1]). A
        # vendor:product that does not exist in NVD (e.g. org.springframework ->
        # springframework:springframework) matches nothing, so that kind of wrong
        # guess costs only the missed CVEs; the curated map above overrides the
        # ones we know (spring -> vmware). A guess that hits a real but wrong
        # NVD product is not caught: the NVD version filter in scan-nvd-cpe.py
        # (opt-in, SECURITY_NVD_VERIFY) only drops matches whose version falls
        # outside the NVD range, so it cannot tell that the CVE belongs to a
        # different artifact of the same project. A single-segment group
        # (commons-fileupload) has no domain to split, so it is map-only.
        # The last segment is the product only when the artifactId starts with it
        # (_segment_names_artifact); otherwise it is a packaging detail
        # (org.apache.httpcomponents.client5 / httpclient5 would give
        # apache:client5) and the artifactId is used instead (apache:httpclient5).
        parts = group.split(".")
        if len(parts) >= 2:
            vendor, product = parts[1], parts[-1]
            if (artifact and _CPE_SAFE_COORD.match(artifact)
                    and not _segment_names_artifact(parts[-1], artifact)):
                product = artifact.lower()

    if not vendor or not product:
        return None, []
    alt_cpes = [
        _cpe_string(alt_vendor, artifact if alt_src == "@artifact" else alt_src, version)
        for alt_vendor, alt_src in alt_specs
    ]
    cpe = _cpe_string(vendor, product, version)
    for pkg_cpe in package_cpes(group, artifact, version):
        if pkg_cpe != cpe and pkg_cpe not in alt_cpes:
            alt_cpes.append(pkg_cpe)
    return cpe, alt_cpes


def enrich(path):
    try:
        with open(path) as f:
            doc = json.load(f)
    except (OSError, ValueError) as exc:
        print(f"[maven-cpe] WARN: could not read SBOM ({exc}); skipping", file=sys.stderr)
        return
    if doc.get("bomFormat") != "CycloneDX":
        return
    components = doc.get("components")
    if not isinstance(components, list):
        return

    n = 0
    for c in components:
        purl = c.get("purl", "")
        if not purl.startswith("pkg:maven/"):
            continue  # not maven
        if any(p.get("name") == "bomlens:identifiedBy" and p.get("value") == "java-class-fingerprint"
               for p in c.get("properties") or []):
            continue  # a candidate from class fingerprints is matched against nothing
        parsed = _parse_maven(purl)
        if not parsed:
            continue
        existing = c.get("cpe")
        cpe, alt_cpes = derive_cpe(purl)
        derived = False
        if not existing or (
            _is_mechanical_maven_cpe(existing, parsed[0], parsed[1])
            or _is_submodule_mechanical_cpe(existing, parsed[0], parsed[1])
        ):
            if not cpe:
                continue
            derived = True
        elif cpe != existing:
            # A real cpe is already present; never overwrite it. Only the
            # package-style candidates are added next to it, so the
            # package-style NVD records are still searched.
            cpe, alt_cpes = existing, package_cpes(*parsed)
        else:
            derived = True  # set by an earlier run of this script

        before = json.dumps(c, sort_keys=True)
        c["cpe"] = cpe
        props = [p for p in (c.get("properties") or [])
                 if p.get("name") not in ("bomlens:cpeSource", "bomlens:cpeAlternates")]
        if derived:
            props.append({"name": "bomlens:cpeSource", "value": "maven-groupid"})
        else:
            props.extend(p for p in (c.get("properties") or [])
                         if p.get("name") == "bomlens:cpeSource")
        if alt_cpes:
            # Extra cpe:2.3 strings the component itself cannot carry
            # (CycloneDX allows exactly one cpe), read back by scan-nvd-cpe.py
            # and searched by grype next to the primary cpe. See
            # MAVEN_CPE_MAP's alternates and package_cpes().
            props.append({"name": "bomlens:cpeAlternates", "value": json.dumps(alt_cpes)})
        if props:
            c["properties"] = props
        if json.dumps(c, sort_keys=True) != before:
            n += 1

    if n:
        with open(path, "w") as f:
            json.dump(doc, f, ensure_ascii=False)
        print(f"[maven-cpe] attached NVD-matchable cpe:2.3 candidates to {n} maven component(s) "
              f"for CPE-based CVE matching.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: enrich-maven-cpe.py <sbom.json>", file=sys.stderr)
        sys.exit(2)
    enrich(sys.argv[1])
