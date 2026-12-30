# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# vuln-coverage.jq - which components a vulnerability check can reach.
#
# Shared by match-cpe-index.sh (which components the bundled CPE index is asked
# about) and scan-security.sh (which components no check could reach), so the
# two never disagree about what the index covers. Prepended to a filter with
# "$(cat vuln-coverage.jq)", the way license-flags.jq is.

# A library found from class fingerprints only (javafp.py). Its versions are
# candidates, so no vulnerability is matched against it.
def vc_class_fingerprint:
  any(.properties[]?; type == "object" and .name == "bomlens:identifiedBy" and .value == "java-class-fingerprint");

# The purl type, lower-cased; "" when there is no purl.
def vc_purl_type:
  (.purl // "") | if startswith("pkg:") then (.[4:] | split("/")[0] | split("@")[0] | ascii_downcase) else "" end;

# The scanned artifact an image, binary or firmware scan keeps as a component
# under the product root (stamp-metadata.sh --keep-target). It is what was
# scanned, not a part of it: its contents are the other components. The mark
# is honoured only in a run that wrote it (sp_marks_target in source-project.jq).
def vc_scan_target:
  any(.properties[]?; .name == "bomlens:scan-target" and .value == "true")
  and ((.type // "") | IN("container", "firmware", "file", "device", "platform"))
  and (($ENV.MODE // "") | IN("IMAGE", "BINARY", "FIRMWARE", "MERGE"));

# A project of a multi-ecosystem source tree, kept as a component under the
# product root (stamp-metadata.sh, bomlens:source-project). It is the user's
# own project, not a package: its dependencies are the other components, and
# its name is often the scanned folder's, which a package registry may also
# hold. The mark is honoured only in this run's own source scan
# (sp_marks_trusted in source-project.jq). The input roots of a merge (bomlens:layerRoot) are not set aside here:
# one can be a delivered product with a purl of its own, which is checked.
def vc_source_project:
  any(.properties[]?; .name == "bomlens:source-project" and .value == "true")
  and (($ENV.MODE // "") | . == "" or . == "SOURCE" or . == "POSTPROCESS");

# A purl no advisory source Trivy reads is keyed on: none at all, `pkg:generic`,
# one that points at a source repository or project site (github, gitlab,
# bitbucket, git, sourceforge, gnu), an OpenWrt package (opkg), or a Yocto
# recipe (yocto, written from 6.0). For these a CPE is the only identifier a
# check can use.
#
# An apk package counts here too when its namespace is a distribution with no
# apk advisory feed. OpenWrt moved from opkg to apk in 25.12, and syft names
# those packages pkg:apk/openwrt/...: Trivy has no OpenWrt advisories and skips
# them without a word, so reading the purl as checked would report a clean
# result nothing produced. They go to the CPE index, as the opkg ones do.
#
# The Go standard library is the one repository purl that is checked:
# go-components.py writes it as pkg:github/golang/go@go<release>, and
# scan-security.sh gives it to Trivy as pkg:golang/stdlib, which Trivy matches.
def vc_go_stdlib: (.purl // "") | test("^pkg:github/golang/go@go[0-9]");
def vc_apk_advisory_distros: ["alpine", "chainguard", "minimos", "wolfi"];
def vc_apk_without_advisories:
  vc_purl_type == "apk"
  and ((.purl // "") | sub("[?#].*$"; "") | .[8:] | split("/")
       | if length >= 2 then (.[0] | ascii_downcase) else "" end
       | IN(vc_apk_advisory_distros[]) | not);
def vc_no_ecosystem_purl:
  ((vc_purl_type | IN("", "generic", "github", "gitlab", "bitbucket", "git", "sourceforge", "gnu", "opkg", "yocto"))
   or vc_apk_without_advisories)
  and (vc_go_stdlib | not);

# Package ecosystems no advisory source Trivy reads is keyed on. A component
# with one of these purl types is checked by nothing, whatever its version.
def vc_unsupported_ecosystem_types: ["cocoapods"];
def vc_unsupported_ecosystem: vc_purl_type | IN(vc_unsupported_ecosystem_types[]);

# A purl that names a source repository or project site. Trivy has no advisory
# source keyed on these, so the report words them apart from a component with no
# purl at all.
def vc_repository_purl:
  vc_purl_type | IN("github", "gitlab", "bitbucket", "git", "sourceforge", "gnu");

# Offered to the bundled CPE index. A component with an ecosystem purl is left
# to the purl path: a CPE for a language package is derived from its name, and
# two projects that share a name do not share a version line. A purl
# synthesized from a container layer's os-release is the exception (see
# match-cpe-index.sh). A purl a binary knowledge base wrote is not: it names
# the package, and the component is offered only when its purl has no ecosystem.
def vc_cpe_index_candidate:
  (vc_scan_target | not)
  and (vc_source_project | not)
  and (vc_class_fingerprint | not)
  and (vc_no_ecosystem_purl or any(.properties[]?; .name == "bomlens:purlSource" and .value != "binary-kb"));

# A component BomLens's own upstream table gave its repository purl
# (upstream-purl.py writes bomlens:purlSource=upstream-map). The value is read,
# not just the property: container-membership.py writes the same property with
# another value for a purl it synthesized from an os-release.
def vc_upstream_map:
  any(.properties[]?; .name == "bomlens:purlSource" and .value == "upstream-map");

# The components a received SBOM (--analyze --analyze-cpe-index) offers the
# index: only those the upstream table identified. An SBOM from another tool
# carries no such property, so nothing of it is offered.
def vc_cpe_index_candidate_scoped($scope):
  if $scope == "upstream-map" then vc_upstream_map else vc_cpe_index_candidate end;

# A CPE the index can be asked about: the application part, in either form
# firmware-cpe-match.py parses, or a 2.3 CPE whose part is '*' (Yocto's
# CVE_PRODUCT, read as an application there).
def vc_app_cpe: (.cpe // "") | test("^cpe:(2\\.3:[a*]:[^:]*|/a:[^:]*):[^:*-][^:]*");

# The version field of an application CPE, "" for any other CPE or none.
def vc_cpe_version:
  (.cpe // "") as $c
  | if ($c | test("^cpe:2\\.3:[a*]:")) then ($c | split(":")[5] // "")
    elif ($c | startswith("cpe:/a:")) then ($c | split(":")[4] // "")
    else "" end;

# The version a check compares: the component's own, or, when it has none, its
# CPE's version field, as firmware-cpe-match.py reads it ("*" and "-" are not
# versions).
def vc_version:
  ((.version // "") | tostring) as $v
  | if $v != "" then $v
    else (vc_cpe_version | if IN("*", "-") then "" else . end) end;

# A git commit id is not a version: firmware-cpe-match.py (is_commit_like) never
# compares one, so this must agree with it. 40 or 64 hex digits, or 7 to 39 hex
# digits holding a letter a-f; digits only (20240101) is a version.
def vc_commit_like:
  test("^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
  or (test("^[0-9a-fA-F]{7,39}$") and test("[a-fA-F]"));

# A version can be compared only if it holds a digit; placeholders such as
# UNKNOWN, "-" or "" cannot. This is what a check by purl needs (Trivy reads
# the version in the purl, so a component's own version field does not matter
# beyond this).
def vc_digit_version: vc_version | test("[0-9]");

# The CPE index (firmware-cpe-match.py) compares the component's version, and
# never a git commit id, so there a commit-like version is not usable either.
def vc_usable_version: vc_version | (test("[0-9]") and (vc_commit_like | not));

# A component a Yocto build's cve-check (or its SPDX VEX) judged: every recipe
# the build read. parse-yocto-spdx.py and parse-yocto-manifests.py mark them.
def vc_yocto_component:
  any(.properties[]?; .name == "bomlens:identifiedBy" and (.value | IN("yocto-spdx", "yocto-manifest")));

# Distribution names Trivy reads an operating-system component as. Such a
# component tells Trivy which advisories to use for the packages; it is not
# itself a package to check. Any other operating-system component (busybox,
# OpenWrt) is software no advisory source keys on.
def vc_trivy_os_names:
  ["alpine", "alma", "almalinux", "amazon", "amzn", "azurelinux", "cbl-mariner",
   "mariner", "centos", "chainguard", "debian", "echo", "fedora", "opensuse",
   "opensuse-leap", "opensuse-tumbleweed", "opensuse.leap", "opensuse.tumbleweed",
   "sles", "sle-micro", "slem", "suse", "oracle", "ol", "photon", "redhat",
   "rhel", "rocky", "ubuntu", "wolfi", "bottlerocket", "minimos"];

# The components a vulnerability check is expected to cover.
def vc_in_scope:
  (vc_scan_target | not)
  and (vc_source_project | not)
  and ((.type // "library") | IN("library", "application", "framework", "firmware", "operating-system"))
  and ((.name // "") != "")
  and ((.type == "operating-system" and ((.name // "") | ascii_downcase | IN(vc_trivy_os_names[]))) | not);

# Why no check could reach a component, or empty when one could.
#   class-fingerprint  found from class fingerprints; candidates only, not matched
#   no-version     there is no version to compare against an advisory
#   no-identifier  no purl (or pkg:generic, opkg, yocto), and no CPE the index was asked about
#   unsupported-ecosystem  a purl of a package ecosystem no advisory source covers (pkg:cocoapods)
#   repository-purl  a purl that names a source repository (pkg:github, ...) and no
#                    CPE the index was asked about; Trivy does not query these
# $yocto_checked: the Yocto build's own CVE check ran (a _yocto_vex.json with
# judgements), so the recipes it read were checked there.
# $cpe_matched: true when the index was asked about every candidate, the string
# "upstream-map" when it was asked only about the upstream-table components of a
# received SBOM, false when it did not run.
def vc_cpe_asked($cpe_matched):
  if $cpe_matched == true then true
  elif $cpe_matched == "upstream-map" then vc_upstream_map
  else false end;
def vc_unchecked_reason($cpe_matched; $yocto_checked):
  if ($yocto_checked and vc_yocto_component) then empty
  elif vc_class_fingerprint then "class-fingerprint"
  elif ((if vc_no_ecosystem_purl then vc_usable_version else vc_digit_version end) | not) then "no-version"
  elif vc_unsupported_ecosystem then "unsupported-ecosystem"
  elif vc_no_ecosystem_purl and ((vc_cpe_asked($cpe_matched) and vc_app_cpe) | not) then (if vc_repository_purl then "repository-purl" else "no-identifier" end)
  else empty end;
def vc_unchecked_reason($cpe_matched): vc_unchecked_reason($cpe_matched; false);
