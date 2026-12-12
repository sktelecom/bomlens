#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# image-purl.sh <sbom.json> <image reference> [<image-digest.sh json>]
#
# Give the image an IMAGE scan read its package URL, in the form purl-spec
# defines for the oci type:
#
#   pkg:oci/<name>@sha256%3A<digest>?arch=<arch>&repository_url=<repository>&tag=<tag>
#
# syft writes the image as metadata.component (type container) with a name and
# a version but no purl; stamp-metadata.sh --keep-target later moves that
# component under the product root, and a submission needs every component to
# carry a purl. The SBOM is edited in place, and only when its root is a
# container with no purl.
#
#   name            the last path segment of the repository, in lower case
#   version         the image digest: the one image-digest.sh resolved for the
#                   image syft read (the registry manifest, or the repository
#                   digest the daemon lists), else the @sha256: digest the
#                   reference itself names. No digest known (an archive, or an
#                   image built locally that was never pushed): no version, and
#                   the log says so. A digest is never derived from anything else.
#   repository_url  the repository the reference names, with its registry.
#                   Docker Hub is written one way however it was named
#                   (alpine, docker.io/alpine, index.docker.io/library/alpine
#                   and registry-1.docker.io/library/alpine all give
#                   docker.io/library/alpine). Not for an archive.
#   tag             the tag the reference names, if any. Not for an archive,
#                   whose reference is a file path.
#   arch            the architecture image-digest.sh read, if any
#
# Never fails the scan: anything it cannot read leaves the SBOM as it was.
set -uo pipefail

SBOM="${1:-}"; REF="${2:-}"; DIGEST_JSON="${3:-}"
[ -n "$SBOM" ] && [ -f "$SBOM" ] || { echo "[image-purl] SBOM not found: $SBOM" >&2; exit 0; }
command -v jq >/dev/null 2>&1 || exit 0
printf '%s' "$DIGEST_JSON" | jq -e 'type == "object"' >/dev/null 2>&1 || DIGEST_JSON='{}'

tmp="$(mktemp)"
if jq --arg ref "$REF" --argjson d "$DIGEST_JSON" '
    def dig: if type == "string" and test("^sha256:[0-9a-f]{64}$") then . else null end;
    # Percent-encode what a purl component may not carry as is (purl-spec keeps
    # letters, digits and . - _ ~ ; "/" and ":" stay in a qualifier value).
    def enc($keep): [ explode[] | [.] | implode
                      | if test("^[A-Za-z0-9._~-]$") or (($keep | index(.)) != null) then .
                        else (@uri) end ] | join("");
    (.metadata.component // null) as $c
    | if ($c | type) != "object" or $c.type != "container" or (($c.purl // "") != "") then .
      else
        ($ref | test("^(docker-archive|oci-archive|oci-dir|dir|file|singularity):")) as $archive
        | ($ref | sub("^(registry|docker|podman|containerd):"; "")) as $name
        | (if $name | contains("@") then ($name | split("@")[1] | dig) else null end) as $refdig
        | ($name | split("@")[0]) as $noat
        | ($noat | split("/")) as $seg
        | (if $archive then null
           elif ($seg[-1] | contains(":")) then ($seg[-1] | split(":")[1]) else null end) as $tag
        | (($seg[:-1] + [($seg[-1] | split(":")[0])]) | join("/")) as $repo
        # Docker Hub: a first segment with no dot, colon or "localhost" is a path,
        # not a registry; its own host names all mean docker.io; and a single
        # path segment there is an official image (library/).
        | (($repo | split("/")) as $p
           | (($p | length) > 1 and (($p[0] | test("[.:]")) or $p[0] == "localhost")) as $hosted
           | (if $hosted then $p[0] else "docker.io" end) as $host
           | (if $hosted then $p[1:] else $p end) as $path
           | if ($host | ascii_downcase | IN("docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"))
             then "docker.io/" + (if ($path | length) == 1 then "library/" else "" end) + ($path | join("/"))
             else $repo end) as $repository
        | (if $archive then ($c.name // "" | tostring | split("/")[-1] | split(":")[0])
           else ($repository | split("/")[-1]) end | ascii_downcase) as $pname
        | (($d.digest | dig) // $refdig) as $digest
        | (($d.platform // "") | tostring | split("/") | .[1] // "") as $arch
        | if ($pname | test("^[a-z0-9][a-z0-9._-]*$") | not) then .
          else
            ([ (if $arch != "" then "arch=" + ($arch | enc("")) else empty end),
               (if ($archive | not) then "repository_url=" + ($repository | enc("/:")) else empty end),
               (if $tag != null and $tag != "" then "tag=" + ($tag | enc("")) else empty end) ]
             | join("&")) as $q
            | .metadata.component.purl =
                ("pkg:oci/" + $pname
                 + (if $digest != null then "@" + ($digest | enc("")) else "" end)
                 + (if $q != "" then "?" + $q else "" end))
          end
      end' "$SBOM" > "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
    purl="$(jq -r '.metadata.component.purl // empty' "$tmp")"
    before="$(jq -r '.metadata.component.purl // empty' "$SBOM")"
    if [ -n "$purl" ] && [ "$purl" != "$before" ]; then
        mv "$tmp" "$SBOM"
        echo "[image-purl] the image is written as $purl"
        case "$purl" in
            pkg:oci/*@*) ;;
            *) echo "[image-purl] WARN: no digest is known for $REF (an archive, or an image that was never pushed to a registry), so its purl names no version." >&2 ;;
        esac
        exit 0
    fi
fi
rm -f "$tmp"
exit 0
