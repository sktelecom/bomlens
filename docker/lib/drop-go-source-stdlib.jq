# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# drop-go-source-stdlib.jq: remove the Go standard library component cdxgen
# adds to a Go source SBOM.
#
# cdxgen 13.9 adds a component with bom-ref pkg:golang/stdlib@v<version>, a
# Go CPE and no purl to every Go source scan, with an edge from the root. Its
# version is the Go toolchain of the cdxgen image (`go env GOVERSION`), or the
# go.mod toolchain directive, not a release the project is built or shipped
# with. This filter removes that component (top level, nested, and under
# metadata.component), its own dependency entry, every dependsOn/provides
# reference to it, references in compositions, and the root's
# cdx:go:stdlibVersionSource property that described it. The other cdx:go:* facts on the root (resolvedToolchain,
# goDirective, toolchainDirective) stay.
#
# Only a component with no purl is removed: syft writes the standard library
# of a Go binary with purl pkg:golang/stdlib@..., and that one is real.

def is_go_source_stdlib:
  ((.purl // "") == "")
  and ((.["bom-ref"] // "") | type == "string" and startswith("pkg:golang/stdlib@"));

def drop_stdlib_props:
  if (.properties | type) == "array"
  then .properties |= map(select(.name != "cdx:go:stdlibVersionSource"))
  else . end;

def prune_components:
  if (.components | type) == "array"
  then .components |= (map(select(is_go_source_stdlib | not)) | map(prune_components))
  else . end;

([(.components[]?, .metadata.component.components[]?) | recurse(.components[]?)
  | select(is_go_source_stdlib) | .["bom-ref"]] | unique) as $refs
| if ($refs | length) == 0 then .
  else
    prune_components
    | (if (.metadata.component | type) == "object"
       then .metadata.component |= (drop_stdlib_props | prune_components) else . end)
    | (if (.dependencies | type) == "array"
       then .dependencies |= (
              map(select((.ref as $r | $refs | index($r)) | not))
              | map(
                  (if (.dependsOn | type) == "array"
                   then .dependsOn |= map(select(. as $d | $refs | index($d) | not)) else . end)
                  | (if (.provides | type) == "array"
                     then .provides |= map(select(. as $d | $refs | index($d) | not)) else . end)))
       else . end)
    | (if (.compositions | type) == "array"
       then .compositions |= map(
              (if (.assemblies | type) == "array"
               then .assemblies |= map(select(. as $d | $refs | index($d) | not)) else . end)
              | (if (.dependencies | type) == "array"
                 then .dependencies |= map(select(. as $d | $refs | index($d) | not)) else . end))
       else . end)
  end
