# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# The projects of a multi-ecosystem source tree (bomlens:source-project,
# stamp-metadata.sh) and their modules (the applications nested in a project,
# as a Maven or Gradle build writes them) are parts of the product, not
# packages. These definitions are shared by introduced-by.jq (include),
# validate-sbom.sh, scan-security.sh and pipeline-step.sh (prepended), and
# docker/web/server.py and the web UI's sbomGraph.ts follow the same rules.

def sp_is_project:
  type == "object" and any(.properties[]?; .name == "bomlens:source-project" and .value == "true");

# A source project, or inside one ($inpart) an application nested in it.
def sp_is_part($inpart):
  sp_is_project or ($inpart and type == "object" and (.type // "") == "application");

# Every part in a component list, at any depth.
def sp_parts($inpart):
  .[]? | objects
  | if sp_is_part($inpart) then ., (.components | sp_parts(true)) else (.components | sp_parts(false)) end;

# A component list with every part replaced by what is nested in it, at any
# depth: a component that is not a part keeps its place, and the parts nested
# in it are replaced the same way.
def sp_flat($inpart):
  [ .[]? | if sp_is_part($inpart) then ((.components // []) | sp_flat(true))[]
           elif type == "object" and (.components | type) == "array" then .components |= sp_flat(false)
           else . end ];

# The bom-refs of the parts of a document, as a set.
def sp_part_refs:
  [ .components | sp_parts(false) | .["bom-ref"] // empty | strings ]
  | map({key: ., value: true}) | from_entries;

# A list of references with each part replaced by what it depends on, followed
# through further parts, each part expanded once however many routes lead to
# it (one shared seen set, a work list rather than a walk per path). $down maps
# a reference to its dependsOn, $isp is sp_part_refs. Returns the references
# that are not parts, without repeats.
def sp_expand($down; $isp):
  { q: ., i: 0, seen: {}, have: {}, out: [] }
  | until(.i >= (.q | length);
      .q[.i] as $r
      | .i += 1
      | if ($r | type) != "string" then .out += [$r]
        elif $isp[$r] then
          (if .seen[$r] then .
           else .seen[$r] = true
                | .q += (($down[$r] // []) | if type == "array" then . else [] end)
           end)
        elif .have[$r] then .
        else .have[$r] = true | .out += [$r] end)
  | .out;

# The document without its parts: what is nested in a part moves up to where
# the part was, the parts' own dependency entries go, and an edge to a part
# names what the part depends on, so the product root depends on the
# projects' direct dependencies.
def sp_view:
  sp_part_refs as $isp
  | ([ .dependencies[]? | objects | select(.ref | type == "string") | {key: .ref, value: (.dependsOn // [])} ]
     | from_entries) as $down
  | .components = ((.components // []) | sp_flat(false))
  | (if (.dependencies | type) == "array"
     then .dependencies = [ .dependencies[] | select((type == "object" and $isp[.ref // ""]) | not)
                            | if type == "object" and (.dependsOn | type) == "array"
                              then .dependsOn = (.dependsOn | sp_expand($down; $isp) | unique) else . end ]
     else . end);
