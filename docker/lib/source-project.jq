# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# The projects of a multi-ecosystem source tree (bomlens:source-project,
# stamp-metadata.sh) and their modules (the applications nested in a project,
# as a Maven or Gradle build writes them) are parts of the product, not
# packages. So are, in a merge of SBOMs into a product (merge-layers.py), the
# root kept for each input (bomlens:layerRoot) and the scanned image, binary
# or firmware an input keeps under it (bomlens:scan-target). These definitions
# are shared by introduced-by.jq (include), validate-sbom.sh, scan-security.sh
# and pipeline-step.sh (prepended), and docker/web/server.py and the web UI's
# sbomGraph.ts follow the same rules.
#
# The definitions with a $layers argument take the merge parts in when it is
# true. The ones without it read source projects and modules only, and the
# sp_product_* ones decide from the document (sp_has_layers).

def sp_is_project:
  type == "object" and any(.properties[]?; .name == "bomlens:source-project" and .value == "true");

# The root a merge kept for one of its inputs (merge-layers.py): the scanned
# application, image, firmware or device. Only those types, so a library or a
# model cannot be taken out of the measurement by marking it.
def sp_is_layer_root:
  type == "object" and ((.type // "") | IN("application", "container", "firmware", "device", "platform"))
  and any(.properties[]?; .name == "bomlens:layerRoot" and .value == "true");

# The scanned artifact an image, binary or firmware scan keeps under its root
# (stamp-metadata.sh --keep-target). Only artifact types, so a library cannot
# be taken out by marking it.
def sp_is_scan_target:
  type == "object" and ((.type // "") | IN("container", "firmware", "file", "device", "platform"))
  and any(.properties[]?; .name == "bomlens:scan-target" and .value == "true");

# Whether a document is a merge into a product: a layer root at any depth.
# (merge-layers.py marks no other document.)
def sp_has_layers:
  any(.components[]? | recurse(.components[]?; type == "object"); sp_is_layer_root);

# A source project or a module, whose nested applications are modules.
def sp_is_module_parent($inpart):
  sp_is_project or ($inpart and type == "object" and (.type // "") == "application");

# A source project, or inside one ($inpart) an application nested in it; with
# $layers, a layer root or a scan target too.
def sp_is_part($inpart; $layers):
  sp_is_module_parent($inpart) or ($layers and (sp_is_layer_root or sp_is_scan_target));
def sp_is_part($inpart): sp_is_part($inpart; false);

# Every part in a component list, at any depth.
def sp_parts($inpart; $layers):
  .[]? | objects
  | if sp_is_part($inpart; $layers) then sp_is_module_parent($inpart) as $m | ., (.components | sp_parts($m; $layers))
    else (.components | sp_parts(false; $layers)) end;
def sp_parts($inpart): sp_parts($inpart; false);

# A component list with every part replaced by what is nested in it, at any
# depth: a component that is not a part keeps its place, and the parts nested
# in it are replaced the same way.
def sp_flat($inpart; $layers):
  [ .[]? | if sp_is_part($inpart; $layers) then sp_is_module_parent($inpart) as $m | ((.components // []) | sp_flat($m; $layers))[]
           elif type == "object" and (.components | type) == "array" then .components |= sp_flat(false; $layers)
           else . end ];
def sp_flat($inpart): sp_flat($inpart; false);

# The bom-refs of the parts of a document, as a set.
def sp_part_refs($layers):
  [ .components | sp_parts(false; $layers) | .["bom-ref"] // empty | strings ]
  | map({key: ., value: true}) | from_entries;
def sp_part_refs: sp_part_refs(false);

# A list of references with each part replaced by what it depends on, followed
# through further parts, each part expanded once however many routes lead to
# it. $down maps a reference to its dependsOn, $isp is sp_part_refs. Returns
# the references that are not parts, without repeats.
# Level by level: each round takes the frontier, keeps what is not a part,
# and puts what the parts not seen before depend on into the next frontier.
# The rounds run in foreach rather than until, so the seen set is updated in
# place instead of copied on every step, and stop at the first empty
# frontier; each round but the last expands at least one part, so there are at
# most as many rounds as parts, plus one. A list that names no part (most of
# the entries of a merge, one per package) is returned at once.
def sp_expand($down; $isp):
  if any(.[]?; type == "string" and $isp[.] == true) | not then unique
  else
    first(foreach range(0; ($isp | length) + 2) as $_ ({front: ., seen: {}, out: []};
      if (.front | length) == 0 then .
      else .front as $f
        | .front = []
        | .out += [ $f[] | select(type != "string" or ($isp[.] | not)) ]
        | reduce ($f[] | strings | select($isp[.])) as $r (.;
            if .seen[$r] then .
            else .seen[$r] = true
                 | .front += (($down[$r] // []) | if type == "array" then . else [] end)
            end)
      end;
      select((.front | length) == 0)))
    | .out | unique
  end;

# The document without its parts: what is nested in a part moves up to where
# the part was, the parts' own dependency entries go, and an edge to a part
# names what the part depends on, so the product root depends on the
# projects' direct dependencies (in a merge, on the direct dependencies of
# each input).
def sp_view($layers):
  sp_part_refs($layers) as $isp
  | ([ .dependencies[]? | objects | select(.ref | type == "string") | {key: .ref, value: (.dependsOn // [])} ]
     | from_entries) as $down
  | .components = ((.components // []) | sp_flat(false; $layers))
  | (if (.dependencies | type) == "array"
     then .dependencies = [ .dependencies[] | select((type == "object" and $isp[.ref // ""]) | not)
                            | if type == "object" and (.dependsOn | type) == "array"
                              then .dependsOn = (.dependsOn | sp_expand($down; $isp) | unique) else . end ]
     else . end);
def sp_view: sp_view(false);

# The same, deciding from the document whether the merge parts are in.
def sp_product_part_refs: sp_part_refs(sp_has_layers);
def sp_product_view: sp_view(sp_has_layers);
def sp_product_flat: sp_has_layers as $l | (.components // []) | sp_flat(false; $l);
