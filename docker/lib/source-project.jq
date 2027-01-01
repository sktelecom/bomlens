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

# The properties of a component as a list of objects. A properties value that
# is not an array, and an entry that is not an object, are read as missing, so
# a received component that has either does not make the marks below fail.
def sp_props: [ .properties | arrays | .[] | objects ];

# Whether this run wrote the document from a source scan, so its project marks
# are its own: MODE SOURCE, or POSTPROCESS (the CLI's source scan, and the mode
# the engine runs in when none is given). The mode is the run's, never read
# from the document. In a received SBOM (ANALYZE, MERGE, an upload) a
# bomlens:source-project mark is not honoured, and what it is on is measured,
# listed and checked as any component. The same rule as the enrichment steps,
# docker/web/server.py and the web UI's sbomGraph.ts.
def sp_marks_trusted:
  ($ENV.MODE // "") | . == "" or . == "SOURCE" or . == "POSTPROCESS";

def sp_is_project:
  type == "object" and any(sp_props[]; .name == "bomlens:source-project" and .value == "true")
  and sp_marks_trusted;

# A component a received SBOM marks bomlens:source-project. It is not a part:
# it is measured, listed and checked as any component, and what is nested in it
# is listed after it (sp_hoist), so the mark hides nothing.
def sp_is_unhonoured_project:
  type == "object" and any(sp_props[]; .name == "bomlens:source-project" and .value == "true")
  and (sp_marks_trusted | not);

# Whether this run is a merge (MODE MERGE), so the input roots marked in the
# document are the ones merge-layers.py wrote in this run. The mode is the
# run's, never read from the document.
def sp_marks_merge:
  ($ENV.MODE // "") == "MERGE";

# The root a merge kept for one of its inputs (merge-layers.py): the scanned
# application, image, firmware or device. Only those types, so a library or a
# model cannot be taken out of the measurement by marking it, and only in a
# merge of this run.
def sp_is_layer_root:
  type == "object" and ((.type // "") | IN("application", "container", "firmware", "device", "platform"))
  and any(sp_props[]; .name == "bomlens:layerRoot" and .value == "true")
  and sp_marks_merge;

# A component marked bomlens:layerRoot in a run that is not a merge: not a
# part, measured, listed and checked as any component, and what is nested in it
# is listed after it (sp_hoist).
def sp_is_unhonoured_layer_root:
  type == "object" and any(sp_props[]; .name == "bomlens:layerRoot" and .value == "true")
  and (sp_marks_merge | not);

# Whether this run wrote the scan-target marks in the document: an image,
# binary or firmware scan (stamp-metadata.sh --keep-target), or a merge, whose
# merge-layers.py keeps the mark only on the target each input root depends on.
# The mode is the run's, never read from the document.
def sp_marks_target:
  ($ENV.MODE // "") | IN("IMAGE", "BINARY", "FIRMWARE", "MERGE");

# The scanned artifact an image, binary or firmware scan keeps under its root
# (stamp-metadata.sh --keep-target). Only artifact types, so a library cannot
# be taken out by marking it, and only in a run that wrote the mark.
def sp_is_scan_target:
  type == "object" and ((.type // "") | IN("container", "firmware", "file", "device", "platform"))
  and any(sp_props[]; .name == "bomlens:scan-target" and .value == "true")
  and sp_marks_target;

# A component marked bomlens:scan-target in a run that did not write the mark
# (ANALYZE, a source scan, an upload): not a part, measured, listed and checked
# as any component, and what is nested in it is listed after it (sp_hoist).
def sp_is_unhonoured_scan_target:
  type == "object" and any(sp_props[]; .name == "bomlens:scan-target" and .value == "true")
  and (sp_marks_target | not);

# In a run that did not write the scan-target marks, the one component a
# received SBOM shows in the shape an image, binary or firmware scan writes:
# of an artifact type, at the top of components[], marked bomlens:scan-target
# and named in the root's own dependsOn. Read for structure only (the
# component count and which dependencies are direct), never to leave it out
# of what lists or checks components. None when two or more qualify, when its
# bom-ref is not unique in the document, and in a run that wrote the marks
# (sp_is_scan_target reads those). A set of bom-refs, read from the document
# as the run received it (call it on the document, before sp_measured_view).
def sp_structure_target_refs:
  if sp_marks_target then {}
  else
    ([ .metadata | objects | .component | objects | .["bom-ref"] | strings | select(. != "") ][0]) as $root
    | ([ (.dependencies | arrays | .[]) | objects | select($root != null and .ref == $root) | (.dependsOn | arrays | .[]) | strings ]) as $down
    | ([ (.components | arrays | .[]) | objects
         | select(((.type // "") | IN("container", "firmware", "file", "device", "platform"))
                  and any(.properties | arrays | .[]; type == "object" and .name == "bomlens:scan-target" and .value == "true"))
         | .["bom-ref"] // null | strings
         | select(. as $r | any($down[]; . == $r)) ] | unique) as $q
    # components, dependencies and dependsOn are read only as arrays, as the
    # web server and the web UI read them. The bom-ref names one component
    # only: no other one in the document, at any depth, carries it.
    | if ($q | length) == 1
         and ([ (.components | arrays | .[]) | objects | recurse(.components | arrays | .[] | objects) | objects
                | select(.["bom-ref"] == $q[0]) ] | length) == 1
      then {($q[0]): true} else {} end
  end;

# A component the counts and the graph read as the scanned artifact: one this
# run marked (sp_is_scan_target), or the one of sp_structure_target_refs ($st).
def sp_is_structure_target($st):
  sp_is_scan_target or (type == "object" and ((.["bom-ref"] // null) | type == "string") and $st[.["bom-ref"]] == true);

# Whether a document is a merge into a product: a layer root at any depth.
# (merge-layers.py marks no other document.)
def sp_has_layers:
  any(.components | arrays | .[] | objects | recurse(.components | arrays | .[] | objects); sp_is_layer_root);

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

# A component nested in another one that is listed on its own (sp_hoist): an
# object that is not of type "file", nor of type "data" without the mark a
# dataset collector stamps. The file components nested in a component are the
# files it is delivered as (apply-declared-components.py writes them, and the
# BSI rows read a component's per-file fields from them), and a data component
# nested in one is data of that component (a configuration, say), not an AI
# dataset, as assess-ai-risk.sh and the web UI read it; both stay under it. A
# collected dataset is listed.
def sp_is_nested_listed:
  type == "object"
  and ((.type // "") as $t | $t != "file"
       and ($t != "data" or any(.properties | arrays | .[]; type == "object" and .name == "bomlens:dataset:collectedBy")));

# The components nested in a component that are listed on their own (the
# ones sp_is_nested_listed takes), in document order: its direct ones, and the
# ones nested in its files at any depth (a file stays under its holder, a
# package inside it is a component).
def _sp_listed_below:
  (.components | arrays | .[])
  | if sp_is_nested_listed then . elif type == "object" then _sp_listed_below else empty end;

# A file without the components listed on their own below it, at any depth.
def _sp_file_keep:
  if type == "object" and (.components | type) == "array" and any(_sp_listed_below; true)
  then ([ .components[] | select(sp_is_nested_listed | not) | _sp_file_keep ]) as $k
       | if $k == [] then del(.components) else .components = $k end
  else . end;

# The key sp_hoist tags what it lists from a component that is not a part
# with, so sp_dedupe_nested can tell it apart. Never written to a document.
def _sp_nested_tag: "\u0000bomlens:nested";

def _sp_hoist($inpart):
  [ .[]? | if sp_is_part($inpart; false)
           # A project or a module is replaced by what it holds, read as nested
           # in it: a top-level component under the same bom-ref wins, and a
           # repeat of one listed before it is left out (sp_dedupe_nested).
           then sp_is_module_parent($inpart) as $m | ((.components // []) | _sp_hoist($m))[]
                | if type == "object" then .[_sp_nested_tag] = true else . end
           # A scan target is what was scanned, never a row of its own (the
           # conformance check sets it aside, the readers leave it out): it
           # keeps its place without what it holds, its files and uncollected
           # data follow it, and what else it holds is listed after them once by
           # bom-ref.
           elif sp_is_scan_target and (.components | type) == "array"
           then del(.components),
                ([ .components[] | objects | select(sp_is_nested_listed | not) | _sp_file_keep ])[],
                (([ _sp_listed_below ] | _sp_hoist(false))[]
                 | if type == "object" then .[_sp_nested_tag] = true else . end)
           # A layer root keeps its place, and a mark this run does not honour
           # is read as any component holding others (below): its files stay
           # under it, and what it holds is listed once by bom-ref.
           elif (sp_is_layer_root
                 or sp_is_unhonoured_project or sp_is_unhonoured_layer_root or sp_is_unhonoured_scan_target)
                and (.components | type) == "array"
           then ([ .components[] | select(sp_is_nested_listed | not) | _sp_file_keep ]) as $own
                | (if $own == [] then del(.components) else .components = $own end),
                  (([ _sp_listed_below ] | _sp_hoist(false))[]
                   | if type == "object" then .[_sp_nested_tag] = true else . end)
           elif type == "object" and (.components | type) == "array" and any(_sp_listed_below; true)
           then ([ .components[] | select(sp_is_nested_listed | not) | _sp_file_keep ]) as $own
                | (if $own == [] then del(.components) else .components = $own end),
                  (([ _sp_listed_below ] | _sp_hoist(false))[]
                   | if type == "object" then .[_sp_nested_tag] = true else . end)
           elif type == "object" and (.components | type) == "array" then .components |= _sp_hoist(false)
           else . end ];

# A list from _sp_hoist without the tag, and without a component it listed
# from inside another one whose bom-ref is already listed (the same component
# written twice in the document). Entries without the tag are kept as they are.
def sp_dedupe_nested:
  if any(.[]; type == "object" and has(_sp_nested_tag)) | not then .
  else
    ([ .[] | objects | select(has(_sp_nested_tag) | not) | .["bom-ref"] | strings ]
     | map({key: ., value: true}) | from_entries) as $top
    | [ foreach .[] as $c ({s: $top, e: true};
          if ($c | type) == "object" and ($c | has(_sp_nested_tag)) and ($c["bom-ref"] | type) == "string"
          then (if .s[$c["bom-ref"]] then .e = false else .s[$c["bom-ref"]] = true | .e = true end)
          else .e = true end;
          select(.e) | $c | if type == "object" then del(.[_sp_nested_tag]) else . end) ]
  end;

# A component list as the checks and the reports read it: a source project
# and its modules are replaced by what is nested in them (sp_flat), and a layer
# root or a mark this run does not honour keeps its place and its nested files,
# with the rest of what is nested in it listed after it, once by bom-ref as
# below; a scan target keeps its place without them, its files following it. The marks change how the
# dependencies are read, never whether a component's own facts are checked or
# listed. A component nested in any other component (a firmware holding its
# packages, as CycloneDX allows) is listed after it too, at any depth and once
# by bom-ref, and the component keeps its place and its nested files; a
# component nested in one of those files is listed as well.
def sp_hoist($inpart): _sp_hoist($inpart) | sp_dedupe_nested;
# An entry of a received document that is not an object is not a component,
# and is left out. The properties, licenses, hashes and externalReferences of
# each one are lists of objects (a value that is not an array, or an entry that
# is not an object, is left out as received-shape.jq does), so the reports that
# read first_party, licenses and source links from this list do not fail on one
# malformed component.
def sp_clean_shape:
  reduce ("properties", "licenses", "hashes", "externalReferences") as $k (.;
    if .[$k] == null then .
    elif (.[$k] | type) == "array" then .[$k] |= map(objects)
    else del(.[$k]) end);
def sp_listed:
  [ (.components // []) | sp_hoist(false) | .[] | objects | sp_clean_shape ];

# An AI usage item a source scan records (bomlens:ai:usage: a model, AI service,
# MCP server or instruction file the code uses). It is not a package, so no
# count of components includes it.
def sp_is_ai_usage:
  type == "object" and any(sp_props[]; .name == "bomlens:ai:usage");

# The bom-refs of the parts of a document, as a set.
def sp_part_refs($layers):
  [ .components | sp_parts(false; $layers) | .["bom-ref"] // empty | strings ]
  | map({key: ., value: true}) | from_entries;
def sp_part_refs: sp_part_refs(false);

# The parts of a document grouped for expansion: .comp maps each part's
# reference to its strongly connected component (parts can depend on each
# other in a cycle, as a merge's scan targets can), .own maps a component to
# what its members depend on that is not a part, and .succ to the other
# components they depend on. $down maps a reference to its dependsOn, $isp is
# sp_part_refs. Found by two depth-first passes (Kosaraju), each one reduce of
# at most three steps per part plus one per edge between parts, so the cost
# grows with the parts and their edges.
# The passes write their stack and lists by index and use no //: an
# alternative keeps the state referenced while a step runs, and every write
# would then copy it.
def sp_closures($down; $isp):
  def kids($r): ($down[$r] | if type == "array" then . else [] end);
  ($isp | keys_unsorted) as $parts
  | (reduce $parts[] as $p ({}; .[$p] = [ kids($p)[] | strings | select($isp[.]) ])) as $fwd
  | ([ $parts[] as $p | $fwd[$p][] | {c: ., p: $p} ] | group_by(.c) | map({key: .[0].c, value: map(.p)}) | from_entries) as $up
  | (reduce ($parts[] | $fwd[.] | length) as $k (0; . + $k)) as $pedges
  # $g gives the neighbours, $roots the start order. Returns .order (finish
  # order), .comp (the start each part was reached from) and .starts.
  | def dfs($g; $roots):
      reduce range(0; 3 * ($roots | length) + $pedges + 2) as $_ (
          {seen: {}, st: [], sp: 0, order: [], on: 0, comp: {}, starts: [], ns: 0, i: 0, start: null};
          if .sp > 0 then
            .st[.sp - 1] as [$v, $j]
            | ($g[$v] | if type == "array" then . else [] end) as $n
            | if $j < ($n | length) then
                .st[.sp - 1][1] = $j + 1
                | $n[$j] as $c
                | if .seen[$c] then . else .seen[$c] = true | .comp[$c] = .start | .st[.sp] = [$c, 0] | .sp += 1 end
              else .sp -= 1 | .order[.on] = $v | .on += 1 end
          elif .i < ($roots | length) then
            $roots[.i] as $r | .i += 1
            | if .seen[$r] then .
              else .seen[$r] = true | .start = $r | .comp[$r] = $r | .starts[.ns] = $r | .ns += 1
                   | .st[0] = [$r, 0] | .sp = 1 end
          else . end);
    dfs($fwd; $parts).order as $finish
  # Over the reversed edges, in reverse finish order, each tree is one component.
  | dfs($up; ($finish | reverse)).comp as $comp
  | ([ $parts[] | {k: $comp[.], p: .} ] | group_by(.k)
     | map(.[0].k as $k | [ .[].p as $m | kids($m)[] ] as $ks
           | {key: $k,
              value: {own: ([ $ks[] | select(type != "string" or ($isp[.] | not)) ] | unique),
                      succ: ([ $ks[] | strings | select($isp[.]) | $comp[.] | select(. != $k) ] | unique)}})
     | from_entries) as $byc
  | {comp: $comp, own: ($byc | map_values(.own)), succ: ($byc | map_values(.succ)),
     nedges: (reduce ($byc[] | .succ | length) as $k (0; . + $k))};

# What the components in $start stand for: the references that are not parts
# and that they reach through parts, without repeats. A depth-first walk over
# the components, stopped as soon as it is done, so its cost grows with what it
# reaches, not with the whole document.
def sp_reach($cl; $start):
  first(foreach range(0; ($start | length) + $cl.nedges + 2) as $_ (
      {seen: {}, st: $start, sp: ($start | length), vis: [], vn: 0};
      if .sp == 0 then .done = true
      else .st[.sp - 1] as $k | .sp -= 1
        | if .seen[$k] then .
          else .seen[$k] = true | .vis[.vn] = $k | .vn += 1
               | reduce $cl.succ[$k][] as $s (.; .st[.sp] = $s | .sp += 1) end
      end;
      select(.done)))
  | [ .vis[] as $k | $cl.own[$k][] ] | unique;

# A list of references with each part replaced by what it stands for, without
# repeats. A list that names no part is returned at once.
def sp_expand_with($isp; $cl):
  if any(.[]?; type == "string" and $isp[.] == true) | not then unique
  else [ .[] | select(type != "string" or ($isp[.] | not)) ]
       + sp_reach($cl; [ .[] | strings | select($isp[.]) | $cl.comp[.] ] | unique) | unique end;

# The same for one list, grouping the parts first.
def sp_expand($down; $isp):
  if any(.[]?; type == "string" and $isp[.] == true) | not then unique
  else sp_expand_with($isp; sp_closures($down; $isp)) end;

# The document without its parts: what is nested in a part moves up to where
# the part was, the parts' own dependency entries go, and an edge to a part
# names what the part depends on, so the product root depends on the
# projects' direct dependencies (in a merge, on the direct dependencies of
# each input).
def sp_view($layers):
  sp_part_refs($layers) as $isp
  | ([ .dependencies[]? | objects | select(.ref | type == "string") | {key: .ref, value: (.dependsOn // [])} ]
     | from_entries) as $down
  | sp_closures($down; $isp) as $cl
  | .components = ((.components // []) | sp_flat(false; $layers))
  # Many entries name the same parts (every package of a merged image can
  # depend on its target): what a set of components stands for is walked once
  # and kept by the set.
  | (if (.dependencies | type) == "array"
     then .dependencies = (reduce (.dependencies[] | select((type == "object" and $isp[.ref | if type == "string" then . else "" end]) | not)) as $e
                             ({seen: {}, out: [], n: 0};
                              if ($e | type) == "object" and ($e.dependsOn | type) == "array"
                                 and any($e.dependsOn[]; type == "string" and $isp[.] == true)
                              then ([ $e.dependsOn[] | strings | select($isp[.]) | $cl.comp[.] ] | unique) as $cs
                                   | ($cs | join("\u0000")) as $key
                                   | (if .seen[$key] == null then .seen[$key] = sp_reach($cl; $cs) else . end)
                                   | ([ $e.dependsOn[] | select(type != "string" or ($isp[.] | not)) ] + .seen[$key] | unique) as $d
                                   | .out[.n] = ($e | .dependsOn = $d) | .n += 1
                              elif ($e | type) == "object" and ($e.dependsOn | type) == "array"
                              then .out[.n] = ($e | .dependsOn |= unique) | .n += 1
                              else .out[.n] = $e | .n += 1 end)
                           | .out)
     else . end);
def sp_view: sp_view(false);

# The document the conformance check measures: without the projects (their
# dependencies read as sp_view reads them, what they hold listed in their place
# once by bom-ref as sp_hoist lists it), with what is nested in a layer root or
# a scan target listed beside it, once by bom-ref. A layer root keeps its files
# under it; a scan target's files follow it, as validate-sbom.sh then sets the
# target aside and measures them. A layer root stays a component here,
# so its purl and version are checked; the web server and the web UI list its
# files and what it holds in its place instead.
def sp_measured_view: (.components // []) as $c | sp_view(false) | .components = ($c | sp_hoist(false));

# The same, deciding from the document whether the merge parts are in.
def sp_product_part_refs: sp_part_refs(sp_has_layers);
def sp_product_view: sp_view(sp_has_layers);
def sp_product_flat: sp_has_layers as $l | (.components // []) | sp_flat(false; $l);

# Every component of a document at any depth, each one before what is nested
# in it, once by bom-ref: a nested one whose bom-ref a component at the top of
# components[] or an earlier nested one already carries is left out, and what
# it holds is still read. The same set as the web server's _every_component,
# read by the risk report's and the gate's counts over every depth. An entry
# of the top level that _sp_flat_nested lifted out of a project counts as
# nested.
def sp_every_component:
  [ .components | arrays | .[] | objects ] as $top
  | ([ $top[] | select(has(_sp_nested_tag) | not) | .["bom-ref"] | strings ] | map({key: ., value: true}) | from_entries) as $t
  | foreach ($top[] | ([., has(_sp_nested_tag)], ((.components | arrays | .[] | objects)
                                    | recurse(.components | arrays | .[] | objects) | [., true]))) as [$c, $n]
      ({s: $t, e: null};
       ($c["bom-ref"]) as $r
       | if $n and ($r | type) == "string"
         then (if .s[$r] then .e = null else .s[$r] = true | .e = $c end)
         else .e = $c end;
       .e | select(. != null) | del(.[_sp_nested_tag]));

# Every package of a document at any depth, once by bom-ref: sp_every_component
# over the product view, read by the license-conflict and malicious totals of
# the web UI, the risk report and --fail-on (the server's _every_package). A
# project or module of a source tree is replaced by what it holds, read as
# nested in it (after the top level, once by bom-ref). A layer root
# of a merge stays: it is a component the supplier delivered, with its own
# verdicts. Left out, as the web UI sets them aside as not packages: the
# scanned artifact of an image, binary or firmware scan or a merge (what it
# holds is counted), and an AI usage item. A file a component delivers is kept.
# The document's own component is counted first, with what it holds, when it is
# listed as a row (a model, or a dataset a collector marked: _sp_collected); a
# top-level component under one of their bom-refs is left out, what it holds is
# still read.
# sp_flat without the merge parts, what a project or a module holds tagged as
# nested in it, so sp_every_component reads it after the top level and once
# by bom-ref.
def _sp_flat_nested($inpart):
  [ .[]? | if sp_is_part($inpart; false)
           then sp_is_module_parent($inpart) as $m | ((.components // []) | _sp_flat_nested($m))[]
                | if type == "object" then .[_sp_nested_tag] = true else . end
           elif type == "object" and (.components | type) == "array" then .components |= sp_flat(false; false)
           else . end ];
def _sp_collected: any(.properties[]?; .name == "bomlens:dataset:collectedBy");
def _sp_root_rows:
  [ .metadata | objects | .component | objects
    | select((.type == "machine-learning-model" or (.type == "data" and _sp_collected))
             and (any(.properties[]?; .name == "bomlens:ai:usage") | not)) ];
def _sp_lift_refs($set):
  [ .[] | objects
    | if (.["bom-ref"] | type) == "string" and $set[.["bom-ref"]]
      then ((.components | arrays) | _sp_lift_refs($set))[]
      else . end ];
def sp_every_package:
  _sp_root_rows as $ro
  | ([ $ro[] | recurse(.components | arrays | .[] | objects) | .["bom-ref"] | strings ]
     | map({key: ., value: true}) | from_entries) as $set
  | {components: ($ro + (((.components | arrays) | _sp_flat_nested(false)) | _sp_lift_refs($set)))}
  | sp_every_component
  | select((sp_is_scan_target or any(sp_props[]; .name == "bomlens:ai:usage")) | not);

# The same with the document's own component first when the web server lists
# it as a row (_is_root_row in docker/web/server.py: a model, or a dataset a
# collector marked, and not an AI usage item): it and what it holds come
# first and win, so a component after them under one of their bom-refs is left
# out, at the top level too, while what that one holds is still read. A
# nested file, or nested `data` no collector marked, is not listed on its own
# (sp_is_nested_listed); what is nested in it is. Any other root is not listed;
# the models and collected datasets nested in it follow the rest, as the
# server adds them. Read by the AI profile and the risk report's model
# assessment counts.
def _sp_first_by_ref($seed):
  foreach .[] as $c ({s: $seed, e: null};
    ($c["bom-ref"]) as $r
    | if ($r | type) == "string"
      then (if .s[$r] then .e = null else .s[$r] = true | .e = $c end)
      else .e = $c end;
    .e | select(. != null));
def _sp_ref_set: [ .[] | .["bom-ref"] | strings ] | map({key: ., value: true}) | from_entries;
def sp_every_with_root:
  [ .metadata | objects | .component | objects ] as $ro
  | [ $ro[] | (.components | arrays | .[] | objects) | recurse(.components | arrays | .[] | objects) ] as $below
  | ([ $ro[] | select((.type == "machine-learning-model" or (.type == "data" and _sp_collected))
                      and (any(.properties[]?; .name == "bomlens:ai:usage") | not)) ] | length > 0) as $row
  # What the root holds is reserved as the server lists it (_listed_below):
  # its files and uncollected data are not, what is nested in them is.
  | (if $row then [ $ro[], ($below[] | select(sp_is_nested_listed)) ] | [ _sp_first_by_ref({}) ] else [] end) as $m
  | ($m | _sp_ref_set) as $mr
  | def _sp_free: (.["bom-ref"] | type) != "string" or ($mr[.["bom-ref"]] | not);
  [ .components | arrays | .[] | objects ] as $top
  | ($mr + ([ $top[] | select(_sp_free) ] | _sp_ref_set)) as $seed
  | [ foreach ($top[] | ((select(_sp_free) | [., false]),
                         ((.components | arrays | .[] | objects) | recurse(.components | arrays | .[] | objects)
                          | select(sp_is_nested_listed) | [., true]))) as [$c, $n]
        ({s: $seed, e: null};
         ($c["bom-ref"]) as $r
         | if $n and ($r | type) == "string"
           then (if .s[$r] then .e = null else .s[$r] = true | .e = $c end)
           else .e = $c end;
         .e | select(. != null)) ] as $e
  | $m[], $e[],
    (if $row then empty
     else [ $below[] | select(.type == "machine-learning-model" or (.type == "data" and _sp_collected)) ]
          | _sp_first_by_ref(($e | _sp_ref_set))
     end);

# The software components of a document: what the scan identified as software,
# the one meaning every "components" figure a reader sees carries (the closing
# summary, the conformance softwareComponentCount, the report heads, the web
# UI's header, Overview and Recent list). The listed rows (sp_listed) without
# the parts of the product (source projects and modules are already replaced by
# what they hold; the root kept for each input of a merge, the scanned image,
# binary or firmware, and the scanned artifact of a received SBOM in that shape
# are left out), without AI usage items, and without file and operating-system
# entries: a file is a path the scan catalogued, shown as a count of its own
# (fileEntries in the web summary, "N files" in the basis line), and the
# operating-system entry names the release the packages belong to. Data entries
# (a dataset an AI SBOM lists) and machine-learning models are components, and
# so is the uncollected data a merge's input root holds (the web server lists
# it in the root's place, as it lists a scan target's). When the document's
# own component is a model or a collected dataset (the subject of an AI scan,
# sp_every_with_root) it is a component too, with what it holds, once by
# bom-ref.
# The web server's _software_count and the web UI read the same set.
# Read from the document as received (sp_structure_target_refs).
def sp_layer_root_data:
  [ .[] | select(sp_is_layer_root) | (.components | arrays | .[]) | objects | select(.type == "data") ];
def sp_rows_with_root:
  if (_sp_root_rows | length) > 0 then [ sp_every_with_root | objects | sp_clean_shape ] else sp_listed end;
def sp_software:
  sp_structure_target_refs as $st
  | sp_rows_with_root as $rows
  | [ $rows[] | select(type == "object")
      | select((sp_is_scan_target or sp_is_layer_root or sp_is_ai_usage or sp_is_structure_target($st)) | not)
      | select(.type != "operating-system" and .type != "file") ]
    + ($rows | sp_layer_root_data);
