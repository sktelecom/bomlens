# SPDX-License-Identifier: Apache-2.0
# For each package URL named in $purls, the direct dependencies of the scanned
# product that pull it in: the entries of the root component's dependsOn that
# the component is reached through, nearest first, at most $max of them.
#
#   jq -f introduced-by.jq --argjson purls '["pkg:maven/a/b@1"]' --argjson max 3 sbom.json
#
# Output: {graph: <bool>, skipped: <string>, map: {purl: [{name, version, purl, direct}]}}
#   graph    false when the SBOM has no usable dependency graph (no edge, or no
#            root to count from); map is then empty.
#   skipped  "too-large" when the SBOM holds more components than the cap; the
#            map is then empty (the walk is not worth its cost on such a graph).
#   direct   true on the entry for the component itself when it is a direct
#            dependency (the fix is to raise it).
# A component the walk cannot connect to the root gets no entry: the reader is
# told nothing rather than a guess.
include "source-project" {search: "./"};
def cap: 20000;
# Only the object entries of components[] are read.
([ .components | arrays | .[] | objects ]) as $comps
| ([ .dependencies[]? | select((.ref // "") != "") ]) as $deps
| ([ .metadata | objects | .component | objects | .["bom-ref"] | strings | select(. != "") ][0] // "") as $root
| ($deps | map({key: .ref, value: (.dependsOn // [])}) | from_entries) as $down
# The scanned image, binary or firmware an IMAGE, BINARY or FIRMWARE scan keeps
# under the product root (stamp-metadata.sh --keep-target; the same rule as
# vuln-coverage.jq vc_scan_target, the server and the web UI), in a run that
# wrote the mark.
# A received SBOM in that shape has its one artifact read the same way, for
# the graph only (sp_structure_target_refs).
| sp_structure_target_refs as $st
| ([ $comps[] | objects
     | select(sp_is_structure_target($st))
     | .["bom-ref"] // empty | strings ] | map({key: ., value: true}) | from_entries) as $is_target
| (if $root != "" and ($down[$root] != null) then $down[$root]
   else
     # No usable root reference: what nothing depends on, among the nodes that
     # have edges, is the top, and its dependencies are the direct ones.
     ([ $deps[].dependsOn[]? ] | map({key: ., value: true}) | from_entries) as $targets
     | [ $deps[] | select($targets[.ref] | not) | .dependsOn[]? ] | unique
   end) as $top0
# The projects of a multi-ecosystem source tree (bomlens:source-project,
# stamp-metadata.sh) and their modules (the applications nested in them, as a
# Maven or Gradle build writes them) stand between the product root and the
# packages, as the scan target does: what each of them depends on is a direct
# dependency. In a merge of SBOMs into a product, so do the root kept for each
# input (bomlens:layerRoot) and the scan target under it: the product's direct
# dependencies are those of each input.
| sp_product_part_refs as $is_project
| ($top0 | sp_expand($down; $is_project) | unique) as $top
# root -> scan target -> what the artifact holds: the target's children are the
# direct dependencies. When no other edge exists and the target's list is every
# other component, it is the stamp's stand-in for a graph the scanner never
# wrote: the SBOM is flat.
| (if ($top | length) == 1 and $is_target[$top[0]] then $top[0] else "" end) as $t
| (if $t != "" then ($down[$t] // []) else $top end) as $direct
| ($t != "" and
   ([ $deps[] | select(.ref != $root and .ref != $t and ((.dependsOn // []) | length) > 0) ] | length) == 0
   and (($direct | unique) == ([ $comps[] | objects | .["bom-ref"] // empty | strings | select($is_target[.] | not) ] | unique))) as $flat
| ([ $deps[] | .dependsOn[]? ] | length) as $edges
| if $edges == 0 or $flat or ($direct | length) == 0 then {graph: false, skipped: "", map: {}}
  elif ($comps | length) > cap then {graph: true, skipped: "too-large", map: {}}
  else
    # One reduce over (child, parent) pairs: a reduce nested in another copied
    # the index on every entry, so the cost grew with the square of the graph.
    (reduce ($deps[] | .ref as $p | (.dependsOn // [])[] | [., $p]) as [$c, $p] ({}; .[$c] += [$p])) as $up
    | ($direct | map({key: ., value: true}) | from_entries) as $isdirect
    # Named from nested components too, so that a module (nested in a project,
    # or in the root of a one-ecosystem build) is named rather than shown by its
    # raw reference; a top-level entry wins.
    | (([ ($comps[] | .components | arrays | .[]), (.metadata | objects | .component | objects | .components | arrays | .[])
          | objects | recurse(.components | arrays | .[] | objects) ] + $comps)
       | map(select((.["bom-ref"] // "") != "")
             | {key: .["bom-ref"], value: {name: (.name // ""), version: (.version // ""), purl: (.purl // "")}})
       | from_entries) as $info
    | ($comps | map(select((.purl // "") != "" and (.["bom-ref"] // "") != "")
                    | {key: .purl, value: .["bom-ref"]}) | reverse | from_entries) as $ref_of
    | def walk($start):
        # Breadth-first toward the root; a direct dependency ends the walk.
        if $isdirect[$start] then [$start]
        else
          {seen: {($start): true}, front: [$start], hits: []}
          | until((.front | length) == 0 or (.hits | length) >= $max;
              .seen as $seen
              | (.front | map($up[.] // []) | add // [] | unique
                 | map(select(. != $root and . != $t and ($seen[.] | not)))) as $next
              | .seen += ($next | map({key: ., value: true}) | from_entries)
              # A part is walked through, never named: what it depends on is
              # direct, so a walk reaches one only on its way to the root.
              | .hits += ($next | map(select($isdirect[.] and ($is_project[.] | not))))
              | .front = ($next | map(select($isdirect[.] | not))))
          | .hits[0:$max]
        end;
      {graph: true, skipped: "",
       map: ($purls | unique
             | map(. as $p | ($ref_of[$p] // null) as $r
                   | select($r != null)
                   | (walk($r) | map(. as $h | ($info[$h] // {name: $h, version: "", purl: ""}) + {direct: ($h == $r)})) as $by
                   | select(($by | length) > 0)
                   | {key: $p, value: $by})
             | from_entries)}
  end
