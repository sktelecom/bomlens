# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# A received document can hold values that do not have the shape CycloneDX
# gives them: a metadata or a metadata.component that is not an object, an
# entry of a components array that is not an object, or a properties, licenses
# or hashes value that is not an array (or holds an entry that is not an
# object), on a component, on metadata or on metadata.component. A components
# value that is neither null nor an array counts as one such entry.
#
# shape_view is the document with each such value left out. Every other value
# is kept, so a well-formed document is returned unchanged.
# shape_problems lists the values shape_view leaves out, each as
# {kind, path}: kind is "metadata", "root" (metadata.component), "entry" (a
# components entry or value) or "field" (properties, licenses or hashes), and
# path names it ("components[2].components[0]").
# shape_note is one line that says what was left out, for a log.
#
# Prepended by validate-sbom.sh (the copy its rows read, and the
# document-shape row), normalize-sbom.sh (its first transform),
# scan-security.sh (the copy it reads) and the metadata stamps.

def _shape_list_keys: ["properties", "licenses", "hashes"];

# The properties, licenses and hashes of an object, each kept only as an array
# of objects.
def _shape_fix_lists:
  reduce _shape_list_keys[] as $k (.;
    if .[$k] == null then .
    elif (.[$k] | type) == "array" then .[$k] |= map(objects)
    else del(.[$k]) end);

def shape_clean:
  if type != "object" then .
  else _shape_fix_lists
       | if .components == null then .
         elif (.components | type) == "array" then .components |= map(objects | shape_clean)
         else del(.components) end
  end;

def shape_view:
  if type != "object" then .
  else (if .metadata == null then .
        elif (.metadata | type) != "object" then del(.metadata)
        else .metadata |= _shape_fix_lists
             | if .metadata.component == null then .
               elif (.metadata.component | type) != "object" then del(.metadata.component)
               else .metadata.component |= shape_clean end
        end)
       | shape_clean end;

def _shape_list_problems($p):
  . as $o
  | _shape_list_keys[] as $k
  | ($o[$k]) as $v
  | if $v == null then empty
    elif ($v | type) != "array" then {kind: "field", path: "\($p).\($k)"}
    else $v | to_entries[] | select((.value | type) != "object")
         | {kind: "field", path: "\($p).\($k)[\(.key)]"}
    end;

# . is the components value at path $p.
def _shape_component_problems($p):
  if . == null then empty
  elif type != "array" then {kind: "entry", path: $p}
  else to_entries[]
       | "\($p)[\(.key)]" as $q
       | .value
       | if type != "object" then {kind: "entry", path: $q}
         else _shape_list_problems($q), (.components | _shape_component_problems($q + ".components"))
         end
  end;

def shape_problems:
  if type != "object" then []
  else [ (if .metadata == null then empty
          elif (.metadata | type) != "object" then {kind: "metadata", path: "metadata"}
          else (.metadata | _shape_list_problems("metadata")),
               (if .metadata.component == null then empty
                elif (.metadata.component | type) != "object" then {kind: "root", path: "metadata.component"}
                else .metadata.component
                     | _shape_list_problems("metadata.component"),
                       (.components | _shape_component_problems("metadata.component.components"))
                end)
          end),
         (.components | _shape_component_problems("components")) ]
  end;

# One line from a shape_problems list: how many values were left out, which
# kinds, and where (at most 20 positions). Empty when there is none.
def shape_note_of($p):
  if ($p | length) == 0 then ""
  else ([ $p[] | select(.kind == "entry") ] | length) as $e
       | ([ $p[] | select(.kind == "field") ] | length) as $f
       | ([ (if any($p[]; .kind == "metadata") then "metadata (not an object)" else empty end),
            (if any($p[]; .kind == "root") then "metadata.component (not an object)" else empty end),
            (if $e > 0 then "\($e) components entr\(if $e == 1 then "y" else "ies" end) (not an object)" else empty end),
            (if $f > 0 then "\($f) properties, licenses or hashes value\(if $f == 1 then "" else "s" end) (not a list of objects)" else empty end) ]
          | join(", ")) as $what
       | "\($p | length) value\(if ($p | length) == 1 then "" else "s" end) without the CycloneDX shape left out: \($what); at "
         + ([ $p[0:20][] | .path ] | join(", "))
         + (if ($p | length) > 20 then " and \(($p | length) - 20) more" else "" end)
  end;
def shape_note: shape_note_of(shape_problems);
