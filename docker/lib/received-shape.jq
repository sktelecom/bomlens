# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# A received document can hold values that do not have the shape CycloneDX
# gives them: a metadata or a metadata.component that is not an object, an
# entry of a components array that is not an object, or a properties, licenses
# or hashes value that is not an array (or holds an entry that is not an
# object), on a component, on metadata or on metadata.component; the same for
# externalReferences there, and for services and metadata.tools (an array of
# objects, or the object of CycloneDX 1.5 and later whose components and
# services are arrays of objects; any other metadata.tools value counts). A
# dependencies value that is not an array of objects with a string ref, and a
# dependsOn or provides that is not an array of strings, count too, and so do
# the lists inside the entries of services (at any depth) and of the tools. A
# components value that is neither null nor an array counts as one such entry.
#
# shape_view is the document with each such value left out. Every other value
# is kept, so a well-formed document is returned unchanged.
# shape_problems lists the values shape_view leaves out, each as
# {kind, path}: kind is "metadata", "root" (metadata.component), "entry" (a
# components entry or value), "field" (properties, licenses or hashes), "list"
# (externalReferences or services), "tools" (metadata.tools) or "dependency"
# (dependencies, one of its entries, a dependsOn or a provides), and path names it
# ("components[2].components[0]").
# shape_note is one line that says what was left out, for a log.
#
# Prepended by validate-sbom.sh (the copy its rows read, and the
# document-shape row), normalize-sbom.sh (its first transform),
# scan-security.sh (the copy it reads) and the metadata stamps.

def _shape_list_keys: ["properties", "licenses", "hashes", "externalReferences"];

# The properties, licenses, hashes and externalReferences of an object, each
# kept only as an array of objects.
def _shape_fix_lists:
  reduce _shape_list_keys[] as $k (.;
    if .[$k] == null then .
    elif (.[$k] | type) == "array" then .[$k] |= map(objects)
    else del(.[$k]) end);

# The tools of metadata: an array of objects, or the object whose components
# and services are arrays of objects. Each tool keeps its lists as arrays of
# objects. Any other value is left out.
def _shape_fix_tools:
  if .tools == null then .
  elif (.tools | type) == "array" then .tools |= map(objects | _shape_fix_lists)
  elif (.tools | type) == "object" then
    .tools |= reduce ("components", "services") as $k (.;
      if .[$k] == null then .
      elif (.[$k] | type) == "array" then .[$k] |= map(objects | _shape_fix_lists)
      else del(.[$k]) end)
  else del(.tools) end;

# The dependencies of a document: an array of objects whose ref, when given,
# is a string, and whose dependsOn and provides are arrays of strings.
def _shape_dependency_keys: ["dependsOn", "provides"];
def _shape_fix_dependencies:
  if .dependencies == null then .
  elif (.dependencies | type) != "array" then del(.dependencies)
  else .dependencies |= map(objects
         | select(.ref == null or (.ref | type) == "string")
         | reduce _shape_dependency_keys[] as $k (.;
             if .[$k] == null then .
             elif (.[$k] | type) == "array" then .[$k] |= map(strings)
             else del(.[$k]) end))
  end;

# The services of an object (the document, or a service), each an object whose
# lists are arrays of objects, and whose own services are read the same way.
def _shape_fix_services:
  if .services == null then .
  elif (.services | type) == "array" then .services |= map(objects | _shape_fix_lists | _shape_fix_services)
  else del(.services) end;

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
        else .metadata |= (_shape_fix_lists | _shape_fix_tools)
             | if .metadata.component == null then .
               elif (.metadata.component | type) != "object" then del(.metadata.component)
               else .metadata.component |= shape_clean end
        end)
       | _shape_fix_dependencies
       | _shape_fix_services
       | shape_clean end;

def _shape_kind($k): if $k == "externalReferences" then "list" else "field" end;


# The values _shape_fix_dependencies leaves out.
def _shape_dependency_problems:
  if .dependencies == null then empty
  elif (.dependencies | type) != "array" then {kind: "dependency", path: "dependencies"}
  else .dependencies | to_entries[]
       | "dependencies[\(.key)]" as $q
       | .value
       | if type != "object" or (.ref != null and (.ref | type) != "string") then {kind: "dependency", path: $q}
         else . as $d | _shape_dependency_keys[] as $k
              | ($d[$k]) as $v
              | if $v == null then empty
                elif ($v | type) != "array" then {kind: "dependency", path: "\($q).\($k)"}
                else $v | to_entries[] | select((.value | type) != "string")
                     | {kind: "dependency", path: "\($q).\($k)[\(.key)]"} end
         end
  end;

def _shape_list_problems($p):
  . as $o
  | _shape_list_keys[] as $k
  | ($o[$k]) as $v
  | if $v == null then empty
    elif ($v | type) != "array" then {kind: _shape_kind($k), path: "\($p).\($k)"}
    else $v | to_entries[] | select((.value | type) != "object")
         | {kind: _shape_kind($k), path: "\($p).\($k)[\(.key)]"}
    end;

# The values _shape_fix_tools leaves out of a metadata.
def _shape_tools_problems:
  def one($p): _shape_list_problems($p);
  def objs($v; $p):
    if $v == null then empty
    elif ($v | type) != "array" then {kind: "tools", path: $p}
    else $v | to_entries[] | "\($p)[\(.key)]" as $q | .value
         | if type != "object" then {kind: "tools", path: $q} else one($q) end end;
  if .tools == null then empty
  elif (.tools | type) == "array" then objs(.tools; "metadata.tools")
  elif (.tools | type) == "object" then
    (.tools as $t | ("components", "services") as $k | objs($t[$k]; "metadata.tools.\($k)"))
  else {kind: "tools", path: "metadata.tools"} end;

# The values _shape_fix_services leaves out of the services of an object at
# path prefix $p ("" for the document, "services[0]." inside a service).
def _shape_services_problems($p):
  ($p + "services") as $q
  | if .services == null then empty
    elif (.services | type) != "array" then {kind: "list", path: $q}
    else .services | to_entries[]
         | "\($q)[\(.key)]" as $e
         | .value
         | if type != "object" then {kind: "list", path: $e}
           else _shape_list_problems($e), _shape_services_problems($e + ".") end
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
               (.metadata | _shape_tools_problems),
               (if .metadata.component == null then empty
                elif (.metadata.component | type) != "object" then {kind: "root", path: "metadata.component"}
                else .metadata.component
                     | _shape_list_problems("metadata.component"),
                       (.components | _shape_component_problems("metadata.component.components"))
                end)
          end),
         (.components | _shape_component_problems("components")),
         _shape_dependency_problems,
         _shape_services_problems("") ]
  end;

# One line from a shape_problems list: how many values were left out, which
# kinds, and where (at most 20 positions). Empty when there is none.
def shape_note_of($p):
  if ($p | length) == 0 then ""
  else ([ $p[] | select(.kind == "entry") ] | length) as $e
       | ([ $p[] | select(.kind == "field") ] | length) as $f
       | ([ $p[] | select(.kind == "list") ] | length) as $l
       | ([ $p[] | select(.kind == "tools") ] | length) as $t
       | ([ $p[] | select(.kind == "dependency") ] | length) as $d
       | ([ (if any($p[]; .kind == "metadata") then "metadata (not an object)" else empty end),
            (if any($p[]; .kind == "root") then "metadata.component (not an object)" else empty end),
            (if $e > 0 then "\($e) components entr\(if $e == 1 then "y" else "ies" end) (not an object)" else empty end),
            (if $f > 0 then "\($f) properties, licenses or hashes value\(if $f == 1 then "" else "s" end) (not a list of objects)" else empty end),
            (if $l > 0 then "\($l) externalReferences or services value\(if $l == 1 then "" else "s" end) (not a list of objects)" else empty end),
            (if $t > 0 then "\($t) metadata.tools value\(if $t == 1 then "" else "s" end) (not a list of objects, or an object whose components and services are lists of objects)" else empty end),
            (if $d > 0 then "\($d) dependencies value\(if $d == 1 then "" else "s" end) (not an object with a string ref, or a dependsOn or provides that is not a list of strings)" else empty end) ]
          | join(", ")) as $what
       | "\($p | length) value\(if ($p | length) == 1 then "" else "s" end) without the CycloneDX shape left out: \($what); at "
         + ([ $p[0:20][] | .path ] | join(", "))
         + (if ($p | length) > 20 then " and \(($p | length) - 20) more" else "" end)
  end;
def shape_note: shape_note_of(shape_problems);
