# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# A received document can hold a metadata or a metadata.component that is not
# an object, or entries of a components array that are not objects. shape_view
# is the document with each such value missing: a metadata or root component
# that is not an object is removed, an entry of a components array (at any
# depth) that is not an object is left out, and a components value that is
# neither null nor an array is removed. Every other value is kept, so a
# well-formed document is returned unchanged. Prepended by validate-sbom.sh
# (the copy its rows read) and normalize-sbom.sh (the first transform).

def shape_clean:
  if type != "object" then .
  elif .components == null then .
  elif (.components | type) == "array" then .components |= map(objects | shape_clean)
  else del(.components) end;

def shape_view:
  if type != "object" then .
  else (if .metadata == null then .
        elif (.metadata | type) != "object" then del(.metadata)
        elif .metadata.component == null then .
        elif (.metadata.component | type) != "object" then del(.metadata.component)
        else .metadata.component |= shape_clean end)
       | shape_clean end;
