#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# merge-sbom.sh — merge several CycloneDX SBOMs into one.
#
# Usage: merge-sbom.sh <output.json> <project_name> <project_version> <in1> <in2> [...]
#   produces <output.json> (CycloneDX 1.6) whose root component is the project,
#   with every input's components flattened and deduped by purl.
#
# Built for layered server SBOMs: an OS rootfs layer, an application layer, and a
# static-link layer are each scanned separately, then merged here so the
# downstream pipeline (notice/security/risk-report) sees one component set.
#
# Each component keeps a `bomlens:layer` property naming the source layer (the
# input's root component name, or layer-<index>), so provenance survives the
# merge. Dedup keeps the first occurrence, so the first layer listed wins.
#
# The per-layer `dependencies` graphs are merged too (edges unioned by ref), so
# the merged BOM keeps transitive-dependency information — required by the SKT
# conformance check. bom-refs rarely collide across ecosystems; identical refs
# have their dependsOn lists unioned.
#
# With MERGE_LAYER_ROOTS=true (the --merge of separate SBOMs into a product),
# each layer's own root component (the scanned rootfs, the application, the
# firmware image) is kept as a component, tagged bomlens:layerRoot, and the
# product root depends on every layer root, so the merged graph reaches each
# layer from the product and the layers' own edges from their roots still
# point at something. A layer root without a bom-ref gets
# bomlens-layer:<index>:<name>@<version>, and a component without one its purl.
# A bom-ref two inputs both use (or the product's own) is changed in the later
# input, with that input's references, before the inputs are joined. When two
# components have the same purl, what is nested in the dropped one joins what
# is nested in the kept one, every reference follows, and an edge to a ref
# nothing carries is dropped. services, provides and compositions are carried
# too; an input's vulnerabilities, annotations and other sections are not
# (merge-layers.py). Without MERGE_LAYER_ROOTS (the merges a scan
# makes of its own partial SBOMs, such as the vendored set into a source scan)
# the inputs' roots are dropped and the edges kept as they are, because the
# scan's root edges still name the root the scan restores afterwards.
#
# MERGE_ROOT_TYPE sets the product root's CycloneDX type (application by
# default): device or firmware for an appliance, operating-system for a
# distribution image. Ignored when MERGE_ROOT_FROM keeps an input's root.
#
# Root preservation (AI path): by default the output is a fresh CycloneDX 1.6
# document with a new root component. When MERGE_ROOT_FROM points at one of the
# input files, the output instead keeps THAT input's specVersion and
# metadata.component (root) — so an ML-BOM (1.7, carrying a machine-learning-model
# root with a modelCard) can absorb an application's software components without
# being downgraded to 1.6 or losing its modelCard. Only the component/dependency
# sets are merged; the preserved root's own components are included via the normal
# input flattening below (pass the ML-BOM as an input too).
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=docker/lib/cdx-version.sh
. "$SCRIPT_DIR/cdx-version.sh"

OUTPUT="$1"
NAME="$2"
VERSION="$3"
shift 3 2>/dev/null || true

if [ -z "$OUTPUT" ] || [ -z "$NAME" ] || [ -z "$VERSION" ]; then
    echo "[merge] usage: merge-sbom.sh <output.json> <name> <version> <in1> <in2> [...]" >&2
    exit 1
fi
if [ "$#" -lt 2 ]; then
    echo "[merge] need at least 2 input SBOMs to merge (got $#)." >&2
    exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "[merge] ERROR: jq not installed in this image." >&2
    exit 1
fi

GEN_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

MERGE_ROOT_TYPE="${MERGE_ROOT_TYPE:-application}"
case "$MERGE_ROOT_TYPE" in
    application|framework|library|container|platform|operating-system|device|device-driver|firmware|file) ;;
    *) echo "[merge] ERROR: MERGE_ROOT_TYPE '$MERGE_ROOT_TYPE' is not a CycloneDX component type (application, device, firmware, operating-system, container, platform, framework, library, device-driver, file)." >&2
       exit 1 ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Optional base SBOM whose specVersion + root metadata.component are preserved
# (AI path: keep the ML-BOM's 1.7 spec and modelCard). Ignored if unset, missing,
# or not valid JSON — the merge then falls back to a fresh 1.6 root. The preserved
# root's name/version are OVERRIDDEN with the caller's NAME/VERSION: generators
# name their root after ephemeral job ids (the OWASP AIBOM Generator emits
# "job-<timestamp>"), and the caller-supplied identity is the contract every merge
# mode guarantees. The root object goes through a FILE + --slurpfile, not --argjson
# argv (same ARG_MAX rule as the components below — a root modelCard can exceed
# Linux's 128 KiB per-argument limit and abort the merge under set -e).
MERGE_ROOT_FROM="${MERGE_ROOT_FROM:-}"
case "${MERGE_LAYER_ROOTS:-false}" in true) LAYER_ROOTS=true ;; *) LAYER_ROOTS=false ;; esac
PRESERVE_SPEC=""
ROOT_META_FILE="$WORK/root-meta.json"
echo "null" > "$ROOT_META_FILE"
if [ -n "$MERGE_ROOT_FROM" ] && [ -s "$MERGE_ROOT_FROM" ] && jq empty "$MERGE_ROOT_FROM" >/dev/null 2>&1; then
    PRESERVE_SPEC=$(jq -r '.specVersion // empty' "$MERGE_ROOT_FROM" 2>/dev/null)
    jq -c --arg name "$NAME" --arg version "$VERSION" \
        '.metadata.component // null | if . == null then null else . + {name: $name, version: $version} end' \
        "$MERGE_ROOT_FROM" > "$ROOT_META_FILE" 2>/dev/null || echo "null" > "$ROOT_META_FILE"
    if [ -n "$PRESERVE_SPEC" ] && [ "$(cat "$ROOT_META_FILE")" != "null" ]; then
        echo "[merge] preserving root from $MERGE_ROOT_FROM (specVersion=$PRESERVE_SPEC, modelCard kept, named $NAME@$VERSION)"
    else
        PRESERVE_SPEC=""
        echo "null" > "$ROOT_META_FILE"
        echo "[merge] WARN: MERGE_ROOT_FROM has no specVersion/metadata.component; using fresh $CDX_SPEC_VERSION root." >&2
    fi
fi

# The product root's bom-ref: no component of an input may take it.
PRODUCT_REF=$(jq -r --arg n "$NAME" --arg v "$VERSION" '.["bom-ref"] // ("bomlens-root:" + $n + "@" + $v)' "$ROOT_META_FILE" 2>/dev/null)
[ -n "$PRODUCT_REF" ] && [ "$PRODUCT_REF" != "null" ] || PRODUCT_REF="bomlens-root:$NAME@$VERSION"

# Collect each input's components into a temp file, tagging each with its source
# layer. Drop components without a real name (syft's empty "os:unknown" noise). A
# malformed input is skipped with a warning rather than aborting the whole merge.
# Components are passed between jq steps via FILES, not argv — a real server SBOM
# has hundreds/thousands of components and `--argjson <big-json>` overflows
# ARG_MAX ("Argument list too long").
i=0
valid=0
LAYERS=()        # index, layer name, base, file of each valid input
LAYER_FILES=()
for f in "$@"; do
    if [ ! -s "$f" ] || ! jq empty "$f" >/dev/null 2>&1; then
        echo "[merge] WARN: skipping missing or invalid SBOM: $f" >&2
        i=$((i + 1))
        continue
    fi
    LAYER=$(jq -r '.metadata.component.name // empty' "$f" 2>/dev/null)
    [ -n "$LAYER" ] || LAYER="layer-$i"
    # The input whose root becomes the product root (MERGE_ROOT_FROM) is not a
    # layer of itself.
    IS_BASE=false
    [ -n "$MERGE_ROOT_FROM" ] && [ "$f" -ef "$MERGE_ROOT_FROM" ] && [ "$(cat "$ROOT_META_FILE")" != "null" ] && IS_BASE=true
    if [ "$LAYER_ROOTS" = true ]; then
        LAYERS+=("$i" "$LAYER" "$IS_BASE" "$f")
        LAYER_FILES+=("$f")
        valid=$((valid + 1))
        i=$((i + 1))
        continue
    fi
    jq -c --arg L "$LAYER" '
        def tag: .properties = ((.properties // []) + [{name: "bomlens:layer", value: $L}]);
        [ .components[]?
          | select((.name // "") != "")
          | tag ]' \
        "$f" > "$WORK/comps-$i.json"
    # Keep each layer's dependency graph so the merged BOM retains transitive
    # edges (a mandatory SKT conformance check; dropping them fails it).
    jq -c '[ .dependencies[]? ]' "$f" > "$WORK/deps-$i.json"
    valid=$((valid + 1))
    i=$((i + 1))
done

if [ "$valid" -eq 0 ]; then
    echo "[merge] ERROR: no valid CycloneDX inputs to merge." >&2
    exit 1
fi

# Merge all per-layer component files, dedupe by purl (fallback name@version).
# `jq -s` slurps each file as one array element; `add` concatenates them. An OS
# package's purl is compared in the form normalize-sbom.sh writes it
# (os-purl-form.jq), so a layer from an older BomLens SBOM (epoch in the
# version, an upstream qualifier) and one from a newer one name the same
# package once. The kept component's own purl is not changed here; normalize
# rewrites it later.
echo '[]' > "$WORK/services.json"
echo '[]' > "$WORK/compositions.json"
if [ "$LAYER_ROOTS" = true ]; then
    jq -n "$(cat "$SCRIPT_DIR/os-purl-form.jq")"'
        [inputs | .. | objects | .purl? | strings] | unique | map({key: ., value: os_purl_form(true)}) | from_entries
    ' "${LAYER_FILES[@]}" > "$WORK/purl-keys.json"
    MERGE_VERSION="$VERSION" python3 "$SCRIPT_DIR/merge-layers.py" "$WORK" "$ROOT_META_FILE" "$PRODUCT_REF" "$WORK/purl-keys.json" "${LAYERS[@]}"
else
    jq -s "$(cat "$SCRIPT_DIR/os-purl-form.jq")"'
        add
        | group_by(if (.purl | type) == "string" then (.purl | os_purl_form(true)) else ((.name // "") + "@" + (.version // "")) end)
        | map(.[0])
        | sort_by(.purl // ((.name // "") + "@" + (.version // "")))
    ' "$WORK"/comps-*.json > "$WORK/components.json"
    # The per-layer dependency graphs are unioned by ref, so the merged BOM
    # keeps transitive-dependency information. bom-refs rarely collide across
    # ecosystems (pkg:rpm vs pkg:npm …). Entries with no edges are dropped.
    jq -s '
        add
        | group_by(.ref)
        | map({ ref: .[0].ref, dependsOn: ([ .[].dependsOn[]? ] | unique) })
        | map(select((.ref != null) and ((.dependsOn | length) > 0)))
    ' "$WORK"/deps-*.json > "$WORK/dependencies.json"
fi

NTOTAL=$(jq 'length' "$WORK/components.json")
NEDGES=$(jq '[.[].dependsOn[]?] | length' "$WORK/dependencies.json")

# --slurpfile reads the merged components/dependencies AND the preserved root from
# files (ARG_MAX safe — see the comment at the collection loop). When a base root
# is preserved, keep its specVersion and metadata.component (incl. any modelCard,
# renamed to the caller's NAME/VERSION above); otherwise emit a fresh root at
# $CDX_SPEC_VERSION. The preserved root's own component is not re-added as a plain
# component — it stays the metadata.component — so the merged component set is
# deduped as usual.
jq -n \
    --slurpfile comps "$WORK/components.json" \
    --slurpfile deps "$WORK/dependencies.json" \
    --slurpfile services "$WORK/services.json" \
    --slurpfile compositions "$WORK/compositions.json" \
    --slurpfile meta "$ROOT_META_FILE" \
    --arg name "$NAME" \
    --arg version "$VERSION" \
    --arg ts "$GEN_AT" \
    --arg rtype "$MERGE_ROOT_TYPE" \
    --arg product "$PRODUCT_REF" \
    --argjson layered "$LAYER_ROOTS" \
    --arg spec "${PRESERVE_SPEC:-$CDX_SPEC_VERSION}" '
{
  bomFormat: "CycloneDX",
  specVersion: $spec,
  version: 1,
  metadata: {
    timestamp: $ts,
    tools: { components: [ { type: "application", name: "bomlens-merge" } ] },
    component: (($meta[0] // { type: $rtype, name: $name, version: $version })
               | if $layered then .["bom-ref"] = $product else . end)
  },
  components: $comps[0],
  dependencies: $deps[0]
}
+ (if ($services[0] | length) > 0 then {services: $services[0]} else {} end)
+ (if ($compositions[0] | length) > 0 then {compositions: $compositions[0]} else {} end)' > "$OUTPUT"

if [ "$LAYER_ROOTS" = true ]; then
    NLAYERS=$(jq 'length' "$WORK/layer-roots.json")
    echo "[merge] SBOM written: $OUTPUT (components=${NTOTAL}, dependency edges=${NEDGES}, from ${valid} layer(s); the product depends on ${NLAYERS} layer root(s))"
else
    echo "[merge] SBOM written: $OUTPUT (components=${NTOTAL}, dependency edges=${NEDGES}, from ${valid} layer(s))"
fi
