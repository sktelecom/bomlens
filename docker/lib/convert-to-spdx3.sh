#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# convert-to-spdx3.sh: export the finished CycloneDX BOM of a software scan as
# SPDX 3.0.1 JSON-LD with `syft convert`, then add what the converter leaves out
# (spdx3-software.py). Like convert-to-spdx.sh (SPDX 2.3) this is an additional
# artifact and never changes its input. AI model and dataset scans have their own
# SPDX 3.0.1 document (convert-to-spdx3-ai.py, _bom.spdx3.json).
#
# Usage: convert-to-spdx3.sh <input_cyclonedx.json> <output.json> [--stable]
set -e

INPUT="$1"
OUTPUT="$2"
MODE="${3:-}"

if [ -z "$INPUT" ] || [ ! -f "$INPUT" ]; then
    echo "[spdx3] input SBOM not found: $INPUT" >&2
    exit 1
fi
if [ -z "$OUTPUT" ]; then
    echo "[spdx3] output path required (usage: convert-to-spdx3.sh <input> <output.json> [--stable])" >&2
    exit 1
fi
if ! command -v syft >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    echo "[spdx3] ERROR: syft or python3 not available in this image; cannot export SPDX 3.0.1." >&2
    exit 1
fi

# Written under a temporary name: a half-made file must never be taken for the
# finished export (the web UI returns an existing file as it is).
PART="${OUTPUT}.part"
trap 'rm -f "$PART" "$PART.tmp"' EXIT

if ! SYFT_CHECK_FOR_APP_UPDATE=false syft convert "$INPUT" -o spdx-json@3.0="$PART" >/dev/null 2>&1; then
    echo "[spdx3] ERROR: syft convert to SPDX 3.0.1 failed for: $INPUT" >&2
    exit 1
fi
if [ ! -s "$PART" ] || ! jq -e '."@graph" | length > 0' "$PART" >/dev/null 2>&1; then
    echo "[spdx3] ERROR: produced output is not SPDX 3 JSON-LD: $OUTPUT" >&2
    exit 1
fi

LIB_DIR="$(cd "$(dirname "$0")" && pwd)"
ARGS=("$INPUT" "$PART")
[ "$MODE" = "--stable" ] && ARGS+=(--stable)
python3 "$LIB_DIR/spdx3-software.py" "${ARGS[@]}" || exit 1
mv "$PART" "$OUTPUT"

NPKG=$(jq '[."@graph"[] | select(.type == "software_Package")] | length' "$OUTPUT" 2>/dev/null || echo 0)
echo "[spdx3] SPDX 3.0.1 ready: $OUTPUT (packages=$NPKG)"
