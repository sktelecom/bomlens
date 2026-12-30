#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# scan-aibom.sh — generate an AI SBOM for a HuggingFace model with the OWASP
# AIBOM Generator, emitting CycloneDX 1.7.
#
# Usage: scan-aibom.sh <hf_model_id> <output_sbom.json> <version>
#   produces <output_sbom.json> (CycloneDX 1.7, machine-learning-model + modelCard)
#
# The generator (owasp-aibom-generator, Apache-2.0) lives ONLY in the opt-in
# `bomlens-aibom` image and fetches model-card metadata from the HuggingFace API
# (network). HF_TOKEN, when set in the environment, is picked up implicitly by
# huggingface_hub inside the generator — that is what makes a private or gated
# repo readable. Never echo the value. It writes both a 1.6 file and a
# `<out>_1_7.json` variant; we keep the
# 1.7 one to match the AI-path format decision. The common post-processing
# (normalize/notice/risk) then runs on it unchanged — normalize preserves the 1.7
# specVersion and the modelCard.
set -e

MODEL_ID="$1"
OUTPUT="$2"
VERSION="${3:-unknown}"

if [ -z "$MODEL_ID" ]; then
    echo "[aibom] a HuggingFace model id is required (usage: scan-aibom.sh <owner/name> <out.json> <version>)" >&2
    exit 1
fi
if [ -z "$OUTPUT" ]; then
    echo "[aibom] output path is required" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BASE="$WORK/aibom.json"   # absolute (mktemp -d), so it survives the cwd change below

# Resolve the generator. The reliable form is running the module from the cloned
# repo dir: its data files (model-field registry, SPDX schema) load by relative
# path, and a bare `pip install` drops them. The `aibom` console script is only a
# fallback. Absent both => this is the base image, not the opt-in aibom image.
AIBOM_DIR="${AIBOM_DIR:-/opt/aibom-generator}"

# Report only whether a token is present, never its value or length.
if [ -n "${HF_TOKEN:-}" ]; then HF_AUTH=enabled; else HF_AUTH=anonymous; fi

echo "[aibom] generating AI SBOM for $MODEL_ID (OWASP AIBOM Generator)"
echo "[aibom] HuggingFace auth: $HF_AUTH"
# Writes the 1.6 file to $BASE and a sibling 1.7 variant to <base>_1_7.json.
#
# Capture the generator's own output while still streaming it: it swallows a
# failed HuggingFace fetch (src/models/service.py returns {} / None and only
# logs a warning), then fills the card with defaults, so its log is the one
# place that says the model was never actually read. PIPESTATUS keeps the
# generator's exit code rather than tee's.
GENLOG="$WORK/generator.log"
gen_rc=0
if [ -f "$AIBOM_DIR/src/cli.py" ]; then
    ( cd "$AIBOM_DIR" && python3 -m src.cli "$MODEL_ID" --version "$VERSION" --output "$BASE" ) 2>&1 | tee "$GENLOG" >&2
    gen_rc=${PIPESTATUS[0]}
elif command -v aibom >/dev/null 2>&1; then
    aibom "$MODEL_ID" --version "$VERSION" --output "$BASE" 2>&1 | tee "$GENLOG" >&2
    gen_rc=${PIPESTATUS[0]}
else
    echo "[aibom] ERROR: owasp-aibom-generator not installed in this image." >&2
    echo "[aibom]   Rebuild the aibom image: docker build --build-arg SBOM_AIBOM=true -t bomlens-aibom ./docker" >&2
    exit 1
fi
if [ "$gen_rc" -ne 0 ]; then
    echo "[aibom] ERROR: generation failed for $MODEL_ID (check the model id and HuggingFace network access)." >&2
    if [ "$HF_AUTH" = anonymous ]; then
        echo "[aibom]   Running anonymously. A private or gated repo needs HF_TOKEN (read scope)." >&2
    else
        echo "[aibom]   Running authenticated. Check that the token's account can read this repo." >&2
    fi
    exit 1
fi

# Exit 0 does NOT mean the model was read. The generator logs a warning and
# carries on when the fetch fails, then fills the card with generic defaults
# ("transformer", "text-generation", string in/out) that look like a real
# result. That fabricated card is worse than an empty one: it passes the
# card-present gate below and yields a conformance report that reads as a pass
# for a model nobody could open. Its log is the only honest signal, so treat a
# failed card fetch as fatal here.
if [ -s "$GENLOG" ] && grep -qF "Error fetching model card for $MODEL_ID" "$GENLOG"; then
    echo "[aibom] ERROR: the model card for $MODEL_ID could not be read." >&2
    echo "[aibom]   The generator fell back to placeholder values, so any SBOM built from" >&2
    echo "[aibom]   this run would describe defaults rather than your model. Refusing it." >&2
    if grep -qE "401|403" "$GENLOG"; then
        if [ "$HF_AUTH" = anonymous ]; then
            echo "[aibom]   HuggingFace refused the request and no credential was supplied." >&2
            echo "[aibom]   A private or gated repo needs HF_TOKEN (read scope)." >&2
        else
            echo "[aibom]   HuggingFace refused the request despite a credential. Check that the" >&2
            echo "[aibom]   token's account can read this repo; a gated repo also needs its access" >&2
            echo "[aibom]   request approved, and an org token may still be pending approval." >&2
        fi
    else
        echo "[aibom]   Check the model id and HuggingFace network access." >&2
    fi
    rm -f "$OUTPUT"
    exit 1
fi

V17="${BASE%.json}_1_7.json"
if [ -f "$V17" ] && jq empty "$V17" >/dev/null 2>&1; then
    cp "$V17" "$OUTPUT"
    echo "[aibom] kept CycloneDX 1.7 output"
elif [ -f "$BASE" ] && jq empty "$BASE" >/dev/null 2>&1; then
    cp "$BASE" "$OUTPUT"
    echo "[aibom] WARNING: 1.7 variant absent; kept the generator's default output ($(jq -r '.specVersion // "?"' "$BASE"))." >&2
else
    echo "[aibom] ERROR: generator produced no valid SBOM." >&2
    exit 1
fi

# Second line of defence, for the case the log check above cannot see: a written,
# well-formed file whose model component carries no card at all. Kept separate
# because it holds even if the generator's wording changes upstream. Either way
# an unusable ML-BOM must never be trusted as a real supply-chain artifact —
# offline use is not supported (docs/guides/ai-model.md).
ml_with_card=$(jq '([.metadata | objects | .component | objects] + [.components[]? | objects])
    | map(select(.type=="machine-learning-model" and ((.modelCard? // {}) | length) > 0)) | length' "$OUTPUT" 2>/dev/null || echo 0)
if [ "${ml_with_card:-0}" -lt 1 ]; then
    echo "[aibom] ERROR: the generated ML-BOM carries no model card for $MODEL_ID." >&2
    echo "[aibom]   The card could not be collected. AIBOM needs HuggingFace network access." >&2
    if [ "$HF_AUTH" = anonymous ]; then
        echo "[aibom]   Running anonymously, so only public models resolve. To scan a private" >&2
        echo "[aibom]   or gated repo before publishing, set HF_TOKEN (read scope) and retry." >&2
    else
        echo "[aibom]   Running authenticated, so the id is missing or the token's account has" >&2
        echo "[aibom]   no read access to it. Gated repos also need their access request approved." >&2
    fi
    rm -f "$OUTPUT"
    exit 1
fi
echo "[aibom] model card present ($ml_with_card model component(s) with a card)."
