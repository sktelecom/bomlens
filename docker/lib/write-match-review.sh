#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# write-match-review.sh <out prefix> <source dir>
#
# From <out prefix>_vendored_raw.json, while the sources are at hand, write the
# offline review pages (the web UI's review screen in one HTML file each, which
# needs the review bundle the image carries) and the data of the web UI's review
# screen (the queue and the file texts it quotes). All of them rest on the content keys `stamp` records in the
# match result, so without it none is written: the screen would otherwise key its
# items differently from the counts and the apply that run later without the
# sources. Never fails the scan.
set -u

PREFIX="$1"
SRC="$2"
TOOL="$(cd "$(dirname "$0")" && pwd)/snippet-review.py"
RAW="${PREFIX}_vendored_raw.json"
PAGES=("${PREFIX}_vendored_review.html" "${PREFIX}_vendored_review.ko.html")
DATA=("${PREFIX}_vendored_review.json" "${PREFIX}_vendored_texts.json")

own() {
    [ -z "${HOST_UID:-}" ] || chown "$HOST_UID:${HOST_GID:-$HOST_UID}" "$@" 2>/dev/null || true
}

if ! python3 "$TOOL" stamp "$RAW" --root "$SRC"; then
    echo "[WARN] could not write the source match review." >&2
    rm -f "${PAGES[@]}" "${DATA[@]}"
    exit 0
fi

if python3 "$TOOL" page "$RAW" --root "$SRC" --lang en > "${PAGES[0]}" \
    && python3 "$TOOL" page "$RAW" --root "$SRC" --lang ko > "${PAGES[1]}"; then
    own "${PAGES[@]}"
else
    echo "[WARN] could not write the offline source match review page; the review screen of the web UI is not affected." >&2
    rm -f "${PAGES[@]}"
fi

# Internal to the scan folder: server.py neither lists, bundles nor serves them.
if python3 "$TOOL" index "$RAW" --root "$SRC" --texts-out "${DATA[1]}" > "${DATA[0]}"; then
    own "${DATA[@]}"
else
    echo "[WARN] could not write the source match review data." >&2
    rm -f "${DATA[@]}"
fi
