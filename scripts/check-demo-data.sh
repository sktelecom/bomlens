#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#     http://www.apache.org/licenses/LICENSE-2.0
# See the License for the specific language governing permissions and
# limitations under the License.
#
# check-demo-data.sh: check that every file the read-only demo's listings name
# is in the captured data.
#
# The demo reads scans.json, scan-<id>.json and results-<id>.json from
# docs/demo/data (written by scripts/capture-demo-data.sh) and offers each name
# in results[] as a download from files/<id>/. A name with no file behind it is
# a link that answers 404. This fails when scans.json names a scan without its
# scan-, results- or files/ entries, or when a listing names a file that is not
# in files/<id>/.
#
# Usage: scripts/check-demo-data.sh [data-dir]   (default docs/demo/data)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA="${1:-$ROOT/docs/demo/data}"

if [ ! -d "$DATA" ]; then
    echo "[ERROR] demo data folder not found: $DATA" >&2
    exit 1
fi

python3 - "$DATA" <<'PY'
import json, os, sys

data = sys.argv[1]
problems = []

def load(name):
    path = os.path.join(data, name)
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        problems.append(f"{name}: cannot be read ({exc})")
        return None

def check_listing(listing_name, entries, run):
    if not isinstance(entries, list):
        problems.append(f"{listing_name}: the listing is not a list")
        return
    folder = os.path.join(data, "files", run)
    for entry in entries:
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name or os.path.basename(name) != name:
            problems.append(f"{listing_name}: entry {entry!r} is not a plain file name")
        elif not os.path.isfile(os.path.join(folder, name)):
            problems.append(f"{listing_name}: names {name}, which is not in files/{run}/")

scans = load("scans.json")
ids = []
if isinstance(scans, list):
    ids = [s.get("id") for s in scans if isinstance(s, dict)]
elif scans is not None:
    problems.append("scans.json: not a list")

for run in ids:
    if not isinstance(run, str) or not run or os.path.basename(run) != run:
        problems.append(f"scans.json: id {run!r} is not a plain folder name")
        continue
    if not os.path.isdir(os.path.join(data, "files", run)):
        problems.append(f"scans.json: names {run}, which has no files/{run}/ folder")
    if not os.path.isfile(os.path.join(data, "files", run + ".zip")):
        problems.append(f"scans.json: names {run}, which has no files/{run}.zip")

# Every listing on disk is checked, listed in scans.json or not: the viewer
# opens /scan/<id> by URL too.
runs = set(i for i in ids if isinstance(i, str))
for name in os.listdir(data):
    for prefix in ("scan-", "results-"):
        if name.startswith(prefix) and name.endswith(".json"):
            runs.add(name[len(prefix):-len(".json")])

for run in sorted(runs):
    results = load(f"results-{run}.json")
    if results is not None:
        check_listing(f"results-{run}.json", results, run)
    scan = load(f"scan-{run}.json")
    if isinstance(scan, dict):
        check_listing(f"scan-{run}.json", scan.get("results", []), run)
    elif scan is not None:
        problems.append(f"scan-{run}.json: not an object")

if problems:
    for p in problems:
        print(f"[FAIL] {p}")
    print(f"[FAIL] {len(problems)} problem(s) in the demo data ({data}).")
    print("       Recapture with scripts/capture-demo-data.sh, or drop the names that have no file.")
    sys.exit(1)
print(f"[PASS] demo data: {len(runs)} scan(s), every listed file is present")
PY
