#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# server.py — local web UI backend for BomLens (Python stdlib only).
# Runs inside the scanner image and drives /usr/local/bin/run-scan.
#   GET  /                -> index.html (React SPA)
#   GET  /capabilities    -> {firmware, docker}: which input types are usable here
#   GET  /android-sdk-status?api=  -> Android SDK image present / terms accepted / buildable
#   POST /android-sdk-consent      -> record acceptance of Google's Android SDK terms
#   GET  /android-sdk-build-stream?api= -> SSE: build the SDK image (needs acceptance)
#   POST /android-sdk-build-cancel?api= -> cancel a running build
#   GET  /match-engine    -> JSON: where the fingerprints of a vendored identification go
#   GET  /results         -> JSON list of generated artifacts
#   GET  /download-all    -> zip of every generated artifact
#   GET  /file?name=...   -> serve one artifact (path-traversal guarded)
#   POST /upload?kind=... -> store an uploaded file, return a {token}
#   GET  /scan-stream?... -> Server-Sent Events: live scan log + final summary
#   GET  /scan-attach?id= -> SSE: follow a running scan (log so far, then live)
#   POST /scan-cancel?id= -> stop a running scan, from any tab
#
# Input types (the `source` query param on /scan-stream):
#   current-dir   -> MODE=SOURCE  (syft dir scan of /src)
#   rootfs-dir    -> MODE=ROOTFS  (syft dir scan of <target>, a subfolder of /src)
#   git-url       -> clone <target> then MODE=SOURCE
#   zip-upload    -> extract uploaded zip then MODE=SOURCE
#   package-upload-> MODE=BINARY on a jar/deb/rpm, or extract a wheel then ROOTFS
#   sbom-upload   -> MODE=ANALYZE on the uploaded SBOM
#   firmware-upload -> MODE=FIRMWARE (only when unblob is present in this image)
#   ai-model      -> MODE=AIBOM on <model id> (only in the bomlens-aibom image)
#   docker-image  -> MODE=IMAGE on <target>
import errno
import glob
import io
import hashlib
import importlib.util
import json
import os
import queue
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
import xml.etree.ElementTree as ET
import zipfile
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEB_DIR = os.path.dirname(os.path.abspath(__file__))
DIST_DIR = os.path.join(WEB_DIR, "dist")  # built React SPA (Vite output)
# /host-output inside the container; overridable so the server can run standalone
# (e.g. the No-Docker UI contract test points it at a temp dir).
OUTPUT_DIR = os.environ.get("SBOM_OUTPUT_DIR", "/host-output")
SRC_DIR = "/src"
UPLOAD_DIR = os.path.join(OUTPUT_DIR, ".uploads")  # uploaded files + extracted/cloned trees
PORT = int(os.environ.get("UI_PORT", "8080"))
# The BomLens image names: the scanner image, its legacy aliases and the opt-in
# images themselves. Same list as bomlens.sh's _scanner_image_parts.
_BOMLENS_IMAGE_NAMES = (
    "bomlens", "sbom-generator", "sbom-scanner",
    "bomlens-firmware", "bomlens-aibom", "bomlens-deep-cve", "bomlens-deep-license",
    "sbom-scanner-firmware", "sbom-scanner-aibom",
)
_VERSION_TAG = re.compile(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?")


def _version_tag_before_1132(tag):
    """True when the tag is a version (1.2.3, v1.2.3, 1.2.3-rc1) lower than
    1.13.2, compared number by number, a pre-release before its release; the
    same as bomlens.sh's _version_tag_before_1132."""
    m = _VERSION_TAG.fullmatch(tag)
    if not m:
        return False
    key = tuple(int(g) for g in m.groups()[:3])
    return key < (1, 13, 2) or (key == (1, 13, 2) and m.group(4) is not None)


def optin_image_ref(suffix, scanner_image=None):
    """The default reference for an opt-in image (firmware, aibom, deep-cve,
    deep-license), following SBOM_SCANNER_IMAGE the way bomlens.sh's
    optin_image_ref does, so a UI started with `docker run -e MODE=UI` and only
    SBOM_SCANNER_IMAGE resolves the same siblings as `bomlens.sh --ui`.

    A BomLens image name under a registry path gives the same path with the
    same tag (.../bomlens:1.13.2 -> .../bomlens-firmware:1.13.2). A digest
    identifies only the scanner image, so the tag written with it is used, and
    latest when there is none. A name with no / (resolved on Docker Hub, so a
    local build), any other name, or a version tag before 1.13.2 keeps the
    earlier default: the published image, and for deep-license the scanner
    image itself. The caller applies the image's own SBOM_*_IMAGE override."""
    ref = os.environ.get("SBOM_SCANNER_IMAGE", "") if scanner_image is None else scanner_image
    published = "ghcr.io/sktelecom/bomlens-%s:latest" % suffix
    if not ref:
        return published
    name_ref = ref.partition("@")[0]
    prefix, slash, last = name_ref.rpartition("/")
    prefix = prefix + slash
    name, colon, tag = last.partition(":")
    tag = tag if colon and tag else "latest"
    if prefix and name in _BOMLENS_IMAGE_NAMES and not _version_tag_before_1132(tag):
        return "%sbomlens-%s:%s" % (prefix, suffix, tag)
    if suffix == "deep-license":
        return ref
    return published


FIRMWARE_IMAGE = os.environ.get("SBOM_FIRMWARE_IMAGE") or optin_image_ref("firmware")
DEEP_CVE_IMAGE = os.environ.get("SBOM_DEEP_CVE_IMAGE") or optin_image_ref("deep-cve")
AIBOM_IMAGE = os.environ.get("SBOM_AIBOM_IMAGE") or optin_image_ref("aibom")
# In-process scan runner. Inside the image this is always the baked-in
# /usr/local/bin/run-scan; the No-Docker contract tests (tests/test-web-ui.sh)
# substitute a stub scanner here so the /scan-stream SSE protocol is testable
# without Docker. Server-env only — never derived from request input.
RUN_SCAN = os.environ.get("SBOM_RUN_SCAN", "/usr/local/bin/run-scan")
# The scanner image, used ONLY to convert a finished BOM to SPDX in a sibling
# container when this image has no syft of its own (the desktop app's base UI
# image). Same default+override as bomlens.sh's POSTPROCESS_IMAGE.
SCANNER_IMAGE = os.environ.get(
    "SBOM_SCANNER_IMAGE", "ghcr.io/sktelecom/bomlens:latest"
)
# Pipeline shell helpers. Baked in at /usr/local/lib/sbom (Dockerfile), but the
# server also runs straight from the source tree in the contract tests, where
# they sit next to docker/web/ — resolve both, server-env only.
LIB_DIR = os.environ.get("SBOM_LIB_DIR") or next(
    (d for d in ("/usr/local/lib/sbom", os.path.join(os.path.dirname(WEB_DIR), "lib"))
     if os.path.isdir(d)), "/usr/local/lib/sbom"
)
# How long a cancel gives a scan a chance to stop gracefully before this
# server escalates to a hard kill. Shared by every cancel path (the local
# run-scan subprocess below, and the firmware/AI sibling container in
# _stream_cmd) and passed to run-scan as BOMLENS_CANCEL_GRACE so entrypoint.sh
# uses the same number for its own sibling container's `docker stop`.
CANCEL_GRACE_SECONDS = int(os.environ.get("BOMLENS_CANCEL_GRACE", "30"))

# Per-kind upload size caps (bytes).
#
# The SBOM cap is set from measurement, not preference. Build-system SBOMs are far
# larger than hand-written ones: a Yocto core-image-minimal SPDX 3.0 document is
# 15.8 MB, and a product image with more packages scales from there. Parsing peaks
# at ~4.8x the file size (15.8 MB in, 75.7 MB resident, 0.23 s), so 100 MB keeps the
# worst case near 500 MB of transient memory — affordable for a local single-run
# tool, while still refusing inputs large enough to threaten the container.
MAX_BYTES = {
    "sbom": 100 * 1024 * 1024,       # 100 MB
    "zip": 500 * 1024 * 1024,        # 500 MB
    "package": 500 * 1024 * 1024,    # 500 MB
    "firmware": 500 * 1024 * 1024,   # 500 MB
    # Model weights are the one input measured in gigabytes: a quantized GGUF is
    # commonly 1-8 GB and a safetensors shard 1-5 GB. The upload streams to disk
    # and only the header is parsed, so the cost of a large file is transfer time
    # rather than memory. 8 GB admits the common quantizations; anything past it
    # belongs on the CLI, which reads the file in place with no transfer at all.
    "model": 8 * 1024 * 1024 * 1024,  # 8 GB
    # The publisher's declaration for a model described from it alone (MODE
    # AIDECLARE). The converter refuses a declaration over 1 MiB; the margin is
    # the multipart framing around it.
    "declaration": 1024 * 1024 + 64 * 1024,
}
# Accepted extensions per upload kind (lowercased).
UPLOAD_EXTS = {
    # .spdx.tar.zst is what a Yocto SPDX 2.2 build deploys, and the only SBOM
    # such a build produces — there is no .spdx.json beside it to send instead.
    # Named in full rather than as .tar.zst, which would admit any zstd tarball.
    # .xml is CycloneDX XML; any other XML is answered by name (see the upload
    # handler) rather than by the generic "unsupported file type".
    "sbom": (".json", ".xml", ".spdx", ".cdx.json", ".spdx.json", ".spdx.tar.zst"),
    "zip": (".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar"),
    # Build artifacts a supplier ships instead of source. The list is measured,
    # not aspirational: syft's file scan reads java archives (an executable jar
    # yields its bundled dependencies) and OS packages (one component, the
    # package itself), while a python wheel yields nothing until it is unpacked
    # — see the routing in the package-upload branch. Formats that stayed at
    # zero either way (ruby gems, double-compressed) are deliberately absent, as
    # is .apk, which names both an Android and an Alpine package.
    # .exe/.msi/.dmg are installers: the components are inside, not in the outer
    # file, so they are unpacked through the firmware path rather than read as a
    # file (see the package-upload branch). Measured on a desktop media player's
    # own downloads — the Windows installer yields 1 component read as a file and
    # 39 unpacked, the macOS disk image 0 and 25.
    "package": (".jar", ".war", ".ear", ".deb", ".rpm", ".whl",
                ".exe", ".msi", ".dmg"),
    # AI model weight files, read by their own header (MODE=MODELFILE). .bin is
    # absent on purpose: it names both a PyTorch checkpoint and a firmware image,
    # and the firmware kind already claims it. A .bin checkpoint goes through the
    # CLI's --model-file instead of being guessed at here.
    "model": (".gguf", ".safetensors", ".pt", ".pth", ".ckpt", ".pkl", ".pickle",
              ".onnx", ".npz", ".npy"),
    "declaration": (".json",),
    "firmware": (".bin", ".img", ".squashfs", ".sqsh", ".ubi", ".ubifs",
                 ".trx", ".chk", ".fw", ".rom", ".dlf", ".bix",
                 # Compressed firmware images (unblob unpacks these), e.g. the
                 # OpenWRT *.img.gz releases. .zip belongs here because that is
                 # how most vendors ship a firmware download — D-Link, NETGEAR,
                 # TP-Link, Tenda and Zyxel images all arrive as one. The CLI has
                 # always taken them; leaving the extension out here meant the
                 # same file the CLI scans was refused by the upload form.
                 ".gz", ".tgz", ".tar", ".xz", ".bz2", ".lzma", ".zst", ".zip"),
}

# Content types for the static SPA bundle.
STATIC_CTYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".map": "application/json",
    ".webmanifest": "application/manifest+json",
    # third-party-licenses.txt, generated into the bundle at build time. Without
    # this it would be served as octet-stream and download instead of opening.
    ".txt": "text/plain; charset=utf-8",
}

ARTIFACT_SUFFIXES = (
    "_bom.json", "_NOTICE.txt", "_NOTICE.html", "_NOTICE.pdf",
    "_security.json", "_security.md", "_security.html",
    "_conformance.json", "_conformance.md", "_conformance.html",
    "_risk-report.md", "_risk-report.html",
    "_bom.json.sig", "_scancode.json",
    # SPDX 2.3 export: converted from the final CycloneDX BOM, either by the CLI's
    # --spdx during the scan or on demand from the UI (GET /spdx-export), plus its
    # cosign signature when the CLI signed it.
    "_bom.spdx.json", "_bom.spdx.json.sig",
    # SPDX 3.0.1 export of a software scan (--spdx3, or GET
    # /spdx-export?version=3.0.1). The AI document is _bom.spdx3.json, below.
    "_bom.spdx-3.0.json", "_bom.spdx-3.0.json.sig",
    # Source file tree (ScanCode-shaped, structure-only). Emitted by the scanner
    # for source-having modes so the UI's source-tree view works without the
    # opt-in ScanCode deep-license scan; the frontend prefers _scancode (which
    # carries licenses) when both exist.
    "_files.json",
    # Source snapshot (source-snapshot.py): the text content behind that tree,
    # captured during the scan because the scanned tree itself (a container's
    # /src, a firmware unpacker's temp dir) does not outlive it. Backs the file
    # viewer, and is served like any other artifact.
    "_source.json",
    # Supplier-SBOM header summary (describe-input-sbom.py, ANALYZE only): the
    # format, spec version, producing tool and authorship of the document as it
    # arrived, read before the conversion to CycloneDX rewrites all of it.
    "_input.json",
    # Yocto VEX judgement counts (parse-yocto-spdx.py): how many CVEs the build
    # already patched or judged not applicable, numbers not recoverable from
    # the CycloneDX or the security report (which list only what is still
    # unresolved). entrypoint.sh already treats it as a real deliverable
    # (ARTIFACTS+=), so it belongs here too.
    "_yocto_vex.json",
    # EPSS/KEV priority sidecar (scan-security.sh) and the SCANOSS vendored-OSS
    # SBOM (identify-vendored). Both back result views, so include them in the
    # download bundle and the per-scan results listing.
    "_security_epss.json", "_vendored.cdx.json",
    # AI compliance profile (generate-ai-profile.sh, AI SBOMs only): a governance
    # page that re-aggregates the G7 status, regulatory crosswalk and flagged
    # licenses. User-facing report in three formats, so list/download it.
    "_ai-profile.json", "_ai-profile.md",
    # Supplier-recorded VEX verdicts (POST /vex-verdict): the only artifact
    # this server writes itself rather than the scan pipeline. User-facing
    # judgement data, so list/download/delete it like any other result.
    "_vex.json",
    # The same judgements as a standalone CycloneDX VEX document, built on
    # request by GET /vex-export (export-vex.py) and rebuilt every time, since
    # the judgements it reflects change after the scan.
    "_vex.cdx.json",
    # CVE statements received from a supplier as a CycloneDX VEX document
    # (POST /vex-import, import-vex.py), kept apart from the user's own `_vex.json`.
    "_vex_imported.json",
    # SPDX 3.0.1 AI document (AI scans): the document, its signature, the check
    # of what is filled and what is open, the publisher's declaration (kept
    # across re-scans, like _vex.json) and the empty declaration to start from.
    "_bom.spdx3.json", "_bom.spdx3.json.sig", "_spdx3-check.json", "_spdx3-check.md",
    "_ai-declaration.json", "_ai-declaration.template.json",
    # Components a firmware, rootfs or binary scan found without a version, in
    # the --component-versions CSV format with the versions left empty: the user
    # fills it and passes it back, so list/download it.
    "_component-versions.template.csv",
    "_components.template.cdx.json",
    # What a filled-in components template passed back still does not account
    # for, in the template's form: the user fills it and passes it back too.
    "_components.remaining.cdx.json",
    # govulncheck's judgement of each Go advisory (--reachability), a CycloneDX
    # VEX document. security_summary reads its result through _security.json.
    "_reachability.cdx.json",
    # The SBOM a scan wrote before its declaration file was refused
    # (entrypoint.sh renames _bom.json so it is not taken for the result). The
    # failed-scan card offers it for viewing and download.
    "_bom.refused.json",
    # The result-completeness grade and its reasons (assess-completeness.sh):
    # what the Overview banner and the reports read, so it is listed and
    # downloaded with the rest of the scan.
    "_completeness.json",
    # The SBOM with the source match decisions applied (POST /match-decisions).
    # The match result and review pages beside it quote the sources, so they are
    # not listed and not part of the download bundle.
    "_bom.reviewed.json",
)

# Recent-scans sidebar shows the newest N; older scans stay on disk but are not
# listed (the user deletes via the UI or the output folder).
RECENT_SCANS_CAP = 20

# list_scans() used to fully parse every past scan's SBOM (plus its security
# report) on EVERY /scans call, then throw away all but the newest 20 -- a
# directory with hundreds of old scans paid that cost on every poll. Each run's
# computed row is cached here, keyed by (run_id, bom_path) -- not run_id alone,
# since the legacy flat layout and the run-subfolder layout can both carry the
# same id at once, and run_id-only would let one overwrite the other's slot --
# invalidated by comparing (mtime_ns, size) for the BOM, .scanmeta.json and
# _security.json: three cheap stat() calls, not a re-parse, at full precision
# so two writes inside the same second can't produce a false cache hit. A
# fresh scan, a re-scan of the same project/version, a warnings sidecar
# written after the BOM, or Trivy finishing after the BOM's own last write
# (all three files are read into the row) each change one of those signatures,
# so the next call naturally recomputes just that one row instead of needing
# an explicit invalidation hook wired into every place any of them can change.
_scans_cache_lock = threading.Lock()
_scans_cache = {}
# (run_id, bom_path) -> ((bom_sig, meta_sig, sec_sig), row_dict); each sig is
# (mtime_ns, size) or None. Treat row_dict as read-only.

# Per-run scan-configuration sidecar (the inputs + toggles a scan was launched
# with), saved in the run folder so the UI can offer "re-scan with the same
# settings". The dot prefix keeps it out of list_results()/downloads and out of
# the /scans listing (list_scans skips dotfiles), and it NEVER records tokens or
# credentials — only the non-secret source/target and the on/off feature flags.
SCANMETA_NAME = ".scanmeta.json"


def safe_name(s):
    """Mirror entrypoint.sh filename normalization."""
    s = re.sub(r"[^a-zA-Z0-9.-]", "_", s)
    s = re.sub(r"_+", "_", s).strip("_")
    return s


# A HuggingFace dataset given to the AI-model field: its address or a
# "datasets/" prefix tells it from a model id, which has the same owner/name
# form. The same rule as bomlens.sh. Returns (prefix matched, normalized ref).
_HF_DATASET_PREFIX = re.compile(r"^(?:hf:|(?:https?://)?(?:www\.)?huggingface\.co/datasets/|datasets/)", re.I)
_HF_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)?$")


def hf_dataset_ref(target):
    m = _HF_DATASET_PREFIX.match(target or "")
    if not m:
        return False, None
    ds_id = "/".join(target[m.end():].split("/")[:2])
    # fullmatch: "$" alone would let a trailing newline through.
    if not _HF_ID.fullmatch(ds_id) or ".." in ds_id:
        return True, None
    return True, "hf:" + ds_id


# A file name holds at most 255 bytes. The longest name a scan writes after the
# {project}_{version} prefix is about 60 bytes (a suffix such as
# _component-versions.template.csv, a _YYYYMMDD-HHMMSS run stamp or .incomplete),
# so the prefix is kept to 170. Mirrored in entrypoint.sh, bomlens.sh and
# lib/result-folders.sh. safe_name output is ASCII, so a character is a byte.
ID_MAX_BYTES = 170
ID_VERSION_CAP_BYTES = 64


def safe_id_parts(project, version):
    """(project, version) as safe_name writes them, cut so that the two joined
    by "_" fit ID_MAX_BYTES. Names that already fit are returned unchanged."""
    p, v = safe_name(project), safe_name(version)
    if len(p) + 1 + len(v) > ID_MAX_BYTES:
        v = v[:ID_VERSION_CAP_BYTES].rstrip("_")
        p = p[:ID_MAX_BYTES - 1 - len(v)].rstrip("_")
    return p, v


def output_prefix(project, version):
    """The {project}_{version} filename prefix every artifact of a scan shares."""
    return "%s_%s" % safe_id_parts(project, version)


def safe_output_path(name):
    """Resolve a filename strictly inside OUTPUT_DIR (block path traversal)."""
    base = os.path.basename(name)
    if base != name or not base:
        return None
    path = os.path.realpath(os.path.join(OUTPUT_DIR, base))
    if not path.startswith(os.path.realpath(OUTPUT_DIR) + os.sep):
        return None
    return path


def safe_prefix_path(prefix, suffix):
    """Resolve OUTPUT_DIR/<prefix><suffix> strictly inside OUTPUT_DIR. The prefix
    is normally already sanitized (output_prefix / scan_id_ok), but the summary
    helpers take it as a parameter, so re-check here: reject separators/traversal
    and confirm the realpath stays in OUTPUT_DIR. Returns None on a bad prefix."""
    if not isinstance(prefix, str) or not prefix or "/" in prefix or "\\" in prefix or ".." in prefix:
        return None
    path = os.path.realpath(os.path.join(OUTPUT_DIR, prefix + suffix))
    if not path.startswith(os.path.realpath(OUTPUT_DIR) + os.sep):
        return None
    return path


def run_dir(run_id):
    """Resolve a scan's run folder OUTPUT_DIR/<run_id> strictly inside OUTPUT_DIR.

    A scan's artifacts live in a per-run subfolder (run_id = the folder name,
    e.g. {prefix} or {prefix}_{timestamp}). The run_id must pass scan_id_ok (no
    separators / traversal); then confirm the realpath stays inside OUTPUT_DIR
    (blocks symlink escape). Returns the real path, or None on a bad id/escape.
    Same path-injection barrier as safe_output_path / safe_prefix_path."""
    if not scan_id_ok(run_id):
        return None
    path = os.path.realpath(os.path.join(OUTPUT_DIR, run_id))
    if not path.startswith(os.path.realpath(OUTPUT_DIR) + os.sep):
        return None
    return path


def run_file(run_id, suffix):
    """Resolve a scan's artifact ending in `suffix`, traversal-safe.

    Prefers the run subfolder: OUTPUT_DIR/<run_id>/*<suffix>. entrypoint.sh names
    files by the {prefix} (PROJECT/VERSION), which can differ from the folder name
    on a timestamped run, so we glob by suffix — one scan per folder means the
    suffix is unique. Each candidate's basename is re-joined and realpath-checked
    against the run folder boundary before it is returned (keeps the resolver
    visible to static analysis). Falls back to the legacy flat layout
    OUTPUT_DIR/<run_id><suffix> so pre-upgrade scans keep opening. Returns a path
    inside OUTPUT_DIR, or None."""
    d = run_dir(run_id)
    if d and os.path.isdir(d):
        droot = os.path.realpath(d)
        for hit in sorted(glob.glob(os.path.join(d, "*" + suffix))):
            base = os.path.basename(hit)
            cand = os.path.realpath(os.path.join(d, base))
            if cand.startswith(droot + os.sep) and os.path.isfile(cand):
                return cand
    return safe_prefix_path(run_id, suffix)


def run_artifact_path(run_id, name):
    """Resolve a single artifact by run id + basename, traversal-safe.

    Used by /file and /download-all. The name must be a bare basename (no
    separators). Prefers OUTPUT_DIR/<run_id>/<name>, realpath-checked against the
    run-folder boundary; falls back to the legacy flat OUTPUT_DIR/<name> (also
    when run_id is empty, for pre-upgrade scans). Returns None on a bad name."""
    base = os.path.basename(name or "")
    if not base or base != name:
        return None
    d = run_dir(run_id) if run_id else None
    if d and os.path.isdir(d):
        droot = os.path.realpath(d)
        cand = os.path.realpath(os.path.join(d, base))
        if cand.startswith(droot + os.sep) and os.path.isfile(cand):
            return cand
    return safe_output_path(base)


def vex_sidecar_write_path(run_id):
    """Resolve where this run's VEX-verdict sidecar (`<prefix>_vex.json`) should
    be written, matching the `{prefix}` its other artifacts already use.

    Unlike run_file (which only finds an artifact that already exists), a
    verdict save may be the first one for this run, so the target has to be
    derived rather than globbed for. The prefix comes from the run's own
    _bom.json name (entrypoint.sh may name artifacts differently from the run
    folder on a timestamped run) -- requiring that file to exist means a
    verdict can never be filed against a run_id that is not a real, completed
    scan. Returns None when the run has no bom (nothing to attach a verdict
    to) or run_id fails the same traversal checks run_dir/safe_prefix_path
    already enforce elsewhere."""
    bom = run_file(run_id, "_bom.json")
    # run_file's legacy-layout fallback (safe_prefix_path) returns a computed
    # path whether or not the file is actually there -- unlike its new-layout
    # glob branch, which only ever returns a hit. isfile is the real gate.
    if not bom or not os.path.isfile(bom):
        return None
    base = os.path.basename(bom)
    if not base.endswith("_bom.json"):
        return None
    prefix = base[: -len("_bom.json")]
    d = run_dir(run_id)
    if d and os.path.isdir(d):
        droot = os.path.realpath(d)
        target = os.path.realpath(os.path.join(d, prefix + "_vex.json"))
        if target.startswith(droot + os.sep):
            return target
        return None
    # Legacy flat layout: run_id IS the prefix (list_scans constructs it that
    # way), so this also covers the case where prefix happens to differ from
    # run_id for some other reason -- safe_prefix_path re-validates it either
    # way.
    return safe_prefix_path(prefix, "_vex.json")


# Extra read-only scan-target mounts from `bomlens.sh --ui --mount <dir>`
# (or the Windows launcher's SBOM_UI_MOUNT_DIR). One "<container>|<host>" pair
# per line: the container path joins the rootfs-dir allow-list below, the host
# path is the label the UI shows the user. Server-env only — never derived
# from request input. Entries whose container path does not exist are dropped
# with a warning (a typo'd launcher mount, or a stale env).
def _parse_scan_roots(raw):
    roots = []
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line:
            continue
        cpath, _, hpath = line.partition("|")
        cpath = os.path.normpath(cpath)
        if not os.path.isabs(cpath) or not os.path.isdir(cpath):
            print(f"[WARN] SBOM_UI_SCAN_ROOTS entry ignored (not a directory): "
                  f"{cpath}", file=sys.stderr)
            continue
        roots.append({"path": cpath, "hostPath": hpath})
    return roots


EXTRA_SCAN_ROOTS = _parse_scan_roots(os.environ.get("SBOM_UI_SCAN_ROOTS", ""))

# Directories the UI is allowed to scan as a ROOTFS target: the /src mount the
# UI was launched from, plus any extra `--mount` scan targets. The boundary
# check below applies to every root alike.
ALLOWED_SCAN_ROOTS = [SRC_DIR] + [r["path"] for r in EXTRA_SCAN_ROOTS]

# Hostnames this server expects to be reached as. The Electron app addresses it
# as 127.0.0.1 literally; `bomlens.sh --ui` binds the published port to
# 127.0.0.1 but prints and opens http://localhost — both are legitimate. Loopback
# binding alone does not stop DNS rebinding (a page at a domain that resolves to
# 127.0.0.1 still reaches this port with an attacker-controlled Host), so every
# request's Host header is checked against this set. SBOM_UI_EXTRA_HOSTS adds
# hostnames for a deployment this default doesn't cover (reverse proxy, a
# non-default --ui bind address) — comma-separated, empty by default.
_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"} | {
    h.strip().lower() for h in os.environ.get("SBOM_UI_EXTRA_HOSTS", "").split(",") if h.strip()
}


def _host_allowed(host_header):
    """True when a Host header names this server, not a domain a browser was
    tricked into resolving to our loopback address. Only the hostname is
    checked; the port is whatever the UI happened to bind to and carries no
    trust signal."""
    if not host_header:
        return False
    try:
        hostname = urllib.parse.urlparse("//" + host_header).hostname
    except ValueError:
        return False
    return hostname is not None and hostname.lower() in _ALLOWED_HOSTS


def _strict_fetch_origin_ok(headers):
    """Gate for a GET that starts work (the Android image build). Stricter than
    _origin_allowed: a no-cors cross-site GET such as <img src=...> carries no
    Origin, so absence of Origin alone is not accepted.

    Order: Sec-Fetch-Site, when present, must be same-origin or none (browsers
    set it on every fetch, EventSource included, and a page cannot forge it).
    Else an Origin must be present and allowed. With neither header (curl, a
    pre-2020 browser) the request is refused; the app's EventSource always
    sends one of the two."""
    site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if site:
        return site in ("same-origin", "none")
    origin = headers.get("Origin")
    return bool(origin) and _origin_allowed(origin)


def _fetch_site_ok(headers):
    """Sec-Fetch-Site, when a browser sends it, must be same-origin or none.
    A request without it (curl, tests, older browsers) is not judged here, so
    existing non-browser callers keep working."""
    site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    return not site or site in ("same-origin", "none")


def _origin_allowed(origin_header):
    """True for a state-changing request with no Origin (a same-origin
    top-level load, or a non-browser client like curl) or an Origin whose host
    is one this server would also accept as a Host header. Host alone does not
    catch classic cross-site requests — only DNS rebinding — because a
    cross-site browser POST still carries this server's own address as Host;
    Origin is the header that names where the request actually came from."""
    if not origin_header:
        return True
    try:
        hostname = urllib.parse.urlparse(origin_header).hostname
    except ValueError:
        return False
    return hostname is not None and hostname.lower() in _ALLOWED_HOSTS


def _classify_git_failure(text):
    """Turn `git clone`'s raw stderr into a translation key a non-developer can
    act on, or None when the text does not match a known pattern (the caller
    then falls back to showing the raw text, same as before this existed).

    Only classifies patterns confirmed by hand: a nonexistent-or-private
    repository (git tries to prompt for credentials it cannot show, since
    GIT_TERMINAL_PROMPT=0) and a DNS/network failure. Both wordings come from
    git itself, not from this codebase, so they are matched loosely."""
    if not text:
        return None
    if "could not read username" in text.lower() or "terminal prompts disabled" in text.lower() \
            or "authentication failed" in text.lower() or "repository not found" in text.lower():
        return "run.errorGitNotFoundOrPrivate"
    if "could not resolve host" in text.lower() or "could not connect" in text.lower() \
            or "network is unreachable" in text.lower():
        return "run.errorGitNetwork"
    return None


# Scrubbing for _ScanErrorTracker below: masks credential/token-shaped text
# that could appear in a scanner [ERROR] line before it ever reaches the SSE
# stream shown to the browser. Independent of the "Response:" line drop in
# _ScanErrorTracker (that drop is unconditional regardless of indentation;
# these patterns are a second, explicit layer in case such a line were ever
# folded into a block some other way).
# The user part excludes ':' so the split point is the first colon. With ':' allowed
# in both parts the pattern backtracked over every colon of a long input with no '@'
# (16,000 colons took two seconds); the strings it matches are the same.
_URL_USERINFO_RE = re.compile(r"://[^/\s@:]+:[^/\s@]+@")
# A URL whose userinfo is a bare token (`https://<token>@host`). `git@` is the
# ssh account name, not a credential, so it stays.
_URL_TOKEN_USERINFO_RE = re.compile(r"://(?!git@)[^/\s@:]+@")
# Whole rest of the line: a header value can hold spaces (`token ghp_...`).
_AUTH_HEADER_RE = re.compile(r"(?im)\bauthorization:[ \t]*\S.*$")
_BEARER_TOKEN_RE = re.compile(r"(?i)\bbearer\s+\S+")
_TOKEN_PARAM_RE = re.compile(r"(?i)\btoken=[^&\s\"']+")
# "token/secret/password/key" followed by a value, in `k=v`, `k: v` and JSON
# `"k": "v"` forms; also with a prefix (`api_token`, `db-password`).
_KEYWORD_VALUE_RE = re.compile(
    r"(?i)\b((?:[a-z0-9]+[_-])*(?:token|secret|password|passwd|api[_-]?key|"
    r"access[_-]?key|private[_-]?key))([\"']?[ \t]*[=:][ \t]*[\"']?)[^\s&\"',;]+"
)
# Tokens recognizable by their issuer's prefix. Preceded by anything but a
# letter or digit: `\b` would not match after an underscore (`token_ghp_...`).
_PREFIXED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"gh[pousr]_[A-Za-z0-9]{20,}"            # GitHub
    r"|github_pat_[A-Za-z0-9_]{20,}"         # GitHub fine-grained
    r"|glpat-[A-Za-z0-9_-]{10,}"             # GitLab
    r"|hf_[A-Za-z0-9]{20,}"                  # Hugging Face
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"         # Slack
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}"            # AWS access key id
    r"|sk-[A-Za-z0-9_-]{20,}"                # API secret keys
    r"|npm_[A-Za-z0-9]{30,}"                 # npm
    r"|pypi-[A-Za-z0-9_-]{30,}"              # PyPI
    r"|eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"  # JWT
    r")"
)
# Long hex/base64 runs. Not credentials by shape (an image digest or a commit id
# looks the same), so they are masked only where a leaked secret is likelier than
# a digest, and never right after a `sha256:`-style label.
_NOT_AFTER_DIGEST_LABEL = r"(?<!sha1:)(?<!sha256:)(?<!sha384:)(?<!sha512:)"
_HEX_BLOB_RE = re.compile(_NOT_AFTER_DIGEST_LABEL + r"\b[0-9a-fA-F]{20,}\b")
_BASE64_BLOB_RE = re.compile(_NOT_AFTER_DIGEST_LABEL + r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
# The user-name segment of a home-directory path (`/Users/<name>`, `/home/<name>`,
# `C:\Users\<name>`).
_USER_PATH_RES = (
    re.compile(r"(?i)(/(?:Users|home)/)[^/\s\"']+"),
    re.compile(r"(?i)([A-Za-z]:[\\/]+Users[\\/]+)[^\\/\s\"']+"),
)


def _mask_credentials(text):
    """Mask credential-shaped substrings: URL userinfo, an Authorization header,
    a Bearer token, `token=`-style values, and tokens recognizable by their
    issuer's prefix. Deliberately leaves long hex/base64 runs alone (see
    _scrub_error_text for the stricter variant), so it is safe on log lines that
    carry image digests and checksums.

    Order matters: the structural patterns first, so their replacement text
    ("***") does not get re-matched by a later pattern."""
    text = _URL_USERINFO_RE.sub("://***@", text)
    text = _URL_TOKEN_USERINFO_RE.sub("://***@", text)
    text = _AUTH_HEADER_RE.sub("Authorization: ***", text)
    text = _BEARER_TOKEN_RE.sub("Bearer ***", text)
    text = _TOKEN_PARAM_RE.sub("token=***", text)
    text = _KEYWORD_VALUE_RE.sub(lambda m: m.group(1) + m.group(2) + "***", text)
    text = _PREFIXED_TOKEN_RE.sub("***", text)
    return text


def _scrub_error_text(text):
    """Mask credential/token-shaped substrings in one scanner log line before
    it can reach the browser as part of a failed-scan card's error message.

    The credential masks of _mask_credentials, then the hex/base64 blob masks
    last, so the "***" replacements above are not re-matched and mangled."""
    text = _mask_credentials(text)
    text = _HEX_BLOB_RE.sub("***", text)
    text = _BASE64_BLOB_RE.sub("***", text)
    return text


# Cap on the joined [ERROR] block text shown on a failed-scan card (see
# _ScanErrorTracker). Matches the cap server.py already uses for a git clone
# failure's raw stderr (_classify_git_failure's caller, run_sibling_scan's
# 500-char tail): this is the same kind of short human-readable diagnostic,
# so it gets the same length.
_SCAN_ERROR_MAX_CHARS = 500

_ERROR_LINE_RE = re.compile(r"^\[ERROR\]")
# An older scanner image's note that another scan of the same folder was still
# running while this one went ahead. It reaches the result screen as a warning
# with this code in front.
_SAME_FOLDER_SCAN_RE = re.compile(r"a previous scan of this folder .* appears to still be running")
# The scanner waits for another scan of the same folder (from the web UI or the
# command line) before it starts: one [INFO] line when the wait begins and one
# when it ends. The running view shows the wait from a `waiting` SSE event.
_SAME_FOLDER_WAIT_RE = re.compile(r"^\[INFO\]\s+Another scan of this folder is running\b")
_SAME_FOLDER_WAIT_END_RE = re.compile(
    r"^\[INFO\]\s+The earlier scan of this folder has finished; this scan starts now")
SAME_FOLDER_WAIT_CODE = "SAME_FOLDER_SCAN_RUNNING"


def same_folder_wait_event(line):
    """The `waiting` event payload a scanner log line stands for: a dict with
    waiting true (and the code and the masked line) when the scan starts to
    wait for another scan of its folder, waiting false when that wait ends,
    and None for any other line."""
    if not isinstance(line, str):
        return None
    text = line.strip()
    if _SAME_FOLDER_WAIT_RE.search(text):
        return {"waiting": True, "code": SAME_FOLDER_WAIT_CODE,
                "detail": _mask_credentials(text)[:_SCAN_ERROR_MAX_CHARS]}
    if _SAME_FOLDER_WAIT_END_RE.search(text):
        return {"waiting": False, "code": SAME_FOLDER_WAIT_CODE}
    return None


# A scanner [ERROR] line may carry a machine-readable code right after the
# marker ("[ERROR] ANDROID_SDK_IMAGE_MISSING: ..."), for a program that shows
# its own dialog instead of the text. Only the codes listed here are passed on,
# so a log line can never put arbitrary text into the `code` field.
KNOWN_ERROR_CODES = (
    "ANDROID_SDK_IMAGE_MISSING", "SCAN_TARGET_NOT_VISIBLE",
    # Upload-time refusals of a supplier SBOM that cannot be parsed (the code
    # travels in the /upload error body, not in a scan log).
    "SBOM_FILE_EMPTY", "SBOM_JSON_TRUNCATED", "SBOM_NOT_RECOGNIZED",
)
_ERROR_CODE_RE = re.compile(r"^\[ERROR\]\s+([A-Z][A-Z0-9_]+):")
_RESPONSE_LINE_RE = re.compile(r"(?i)^response:")


class _ScanErrorTracker:
    """Collects the [ERROR] block(s) a scan's own log emits, for a failed-scan
    card's errorMessage when the server has no other classification for the
    failure (see the `error_sent` flag at each done-event call site).

    entrypoint.sh's own convention (matched by hand across its ~20 multi-line
    [ERROR] blocks) is: the marker line starts with "[ERROR]", and any lines
    that continue its explanation are indented. A line that is blank, is not
    indented, or is itself a new marker line, ends the current block. This
    tracker keeps every DISTINCT block seen during the run (not just the
    last): a discard-then-exit sequence like #109's Node fallback quality gate
    prints one block explaining what happened, followed later by a separate
    one-line block ("fallback SBOM discarded (see above)") right before the
    process exits: showing only the last of those would show just the
    "(see above)" line and lose the actual explanation.

    A line starting with "Response:" (a raw upstream HTTP response body, on
    the TRUSCA/Dependency-Track upload failure paths) never continues a block
    and is never itself treated as a marker, regardless of indentation. This
    check runs before the indentation check, so it holds even if a future
    change indents that line to line up with the block above it.
    """

    def __init__(self):
        self._blocks = []      # distinct block texts, in first-seen order
        self._current = []     # lines of the block being built, or []
        self.code = None       # first KNOWN_ERROR_CODES entry seen, or None

    def _flush(self):
        if self._current:
            text = "\n".join(self._current)
            if text not in self._blocks:
                self._blocks.append(text)
            self._current = []

    def feed(self, line):
        if not isinstance(line, str):
            self._flush()
            return
        stripped = line.strip()
        if not stripped or _RESPONSE_LINE_RE.match(stripped):
            self._flush()
            return
        if _ERROR_LINE_RE.match(stripped):
            self._flush()
            m = _ERROR_CODE_RE.match(stripped)
            if m and m.group(1) in KNOWN_ERROR_CODES and self.code is None:
                self.code = m.group(1)
            self._current.append(_scrub_error_text(stripped))
            return
        if self._current and line[:1] in (" ", "\t"):
            self._current.append(_scrub_error_text(stripped))
            return
        self._flush()

    def result(self):
        """The joined, capped error message, or None if no block was seen."""
        self._flush()
        if not self._blocks:
            return None
        joined = "\n".join(summarize_image_error_block(b) for b in self._blocks)
        if len(joined) > _SCAN_ERROR_MAX_CHARS:
            joined = "..." + joined[-(_SCAN_ERROR_MAX_CHARS - 3):]
        return joined


_IMAGE_READ_FAILED_RE = re.compile(r"^\[ERROR\]\s+syft could not read the image( archive)? (\S+?):\s", re.I)


def summarize_image_error_block(block):
    """One plain sentence for a scanner "could not read the image" block, which
    otherwise carries the reader's raw output (a list of the image providers that
    were tried, with their messages) after the first line. The raw text stays in
    the run log; the failure message keeps only the cause. Any other block is
    returned unchanged. Docker Hub and ghcr.io answer a missing repository and a
    refused login the same way, so that answer names both causes."""
    first = block.split("\n", 1)[0]
    m = _IMAGE_READ_FAILED_RE.match(first.strip())
    if not m:
        return block
    ref = m.group(2)
    if m.group(1):
        return ("Could not read the image archive %s: check that the path is mounted "
                "and holds an image in that format." % ref)
    if "the registry refused access" in first:
        kind = "auth"
    elif "no image has that name or tag" in first:
        kind = "notfound"
    else:
        kind = classify_pull_failure(block, "exit")
        if kind not in ("dns", "proxy", "timeout", "disk") and "the registry could not be reached" in first:
            kind = "unreachable"
    prefix = "Could not read the image %s: " % ref
    if kind == "auth":
        return (prefix + "access was denied. The registry gives the same answer when the "
                "image or repository does not exist (Docker Hub, ghcr.io) as when it is "
                "private and needs a login.")
    if kind == "notfound":
        return prefix + "no image has that name or tag."
    if kind == "dns":
        return prefix + "the registry host could not be found."
    if kind == "proxy":
        return prefix + "a proxy or certificate check blocked the connection."
    if kind == "disk":
        return prefix + "there is no space left on the disk."
    if kind == "timeout":
        return prefix + "the registry did not answer in time."
    if kind == "unreachable":
        return prefix + "the registry could not be reached."
    return prefix + "the image does not exist, or the registry needs a login."


def check_uploaded_sbom(path, lower_name):
    """Refuse a supplier SBOM upload that cannot be parsed at all, before a scan
    is spent on it. Returns None to accept, or (code, message) with a code from
    KNOWN_ERROR_CODES.

    Only parse failures are refused: a file with no content, a JSON document
    that stops before it ends, and text that is not JSON. A document that parses
    but breaks the CycloneDX or SPDX schema (or is some other JSON) is accepted
    here and judged by the conformance check, as before. A format this check
    cannot read as JSON (XML, SPDX tag-value, a Yocto archive) is only checked
    for being empty."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if size == 0:
        return ("SBOM_FILE_EMPTY", "The uploaded SBOM file is empty (0 bytes).")
    if not lower_name.endswith(".json"):
        return None
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except (OSError, MemoryError):
        return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        enc = "utf-16"
    elif raw.startswith(b"\xef\xbb\xbf"):
        enc = "utf-8-sig"
    else:
        enc = "utf-8"
    try:
        text = raw.decode(enc)
    except UnicodeDecodeError:
        return None  # an encoding this check does not read; the scan decides
    body = text.strip()
    if not body:
        return ("SBOM_FILE_EMPTY", "The uploaded SBOM file has no content (only blank space).")
    try:
        json.loads(body)
    except json.JSONDecodeError as exc:
        # A cut-off file ends where a value, a closing bracket or a string
        # should continue: the parser fails at the end, or inside a string that
        # never closes. Text that does not even start like JSON is a different
        # file altogether.
        if body[0] not in "{[":
            return ("SBOM_NOT_RECOGNIZED",
                    "The uploaded file is not JSON (it does not start with { or [).")
        if exc.pos >= len(body) or exc.msg.startswith("Unterminated string"):
            return ("SBOM_JSON_TRUNCATED",
                    "The uploaded SBOM ends before the JSON document does "
                    "(about %d bytes read)." % len(raw))
        return ("SBOM_NOT_RECOGNIZED",
                "The uploaded file is not valid JSON (line %d, column %d: %s)."
                % (exc.lineno, exc.colno, exc.msg))
    except (RecursionError, MemoryError, ValueError):
        return None
    return None


def safe_scan_dir(rel):
    """Resolve a user-supplied directory path strictly inside an allowed scan
    root (block path traversal and symlink escape). Returns the real path on
    success, or None. Used by the rootfs-dir input — a relative path under /src,
    or an absolute container path inside an extra `--mount` scan root.
    """
    if not rel or any(c in rel for c in ("\x00", "\n", "\r")):
        return None
    if any(rel == r["path"] or rel.startswith(r["path"] + os.sep)
           for r in EXTRA_SCAN_ROOTS):
        real = os.path.realpath(rel)
    else:
        # Treat input as relative to /src: stripping any leading '/' folds an
        # absolute path like /etc back under /src, so it can't escape the boundary.
        real = os.path.realpath(os.path.join(SRC_DIR, rel.lstrip("/")))
    for root in ALLOWED_SCAN_ROOTS:
        r = os.path.realpath(root)
        if (real == r or real.startswith(r + os.sep)) and os.path.isdir(real):
            return real
    return None


def picked_scan_root(scan_dir):
    """The registered scan root (EXTRA_SCAN_ROOTS entry) that holds `scan_dir`,
    or None. `scan_dir` is a safe_scan_dir() result; both sides are compared
    resolved, since a mount is recorded as given and on macOS that differs from
    the real path by /private."""
    for r in EXTRA_SCAN_ROOTS:
        base = os.path.realpath(r["path"])
        if scan_dir == base or scan_dir.startswith(base + os.sep):
            return r
    return None


def launch_scan_subdir(scan_dir):
    """The path of `scan_dir` below the launch folder (/src), or None when it is
    the launch folder itself or lies elsewhere. `scan_dir` is a safe_scan_dir()
    result (already resolved), so a link has been followed and a path that
    leaves /src through one no longer starts with it."""
    base = os.path.realpath(SRC_DIR)
    if scan_dir == base or not scan_dir.startswith(base + os.sep):
        return None
    return os.path.relpath(scan_dir, base)


def deep_copy_source(scan_dir):
    """What a deep (build) scan of a picked folder copies: (copy_src, rel_dir),
    or None when the folder is neither inside an added folder nor a sub-folder
    of the launch folder. The whole launch folder is the current-dir input, not
    this one. The copy source is looked up in the folder listing by
    find_scan_entry, so it comes from the filesystem and not from the request,
    and no link is followed on the way."""
    picked = picked_scan_root(scan_dir)
    if picked is not None:
        base = os.path.realpath(picked["path"])
        rel_dir = os.path.relpath(scan_dir, base)
    else:
        base = os.path.realpath(SRC_DIR)
        rel_dir = launch_scan_subdir(scan_dir)
        if rel_dir is None:
            return None
    copy_src = base if rel_dir == "." else find_scan_entry(base, rel_dir)
    if not copy_src or not os.path.isdir(copy_src):
        return None
    return copy_src, rel_dir


# Files whose presence makes a folder a project of its own.
_PROJECT_MANIFESTS = (
    "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle",
    "settings.gradle.kts", "package.json", "go.mod", "Cargo.toml",
    "requirements.txt", "pyproject.toml", "setup.py", "Pipfile", "Gemfile",
    "composer.json", "Package.swift", "Podfile", "pubspec.yaml", "mix.exs",
)
_PROJECT_MANIFEST_SUFFIXES = (".csproj", ".sln", ".fsproj", ".vbproj", ".xcodeproj")
_PROJECT_INFO_MAX_BYTES = 1024 * 1024
_PROJECT_INFO_MAX_SUBS = 20
_VERSION_OK_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")


def _trusted_path(path):
    """`path` re-derived from an allowed scan root, or None when it resolves
    outside every one. Resolve with realpath, then rebuild the path from the
    root with os.path.join(base, os.path.relpath(real, base)) and test that it
    starts with the root: only the rebuilt value is used for the filesystem
    call, never the caller's string."""
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return None
    for root in ALLOWED_SCAN_ROOTS:
        base = os.path.realpath(root)
        if real == base:
            return base
        if not real.startswith(base + os.sep):
            continue
        rebuilt = os.path.join(base, os.path.relpath(real, base))
        if rebuilt.startswith(base + os.sep):
            return rebuilt
    return None


def _read_small_file(directory, name):
    """The text of the regular file `name` directly in `directory`, of at most
    _PROJECT_INFO_MAX_BYTES, else None. `name` is one of the fixed manifest
    names. A link is not followed: the file must resolve to itself."""
    base = _trusted_path(directory)
    if base is None or name != os.path.basename(name):
        return None
    path = _trusted_path(os.path.join(base, name))
    if path is None or path != os.path.join(base, name):
        return None
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > _PROJECT_INFO_MAX_BYTES:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _version_from_pom(text):
    # A DOCTYPE or entity declaration is not something a pom needs; refusing it
    # keeps the parser away from entity expansion.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError):
        return None
    for child in list(root):
        if child.tag.rsplit("}", 1)[-1] == "version":
            return (child.text or "").strip()
    return None


def _version_from_package_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return None
    v = data.get("version") if isinstance(data, dict) else None
    return v.strip() if isinstance(v, str) else None


_GRADLE_VERSION_RE = re.compile(r"""^version\s*=?\s*["']([^"'$\s]+)["']""", re.MULTILINE)


def _version_from_gradle(text):
    m = _GRADLE_VERSION_RE.search(text)
    return m.group(1) if m else None


_CARGO_VERSION_RE = re.compile(r"""^version\s*=\s*["']([^"']+)["']""")


def _version_from_cargo(text):
    in_package = False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            in_package = line == "[package]"
        elif in_package:
            m = _CARGO_VERSION_RE.match(line)
            if m:
                return m.group(1)
    return None


# In the order a project's own version is most likely stated.
_VERSION_SOURCES = (
    ("pom.xml", _version_from_pom),
    ("package.json", _version_from_package_json),
    ("build.gradle.kts", _version_from_gradle),
    ("build.gradle", _version_from_gradle),
    ("Cargo.toml", _version_from_cargo),
)


def _has_manifest(directory):
    base = _trusted_path(directory)
    if base is None:
        return False
    try:
        names = os.listdir(base)
    except OSError:
        return False
    return any(n in _PROJECT_MANIFESTS or n.endswith(_PROJECT_MANIFEST_SUFFIXES) for n in names)


_GRADLE_BUILD_FILES = ("build.gradle", "build.gradle.kts")


def _build_tools_in(directory):
    """Which build tools the folder itself declares: pom.xml for Maven,
    build.gradle(.kts) for Gradle. Only files directly in it count, and a link
    does not (the same rule as _read_small_file)."""
    base = _trusted_path(directory)
    out = {"maven": False, "gradle": False}
    if base is None:
        return out
    try:
        names = set(os.listdir(base))
    except OSError:
        return out

    def present(name):
        if name not in names:
            return False
        path = _trusted_path(os.path.join(base, name))
        return (path is not None and path == os.path.join(base, name)
                and os.path.isfile(path))

    out["maven"] = present("pom.xml")
    out["gradle"] = any(present(n) for n in _GRADLE_BUILD_FILES)
    return out


def project_info(scan_dir):
    """What the folder says about itself, for the New scan form: the version its
    manifest states (pom.xml, package.json, build.gradle(.kts), Cargo.toml) and,
    when it has no manifest of its own, the sub-folders that each are a project
    (scanning the folder would merge them into one SBOM). `scan_dir` is a
    safe_scan_dir() result; only files directly in it are read, none through a
    link, and the version must look like a version."""
    out = {"version": "", "versionFrom": "", "hasManifest": _has_manifest(scan_dir),
           "subProjects": [], "buildTools": {"maven": False, "gradle": False}}
    if _trusted_path(scan_dir) is None:
        return out
    out["buildTools"] = _build_tools_in(scan_dir)
    for name, parse in _VERSION_SOURCES:
        text = _read_small_file(scan_dir, name)
        if text is None:
            continue
        v = parse(text)
        if v and _VERSION_OK_RE.match(v):
            out["version"], out["versionFrom"] = v, name
            break
    base = _trusted_path(scan_dir)
    if not out["hasManifest"] and base is not None:
        try:
            entries = sorted(os.scandir(base), key=lambda e: e.name)
        except OSError:
            entries = []
        for e in entries:
            if e.name.startswith(".") or e.is_symlink() or not e.is_dir():
                continue
            if _has_manifest(e.path):
                out["subProjects"].append(e.name)
                if len(out["subProjects"]) >= _PROJECT_INFO_MAX_SUBS:
                    break
    return out


# Same line as warn_low_engine_memory in docker/lib/source-detect.sh: a 4 GiB
# engine reports a little under 4 GiB (about 3.8), so below 3.5 GiB is "low".
_LOW_ENGINE_MEMORY_MB = 3584


def engine_memory_mb():
    """The container engine's memory in MiB from `docker info`, or None when it
    cannot be read (no CLI, no socket, no answer). Host free memory is not
    visible from inside the container and is not looked at."""
    if not docker_cli_present() or not docker_capable():
        return None
    try:
        r = subprocess.run(
            ["docker", "info", "--format", "{{.MemTotal}}"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    text = r.stdout.decode("utf-8", "replace").strip()
    if not text.isdigit():
        return None
    return int(text) // 1024 // 1024


def prescan_advisory(info):
    """What to tell the user before a scan starts, from project_info()'s answer:
    for a Maven or Gradle folder, whether the engine has less memory than the
    build needs (engineMemoryLowGb is its size in GB, rounded as the CLI warning
    rounds it, else absent) and whether another scan is already running. Only
    verified facts: a value that cannot be read is left out."""
    out = {"otherScanRunning": False}
    with _scan_lock:
        out["otherScanRunning"] = bool(_scan_active)
    tools = _as_dict(info.get("buildTools"))
    if tools.get("maven") or tools.get("gradle"):
        mb = engine_memory_mb()
        if mb is not None and 0 < mb < _LOW_ENGINE_MEMORY_MB:
            out["engineMemoryLowGb"] = (mb + 512) // 1024
    return out


def scan_target_not_visible(scan_dir):
    """The message to stop a scan with when the folder to scan is empty inside
    this container, else None. A folder the container engine does not share with
    its VM (Colima mounts only the home folder, Docker Desktop only the folders
    under File sharing) is mounted as an empty directory, and the scan would run
    for minutes before finding nothing. The wording carries the machine-readable
    code SCAN_TARGET_NOT_VISIBLE and names the folder as the user knows it."""
    real = os.path.realpath(scan_dir)
    listing = None
    for root in ALLOWED_SCAN_ROOTS:
        base = os.path.realpath(root)
        if real == base:
            listing = base
            break
        path = os.path.realpath(os.path.join(base, os.path.relpath(real, base)))
        if path.startswith(base + os.sep):
            listing = path
            break
    if listing is None:
        return None
    try:
        if os.listdir(listing):
            return None
    except OSError:
        return None
    where = display_path_of(scan_dir)
    return (
        "SCAN_TARGET_NOT_VISIBLE: the folder is empty inside the scanner container: %s\n"
        "If it is not empty on your machine, Docker cannot see it. The engine shares only some "
        "folders (Colima: your home folder; Docker Desktop: Settings > Resources > File sharing). "
        "Move the project under your home folder, or share its location, then scan again.\n"
        "SCAN_TARGET_NOT_VISIBLE: 스캐너 컨테이너 안에서 폴더가 비어 보입니다: %s\n"
        "내 컴퓨터에서는 비어 있지 않다면 Docker가 그 폴더를 보지 못하는 것입니다. Docker는 일부 폴더만 "
        "공유합니다(Colima는 홈 폴더, Docker Desktop은 Settings > Resources > File sharing). "
        "프로젝트를 홈 폴더 아래로 옮기거나 그 위치를 공유한 뒤 다시 스캔하세요."
    ) % (where, where)


def scan_source_label(source, target):
    """What to show as the scanned folder for a mounted-folder scan: the path
    the user picked on their own machine (the added folder's host path plus the
    sub-folder chosen inside it), never the container path, which has non-ASCII
    names replaced by dashes. "" when it cannot be resolved honestly."""
    if source not in ("rootfs-dir", "scan-target-src"):
        return ""
    scan_dir = safe_scan_dir(target)
    if not scan_dir or not (picked_scan_root(scan_dir) or launch_scan_subdir(scan_dir)):
        return ""
    return display_path_of(scan_dir)


# ---------------------------------------------------------------------------
# Yocto build directory
#
# A folder the user points at can be a Yocto build directory, and then the thing
# worth reading is not the tree — sysroots, native build tools, per-recipe work
# directories, none of which ships in the image — but the SBOM the build itself
# published under tmp/deploy/images/<machine>/. Recognize it and analyze that.
#
# This mirrors is_yocto_build_dir / yocto_spdx_candidates / yocto_pick_spdx in
# scripts/bomlens.sh; the two must agree, or the same folder would be read one
# way from the CLI and another from the UI. Rules, in the order they matter:
#   - conf/bblayers.conf and tmp*/deploy/images are bitbake's own and stand
#     alone, so a build that never emitted an SBOM is still recognized (and can
#     be told which setting to add) rather than scanned as a directory.
#   - deploy/images and *.manifest are ordinary names any project can carry, so
#     they count only alongside a document bitbake actually wrote.
#   - TMPDIR carries the C library suffix outside poky (tmp-glibc), hence tmp*.
# ---------------------------------------------------------------------------
_YOCTO_DOC_RE = re.compile(rb"bitbake|openembedded", re.IGNORECASE)
_SPDX2_RE = re.compile(rb'"spdxVersion"\s*:\s*"SPDX-2')


def _file_matches(path, pattern):
    """True when the file's bytes match `pattern` anywhere. Streamed with a small
    overlap so a marker straddling a chunk boundary is still found — an image
    SBOM runs to tens of megabytes and is not worth holding in memory."""
    try:
        with open(path, "rb") as fh:
            tail = b""
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    return False
                if pattern.search(tail + chunk):
                    return True
                tail = chunk[-64:]
    except OSError:
        return False


def is_yocto_spdx_doc(path):
    """True for an SPDX document bitbake produced. Both SPDX 2.x and 3.x name it
    as the creating tool; the container does the authoritative check
    (parse-yocto-spdx.py), this only decides whether a directory is Yocto's."""
    return os.path.isfile(path) and _file_matches(path, _YOCTO_DOC_RE)


def is_spdx2_doc(path):
    """True for an SPDX 2.x document. For a Yocto build that form is only an
    index: the packages live in per-recipe documents inside the sibling
    <image>.spdx.tar.zst, so it converts to an almost empty SBOM."""
    return _file_matches(path, _SPDX2_RE)


def containing_scan_root(path):
    """The allowed scan root `path` sits in, or None. /src and every extra
    `--mount` root, resolved, so a symlinked or relative spelling still matches
    the mount it belongs to."""
    real = os.path.normpath(os.path.realpath(path))
    for root in ALLOWED_SCAN_ROOTS:
        base = os.path.normpath(os.path.realpath(root))
        if real == base or real.startswith(base + os.sep):
            return base
    return None


def scan_root_dir(d):
    """The directory `d` names, rebuilt from the scan root that contains it.

    The request path is resolved by safe_scan_dir before it gets here, but the
    functions below walk the filesystem on their own, and a containment check
    they inherit from a caller is a guarantee they cannot see. So the path is
    rebuilt here instead: start at the allowed root, and take each component
    from what the directory actually contains rather than from the request. The
    value that reaches the filesystem calls is then made of our own root plus
    names read off the disk — a request naming something outside a root, or
    something that does not exist, produces None and no walk at all.
    """
    real = os.path.normpath(os.path.realpath(d))
    base = containing_scan_root(real)
    if base is None:
        return None
    rel = os.path.relpath(real, base)
    if rel in (".", os.curdir):
        return base if os.path.isdir(base) else None
    resolved = base
    for wanted in rel.split(os.sep):
        # os.pardir cannot appear (both sides are resolved), but a walk that
        # accepted one would climb out of the root, so refuse it outright.
        if wanted in ("", os.curdir, os.pardir):
            return None
        step = None
        try:
            with os.scandir(resolved) as entries:
                for entry in entries:
                    if entry.name == wanted:
                        step = os.path.join(resolved, entry.name)
                        break
        except OSError:
            return None
        if step is None:
            return None
        resolved = step
    return resolved if os.path.isdir(resolved) else None


def _is_rootfs_dir(d):
    """Mirrors scripts/bomlens.sh's _is_rootfs_dir: etc/ plus at least two
    of bin/sbin/usr/lib/var. Two, not one, so a source repo that happens to
    carry etc/ and lib/ (not unusual) is not mistaken for a root filesystem."""
    if not os.path.isdir(os.path.join(d, "etc")):
        return False
    hits = sum(1 for sub in ("bin", "sbin", "usr", "lib", "var") if os.path.isdir(os.path.join(d, sub)))
    return hits >= 2


def has_package_db(d):
    """Mirrors scripts/bomlens.sh's has_package_db: an apk, dpkg or rpm
    database under the root filesystem `d`. `d` must resolve inside a scan
    root (ALLOWED_SCAN_ROOTS); any other folder has none."""
    real = os.path.realpath(d)
    for root in ALLOWED_SCAN_ROOTS:
        base = os.path.realpath(root).rstrip(os.sep) + os.sep
        if (real + os.sep).startswith(base):
            return _package_db_under(real)
    return False


_PACKAGE_DB_PATHS = (("lib/apk/db/installed", os.path.isfile),
                     ("var/lib/dpkg/status", os.path.isfile),
                     ("var/lib/rpm", os.path.isdir),
                     ("usr/lib/sysimage/rpm", os.path.isdir))


def _package_db_under(real):
    """has_package_db's test on a folder already checked to be in a scan root."""
    for rel, test in _PACKAGE_DB_PATHS:
        p = os.path.realpath(os.path.join(real, rel))
        if p.startswith(real.rstrip(os.sep) + os.sep) and test(p):
            return True
    return False


def firmware_image_present():
    """True when the firmware image can be run as a sibling: the docker CLI and
    socket are here and the engine holds the image (bomlens.sh's
    `docker image inspect "$FIRMWARE_IMAGE"`)."""
    if not (docker_cli_present() and docker_capable()):
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", FIRMWARE_IMAGE],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def nested_rootfs_hint(d):
    """Mirrors scripts/bomlens.sh's nested_rootfs_hint: a
    deep-source-scan folder that is not itself a root filesystem may still
    have one a level or two below it (a delivery folder wrapping the actual
    rootfs), which is why a scan of it can come back with 0 components.
    Returns a path relative to `d`, or None. Never used to change routing --
    MODE stays SOURCE either way, the same as the CLI side -- only to name a
    candidate in the 0-components diagnostic once a scan is already confirmed
    empty. Kept in sync with the CLI's version deliberately: same shape
    check, same fixtures in tests/test-input-routing.sh and
    tests/test-web-ui.sh."""
    if _is_rootfs_dir(d):
        return None
    esc = glob.escape(d)
    for pattern in ("*", "*/*"):
        for cand in sorted(glob.glob(os.path.join(esc, pattern))):
            if os.path.isdir(cand) and _is_rootfs_dir(cand):
                return os.path.relpath(cand, d)
    return None


def is_yocto_build_dir(d):
    """True when `d` is a Yocto build directory, a deploy tree, or the
    per-machine image folder inside one. Anything outside an allowed scan root
    is not one, by definition — the containment check is repeated here rather
    than taken on trust, because this is where the filesystem walk happens."""
    safe = scan_root_dir(d)
    if safe is None:
        return False
    if os.path.isfile(os.path.join(safe, "conf", "bblayers.conf")):
        return True
    esc = glob.escape(safe)
    if any(os.path.isdir(p) for p in glob.glob(os.path.join(esc, "tmp*", "deploy", "images"))):
        return True
    for pat in ("deploy/images/*/*.spdx.json", "images/*/*.spdx.json"):
        if any(is_yocto_spdx_doc(p) for p in glob.glob(os.path.join(esc, pat))):
            return True
    # An SPDX 2.x archive is compressed, so nothing in it can be searched for —
    # the name is the signal, and only bitbake writes it.
    for pat in ("deploy/images/*/*.spdx.tar.zst", "images/*/*.spdx.tar.zst", "*.spdx.tar.zst"):
        if any(os.path.isfile(p) for p in glob.glob(os.path.join(esc, pat))):
            return True
    if glob.glob(os.path.join(esc, "*.manifest")):
        if any(is_yocto_spdx_doc(p) for p in glob.glob(os.path.join(esc, "*.spdx.json"))):
            return True
    return False


def yocto_spdx_candidates(d):
    """Every image SPDX document in `d`, resolved, most specific location first. The looser
    `*.spdx.json` tier is consulted only when `<image>.rootfs.spdx.json` finds
    nothing, so an image document is never listed twice. bitbake publishes each
    artifact as a timestamped file plus an IMAGE_LINK_NAME symlink to it, so
    entries resolving to one file are collapsed — otherwise a single-image build
    would present a choice between two names for the same document."""
    safe = scan_root_dir(d)
    if safe is None:
        return []
    esc = glob.escape(safe)
    # The archive tiers are last because they are the SPDX 2.x form: a 3.0 build
    # leaves a .spdx.json and no archive, and a 2.2 build leaves the archive and
    # nothing else — its image document is packed inside, not written beside it.
    for tier in (".rootfs.spdx.json", ".spdx.json", ".rootfs.spdx.tar.zst", ".spdx.tar.zst"):
        hits, seen = [], set()
        for pat in ("tmp*/deploy/images/*/*", "deploy/images/*/*", "images/*/*", "*"):
            for p in sorted(glob.glob(os.path.join(esc, pat + tier))):
                if not os.path.isfile(p):
                    continue
                real = os.path.realpath(p)
                if real in seen:
                    continue
                seen.add(real)
                hits.append(p)
        if hits:
            return hits
    return []


# Files that end in .manifest but are not the image package manifest.
_NOT_IMAGE_MANIFEST = ("image_license.manifest",)


def yocto_manifest_in(d):
    """The image package manifest in `d`, when the build wrote one.

    A build with no SPDX still records what it shipped: <image>.manifest lists
    every installed package. image_license.manifest sits beside it and describes
    the image recipe rather than its contents, so it does not count. Only the
    presence is decided here — parse-yocto-manifests.py reads the contents.
    """
    safe = scan_root_dir(d)
    if safe is None:
        return None
    esc = glob.escape(safe)
    for pattern in ("tmp*/deploy/images/*/*.manifest", "deploy/images/*/*.manifest",
                    "images/*/*.manifest", "*.manifest"):
        for path in sorted(glob.glob(os.path.join(esc, pattern))):
            if os.path.isfile(path) and os.path.basename(path) not in _NOT_IMAGE_MANIFEST:
                return path
    return None


def yocto_pick_spdx(candidates):
    """The one document to analyze: SPDX 3.x over 2.x (only 3.x carries the
    installed set and the build's CVE verdicts), then most recently written.
    None when there is nothing to pick."""
    best3 = best2 = None
    for p in candidates:
        try:
            mtime = os.path.getmtime(p)
        except OSError:
            continue
        if is_spdx2_doc(p):
            if best2 is None or mtime > best2[1]:
                best2 = (p, mtime)
        elif best3 is None or mtime > best3[1]:
            best3 = (p, mtime)
    chosen = best3 or best2
    return chosen[0] if chosen else None


# Directories a build-based source scan re-resolves from manifests, so copying
# them wastes time and disk (and, for a 1.8 GB tree, dominates the copy). Skipped
# when cloning a read-only picked folder into a writable tree for a deep scan;
# cdxgen/build-prep reinstalls dependencies from the manifests it keeps.
_DEEP_COPY_SKIP = {
    ".git", ".hg", ".svn",
    "node_modules", ".venv", "venv", "env", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "build", "dist", "out", "target", ".gradle", ".next", ".nuxt",
    "coverage", ".coverage", ".idea", ".vscode",
}


# A writable copy of a source tree lives in OUTPUT_DIR/.srccopy/srccopy-<16hex>.
# The copy itself must not start with a dot: Gradle takes a root project's name
# from its folder and refuses one that starts or ends with a dot. The parent is
# dot-named, so the copy stays out of the scan list (list_scans) and the
# sub-project hint (project_info) the same way the earlier .srccopy-<16hex>
# copies were: both skip any dot-named entry, so a leftover of either layout
# stays hidden.
SOURCE_COPY_PARENT = ".srccopy"


def new_source_copy_dir():
    """A fresh, unused path for one scan's writable source copy. The caller
    copies into it (copytree creates the parent) and removes it in its finally."""
    return os.path.join(OUTPUT_DIR, SOURCE_COPY_PARENT, "srccopy-" + secrets.token_hex(8))


def copy_scan_target_tree(src, dest):
    """Copy a read-only picked folder into a writable tree for a deep (build)
    source scan, skipping heavy re-resolvable dirs (_DEEP_COPY_SKIP).

    The desktop app mounts a chosen folder read-only at /scan-targets/<name>, but
    cdxgen's build-prep must WRITE into the source tree (install deps, drop the
    bom). So the tree is cloned into a writable dir under OUTPUT_DIR — which maps
    to a host mount (host_path_of), letting the sibling cdxgen container see it via
    --volumes-from, exactly like the current-dir path. The user's folder is never
    touched. Returns the destination root."""
    # Barrier at the filesystem sink: re-resolve and confirm the source stays
    # inside an allowed scan root. safe_scan_dir already did this on the caller's
    # side, but keeping realpath + containment local to the copy stops any future
    # caller from feeding an unchecked path here — and it is the sanitizer the
    # py/path-injection analysis recognizes, so the taint is provably cleared.
    real_src = os.path.realpath(src)
    if not any(real_src == os.path.realpath(r) or real_src.startswith(os.path.realpath(r) + os.sep)
               for r in ALLOWED_SCAN_ROOTS):
        raise ValueError("scan source resolves outside the allowed scan roots")

    def _ignore(_dir, names):
        return [n for n in names if n in _DEEP_COPY_SKIP]
    shutil.copytree(real_src, dest, ignore=_ignore, symlinks=True,
                    ignore_dangling_symlinks=True, dirs_exist_ok=True)
    copy_python_env_metadata(real_src, dest)
    return dest


def _venv_site_dirs(venv):
    """The site-packages folders of an installed Python environment, in the
    layouts read-python-venv.py reads: lib/pythonX.Y and lib64/pythonX.Y
    (Linux, macOS, also pypyX.Y) and Lib/site-packages (Windows). A link is
    not followed."""
    out = []
    for lib in ("lib", "lib64"):
        base = os.path.join(venv, lib)
        if os.path.islink(base) or not os.path.isdir(base):
            continue
        for e in sorted(os.listdir(base)):
            if re.fullmatch(r"(python|pypy)\d+\.\d+t?", e):
                out.append(os.path.join(base, e, "site-packages"))
    out.append(os.path.join(venv, "Lib", "site-packages"))
    return [p for p in out
            if not os.path.islink(p) and not os.path.islink(os.path.dirname(p)) and os.path.isdir(p)]


def copy_python_env_metadata(src, dest):
    """Copy what the scan reads from an installed Python environment at the
    top of src (a folder in _DEEP_COPY_SKIP holding a pyvenv.cfg, such as
    .venv/ or venv/) into dest: pyvenv.cfg and the package metadata folders
    (*.dist-info, *.egg-info) of its site-packages, nothing else. The copy
    skips the environment for its size, but build-prep.sh reads it when the
    package index cannot be used, and leaves it out of cdxgen's input by its
    pyvenv.cfg, so the scan of a picked folder gives what the CLI gives for
    the same folder. Returns the environment folders copied."""
    copied = []
    for name in sorted(_DEEP_COPY_SKIP):
        venv = os.path.join(src, name)
        cfg = os.path.join(venv, "pyvenv.cfg")
        if os.path.islink(venv) or not os.path.isdir(venv) or os.path.islink(cfg) or not os.path.isfile(cfg):
            continue
        out = os.path.join(dest, name)
        os.makedirs(out, exist_ok=True)
        shutil.copy2(cfg, os.path.join(out, "pyvenv.cfg"))
        for site in _venv_site_dirs(venv):
            site_out = os.path.join(out, os.path.relpath(site, venv))
            os.makedirs(site_out, exist_ok=True)
            for e in sorted(os.listdir(site)):
                p = os.path.join(site, e)
                if not e.endswith((".dist-info", ".egg-info")) or os.path.islink(p):
                    continue
                if os.path.isdir(p):
                    shutil.copytree(p, os.path.join(site_out, e), symlinks=True,
                                    ignore_dangling_symlinks=True, dirs_exist_ok=True)
                elif os.path.isfile(p):
                    shutil.copy2(p, os.path.join(site_out, e))
        copied.append(name)
    return copied


def parse_scan_exclude(raw):
    """Turn the form's exclude field (one path per line) into a clean list.

    Returns (paths, error). A path is relative to the scanned folder; an absolute
    path, a '..' segment, a glob character or a control character is refused, so
    a path can never point outside the tree. Same rules as the CLI's --exclude."""
    paths = []
    for line in (raw or "").splitlines():
        p = line.strip()
        while p.startswith("./") or (p.endswith("/") and len(p) > 1):
            p = p[2:] if p.startswith("./") else p[:-1]
        if not p:
            continue
        if (p == "." or p.startswith("/") or "\\" in p or any(c in p for c in "*?[")
                or any(ord(c) < 32 for c in p) or ".." in p.split("/")):
            return None, p
        if p not in paths:
            paths.append(p)
    if len(paths) > 100:
        return None, "more than 100 paths"
    return paths, None


def find_scan_entry(root, rel):
    """The path of `rel` inside `root`, or None when it is not there.

    Each component is matched against a directory listing, so the returned path
    comes from the filesystem and not from the request, and no link is followed
    on the way (a link in the middle of the path counts as not found)."""
    here = os.path.realpath(root)
    parts = rel.split("/")
    for n, part in enumerate(parts):
        try:
            with os.scandir(here) as it:
                found = next((e for e in it if e.name == part), None)
        except OSError:
            return None
        if found is None or (n < len(parts) - 1 and (found.is_symlink() or not found.is_dir())):
            return None
        here = found.path
    return here


def prune_scan_tree(root, paths):
    """Delete the excluded paths from a tree the scan owns (a clone, an extracted
    archive or a working copy). Returns the paths that were not found. A link is
    removed as a link, never followed."""
    missing = []
    for rel in paths:
        target = find_scan_entry(root, rel)
        if target is None:
            missing.append(rel)
        elif os.path.islink(target) or os.path.isfile(target):
            os.remove(target)
        else:
            shutil.rmtree(target, ignore_errors=True)
    return missing


def copy_tree_without(src, dest, paths):
    """Copy a tree the scan must not change (the launch folder) to dest without
    the excluded paths and without the output folder. Returns the paths that
    were not found."""
    real_src = os.path.realpath(src)
    found = {rel: find_scan_entry(real_src, rel) for rel in paths}
    skip = {p for p in found.values() if p}
    skip.add(os.path.realpath(OUTPUT_DIR))

    def _ignore(d, names):
        return [n for n in names if os.path.join(d, n) in skip]
    shutil.copytree(real_src, dest, ignore=_ignore, symlinks=True,
                    ignore_dangling_symlinks=True, dirs_exist_ok=True)
    return [rel for rel, p in found.items() if not p]


def firmware_capable():
    """The firmware tools (unblob) are only built into the firmware image."""
    return shutil.which("unblob") is not None


def scanoss_capable():
    """Vendored-OSS identification (scanoss-py) is only built in with SBOM_SCANOSS."""
    return shutil.which("scanoss-py") is not None


def reachability_capable():
    """Go reachability (--reachability) needs govulncheck in this image: a binary
    scan runs it here, and a source scan hands this copy to the stage 1 image."""
    return shutil.which("govulncheck") is not None


def deep_license_capable():
    """Deep license detection (scancode) is only built in with SBOM_DEEP_LICENSE.
    Unlike firmware/aibom/deep-cve there is no sibling image for it — a source
    tree has to be mounted where the scan already runs, not in a second
    container — so this is the whole offer: no sibling fallback to check."""
    return shutil.which("scancode") is not None


def aibom_capable():
    """AI-model SBOM generation (OWASP AIBOM Generator) lives only in the opt-in
    bomlens-aibom image — mirror scan-aibom.sh's detection."""
    aibom_dir = os.environ.get("AIBOM_DIR", "/opt/aibom-generator")
    return os.path.isfile(os.path.join(aibom_dir, "src", "cli.py")) or shutil.which("aibom") is not None


def docker_capable():
    # Socket path is env-overridable for the No-Docker contract tests only
    # (tests/test-web-ui.sh points it at a nonexistent path to exercise the
    # "socket not mounted" error branch even on hosts that DO have Docker).
    # Inside the image the mount path is fixed; server-env only.
    return os.path.exists(os.environ.get("SBOM_DOCKER_SOCK", "/var/run/docker.sock"))


def external_lookup_capable():
    """CVE/package lookups against OSV.dev (GET /advisory, /package-advisories)
    can be turned off for an air-gapped run. Same on-by-default, "false" string
    disables convention as SECURITY_ENRICH/DEEP_CVE in docker/lib/scan-security.sh."""
    return os.environ.get("EXTERNAL_LOOKUP", "true") != "false"


def docker_cli_present():
    """A docker CLI in THIS image lets the base UI container launch a sibling
    firmware/aibom container via the mounted host socket (same pattern as the
    cdxgen language images in entrypoint.sh)."""
    return shutil.which("docker") is not None


def firmware_usable():
    """Firmware analysis is offered when either the tools are built into THIS
    image (run in-process) OR we can launch the firmware image as a sibling
    container (docker CLI + host socket). The sibling path is how the desktop
    app's permissive-only base UI image reaches the GPL-isolated firmware image."""
    return firmware_capable() or (docker_cli_present() and docker_capable())


def aibom_usable():
    """AI-model SBOMs are offered when the generator is in THIS image OR we can
    launch the aibom image as a sibling container (docker CLI + host socket)."""
    return aibom_capable() or (docker_cli_present() and docker_capable())


def deep_cve_capable():
    """Deep CVE matching (grype + a bundled NVD DB for maven CPE matching) is
    only built into the bomlens-deep-cve image."""
    return shutil.which("grype") is not None


def deep_cve_usable():
    """Deep CVE matching is offered on an uploaded SBOM when grype is in THIS
    image (run in-process) OR we can launch the deep-cve image as a sibling
    container (docker CLI + host socket). Mirrors aibom_usable()."""
    return deep_cve_capable() or (docker_cli_present() and docker_capable())


def spdx_convert_capable():
    """True when this image can convert a BOM to SPDX in-process: syft (the
    converter) plus jq (the validator) on PATH, and the pipeline helper present.
    The scanner image ships all three, so the normal deployment converts here."""
    return (shutil.which("syft") is not None and shutil.which("jq") is not None
            and os.path.isfile(os.path.join(LIB_DIR, "convert-to-spdx.sh")))


def spdx_convert_usable():
    """SPDX export is offered when this image can convert in-process OR we can
    launch the scanner image as a sibling to do it (docker CLI + host socket).
    Mirrors firmware_usable()/aibom_usable()."""
    return spdx_convert_capable() or (docker_cli_present() and docker_capable())


def spdx3_convert_usable():
    """The SPDX 3.0.1 export of a software scan: the same arrangements as SPDX
    2.3, plus the helper script, which an older source tree does not have."""
    return spdx_convert_usable() and os.path.isfile(os.path.join(LIB_DIR, "convert-to-spdx3.sh"))


# The SPDX versions /spdx-export writes: version -> (pipeline helper, suffix).
SPDX_EXPORTS = {
    "2.3": ("convert-to-spdx.sh", "_bom.spdx.json"),
    "3.0.1": ("convert-to-spdx3.sh", "_bom.spdx-3.0.json"),
}


def list_results(run_id=None):
    """Generated artifacts for a scan. With a run_id, the artifacts in that scan's
    run folder OUTPUT_DIR/<run_id>/ (ARTIFACT_SUFFIXES only); when no run folder
    exists, the legacy flat {run_id}_* files in OUTPUT_DIR (pre-upgrade scans).
    With no run_id, the artifacts directly in OUTPUT_DIR (legacy flat layout)."""
    out = []
    if run_id is not None:
        d = run_dir(run_id)
        if d and os.path.isdir(d):
            for name in sorted(os.listdir(d)):
                p = os.path.join(d, name)
                if os.path.isfile(p) and name.endswith(ARTIFACT_SUFFIXES):
                    out.append({"name": name, "size": os.path.getsize(p)})
            return out
        # Legacy flat layout: {run_id}_* artifacts in OUTPUT_DIR root.
        if os.path.isdir(OUTPUT_DIR):
            for name in sorted(os.listdir(OUTPUT_DIR)):
                p = os.path.join(OUTPUT_DIR, name)
                if not (os.path.isfile(p) and name.endswith(ARTIFACT_SUFFIXES)):
                    continue
                if not name.startswith(run_id + "_"):
                    continue
                out.append({"name": name, "size": os.path.getsize(p)})
        return out
    # No run_id: legacy flat listing of every artifact in OUTPUT_DIR root.
    if os.path.isdir(OUTPUT_DIR):
        for name in sorted(os.listdir(OUTPUT_DIR)):
            p = os.path.join(OUTPUT_DIR, name)
            if os.path.isfile(p) and name.endswith(ARTIFACT_SUFFIXES):
                out.append({"name": name, "size": os.path.getsize(p)})
    return out


def scan_id_ok(sid):
    """A scan id is a filename prefix; allow only the safe_name charset (no
    path separators / traversal)."""
    return bool(sid) and re.fullmatch(r"[A-Za-z0-9._-]+", sid) is not None


def write_scanmeta(run_out, config):
    """Persist the scan-configuration sidecar inside an already-resolved run
    folder. run_out comes from run_dir (realpath confirmed inside OUTPUT_DIR) and
    SCANMETA_NAME is a fixed dot-prefixed basename, so the write stays inside the
    run folder and out of list_results(). Best-effort: a write failure must not
    abort the scan. The caller must never put secrets in `config`."""
    try:
        with open(os.path.join(run_out, SCANMETA_NAME), "w") as f:
            json.dump(config, f)
    except OSError:
        pass


def scanmeta(run_id):
    """Read the scan-configuration sidecar (SCANMETA_NAME) for a past run.

    Traversal-safe: run_dir re-applies the scan_id_ok allowlist + realpath
    boundary before the fixed dot-prefixed basename is joined, so the read can
    never escape OUTPUT_DIR. Returns the stored dict (source + non-secret feature
    toggles the scan was launched with), or None when the sidecar is absent (a
    pre-feature scan) or unreadable."""
    d = run_dir(run_id)
    if not d or not os.path.isdir(d):
        return None
    p = os.path.join(d, SCANMETA_NAME)
    if not os.path.isfile(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


# Row caps so a huge SBOM/scan can't bloat the SSE 'done' payload. The counts
# (sbom.components, severity totals) stay exact; only the detail lists are capped.
MAX_COMPONENT_ROWS = 2000
# GET /components, which the UI asks for when a scan has more rows than that.
MAX_ALL_COMPONENT_ROWS = 100000
# Warning lines kept per scan. More than this and the screen stops being a
# summary; the full log is still streamed while the scan runs.
MAX_SCAN_WARNINGS = 12
MAX_VULN_ROWS = 2000
MAX_VULN_REFS = 12  # reference links per CVE in the detail view
MAX_VULN_DESC = 600  # description chars per CVE (keeps the SSE payload bounded)
MAX_UNCHECKED_ROWS = 500  # components listed whose vulnerabilities were not checked
MAX_ADVISORY_ROWS = 500  # advisories with no CVE listed apart from the findings
MAX_VULN_ALIASES = 12  # advisory numbers shown next to one CVE
MAX_CONFORMANCE_MISSING = 50  # missing items per conformance check
# Reasons a supplier may give instead of a component version (validate-sbom.sh).
EXPLAINED_REASONS = ("own-code", "not-open-source", "version-unknown")
MAX_CHECK_REGULATIONS = 12  # regulation refs mapped to one conformance check
MAX_GUIDANCE_SNIPPET = 2000  # chars of the CycloneDX fill-in fragment per check
MAX_CROSSWALK_FRAMEWORKS = 20  # frameworks in the regulatory crosswalk view
MAX_CROSSWALK_ELEMENTS = 200  # mapped elements listed per framework
MAX_CROSSWALK_REFS = 12  # regulation refs per crosswalk element
MAX_ASSESS_MODELS = 50  # assessed model entries in the AI profile card
MAX_ASSESS_REASONS = 20  # reason strings per assessed model
MAX_ASSESS_CONDITIONS = 20  # license conditions listed per assessed model
MAX_ASSESS_URLS = 8  # license source links per assessed model
# bomlens:pipeline-step-failed values come from the SBOM itself, which for an
# --analyze run is a document a supplier submitted, so untrusted input. Cap
# both the length of one step id and how many are shown, same as every other
# supplier-controlled list surfaced in this file.
MAX_PIPELINE_STEP_LEN = 100  # chars per step id
MAX_PIPELINE_STEPS = 20  # step ids listed; the rest are counted, not shown
MAX_FIRMWARE_SCOPE_NAMES = 10  # handler or tool names listed in the firmware scope note
MAX_AI_USAGE_ROWS = 500  # AI usage items (models, services, MCP, instruction files) listed
MAX_NESTED_MALICIOUS = 20  # malicious packages named on the row of the component holding them
MAX_NESTED_LICENSE_CONFLICT = 20  # nested license conflicts named on the row of the component holding them
# The values build-prep.sh writes to bomlens:ai:usage, in display order. A
# supplier SBOM can carry any string there, so only these are listed.
AI_USAGE_KINDS = ("model", "ai-service", "mcp-server", "mcp-config", "instruction-file")
AI_USAGE_SCOPES = ("runtime", "development")
AI_USAGE_REVIEW_REASONS = ("broad-filesystem-access", "unpinned-package", "unencrypted-transport")

# Severity ranking for picking a component's worst vulnerability.
_SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "UNKNOWN": 1}


def _as_list(v):
    """Return v when it is a list, else an empty list. CycloneDX does not force
    array fields (components, properties, licenses, externalReferences, hashes)
    to actually be arrays, and an ANALYZE scan copies an untrusted uploaded SBOM
    verbatim — so a scalar/null where a list is expected must degrade to empty
    instead of crashing the summary. No copy, no cost on the common (list) path."""
    return v if isinstance(v, list) else []


def _as_dict(v):
    """Return v when it is a dict, else an empty dict (same rationale as
    _as_list): an untrusted SBOM object field may arrive as a scalar/null."""
    return v if isinstance(v, dict) else {}


def _dicts(v):
    """The dict elements of a list-shaped field, skipping any non-dict entries
    (an untrusted `components`/`properties` array may hold scalars). Used before
    any `.get()` loop so a malformed element is ignored, not crashed on."""
    return [x for x in _as_list(v) if isinstance(x, dict)]


_COMPONENT_TEXT = ("type", "name", "version", "group", "purl", "bom-ref", "copyright", "cpe")


def _is_collected_dataset(c):
    """A data component a dataset collector stamped (the marker assess-ai-risk.sh
    judges on); any other `data` component is not an AI dataset."""
    return any(
        _as_dict(p).get("name") == "bomlens:dataset:collectedBy"
        for p in _as_list(c.get("properties"))
    )


def _nested_ai_components(roots):
    """Models and collected datasets nested inside other components, at any depth.

    assess-ai-risk.sh judges every such object wherever it sits, so the model
    rows and the verdict tile must see the same set. Each object is returned
    once, in document order below its roots; the roots themselves are not
    returned. A stack, not recursion, so a deeply nested SBOM cannot exhaust it.
    """
    found = []
    pending = [r for r in reversed(roots) if isinstance(r, dict)]
    while pending:
        comp = pending.pop()
        kids = [k for k in _as_list(comp.get("components")) if isinstance(k, dict)]
        found.extend(
            k for k in kids
            if k.get("type") == "machine-learning-model"
            or (k.get("type") == "data" and _is_collected_dataset(k))
        )
        pending.extend(reversed(kids))
    return found


def _is_root_row(root):
    """Whether the document's own component is listed and counted as one of its
    components: a model (a spec-shaped AI SBOM names the model there and lists
    only its datasets under components[]) or a dataset a collector marked (a
    dataset scan describes that one item). Every other root is the scanned
    project itself. An AI usage item is never a component. Read the same by
    sbom_summary, list_scans and _diag_sbom_facts."""
    root = _as_dict(root)
    if _is_ai_usage(root):
        return False
    return root.get("type") == "machine-learning-model" or (
        root.get("type") == "data" and _is_collected_dataset(root)
    )


def _packages_with_nested_ai(data, comps, root_first=False):
    """_source_packages(comps) plus the nested models and datasets of the
    document that it does not already list (compared on the document's own
    objects, so a listed copy of a component still counts as listing it, and
    by bom-ref)."""
    origins = set()
    out = _source_packages(comps, origins=origins, root_first=root_first)
    root = _as_dict(_as_dict(data.get("metadata")).get("component"))
    nested = _nested_ai_components([root] + _dicts(data.get("components")))
    # Once by bom-ref, as _source_packages lists components.
    refs = {c.get("bom-ref") for c in out if isinstance(c.get("bom-ref"), str)}
    added = []
    for n in nested:
        if id(n) in origins:
            continue
        ref = n.get("bom-ref")
        if isinstance(ref, str):
            if ref in refs:
                continue
            refs.add(ref)
        added.append(n)
    return out + added


def _sound_components(data):
    """The components of an SBOM the UI can count and list, written back into the
    document so that every reader sees the same ones: objects only, their text
    fields as text, their properties as name and value strings. An untrusted SBOM
    may hold anything there."""
    comps = _dicts(data.get("components"))
    data["components"] = comps
    root = _as_dict(_as_dict(data.get("metadata")).get("component"))
    # What sits inside a part or a scan target is counted and listed too.
    top = {id(c) for c in comps}
    lifted = [c for c in _source_packages(comps) if id(c) not in top]
    seen = top | {id(c) for c in lifted}
    lifted += [c for c in _nested_ai_components([root] + comps) if id(c) not in seen]
    for c in [root] + comps + lifted:
        for key in _COMPONENT_TEXT:
            v = c.get(key)
            if v is not None and not isinstance(v, str):
                c[key] = str(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else ""
        props = c.get("properties")
        if props:
            sound = [p for p in _dicts(props) if isinstance(p.get("name"), str) and isinstance(p.get("value"), str)]
            if len(sound) != len(props if isinstance(props, list) else ()):
                c["properties"] = sound
    return comps


def _component_licenses(c):
    """SPDX ids / names / expressions for one CycloneDX component (notice parity)."""
    out = []
    for lic in _dicts(c.get("licenses")):
        node = _as_dict(lic.get("license"))
        val = node.get("id") or node.get("name") or lic.get("expression")
        if val and isinstance(val, str):
            out.append(val)
    return out


def _cvss_best(v):
    """Highest CVSS score and its vector across Trivy's sources (V3, fallback V2).

    Mirrors scan-security.sh so the web detail view and the rendered report agree.
    Returns (score, vector) with score None when no source carries a score.
    """
    best_score = None
    best_vector = ""
    for src in (v.get("CVSS") or {}).values():
        if not isinstance(src, dict):
            continue
        score = src.get("V3Score")
        vector = src.get("V3Vector") or ""
        if score is None:
            score = src.get("V2Score")
            vector = src.get("V2Vector") or ""
        if score is not None and (best_score is None or score > best_score):
            best_score = score
            best_vector = vector
    return best_score, best_vector


def _epss_kev_map(run_id):
    """Per-CVE EPSS probability + CISA KEV flag, written by scan-security.sh as a
    sidecar (Trivy's _security.json carries neither). Empty when absent/offline."""
    p = run_file(run_id, "_security_epss.json")
    if not p or not os.path.isfile(p):
        return {}
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


# Names the kernel arrives under: `linux_kernel` from a signature checker,
# `kernel` from an opkg or rpm database, and `linux-kernel` or `linux` from an
# advisory feed. Kept in step with the same list in docker/lib/scan-security.sh.
_KERNEL_PKG_NAMES = ("linux_kernel", "linux-kernel", "kernel", "linux")

# NVD's 1..4 severity rating (VendorSeverity.nvd in Trivy's report), converted
# to the same CRITICAL/HIGH/MEDIUM/LOW vocabulary as the adopted `severity`
# field so the UI doesn't need a second scale.
_NVD_SEVERITY_NAMES = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


MAX_INTRODUCED_BY = 3  # direct dependencies listed per finding (the report's own cap)
_INTRODUCED_STATES = ("ok", "no-graph", "too-large", "error")
_MAX_BUILD_TOOL_SBOM_BYTES = 64 * 1024 * 1024


def _introduced_by(v):
    """The direct dependencies behind one finding (scan-security.sh's introducedBy,
    nearest first), reduced to name, version and whether the component is itself a
    direct dependency. Empty for a finding the walk could not connect."""
    raw = v.get("introducedBy")
    out = []
    if not isinstance(raw, list):
        return out
    for e in raw[:MAX_INTRODUCED_BY]:
        if not isinstance(e, dict):
            continue
        name = _str_field(e, "name")[:200]
        if not name:
            continue
        item = {"name": name}
        version = _str_field(e, "version")[:100]
        if version:
            item["version"] = version
        if e.get("direct") is True:
            item["direct"] = True
        out.append(item)
    return out


def _build_tool_purls(run_id):
    """Normalized purls of the components the scan marked as build tooling
    (bomlens:dependency-role=build-tool: the gems of an iOS project), so a finding
    in one reads apart from the app's own dependencies. Empty when there are none
    or the SBOM is not at hand."""
    p = run_file(run_id, "_bom.json")
    if not p or not os.path.isfile(p):
        return set()
    try:
        if os.path.getsize(p) > _MAX_BUILD_TOOL_SBOM_BYTES:
            return set()
        with open(p, "rb") as f:
            raw = f.read()
        # Most SBOMs carry no such component: skip the parse unless the marker is there.
        if b"bomlens:dependency-role" not in raw:
            return set()
        data = json.loads(raw)
    except (OSError, ValueError, MemoryError):
        return set()
    out = set()
    # Nested components too, as the rows list them.
    for c in _every_component(_as_dict(data).get("components")):
        for prop in _dicts(c.get("properties")):
            if prop.get("name") == "bomlens:dependency-role" and prop.get("value") == "build-tool":
                if isinstance(c.get("purl"), str) and c["purl"]:
                    out.add(_norm_purl(c["purl"]))
    return out


def _finding_key(v):
    """The key the generated report dedupes findings by (scan-security.sh's
    FINDINGS unique_by): the purl as Trivy gives it, or the package name when
    there is none, plus the vulnerability id. Two components that share a purl
    under different bom-refs are reported by Trivy once per copy; the report
    counts such a finding once, and so must the UI."""
    ident = v.get("PkgIdentifier")
    purl = ident.get("PURL") if isinstance(ident, dict) else None
    if not isinstance(purl, str) or not purl:
        purl = v.get("PkgName") or ""
    return (purl, v.get("VulnerabilityID") or "")


def security_summary(run_id):
    p = run_file(run_id, "_security.json")
    if not p or not os.path.isfile(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    priority = _epss_kev_map(run_id)
    build_tool = _build_tool_purls(run_id)
    vex_by_purl, vex_by_nv = _vex_verdict_index(run_id)
    recv_by_purl, recv_by_nv, recv_by_cve, recv_source = _vex_received_index(run_id)
    sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    vulns = []
    kernel = 0
    # Findings govulncheck judged not reachable (--reachability): listed apart
    # and kept out of the severity figures, as the generated report does.
    unreached_rows = []
    unreached = 0
    seen = set()
    for r in (data.get("Results") or []):
        for v in (r.get("Vulnerabilities") or []):
            if not isinstance(v, dict):
                continue
            key = _finding_key(v)
            if key in seen:
                continue
            seen.add(key)
            s = (v.get("Severity") or "UNKNOWN").upper()
            if s not in sev:
                s = "UNKNOWN"
            # Kernel advisories are counted on their own, matching the generated
            # report. A rootfs carries one kernel and an old one carries thousands
            # of advisories (measured: 5,262 and 5,032 on two consumer routers),
            # nearly all for subsystems the image never compiled in. Mixed into
            # the totals they make a device with two real criticals read like one
            # with two thousand. The same closed name list as scan-security.sh —
            # the kernel arrives under different names depending on which pass
            # found it.
            if (v.get("PkgName") or "").lower() in _KERNEL_PKG_NAMES:
                kernel += 1
                continue
            reach = _reachability_of(v)
            not_reached = bool(reach) and reach["state"] == "not_affected"
            if not_reached:
                unreached += 1
            else:
                sev[s] += 1
            rows = unreached_rows if not_reached else vulns
            if len(rows) < MAX_VULN_ROWS:
                score, vector = _cvss_best(v)
                desc = (v.get("Description") or "")[:MAX_VULN_DESC]
                cid = v.get("VulnerabilityID") or ""
                pr = priority.get(cid) or {}
                row = {
                    "id": cid,
                    "severity": s,
                    "pkg": v.get("PkgName") or "",
                    "installed": v.get("InstalledVersion") or "",
                    "fixed": v.get("FixedVersion") or "",
                    "title": v.get("Title") or "",
                    "cvss": score,
                    "cvssVector": vector,
                    "description": desc,
                    "url": v.get("PrimaryURL") or "",
                    "refs": (v.get("References") or [])[:MAX_VULN_REFS],
                }
                # Advisory numbers filed for this CVE (VendorIDs: DLA-..., DSA-...,
                # NSWG-ECO-...), shown next to the id. Omitted when there are none.
                aliases = _vuln_aliases(v.get("VendorIDs"), cid)
                if aliases:
                    row["aliases"] = aliases
                # Same normalized join key as _component_risk_index. PkgName +
                # InstalledVersion alone collide across different components that
                # happen to share both (a vendored copy in one ecosystem, an
                # unrelated package of the same name in another): without the
                # purl, an "upgrade fixes N CVEs" bundle can merge findings that
                # belong to two different components. Omitted when Trivy did not
                # resolve a PkgIdentifier for this finding.
                ident = v.get("PkgIdentifier")
                purl = ident.get("PURL") if isinstance(ident, dict) else None
                if purl:
                    row["purl"] = _norm_purl(purl)
                    if row["purl"] in build_tool:
                        row["buildTool"] = True
                # The direct dependencies that bring this component in; absent
                # when there are none (see introducedByState for why).
                intro = _introduced_by(v)
                if intro:
                    row["introducedBy"] = intro
                # EPSS (exploit probability, 0..1) + CISA KEV (actively exploited).
                epss = pr.get("epss")
                if isinstance(epss, (int, float)):
                    row["epss"] = epss
                if pr.get("kev"):
                    row["kev"] = True
                # Status (fix availability per the advisory, e.g. "fixed" /
                # "affected" / "will_not_fix"), NVD's own severity rating (a
                # second axis from the adopted `severity` above), and the
                # advisory's publish date. Trivy/grype don't fill these for
                # every finding, so each key is added only when present.
                status = v.get("Status")
                if isinstance(status, str) and status:
                    row["status"] = status
                vendor_sev = v.get("VendorSeverity")
                if isinstance(vendor_sev, dict):
                    nvd_rating = vendor_sev.get("nvd")
                    if isinstance(nvd_rating, int) and nvd_rating in _NVD_SEVERITY_NAMES:
                        row["nvdSeverity"] = _NVD_SEVERITY_NAMES[nvd_rating]
                published = v.get("PublishedDate")
                if isinstance(published, str) and published:
                    row["publishedDate"] = published
                # The supplier's own triage of this CVE against this component,
                # if one was saved (POST /vex-verdict). Same purl-then-(name,
                # installed) lookup as the risk index, so a verdict recorded
                # against a specific purl is never surfaced on an unrelated
                # component that merely shares a name and version.
                verdict = row.get("purl") and _verdict_for_purl(vex_by_purl, row["purl"], cid)
                if not verdict:
                    verdict = vex_by_nv.get(
                        ((v.get("PkgName") or "").lower(), v.get("InstalledVersion") or "", cid)
                    )
                if verdict:
                    row["vexState"] = verdict.get("state")
                    if verdict.get("detail"):
                        row["vexDetail"] = verdict["detail"]
                    if verdict.get("updatedAt"):
                        row["vexUpdatedAt"] = verdict["updatedAt"]
                # A statement the supplier sent (POST /vex-import), joined the
                # same way but reported on its own keys: it never replaces the
                # user's own judgement above.
                received = _received_for_row(
                    row.get("purl"), v.get("PkgName"), v.get("InstalledVersion"), cid,
                    recv_by_purl, recv_by_nv, recv_by_cve,
                )
                if received:
                    row["vexReceived"] = {
                        k: received[k] for k in ("state", "detail", "justification") if received.get(k)
                    }
                    if recv_source:
                        row["vexReceived"]["source"] = recv_source
                if reach:
                    row["reachability"] = reach
                # --deep-cve: an NVD CPE match whose affected version range was
                # not checked against NVD (the report's dagger).
                if v.get("bomlens:cpeVersionUnverified") is True:
                    row["cpeVersionUnverified"] = True
                # A CVE the GitHub advisory places in another language's package
                # (the report's section sign). Listed and counted as reported.
                other_lang = _other_language_of(v)
                if other_lang:
                    row["otherLanguage"] = other_lang
                rows.append(row)
    sev["TOTAL"] = sum(sev.values())
    sev["vulnerabilities"] = vulns
    # Why no finding names the dependency behind it, when that is the case:
    # scan-security.sh records "no-graph" (the SBOM has no dependency edges) or
    # "too-large" (the walk was skipped). Only the closed set of states is passed.
    intro_doc = data.get("IntroducedBy")
    if isinstance(intro_doc, dict) and intro_doc.get("State") in _INTRODUCED_STATES:
        sev["introducedByState"] = intro_doc["State"]
    # Reported, but on its own line: a number the reader should see without it
    # moving the severity figures the screen is built around.
    if kernel:
        sev["kernelCount"] = kernel
    # scan-security.sh records a failed engine run as ScanError; surface it so
    # consumers can tell "scan failed" from a genuine zero-findings result.
    err = data.get("ScanError")
    if isinstance(err, dict) and err.get("Message"):
        sev["scanError"] = str(err["Message"])[:400]
        # Only the OS packages went unchecked (Trivy could not match them);
        # the findings cover the other components.
        if err.get("Scope") == "os-packages":
            sev["scanErrorScope"] = "os-packages"
    # How many judgements are on file for this scan, whether or not their CVE
    # is still among the findings (the sidecar outlives a re-scan): the UI
    # offers the VEX export on this count, not on the rows in view.
    vex_count = len(_load_vex_verdicts(run_id))
    if vex_count:
        sev["vexCount"] = vex_count
    # Components no vulnerability check could reach (scan-security.sh's
    # UncheckedComponents: no version, or neither a purl nor a CPE a check
    # used). Zero findings says nothing about them, so the UI must not call
    # such a result clean. Both keys are omitted when there are none.
    unchecked = _unchecked_components(data.get("UncheckedComponents"))
    if unchecked:
        sev["uncheckedCount"], sev["uncheckedComponents"] = unchecked
    # --reachability: which engine and mode judged the findings (the report's
    # Reachability summary), and the findings judged not reachable. Each key is
    # omitted when the scan did not run it or judged nothing unreachable.
    rsum = data.get("Reachability")
    if isinstance(rsum, dict):
        meta = {k: str(rsum[src])[:200] for k, src in
                (("engine", "Engine"), ("mode", "Mode"), ("document", "Document"))
                if isinstance(rsum.get(src), str) and rsum.get(src)}
        if meta:
            sev["reachability"] = meta
    if unreached:
        sev["notReachableCount"] = unreached
        sev["notReachable"] = unreached_rows
    # Advisory numbers for which the vulnerability database names no CVE
    # (scan-security.sh moves them to the top-level Advisories list). Listed on
    # their own, outside the severity counts and TOTAL above. Both keys are
    # omitted when there are none.
    advisories = _advisories(data.get("Advisories"))
    if advisories:
        sev["advisoryCount"], sev["advisories"] = advisories
    return sev


def _vuln_aliases(vendor_ids, cid):
    """VendorIDs of one finding other than its own id, first occurrence first,
    capped at MAX_VULN_ALIASES."""
    out = []
    if not isinstance(vendor_ids, list):
        return out
    for x in vendor_ids:
        if isinstance(x, str) and x and x != cid and x not in out:
            out.append(x)
            if len(out) >= MAX_VULN_ALIASES:
                break
    return out


def _str_field(d, key):
    """d[key] when it is a string, else ""."""
    val = d.get(key)
    return val if isinstance(val, str) else ""


def _advisories(block):
    """Normalize _security.json's top-level Advisories (Trivy findings kept as
    they were, plus the Target they came from) to (count, rows[{id, pkg,
    installed, severity, title, target, fixed?, purl?}]), rows capped at
    MAX_ADVISORY_ROWS. None when absent, malformed or empty. The count covers
    every well-formed entry, so a capped list never lowers it."""
    if not isinstance(block, list):
        return None
    count = 0
    rows = []
    for a in block:
        if not isinstance(a, dict):
            continue
        aid = a.get("VulnerabilityID")
        if not isinstance(aid, str) or not aid:
            continue
        count += 1
        if len(rows) >= MAX_ADVISORY_ROWS:
            continue
        s = (a.get("Severity") or "UNKNOWN")
        s = s.upper() if isinstance(s, str) else "UNKNOWN"
        if s not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
            s = "UNKNOWN"
        row = {
            "id": aid,
            "pkg": _str_field(a, "PkgName"),
            "installed": _str_field(a, "InstalledVersion"),
            "severity": s,
            "title": (_str_field(a, "Title") or _str_field(a, "Description"))[:MAX_VULN_DESC],
            "target": _str_field(a, "Target"),
        }
        fixed = _str_field(a, "FixedVersion")
        if fixed:
            row["fixed"] = fixed
        ident = a.get("PkgIdentifier")
        purl = ident.get("PURL") if isinstance(ident, dict) else None
        if isinstance(purl, str) and purl:
            row["purl"] = _norm_purl(purl)
        rows.append(row)
    if count <= 0:
        return None
    return count, rows


MAX_REACH_DETAIL = 600  # chars of govulncheck's reason (a call path can be long)


def _reachability_of(v):
    """A finding's govulncheck judgement (scan-security.sh's
    "bomlens:reachability") as {state, justification?, detail?}, or None when
    it has none or it is malformed. Only the two states the step writes."""
    r = v.get("bomlens:reachability")
    if not isinstance(r, dict) or r.get("state") not in ("exploitable", "not_affected"):
        return None
    out = {"state": r["state"]}
    just = r.get("justification")
    if isinstance(just, str) and re.fullmatch(r"[a-z_]{1,40}", just):
        out["justification"] = just
    detail = r.get("detail")
    if isinstance(detail, str) and detail:
        out["detail"] = detail[:MAX_REACH_DETAIL]
    return out


def _other_language_of(v):
    """scan-security.sh's "bomlens:otherLanguage" {advisory, ecosystems, source,
    checked} as the same keys, or None when it is absent or has no advisory id.
    Strings are length-capped and the ecosystem list is bounded."""
    o = v.get("bomlens:otherLanguage")
    if not isinstance(o, dict):
        return None
    adv = o.get("advisory")
    if not isinstance(adv, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}", adv):
        return None
    out = {"advisory": adv}
    eco = o.get("ecosystems")
    if isinstance(eco, list):
        eco = [e[:40] for e in eco if isinstance(e, str) and e][:10]
        if eco:
            out["ecosystems"] = eco
    for k in ("source", "checked"):
        val = o.get(k)
        if isinstance(val, str) and val:
            out[k] = val[:80]
    return out


def _unchecked_components(block):
    """Normalize _security.json's UncheckedComponents {Count, Components[{Name,
    Version, PURL, Reason}]} to (count, rows[{name, version, purl?, reason}]),
    rows capped at MAX_UNCHECKED_ROWS. None when absent, malformed or empty.
    The count is the larger of the declared Count and the rows present, so a
    truncated list never lowers it."""
    if not isinstance(block, dict):
        return None
    comps = block.get("Components")
    comps = comps if isinstance(comps, list) else []
    rows = []
    for c in comps:
        if len(rows) >= MAX_UNCHECKED_ROWS:
            break
        if not isinstance(c, dict):
            continue
        name = c.get("Name")
        if not isinstance(name, str) or not name:
            continue
        version = c.get("Version")
        reason = c.get("Reason")
        row = {
            "name": name,
            "version": version if isinstance(version, str) else "",
            "reason": reason if isinstance(reason, str) and reason else "unknown",
        }
        purl = c.get("PURL")
        if isinstance(purl, str) and purl:
            row["purl"] = purl
        rows.append(row)
    declared = block.get("Count")
    count = declared if isinstance(declared, int) and not isinstance(declared, bool) else 0
    count = max(count, len([c for c in comps if isinstance(c, dict) and c.get("Name")]))
    if count <= 0:
        return None
    return count, rows


_PURL_MATCH = None
_PURL_MATCH_FAILED = False


def _purl_match_module():
    """docker/lib/purl_match.py, or None when it cannot be loaded (a source
    server.py over an older image): the failure is remembered, not retried."""
    global _PURL_MATCH, _PURL_MATCH_FAILED
    if _PURL_MATCH is None and not _PURL_MATCH_FAILED:
        try:
            spec = importlib.util.spec_from_file_location(
                "purl_match", os.path.join(LIB_DIR, "purl_match.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            _PURL_MATCH = module
        except (OSError, ImportError, AttributeError, SyntaxError):
            _PURL_MATCH_FAILED = True
    return _PURL_MATCH


def _legacy_purl(purl):
    """The key earlier versions joined by: qualifiers and subpath dropped, all lower case."""
    if not purl:
        return ""
    return purl.split("?", 1)[0].split("#", 1)[0].strip().lower()


def _purl_for_legacy(purl):
    """_legacy_purl of a purl, for finding a verdict saved by an earlier version
    (its purl is entirely lower case), else None."""
    return _legacy_purl(purl) if isinstance(purl, str) and purl == purl.lower() else None


def _norm_purl(purl):
    """purl without qualifiers/subpath, cased by the rules of its type (see
    docker/lib/purl_match.py): a stable join key across the SBOM (cdxgen) and the
    security report (Trivy), which may differ in qualifiers."""
    if not purl:
        return ""
    module = _purl_match_module()
    return module.purl_key(purl) if module else _legacy_purl(purl)


def _component_risk_index(run_id):
    """Join the Trivy security report to packages: worst severity + count per
    package, keyed by normalized purl and by (name, version). Uncapped (unlike
    the detail list) so a component's Risk reflects every finding against it.
    Returns (by_purl, by_nv); both empty when there is no security report."""
    p = run_file(run_id, "_security.json")
    by_purl, by_nv = {}, {}
    if not p or not os.path.isfile(p):
        return by_purl, by_nv
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return by_purl, by_nv

    def bump(index, key, sev):
        cur = index.get(key)
        if cur is None:
            index[key] = {"sev": sev, "count": 1}
        else:
            cur["count"] += 1
            if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(cur["sev"], 0):
                cur["sev"] = sev

    seen = set()
    for r in (data.get("Results") or []):
        for v in (r.get("Vulnerabilities") or []):
            if not isinstance(v, dict):
                continue
            # One count per (purl, CVE), as in the report's FINDINGS.
            key = _finding_key(v)
            if key in seen:
                continue
            seen.add(key)
            # Not reachable (--reachability): not_affected, so not a risk of
            # the component, the same as in the report's totals.
            reach = _reachability_of(v)
            if reach and reach["state"] == "not_affected":
                continue
            sev = (v.get("Severity") or "UNKNOWN").upper()
            if sev not in _SEV_RANK:
                sev = "UNKNOWN"
            ident = v.get("PkgIdentifier")
            purl = ident.get("PURL") if isinstance(ident, dict) else None
            if purl:
                bump(by_purl, _norm_purl(purl), sev)
            name = (v.get("PkgName") or "").lower()
            if name:
                bump(by_nv, (name, v.get("InstalledVersion") or ""), sev)
    return by_purl, by_nv


# A supplier's own triage of one CVE against one component, distinct from the
# vendor/advisory `Status` Trivy reports (VulnerabilitiesTable.tsx keeps the two
# in separate badges). Named after CycloneDX's VEX analysis.state, minus the
# pedigree/false-positive states this UI has no use for.
VEX_STATES = ("affected", "not_affected", "fixed", "under_investigation")
MAX_VEX_DETAIL = 2000  # chars; a short justification, not a report
MAX_VEX_IMPORT_BYTES = 4 * 1024 * 1024  # a received VEX document, not a bulk feed
MAX_MATCH_DECISIONS_BYTES = 2 * 1024 * 1024
# The in-app source match review: one decision's request, and the saved list of
# them (`<prefix>_match_decisions.json`, also the largest file it imports).
MAX_MATCH_DECISION_BYTES = 1024 * 1024
MAX_MATCH_STORE_BYTES = 8 * 1024 * 1024
# Files of the review that GET /file refuses: they quote the sources or matched
# originals, or hold what people wrote. They are read only through /match-review*, which checks
# where a request comes from.
REVIEW_PRIVATE_FILES = ("_vendored_raw.json", "_vendored_review.json", "_vendored_texts.json", "_match_decisions.json",
                        "_match_originals.json", "_match_state.json", "_match_carry.json")
REVIEW_PAGE_CSP = ("sandbox allow-scripts allow-downloads allow-modals; default-src 'none'; "
                   "script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; "
                   "base-uri 'none'; form-action 'none'")
# The publisher's declaration for the SPDX 3.0.1 AI document. The converter
# refuses anything larger itself; this stops the read before it.
MAX_AI_DECLARATION_BYTES = 1024 * 1024
SPDX3_CONVERTER = "convert-to-spdx3-ai.py"
SPDX3_MAP = "spdx3-ai-map.json"


def ai_declare_usable():
    """Whether this image can describe a model from its declaration alone (the
    builder and the converter are both here). The new-scan tile follows it."""
    return spdx3_usable() and os.path.isfile(os.path.join(LIB_DIR, "declare-ai-model.py"))


def _declaration_refusal(path, project, version):
    """Why a declaration cannot describe a model on its own, or [] when it can:
    the SBOM declare-ai-model.py would write (offline, ids only) is built in a
    scratch folder and the converter's check is run against it."""
    work = tempfile.mkdtemp(prefix="decl-check-")
    try:
        bom = os.path.join(work, "bom.json")
        r = subprocess.run([sys.executable, os.path.join(LIB_DIR, "declare-ai-model.py"), path, bom,
                            project, version, "--offline"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        if r.returncode != 0:
            # Only the builder's own refusal is shown, never a traceback line.
            lines = [ln.split("declaration refused: ", 1)[1] for ln in
                     r.stderr.decode("utf-8", "replace").splitlines() if "declaration refused: " in ln]
            return lines[-1:] or ["the declaration could not be read"]
        r = subprocess.run([sys.executable, os.path.join(LIB_DIR, SPDX3_CONVERTER), "check",
                            "--bom", bom, "--declaration", path],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        if r.returncode == 2:
            try:
                return [str(x)[:300] for x in (json.loads(r.stdout.decode("utf-8", "replace")).get("refused")
                                               or ["the declaration was refused"])]
            except ValueError:
                return ["the declaration was refused"]
        return [] if r.returncode == 0 else ["the declaration could not be checked"]
    except (OSError, subprocess.SubprocessError):
        return ["the declaration could not be checked"]
    finally:
        shutil.rmtree(work, ignore_errors=True)


def spdx3_usable():
    """Whether this image carries the SPDX 3.0.1 AI converter (an older or a
    desktop image might not); the UI hides the document's controls when not."""
    return os.path.isfile(os.path.join(LIB_DIR, SPDX3_CONVERTER))


def spdx3_summary(run_id):
    """The check behind a scan's SPDX 3.0.1 AI document: draft or complete, the
    counts by where values came from. Read fresh each time (no cache), since a
    saved declaration rewrites it after the scan. None when there is none."""
    path = run_file(run_id, "_spdx3-check.json")
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            check = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(check, dict) or not isinstance(check.get("counts"), dict):
        return None
    doc = run_file(run_id, "_bom.spdx3.json")
    bom = run_file(run_id, "_bom.json")
    folder = os.path.dirname(path)
    prefix = os.path.basename(path)[: -len("_spdx3-check.json")]
    # Whether rebuilding would change anything: a declaration saved or edited
    # outside the screens, or a newer converter, leaves the document behind.
    up_to_date = bool(bom and os.path.isfile(bom) and spdx3_up_to_date(
        bom, os.path.join(folder, prefix + "_ai-declaration.json"), path))
    decl = check.get("declaration") if isinstance(check.get("declaration"), dict) else {}
    state = decl.get("state") if decl.get("state") in ("none", "applied", "refused") else "none"
    reasons = [str(x)[:500] for x in (decl.get("reasons") or []) if isinstance(x, str)][:50] \
        if state == "refused" and isinstance(decl.get("reasons"), list) else []
    # Whether the CycloneDX SBOM carries the declared service: "pendingScan"
    # means a declaration saved after the scan named a service the SBOM and
    # its G7 checks do not have yet; a new scan writes them.
    svc = check.get("service") if isinstance(check.get("service"), dict) else {}
    service_state = svc.get("state") if svc.get("state") in ("none", "applied", "pendingScan") else "none"
    return {
        "draft": bool(check.get("draft")),
        "counts": {k: int(v) for k, v in check["counts"].items() if isinstance(v, int)},
        "name": os.path.basename(doc) if doc and os.path.isfile(doc) else None,
        "check": os.path.basename(path),
        # Whether the saved declaration went into the document. "refused" keeps
        # saying so until the declaration is fixed, not only on the call that
        # found it.
        "declaration": {"state": state, "reasons": reasons},
        "service": {"state": service_state},
        "upToDate": up_to_date,
    }


# One conversion at a time: the document, its check and its Markdown are each
# replaced atomically, but only this lock keeps them a matching set.
_spdx3_lock = threading.Lock()


def _sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def spdx3_tool_digest():
    """The converter's own digest of itself and its mapping (tool_digest in
    convert-to-spdx3-ai.py, which must stay the same computation)."""
    h = hashlib.sha256()
    for name in (SPDX3_CONVERTER, SPDX3_MAP):
        h.update((_sha256_file(os.path.join(LIB_DIR, name)) or "-").encode())
    return h.hexdigest()


def spdx3_up_to_date(bom, decl, check_path):
    """Whether the written document still matches the SBOM, the saved
    declaration (or its absence) and this converter, by the digests the check
    recorded. Content, not modification times: a copied, restored or deleted
    declaration is noticed either way."""
    try:
        with open(check_path, encoding="utf-8") as fh:
            inputs = (json.load(fh) or {}).get("inputs")
    except (OSError, ValueError, AttributeError):
        return False
    if not isinstance(inputs, dict):
        return False
    want_decl = _sha256_file(decl) if os.path.isfile(decl) else None
    return (inputs.get("bom") == _sha256_file(bom) and inputs.get("declaration") == want_decl
            and inputs.get("tool") == spdx3_tool_digest())

# Serializes read-modify-write on one run's *_vex.json. A single global lock
# is fine: saves are rare, human-paced actions, never a hot path.
_vex_write_lock = threading.Lock()


def _load_vex_received(run_id):
    """(statements, source) from a scan's `_vex_imported.json`: what a supplier's
    VEX document said about this SBOM's components. ([], None) with no file or
    one that fails to parse; never raises."""
    p = run_file(run_id, "_vex_imported.json")
    if not p or not os.path.isfile(p):
        return [], None
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):  # ValueError covers a bad-JSON or bad-UTF-8 file
        return [], None
    if not isinstance(data, dict):
        return [], None
    stmts = data.get("statements")
    src = data.get("source")
    return (
        [x for x in stmts if isinstance(x, dict)] if isinstance(stmts, list) else [],
        src.get("product") if isinstance(src, dict) and isinstance(src.get("product"), str) else None,
    )


def _vex_received_index(run_id):
    """Received statements keyed for the row join: by normalized purl, by
    (name, installed) for a finding the scanner reported without a purl, and by
    CVE alone for a product-level statement. Returns (by_purl, by_nv, by_cve,
    source product name or None)."""
    by_purl, by_nv, by_cve = {}, {}, {}
    stmts, source = _load_vex_received(run_id)
    for st in stmts:
        cve = st.get("cve")
        if not cve:
            continue
        if st.get("scope") == "product":
            by_cve[cve] = st
            continue
        if st.get("purl"):
            by_purl[(_norm_purl(st["purl"]), cve)] = st
        name = (st.get("pkg") or "").lower()
        if name:
            by_nv[(name, st.get("installed") or "", cve)] = st
    return by_purl, by_nv, by_cve, source


def _received_for_row(row_purl, pkg_name, installed, cve, by_purl, by_nv, by_cve):
    """The received statement for one finding. A finding with a purl matches on
    the purl; only a statement recorded without one may fall back to name and
    version, so a purl-bearing statement is never applied to another purl that
    merely shares a name. A finding without a purl matches on name and version.
    A product-level statement covers whatever no component statement did."""
    hit = None
    if row_purl:
        hit = by_purl.get((_norm_purl(row_purl), cve))
        if hit is None:
            cand = by_nv.get(((pkg_name or "").lower(), installed or "", cve))
            hit = cand if cand is not None and not cand.get("purl") else None
    else:
        hit = by_nv.get(((pkg_name or "").lower(), installed or "", cve))
    return hit if hit is not None else by_cve.get(cve)


def _load_vex_verdicts(run_id):
    """Saved verdict records for a run, as a raw list. [] when there is no
    sidecar yet or it fails to parse -- never raises, matching every other
    sidecar reader here."""
    p = run_file(run_id, "_vex.json")
    if not p or not os.path.isfile(p):
        return []
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    verdicts = data.get("verdicts") if isinstance(data, dict) else None
    return [v for v in verdicts if isinstance(v, dict)] if isinstance(verdicts, list) else []


_LEGACY_PURL = "legacy"


def _verdict_for_purl(by_purl, purl, cve):
    """The saved verdict for a purl and a CVE: the type-aware key first, then
    the all-lower-case key of a verdict an earlier version saved."""
    hit = by_purl.get((_norm_purl(purl), cve))
    if hit is None:
        hit = by_purl.get((_LEGACY_PURL, _legacy_purl(purl), cve))
    return hit


def _vex_verdict_index(run_id):
    """Saved verdicts keyed the same two ways _component_risk_index joins
    Trivy findings to components: by normalized purl when the verdict was
    recorded against one, else by (name, installed version) -- never both, so
    a verdict recorded with a purl is never matched by name alone. Returns
    (by_purl, by_nv); both empty with no sidecar."""
    by_purl, by_nv = {}, {}
    for v in _load_vex_verdicts(run_id):
        cve = v.get("cve")
        if not cve:
            continue
        purl = v.get("purl")
        if purl:
            by_purl[(_norm_purl(purl), cve)] = v
            # A verdict saved before the type rules holds an all-lower-case purl.
            old = _purl_for_legacy(purl)
            if old:
                by_purl.setdefault((_LEGACY_PURL, old, cve), v)
        else:
            name = (v.get("pkg") or "").lower()
            if name:
                by_nv[(name, v.get("installed") or "", cve)] = v
    return by_purl, by_nv


def _scope_index(data):
    """Per-ref dependency scope from CycloneDX dependencies[]: 'direct' (the root
    component depends on it) vs 'transitive'. Mirrors the client sbomGraph: roots
    are the metadata component's dependsOn, or refs nothing depends on when the
    root has no entry. Returns (scope_by_ref, has_dependencies)."""
    deps = _as_list(data.get("dependencies"))
    adjacency, depended_on = {}, set()
    for d in deps:
        if not isinstance(d, dict) or not isinstance(d.get("ref"), str):
            continue
        targets = [t for t in _as_list(d.get("dependsOn")) if isinstance(t, str)]
        adjacency[d["ref"]] = targets
        depended_on.update(targets)
    if not any(adjacency.values()):
        return {}, False

    meta_comp = _as_dict(_as_dict(data.get("metadata")).get("component"))
    meta_ref = meta_comp.get("bom-ref") or meta_comp.get("purl")
    # The root's direct deps are the metadata component's dependsOn. cdxgen
    # sometimes emits the root entry with an EMPTY dependsOn and floats the real
    # direct deps as nodes nothing depends on — so require a non-empty list
    # before trusting it, otherwise fall back to those orphan roots (matches the
    # client's tree). `adjacency.get` is empty/falsey for both the missing and
    # the empty-dependsOn case.
    if meta_ref and adjacency.get(meta_ref):
        roots = adjacency[meta_ref]
    else:
        roots = [r for r in adjacency if r not in depended_on]

    # An IMAGE, BINARY or FIRMWARE scan keeps the scanned artifact under the
    # product root (stamp-metadata.sh --keep-target): root -> target -> what
    # the artifact holds. The target is the thing scanned, so its children are
    # the direct dependencies, one level below the root.
    target = _structure_target(data)
    target_ref = target.get("bom-ref") if target else None
    if target_ref and roots == [target_ref]:
        roots = adjacency.get(target_ref, [])
        # With no other edge, the target's list is the stamp's stand-in for a
        # graph the scanner never wrote (every component nothing depends on),
        # so the SBOM is as flat as before the move and has no scope to show.
        others = [r for r, t in adjacency.items() if t and r not in (meta_ref, target_ref)]
        if not others:
            comp_refs = {
                c.get("bom-ref")
                for c in _dicts(data.get("components"))
                if isinstance(c.get("bom-ref"), str) and c.get("bom-ref") != target_ref
            }
            if set(roots) == comp_refs:
                return {}, False
    # The projects of a multi-ecosystem source tree and their modules stand
    # between the product root and the packages, as the scan target does, and
    # so do the input roots and scan targets of a merge: what each of them
    # depends on is a direct dependency. One seen set, so each part is
    # expanded once however many routes lead to it.
    parts = _project_root_refs(data)
    if parts:
        expanded, seen, stack = {}, set(), list(reversed(roots))
        while stack:
            r = stack.pop()
            if r in parts:
                if r not in seen:
                    seen.add(r)
                    stack.extend(reversed(adjacency.get(r, [])))
            else:
                expanded[r] = True
        roots = list(expanded)
    direct = set(roots)

    refs = set(adjacency)
    for targets in adjacency.values():
        refs.update(targets)
    for t in _scan_targets(data) + ([target] if target else []):
        if isinstance(t.get("bom-ref"), str):
            refs.discard(t["bom-ref"])
    refs -= parts
    # The root component is not a dependency of itself. It is in `refs` only
    # because it keys the graph. A software scan never showed this: its root
    # lives in metadata, not components[], so nothing matched the stray entry.
    # An AI scan folds the root model INTO the component list, so the model was
    # labelled a transitive dependency of its own SBOM ("3 direct · 1 transitive"
    # for three datasets).
    if meta_ref:
        refs.discard(meta_ref)
    return {ref: ("direct" if ref in direct else "transitive") for ref in refs}, True


def _firmware_scope(meta):
    """How much of a firmware image the unpacker could open, from the
    bomlens:firmware:* properties scan-firmware.sh stamps on the root component.
    Returns None when the document carries none, when nothing went unopened, or
    when this document was not produced by a scan that unpacked the image itself.

    That last condition is read from the document: only scan-firmware.sh lists
    unblob among metadata.tools. A merged SBOM keeps the root component (and its
    properties) from a earlier firmware scan, and a submitted SBOM is a
    supplier's data, so neither may present those numbers as this scan's own.

    The values come from the SBOM, so each is accepted only if it is plainly a
    number or a plain name, and capped, the same rule docker/lib/
    generate-risk-report.sh applies. A malformed number is dropped, not repaired."""
    tools = meta.get("tools")
    tool_list = tools.get("components") if isinstance(tools, dict) else tools
    if not any(t.get("name") == "unblob" for t in _dicts(tool_list)):
        return None
    meta_comp = _as_dict(meta.get("component"))
    props = {
        p.get("name"): p.get("value")
        for p in _dicts(meta_comp.get("properties"))
        if isinstance(p.get("name"), str) and str(p.get("name")).startswith("bomlens:firmware:")
    }
    if props.get("bomlens:firmware:input-bytes") in (None, ""):
        return None

    def num(name):
        raw = str(props.get("bomlens:firmware:" + name) or "")
        return float(raw) if re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,6})?", raw) else 0.0

    def names(name):
        raw = re.sub(r"[^A-Za-z0-9_.,+-]", "", str(props.get("bomlens:firmware:" + name) or ""))[:200]
        return [n for n in raw.split(",") if n]

    formats, tools_missing = names("extraction-failed-formats"), names("missing-extractors")
    scope = {
        "unknownPercent": min(num("unknown-top-level-percent"), 100.0),
        "unknownBytes": int(num("unknown-bytes")),
        "failedSteps": int(num("extraction-failed")),
        "encryptedRegions": int(num("encrypted-regions")),
        "failedFormats": formats[:MAX_FIRMWARE_SCOPE_NAMES],
        "missingExtractors": tools_missing[:MAX_FIRMWARE_SCOPE_NAMES],
        "namesMore": max(0, len(formats) - MAX_FIRMWARE_SCOPE_NAMES)
        + max(0, len(tools_missing) - MAX_FIRMWARE_SCOPE_NAMES),
    }
    if not (scope["unknownBytes"] or scope["failedSteps"] or scope["encryptedRegions"]
            or scope["missingExtractors"]):
        return None
    return scope


def _is_ai_usage(c):
    """Whether a component or service is an AI usage item from a source scan
    (bomlens:ai:usage, written by build-prep.sh). These record what the code
    calls or configures (a hosted model, an AI service, an MCP server, an
    instruction file), not packages, so they stay out of every package count
    and out of the AI-model-scan detection."""
    return isinstance(c, dict) and any(
        p.get("name") == "bomlens:ai:usage" for p in _dicts(c.get("properties"))
    )


_SCAN_TARGET_TYPES = ("container", "firmware", "file", "device", "platform")


def _scan_targets(data):
    """The scanned images, binaries or firmware of an IMAGE, BINARY or FIRMWARE
    scan. stamp-metadata.sh --keep-target moves that artifact from
    metadata.component into components[] (marked bomlens:scan-target=true) and
    names the root after --project/--version. It is the thing scanned, not a
    package inside it, so it stays out of every package count. Only artifact
    types count (the rule of validate-sbom.sh and vuln-coverage.jq), so a
    package cannot be hidden by marking it. A scan writes one; a merge of
    several scans carries one per input, and every one is left out."""
    # Read after the projects of a source tree are set aside (_source_packages),
    # so an artifact nested in one counts as validate-sbom.sh counts it. In a
    # merge the targets are parts themselves, found at any depth.
    comps = _as_dict(data).get("components")
    if _has_layers(comps):
        return [c for c in _parts(comps, False, True) if _is_scan_target(c)]
    return [c for c in _source_packages(comps) if _is_scan_target(c)]


def _is_scan_target(c):
    """The rule of _scan_targets for one component."""
    return isinstance(c, dict) and c.get("type") in _SCAN_TARGET_TYPES and any(
        p.get("name") == "bomlens:scan-target" and p.get("value") == "true"
        for p in _dicts(c.get("properties"))
    )


def _is_source_project(c):
    """Whether a component is a project of a multi-ecosystem source tree
    (bomlens:source-project, stamp-metadata.sh): a part of the product that sits
    between the product root and the packages, not a package. Read only in a
    document this run's own source scan wrote: a reader of a scan whose recorded
    mode is not one drops the mark first (_set_aside_untrusted_marks)."""
    return isinstance(c, dict) and any(
        p.get("name") == "bomlens:source-project" and p.get("value") == "true"
        for p in _dicts(c.get("properties"))
    )


_LAYER_ROOT_TYPES = ("application", "container", "firmware", "device", "platform")

# The modes whose SBOM the engine wrote from its own source scan, so the
# bomlens:source-project marks in it are its own (sp_marks_trusted in
# docker/lib/source-project.jq): SOURCE, and POSTPROCESS, the CLI's source scan.
_SOURCE_MARK_MODES = ("SOURCE", "POSTPROCESS")
SOURCE_MARKS_HEADER = "X-BomLens-Source-Marks"
# The input roots of a merge (bomlens:layerRoot) are the engine's own only in a
# run recorded as a merge (sp_marks_merge in docker/lib/source-project.jq).
LAYER_MARKS_HEADER = "X-BomLens-Layer-Marks"
# The scanned artifact under the product root (bomlens:scan-target) is the
# engine's own only in a run recorded as an image, binary or firmware scan, or
# a merge (sp_marks_target in docker/lib/source-project.jq).
_TARGET_MARK_MODES = ("IMAGE", "BINARY", "FIRMWARE", "MERGE")
TARGET_MARKS_HEADER = "X-BomLens-Target-Marks"
# The property the server and the web UI put, in memory only, on the one
# scanned artifact of a received SBOM in an image or firmware scan's shape.
STRUCTURE_TARGET_PROP = "bomlens:scan-target-structure"


# The mode each SBOM file a scan on this computer wrote was scanned in, kept
# outside the output folder: in the run-records folder of the guard-state
# folder the launcher mounts (guard_state_dir), one file per SBOM named by the
# SHA-256 of its bytes. No scan container is given that folder writable
# (_sibling_scan_mounts), and the command line gives its containers only
# their own snapshot folder of the guard-state folder. The
# server writes one for the runs it starts and for the reviewed SBOM it
# derives; bomlens.sh writes the same file for a command-line run
# (record_run_mode there). A result folder copied in carries no such record,
# and nothing inside a run folder (.scanmeta.json, bomlens-result.json) can
# stand in for one, so its SBOM is read as received. The server also keeps
# its own records in memory, so without a guard-state folder, or when the
# record cannot be written there, its runs keep their mode until it stops.
RUN_RECORD_DIRNAME = "run-records"
_RUN_RECORD_MODE_RE = re.compile(r"[A-Z]{2,20}")
_RUN_RECORD_MAX_BYTES = 4096
_run_records_mem = {}  # digest -> mode, for the runs of this server process
_run_record_lock = threading.Lock()
# (path, dev, ino, mtime_ns, ctime_ns, size) -> digest, least recently used
# first. Each SBOM is hashed once per version of the file; the cap is well
# above the number of runs an output folder holds, and one entry goes at a time.
_sbom_digest_cache = OrderedDict()
_SBOM_DIGEST_CACHE_CAP = 4096


def _sbom_digest(path):
    """The SHA-256 of a file, cached by its identity and stat signature."""
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    # ctime too: a file written over in place with the same size and its
    # mtime set back still changes its ctime.
    key = (os.path.realpath(path), st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    with _run_record_lock:
        hit = _sbom_digest_cache.get(key)
        if hit:
            _sbom_digest_cache.move_to_end(key)
            return hit
    digest = _sha256_file(path)
    if digest:
        with _run_record_lock:
            _sbom_digest_cache[key] = digest
            _sbom_digest_cache.move_to_end(key)
            while len(_sbom_digest_cache) > _SBOM_DIGEST_CACHE_CAP:
                _sbom_digest_cache.popitem(last=False)
    return digest


def run_record_dir(create=False):
    """GUARD/run-records, or None without a guard-state folder (or, with
    `create`, when it cannot be made)."""
    state = guard_state_dir()
    if not state:
        return None
    d = os.path.join(os.path.realpath(state), RUN_RECORD_DIRNAME)
    if create:
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            return None
    return d


def _run_record_path(digest, create=False):
    """GUARD/run-records/<digest>.json, or None without a guard-state folder."""
    if not re.fullmatch(r"[0-9a-f]{64}", digest or ""):
        return None
    d = run_record_dir(create)
    return os.path.join(d, digest + ".json") if d else None


def results_folder_id():
    """The identity of the results folder this server writes to: 16 hex of
    its host path (the folder as the launcher named it, the same from one
    start to the next) and its path here. Names its adoption marker
    (adoption_marker) and is kept in each run record written for it."""
    ident = "%s\n%s" % (_guard_path_norm(output_host_dir())[1] if output_host_dir() else "",
                         os.path.realpath(OUTPUT_DIR))
    return hashlib.sha256(ident.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def record_file_mode(path, mode):
    """Record that the SBOM file at `path`, as it is now, was written by a
    scan in `mode`, for this server's results folder (results_folder_id).
    Best effort: True when the record was kept."""
    if not (isinstance(mode, str) and _RUN_RECORD_MODE_RE.fullmatch(mode)):
        return False
    digest = _sbom_digest(path)
    if not digest:
        return False
    with _run_record_lock:
        _run_records_mem[digest] = mode
    rec = _run_record_path(digest, create=True)
    if rec is None:
        return True
    tmp = "%s.%s.tmp" % (rec, secrets.token_hex(4))
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"mode": mode, "folder": results_folder_id()}, fh)
        os.replace(tmp, rec)
        return True
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False


def _read_run_record(path):
    """The run record of the SBOM file at `path` as stored in the guard-state
    folder, a dict with a valid "mode", or None."""
    digest = _sbom_digest(path)
    rec = _run_record_path(digest) if digest else None
    if rec is None:
        return None
    try:
        with open(rec, encoding="utf-8") as fh:
            data = _as_dict(json.loads(fh.read(_RUN_RECORD_MAX_BYTES)))
    except (OSError, ValueError, RecursionError):
        return None
    mode = data.get("mode")
    return data if isinstance(mode, str) and _RUN_RECORD_MODE_RE.fullmatch(mode) else None


def recorded_file_mode(path):
    """The mode recorded for the SBOM file at `path` (record_file_mode), or
    None when no scan on this computer recorded these bytes."""
    digest = _sbom_digest(path)
    if not digest:
        return None
    data = _read_run_record(path)
    if data is not None:
        return data["mode"]
    with _run_record_lock:
        return _run_records_mem.get(digest)


def _recorded_for_this_folder(path):
    """True when the SBOM file at `path` has a run record made for this
    server's results folder, or one written before the records named their
    folder (which cannot tell which folder it was made for)."""
    data = _read_run_record(path)
    if data is None:
        return False
    folder = data.get("folder")
    if not (isinstance(folder, str) and re.fullmatch(r"[0-9a-f]{16}", folder)):
        return True
    return folder == results_folder_id()


# Written in the run-records folder the first time the results already in a
# results folder are adopted (adopt_existing_runs); its time is the cutoff for
# every results folder adopted later. Each results folder adopted also gets
# its own marker (adoption_marker), whose presence stops any later start with
# that folder from adopting again.
RUN_RECORD_ADOPTED = ".adopted"


def adoption_marker(d):
    """The marker in run-records folder `d` of the results folder this server
    writes to: .adopted-<results_folder_id>."""
    return os.path.join(d, "%s-%s" % (RUN_RECORD_ADOPTED, results_folder_id()))


def _adoption_cutoff(d):
    """The time of the first adoption in run-records folder `d`, or None when
    there has been none."""
    try:
        with open(os.path.join(d, RUN_RECORD_ADOPTED), encoding="utf-8") as fh:
            at = _as_dict(json.loads(fh.read(4096))).get("at")
        if isinstance(at, (int, float)) and not isinstance(at, bool):
            return float(at)
        return os.stat(os.path.join(d, RUN_RECORD_ADOPTED)).st_mtime
    except (OSError, ValueError, RecursionError):
        return None
# Set while no adoption is under way. The server adopts in the background so
# it answers at once (the launchers wait for it to answer), and reading a
# run's mode waits for this, so no answer or cache ever holds the mode a run
# had before it was adopted. Set at import, so a server module used without
# main() never waits.
_adoption_done = threading.Event()
_adoption_done.set()


def _legacy_scan_mode(run_id):
    """The mode a run's folder claims, as servers before the run records read
    it: the sidecar's mode, else the engine result manifest's input mode. Read
    by adopt_existing_runs only, never to decide a run's marks."""
    meta = scanmeta(run_id)
    mode = meta.get("mode") if isinstance(meta, dict) else None
    if not (isinstance(mode, str) and mode):
        d = run_dir(run_id)
        try:
            with open(os.path.join(d, "bomlens-result.json")) as f:
                mode = _as_dict(_as_dict(json.load(f)).get("input")).get("mode")
        except (OSError, TypeError, ValueError, RecursionError):
            mode = None
    return mode if isinstance(mode, str) and _RUN_RECORD_MODE_RE.fullmatch(mode) else None


def adopt_existing_runs():
    """Once per results folder: record the mode of every result already in
    the output folder, as the server before the run records read it, so an
    upgrade does not change how those results open. Runs only with a
    guard-state folder and when it holds no marker for this results folder
    (adoption_marker), which it writes at the end; a result put in the folder
    after that has no record and opens as received. A results folder used for
    the first time after another one was adopted (the UI was started with
    another SBOM_OUTPUT_DIR first) has only its SBOMs from before that first
    adoption (RUN_RECORD_ADOPTED) recorded. A results folder where any SBOM
    already has a record made for it (_recorded_for_this_folder: a server
    that writes records used it, such as the one before the per-folder
    markers) gets its marker and nothing else: a
    result copied into it since, even with its old time kept, stays received.
    Returns the number of SBOM files recorded, or None when it did
    not run."""
    d = run_record_dir(create=True)
    if d is None:
        return None
    marker = adoption_marker(d)
    if os.path.exists(marker):
        return None
    cutoff = _adoption_cutoff(d)
    count = 0
    try:
        names = [n for n in sorted(os.listdir(OUTPUT_DIR)) if not n.startswith(".") and scan_id_ok(n)]
    except OSError:
        names = []
    # Test only: time per result, so a test can see the server answer while
    # it adopts.
    try:
        delay = float(os.environ.get("BOMLENS_ADOPT_DELAY", "") or 0)
    except ValueError:
        delay = 0
    files = []
    for name in names:
        rd = run_dir(name)
        if not rd or not os.path.isdir(rd):
            continue
        for suffix in ("_bom.json", "_bom.reviewed.json"):
            p = run_file(name, suffix)
            if p and os.path.isfile(p) and os.path.dirname(p) == rd:
                files.append((name, p))
    # A results folder where a scan already recorded an SBOM for it was used
    # by a server that writes records: every result put in it since is one
    # that server left unrecorded on purpose (received), even one copied in
    # with its old time kept. Only the marker is written for it. A record made
    # for another results folder (a copy of one of its SBOMs) does not count;
    # one from before the records named their folder does.
    seen_by_recorder = any(_recorded_for_this_folder(p) for _, p in files)
    if names and not seen_by_recorder:
        print("[ui] recording the scan mode of the results already in the output folder (%d folder(s))"
              % len(names), flush=True)
    modes = {}
    done_names = set()
    for name, p in ([] if seen_by_recorder else files):
        if name not in done_names:
            done_names.add(name)
            if delay > 0:
                time.sleep(delay)
            if len(done_names) % 100 == 0:
                print("[ui] recording the scan mode of earlier results: %d of %d" % (len(done_names), len(names)),
                      flush=True)
            modes[name] = _legacy_scan_mode(name)
        mode = modes[name]
        if mode is None:
            continue
        try:
            if cutoff is not None and os.stat(p).st_mtime > cutoff:
                continue
        except OSError:
            continue
        if recorded_file_mode(p) is None and record_file_mode(p, mode):
            count += 1
    now = int(time.time())
    for path in ([os.path.join(d, RUN_RECORD_ADOPTED)] if cutoff is None else []) + [marker]:
        try:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"adopted": count, "at": now}, fh)
        except OSError:
            pass
    return count


def _scan_mode(run_id, path=None):
    """The mode a run was scanned in, as a scan on this computer recorded it
    for the SBOM file at `path` (the run's _bom.json when not given): never
    from the SBOM itself nor from a file in the run folder, which a folder
    copied in could hold. None when there is no such record: the SBOM is read
    as received (ANALYZE), with none of its marks honoured. Waits while the
    results from before the run records are being adopted."""
    _adoption_done.wait()
    if path is None:
        path = run_file(run_id, "_bom.json") if run_id else None
    if not path or not os.path.isfile(path):
        return None
    return recorded_file_mode(path)


def _mode_recorded(run_id):
    """Whether a scan on this computer recorded the mode of this run's SBOM.
    False for a run read as received for want of a record."""
    return _scan_mode(run_id) is not None


def _source_marks_trusted(run_id):
    """Whether the bomlens:source-project marks in a run's SBOM are the
    engine's own: its recorded mode is a source scan. An uploaded or analyzed
    SBOM, a merge, and a run with no record are not."""
    return _scan_mode(run_id) in _SOURCE_MARK_MODES


def _untrusted_marks(run_id, path=None):
    """The marks in a run's SBOM that are not the engine's own, by the run's
    recorded mode: bomlens:source-project outside a source scan,
    bomlens:layerRoot outside a merge, and bomlens:scan-target outside an
    image, binary or firmware scan or a merge. `path` names another SBOM file
    of the run (its reviewed SBOM), read by that file's own record."""
    mode = _scan_mode(run_id, path)
    names = []
    if mode not in _SOURCE_MARK_MODES:
        names.append("bomlens:source-project")
    if mode != "MERGE":
        names.append("bomlens:layerRoot")
    if mode not in _TARGET_MARK_MODES:
        names.append("bomlens:scan-target")
    return tuple(names)


def _set_aside_untrusted_marks(data, names):
    """In a document read for a run, a component carrying a mark the run did
    not write (`names`, _untrusted_marks) is not a part: the mark is dropped,
    and it is read as any component holding others: what is nested in it is
    listed after it (sp_is_unhonoured_project, sp_is_unhonoured_layer_root,
    sp_is_unhonoured_scan_target and sp_hoist in docker/lib/source-project.jq),
    so it is counted, listed and checked as any component and hides nothing.
    When bomlens:scan-target is among them, the one artifact of the document
    in an image or firmware scan's shape (_structure_target_ref) is then
    tagged STRUCTURE_TARGET_PROP, read by the counts and the dependency scope
    only (_is_structure_target). A document's own STRUCTURE_TARGET_PROP is
    always dropped. Changes this parsed copy only, never the file."""
    if not isinstance(data, dict) or not isinstance(data.get("components"), list):
        return data
    structure_ref = _structure_target_ref(data) if "bomlens:scan-target" in names else None
    names = tuple(names) + (STRUCTURE_TARGET_PROP,)

    def unmark(c):
        props = c.get("properties")
        if isinstance(props, list):
            c["properties"] = [p for p in props
                               if not (isinstance(p, dict) and p.get("name") in names)]

    # The marks are dropped at every depth, without recursion, so a deep
    # document is safe. What a marked component holds stays where it is:
    # _source_packages lists it after the component, once by bom-ref, as it
    # lists what any other component holds (the unhonoured branch of sp_hoist
    # is its plain branch), and _every_component reads it in document order.
    stack = list(_dicts(data.get("components")))
    while stack:
        c = stack.pop()
        unmark(c)
        stack.extend(_dicts(c.get("components")))
    if structure_ref is not None:
        for c in _dicts(data.get("components")):
            if c.get("bom-ref") == structure_ref:
                c["properties"] = _dicts(c.get("properties")) + [{"name": STRUCTURE_TARGET_PROP, "value": "true"}]
                break
    return data


_STRUCTURE_TARGET_CACHE = {}
_STRUCTURE_TARGET_CACHE_LOCK = threading.Lock()


def _has_structure_target(path):
    """Whether the SBOM at path has a structure target (_structure_target_ref),
    kept by path, inode, size, mtime and ctime so /file parses a file once, not per request."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    key = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    with _STRUCTURE_TARGET_CACHE_LOCK:
        hit = _STRUCTURE_TARGET_CACHE.get(path)
    if hit is not None and hit[0] == key:
        return hit[1]
    try:
        with open(path, "rb") as f:
            found = bool(_structure_target_ref(_as_dict(json.load(f))))
    except (OSError, ValueError, RecursionError):
        found = False
    with _STRUCTURE_TARGET_CACHE_LOCK:
        if len(_STRUCTURE_TARGET_CACHE) > 256:
            _STRUCTURE_TARGET_CACHE.clear()
        _STRUCTURE_TARGET_CACHE[path] = (key, found)
    return found


def _structure_target_ref(data):
    """The bom-ref of the one component a document shows in the shape an image,
    binary or firmware scan writes: of an artifact type, at the top of
    components[], marked bomlens:scan-target and named in the root's own
    dependsOn, with a bom-ref no other component carries. None when none or
    several qualify (sp_structure_target_refs in docker/lib/source-project.jq)."""
    root = _as_dict(_as_dict(_as_dict(data).get("metadata")).get("component")).get("bom-ref")
    if not isinstance(root, str) or not root:
        return None
    down = set()
    for d in _dicts(data.get("dependencies")):
        if d.get("ref") == root:
            down.update(r for r in _as_list(d.get("dependsOn")) if isinstance(r, str))
    refs = {c.get("bom-ref") for c in _dicts(data.get("components"))
            if _is_scan_target(c) and isinstance(c.get("bom-ref"), str) and c.get("bom-ref") in down}
    if len(refs) != 1:
        return None
    ref = next(iter(refs))
    # The bom-ref names one component only, at any depth.
    seen, stack = 0, list(_dicts(data.get("components")))
    while stack:
        c = stack.pop()
        if c.get("bom-ref") == ref:
            seen += 1
            if seen > 1:
                return None
        stack.extend(_dicts(c.get("components")))
    return ref


def _is_structure_target(c):
    """Whether the counts and the dependency scope read a component as the
    scanned artifact: one this run marked (_is_scan_target), or the one a
    received SBOM shows in an image or firmware scan's shape (tagged by
    _set_aside_untrusted_marks). Listing and checking use _is_scan_target."""
    return _is_scan_target(c) or (isinstance(c, dict) and any(
        p.get("name") == STRUCTURE_TARGET_PROP and p.get("value") == "true"
        for p in _dicts(c.get("properties"))))


def _structure_target(data):
    """The scan target for the dependency scope: _scan_target, else the one
    tagged as the scanned artifact of a received SBOM."""
    target = _scan_target(data)
    if target is not None:
        return target
    tagged = [c for c in _dicts(_as_dict(data).get("components")) if _is_structure_target(c)]
    return tagged[0] if len(tagged) == 1 else None


def _is_layer_root(c):
    """The root a merge kept for one of its inputs (bomlens:layerRoot,
    merge-layers.py): the scanned application, image, firmware or device. Only
    those types, so a library or a model cannot be taken out of the counts by
    marking it (sp_is_layer_root in docker/lib/source-project.jq)."""
    return isinstance(c, dict) and c.get("type") in _LAYER_ROOT_TYPES and any(
        p.get("name") == "bomlens:layerRoot" and p.get("value") == "true"
        for p in _dicts(c.get("properties"))
    )


def _has_layers(comps):
    """Whether a component list holds a layer root at any depth: the document
    is a merge into a product (sp_has_layers)."""
    stack = list(_dicts(comps))
    while stack:
        c = stack.pop()
        if _is_layer_root(c):
            return True
        stack.extend(_dicts(c.get("components")))
    return False


def _is_module_parent(c, in_part):
    """A source project, or inside one an application nested in it: what holds
    modules."""
    return _is_source_project(c) or (in_part and isinstance(c, dict) and c.get("type") == "application")


def _is_part(c, in_part, layers=False):
    """A source project, or inside one a module of it (an application nested in
    it, as a Maven or Gradle build writes them); in a merge ($layers), a layer
    root or a scan target too. The rule of docker/lib/validate-sbom.sh and
    introduced-by.jq (sp_is_part)."""
    return _is_module_parent(c, in_part) or (layers and (_is_layer_root(c) or _is_scan_target(c)))


def _parts(comps, in_part=False, layers=None):
    """Every part (_is_part) in a component list, at any depth. Whether the
    merge parts count is read from the list when not given."""
    if layers is None:
        layers = _has_layers(comps)
    for c in _dicts(comps):
        if _is_part(c, in_part, layers):
            yield c
            yield from _parts(c.get("components"), _is_module_parent(c, in_part), layers)
        else:
            yield from _parts(c.get("components"), False, layers)


def _project_root_refs(data):
    """The bom-refs of the parts of the product (_parts): source projects and
    their modules, and in a merge the input roots and scan targets."""
    return {
        c["bom-ref"] for c in _parts(_as_dict(data).get("components"))
        if isinstance(c.get("bom-ref"), str)
    }


def _is_nested_listed(c):
    """A component nested in another one that is listed on its own
    (sp_is_nested_listed in docker/lib/source-project.jq): an object that is not
    of type "file", nor of type "data" without a collector's mark
    (_is_collected_dataset). The files nested in a component are the files it
    is delivered as, and uncollected data nested in one is data of that
    component, not an AI dataset; both are read as part of it and stay under it."""
    return isinstance(c, dict) and c.get("type") != "file" \
        and (c.get("type") != "data" or _is_collected_dataset(c))


def _every_component(comps, key="components", lifted=()):
    """Every component object of a list, at any depth, in document order (each
    one before what is nested in it). A nested one whose bom-ref is already
    taken by a component of the top level or by an earlier nested one is left
    out, as _source_packages leaves it out of the rows; what it holds is still
    read. A stack, not recursion, so a deep document cannot exhaust it. With
    key="services", the same over services[] and the services nested in them.
    A top-level entry whose id is in lifted (what _flat_parts lifted out of a
    project) counts as nested."""
    top = _dicts(comps)
    seen = {c["bom-ref"] for c in top if isinstance(c.get("bom-ref"), str) and id(c) not in lifted}
    out = []
    stack = [(c, id(c) in lifted) for c in reversed(top)]
    while stack:
        c, nested = stack.pop()
        ref = c.get("bom-ref")
        if not (nested and isinstance(ref, str) and ref in seen):
            if nested and isinstance(ref, str):
                seen.add(ref)
            out.append(c)
        # What a left-out copy holds is still read.
        stack.extend((k, True) for k in reversed(_dicts(c.get(key))))
    return out


def _with_dropped_files(found, extra, flagged, known=None):
    """found plus the flagged ones of extra (the files of a dropped copy), each
    bom-ref once and none already in found (or known)."""
    if not extra:
        return found
    refs = {n.get("bom-ref") for n in list(found) + list(known or []) if isinstance(n.get("bom-ref"), str)}
    out = list(found)
    for n in extra:
        if not flagged(n):
            continue
        ref = n.get("bom-ref")
        if isinstance(ref, str):
            if ref in refs:
                continue
            refs.add(ref)
        out.append(n)
    return out


def _layer_root_findings(data):
    """The layer roots of a merge that carry a finding (malicious, or a license
    conflict that is incompatible or conditional), as {name, version, purl,
    malicious?, licenseConflict?}. A layer root has no row of its own, yet it is
    in maliciousCount and conflictCounts (_every_package), so the summary names
    it. Read from a document whose untrusted marks are already set aside."""
    out = []
    stack = list(reversed(_dicts(_as_dict(data).get("components"))))
    while stack:
        c = stack.pop()
        stack.extend(reversed(_dicts(c.get("components"))))
        if not _is_layer_root(c):
            continue
        verdict = _license_conflict(c)
        mal = _is_malicious(c)
        if not mal and verdict not in ("incompatible", "conditional"):
            continue
        f = {
            "name": c.get("name") if isinstance(c.get("name"), str) else "",
            "version": c.get("version") if isinstance(c.get("version"), str) else "",
            "purl": c.get("purl") if isinstance(c.get("purl"), str) else "",
        }
        if mal:
            f["malicious"] = True
        if verdict in ("incompatible", "conditional"):
            f["licenseConflict"] = verdict
        out.append(f)
    return out


def _dropped_duplicate_files(data):
    """bom-ref -> the files (and uncollected data) held by a copy of that
    component that was left out as a repeat of one listed before it: the top
    level first, then the document order. _every_package still reads them, so
    the row that is listed names what they carry (nestedMalicious,
    nestedLicenseConflict)."""
    comps = _dicts(_as_dict(data).get("components"))
    seen = {c["bom-ref"] for c in comps if isinstance(c.get("bom-ref"), str)}
    out = {}
    stack = [(c, None, True) for c in reversed(comps)]
    while stack:
        c, under, top = stack.pop()
        ref = c.get("bom-ref")
        dropped = None
        if under is not None and not _is_nested_listed(c):
            out.setdefault(under, []).append(c)
            dropped = under
        # A component listed on its own has a row: what it holds is named there,
        # not on the row of the copy it sits in.
        if dropped is None and not top and isinstance(ref, str):
            if ref in seen:
                dropped = ref
            else:
                seen.add(ref)
        stack.extend((k, dropped, False) for k in reversed(_dicts(c.get("components"))))
    return out


def _flat_parts(comps, in_part=False, lifted=None):
    """A component list with each source project and module replaced by what it
    holds, at any depth; layer roots and scan targets keep their place
    (sp_flat with layers off in docker/lib/source-project.jq). When lifted is
    a set, it receives the id of each entry lifted out of a project or module
    (_sp_flat_nested)."""
    out = []
    for c in _dicts(comps):
        if _is_part(c, in_part, False):
            inner = _flat_parts(c.get("components"), _is_module_parent(c, in_part), lifted)
            if lifted is not None:
                lifted.update(id(k) for k in inner)
            out.extend(inner)
        elif isinstance(c.get("components"), list):
            out.append(dict(c, components=_flat_parts(c.get("components"), False, lifted)))
        else:
            out.append(c)
    return out


def _every_package(data):
    """Every package of a document at any depth, once by bom-ref: the set the
    license-conflict and malicious totals count (sp_every_package in
    docker/lib/source-project.jq, which the risk report and --fail-on read).
    A source project or module is replaced by what it holds, read as nested
    in it (after the top level, once by bom-ref); a merge's layer
    root stays, with its verdicts. The scanned artifact and an AI usage item
    are left out, what the artifact holds is counted, and a file a component
    delivers is kept. The document's own component, when it is listed as a row
    (_is_root_row), comes first with what it holds; a top-level component under
    one of their bom-refs is left out, what it holds is still read."""
    data = _as_dict(data)
    root = _as_dict(_as_dict(data.get("metadata")).get("component"))
    ro = [root] if _is_root_row(root) else []
    taken = set()
    stack = list(ro)
    while stack:
        c = stack.pop()
        if isinstance(c.get("bom-ref"), str):
            taken.add(c["bom-ref"])
        stack.extend(_dicts(c.get("components")))

    def lift(comps):
        out = []
        for c in _dicts(comps):
            if isinstance(c.get("bom-ref"), str) and c["bom-ref"] in taken:
                out.extend(lift(c.get("components")))
            else:
                out.append(c)
        return out

    lifted = set()
    top = ro + lift(_flat_parts(data.get("components"), lifted=lifted))
    return [c for c in _every_component(top, lifted=lifted) if not (_is_scan_target(c) or _is_ai_usage(c))]


def _listed_below(c):
    """The components nested in c that are listed on their own
    (_is_nested_listed), in document order: its direct ones, and the ones
    nested in its files at any depth (_sp_listed_below in
    docker/lib/source-project.jq). A stack, not recursion."""
    out = []
    stack = list(reversed(_as_list(c.get("components"))))
    while stack:
        k = stack.pop()
        if _is_nested_listed(k):
            out.append(k)
        elif isinstance(k, dict):
            stack.extend(reversed(_as_list(k.get("components"))))
    return out


def _file_keep(f):
    """A file without the components listed on their own below it, at any
    depth (_sp_file_keep): a copy when it holds one, else the file itself."""
    if not isinstance(f, dict) or not _listed_below(f):
        return f
    kept = [_file_keep(k) for k in _as_list(f.get("components")) if not _is_nested_listed(k)]
    copy = {k: v for k, v in f.items() if k != "components"}
    if kept:
        copy["components"] = kept
    return copy


def _source_packages(comps, in_part=False, layers=None, origins=None, root_first=False):
    """The component list as the package counts read it: a part of the product
    (_is_part) is not a package, so each is replaced by what is nested in it, at
    any depth (sp_product_flat in docker/lib/source-project.jq, which
    validate-sbom.sh and the closing summary read it with); the files of a
    merge's layer root or scan target take its place. Outside a merge, a scan
    target keeps its place without them, and they follow it. A component
    nested in any other component
    (a firmware holding its packages, as CycloneDX allows) follows it too, at
    any depth, and is left out when its bom-ref is already listed; the component keeps its place, as a copy that
    holds only its nested files (_is_nested_listed), and a component nested in
    one of those files is listed too (_listed_below). A list without any of
    these comes back with the same components. When origins is a set, it
    receives the
    id of every component of the input that takes a place in the returned list,
    as itself or as a copy (what only a copy holds nested inside it does not),
    so a caller can tell which objects of the document are already listed.
    With root_first, comps[0] is the document's own component folded in
    (_is_root_row): it and what it holds come first and win, so a component
    after them under one of their bom-refs is left out, at the top level too,
    and what that one holds is still read (sp_every_with_root)."""
    if layers is None:
        layers = _has_layers(comps)
    out, nested = [], []
    lead = 0
    if root_first and isinstance(comps, list) and comps:
        _collect_packages(comps[:1], in_part, layers, origins, out, nested, False)
        lead = len(out)
        _collect_packages(comps[1:], in_part, layers, origins, out, nested, False)
    else:
        _collect_packages(comps, in_part, layers, origins, out, nested, False)
    if not lead and all(n is None for n in nested):
        return out
    # Once by bom-ref (sp_dedupe_nested): a component listed from inside
    # another one is left out when the same bom-ref is already listed, a model
    # or a dataset too (the row, and its assessment, is the listed one's). Its
    # object stays in origins, so _packages_with_nested_ai does not add it back.
    kept, seen = [], set()
    for c in out[:lead]:
        ref = c.get("bom-ref")
        if isinstance(ref, str):
            if ref in seen:
                continue
            seen.add(ref)
        kept.append(c)
    first = set(seen)
    seen.update(c.get("bom-ref") for c, n in zip(out[lead:], nested[lead:])
                if n is None and isinstance(c.get("bom-ref"), str))
    for c, n in zip(out[lead:], nested[lead:]):
        ref = c.get("bom-ref")
        if n is None:
            if isinstance(ref, str) and ref in first:
                continue
        elif isinstance(ref, str):
            if ref in seen:
                continue
            seen.add(ref)
        kept.append(c)
    return kept


def _collect_packages(comps, in_part, layers, origins, out, nested, under):
    """_source_packages into out, with nested[i] the component of the input
    that out[i] stands for when it was listed from inside a component that is
    not a part (under), else None."""
    for c in _dicts(comps):
        if _is_module_parent(c, in_part):
            # What a project or a module holds is read as nested in it: a
            # top-level component under the same bom-ref wins, and a repeat of
            # one listed before it is left out.
            _collect_packages(c.get("components"), True, layers, origins, out, nested, True)
            continue
        if _is_part(c, in_part, layers):
            # A merge's layer root or scan target has no row: its files and
            # uncollected data take its place, and what else it holds is listed
            # after them once by bom-ref, as what any component holds.
            _collect_part_contents(c, layers, origins, out, nested, under)
            continue
        if origins is not None:
            origins.add(id(c))
        src = c if under else None
        kids = c.get("components")
        if _is_scan_target(c) and isinstance(kids, list):
            # Outside a merge the scanned artifact keeps its place without what
            # it holds (it is never a row: the readers leave it out, as
            # validate-sbom.sh sets it aside), its files and uncollected data
            # follow it, and what else it holds is listed after them once by
            # bom-ref (sp_hoist).
            out.append({k: v for k, v in c.items() if k != "components"})
            nested.append(src)
            _collect_part_contents(c, layers, origins, out, nested, under)
        elif isinstance(kids, list) and _listed_below(c):
            own = [_file_keep(k) for k in kids if not _is_nested_listed(k)]
            copy = {k: v for k, v in c.items() if k != "components"}
            if own:
                copy["components"] = own
            out.append(copy)
            nested.append(src)
            _collect_packages(_listed_below(c), False, layers, origins, out, nested, True)
        elif _needs_rewrite(kids, layers):
            out.append(dict(c, components=_source_packages(kids, False, layers)))
            nested.append(src)
        else:
            out.append(c)
            nested.append(src)


def _collect_part_contents(c, layers, origins, out, nested, under):
    """What a component without a row holds, into out (_collect_packages): its
    files and uncollected data in its place, then what else it holds, listed
    once by bom-ref as what any component holds."""
    for k in _as_list(c.get("components")):
        if isinstance(k, dict) and not _is_nested_listed(k):
            if origins is not None:
                origins.add(id(k))
            out.append(_file_keep(k))
            nested.append(k if under else None)
    _collect_packages(_listed_below(c), False, layers, origins, out, nested, True)


def _needs_rewrite(comps, layers):
    """Whether _source_packages changes a component list: it holds a part, or a
    scan target with components nested in it, at any depth."""
    stack = [(c, False) for c in _dicts(comps)]
    while stack:
        c, in_part = stack.pop()
        if _is_part(c, in_part, layers) or (_is_scan_target(c) and isinstance(c.get("components"), list)):
            return True
        stack.extend((n, False) for n in _dicts(c.get("components")))
    return False


def _scan_target(data):
    """The scan target when the SBOM holds exactly one (a scan), else None (no
    target, or a merge with several, which has no single artifact to show or to
    read the dependency scope through)."""
    targets = _scan_targets(data)
    return targets[0] if len(targets) == 1 else None


def _scan_target_info(target):
    """The scan target's identity for the UI ({name, version, type, purl}, empty
    fields dropped), or None when the SBOM has no scan target."""
    if not isinstance(target, dict):
        return None
    info = {
        k: target.get(k)[:300]
        for k in ("name", "version", "type", "purl")
        if isinstance(target.get(k), str) and target.get(k)
    }
    return info or None


_AI_WEIGHT_FORMAT_RE = re.compile(r"^[a-z0-9]{1,12}$")
_AI_RESOLVED = ("huggingface", "unreadable", "unreachable", "not-attempted")
_AI_VERDICTS = ("ok", "conditional", "caution", "review")


def _ai_usage_model_facts(c, values, row):
    """Add the optional hub-lookup facts of a usage model to ROW, copied from the
    named properties only (resolve-models.py writes them). Absent stays absent."""
    first = lambda name: next(iter(values(name)), None)  # noqa: E731
    resolved = first("bomlens:ai:resolved")
    if resolved in _AI_RESOLVED:
        row["resolved"] = resolved
        if resolved == "unreadable":
            try:
                status = int(str(first("bomlens:ai:resolvedStatus")).strip())
            except ValueError:
                status = 0
            if 100 <= status <= 599:
                row["resolvedStatus"] = status
    for lic in _dicts(c.get("licenses")):
        l = _as_dict(lic.get("license"))
        text = l.get("id") or l.get("name") or lic.get("expression")
        if isinstance(text, str) and text:
            row["license"] = text[:100]
        break
    gated = first("bomlens:hf:gated")
    if gated in ("auto", "manual"):
        row["gated"] = gated
    fmts = first("bomlens:weights:formats")
    if fmts:
        names = [f.strip() for f in fmts.split(",")]
        names = [f for f in names if _AI_WEIGHT_FORMAT_RE.match(f)]
        if names:
            row["weightFormats"] = names[:12]
    pickles = first("bomlens:weights:pickleFiles")
    if pickles is not None:
        try:
            n = int(pickles.strip())
        except ValueError:
            n = -1
        if n >= 0:
            row["pickleFiles"] = n
    lineage = first("bomlens:lineage:chain")
    if lineage:
        row["lineage"] = lineage[:500]
    verdict = first("bomlens:assessment:overall")
    if verdict in _AI_VERDICTS:
        row["verdict"] = verdict
    sbom_name = first("bomlens:ai:modelSbom")
    if sbom_name:
        row["modelSbom"] = sbom_name[:120]
    for ref in _dicts(c.get("externalReferences")):
        url = ref.get("url")
        if not isinstance(url, str):
            continue
        if (ref.get("type") == "website" and url.startswith("https://huggingface.co/")
                and "hubUrl" not in row):
            row["hubUrl"] = url
        elif ref.get("type") == "bom" and url.startswith("urn:cdx:") and "modelSbomLink" not in row:
            row["modelSbomLink"] = url[:300]


def _ai_usage_list(data):
    """The AI usage items of one SBOM, normalized for the UI.

    Returns (rows, truncated). Only the fields listed here are read: endpoints,
    commands, environment variables and every other property stay in the SBOM.
    """
    # Every depth: an item nested in another component is listed too, once by
    # bom-ref, as the component rows read nested components.
    comps = _every_component(data.get("components"))
    services = _every_component(data.get("services"), "services")
    model_names = {
        c.get("bom-ref"): c.get("name")
        for c in comps
        if c.get("type") == "machine-learning-model"
        and isinstance(c.get("bom-ref"), str)
        and isinstance(c.get("name"), str)
        and c.get("name")
    }
    depends = {}
    for d in _dicts(data.get("dependencies")):
        if isinstance(d.get("ref"), str):
            depends[d["ref"]] = [r for r in _as_list(d.get("dependsOn")) if isinstance(r, str)]
    rows = []
    for c in comps + services:
        props = _dicts(c.get("properties"))

        def values(name, props=props):
            return [
                p.get("value")
                for p in props
                if p.get("name") == name and isinstance(p.get("value"), str) and p.get("value")
            ]

        kind = next(iter(values("bomlens:ai:usage")), None)
        if kind not in AI_USAGE_KINDS:
            continue
        row = {"kind": kind, "name": c.get("name") if isinstance(c.get("name"), str) else ""}
        if isinstance(c.get("purl"), str) and c.get("purl"):
            row["purl"] = c["purl"]
        provider = None
        if kind == "model":
            provider = next(iter(values("cdx:ai:provider")), None)
        elif kind == "ai-service":
            provider = _as_dict(c.get("provider")).get("name") or c.get("group")
        if isinstance(provider, str) and provider:
            row["provider"] = provider
        scope = next(iter(values("bomlens:ai:scope")), None)
        if scope in AI_USAGE_SCOPES:
            row["scope"] = scope
        # The file the item was found in: the path build-prep.sh recorded, else
        # cdxgen's source file (which may end in #L<line>, kept as is).
        path = next(iter(values("bomlens:ai:path")), None) or next(
            iter(values("internal:SrcFile")), None
        )
        if path:
            row["path"] = path
        row["reviewReasons"] = sorted(
            {r for r in values("bomlens:ai:reviewReason") if r in AI_USAGE_REVIEW_REASONS}
        )
        # The models a service is called with, from its dependencies[] entry.
        # An SBOM with no dependency graph gets none from the scan (adding one
        # would change what the rest of the summary reads as direct), so the
        # service's own cdx:ai:modelId values stand in, limited to the model
        # components the SBOM holds.
        if kind == "ai-service":
            names = []
            for ref in depends.get(c.get("bom-ref"), []):
                n = model_names.get(ref)
                if n and n not in names:
                    names.append(n)
            if not names and not depends:
                known = set(model_names.values())
                for n in values("cdx:ai:modelId"):
                    if isinstance(n, str) and n in known and n not in names:
                        names.append(n)
            row["models"] = names
        if "bomlens" in values("bomlens:ai:detectedBy"):
            row["detectedBy"] = "bomlens"
        if kind == "model":
            _ai_usage_model_facts(c, values, row)
        rows.append(row)
    rows.sort(key=lambda r: (AI_USAGE_KINDS.index(r["kind"]), r["name"]))
    return rows[:MAX_AI_USAGE_ROWS], len(rows) > MAX_AI_USAGE_ROWS


# The lock files npm and pnpm write at install, at the scan root, as build-prep.sh
# records them in bomlens:node-lock-source (relative to the scan root).
ROOT_INSTALLED_LOCKS = ("node_modules/.package-lock.json", "node_modules/.pnpm/lock.yaml")


def _version_source(meta_props):
    """Where the root project's versions came from, read from the SBOM's
    metadata.properties: "installed" when build-prep.sh read an installed Python
    environment (bomlens:python-environment) or the lock file npm or pnpm wrote
    at install at the scan root (bomlens:node-lock-source), "npm-cache" when an
    offline npm install resolved every dependency from npm's cache
    (bomlens:prep-step-applied npm-offline-cache), None otherwise."""
    for p in meta_props:
        name, value = p.get("name"), p.get("value")
        if name == "bomlens:python-environment" and isinstance(value, str) and value:
            return "installed"
        if name == "bomlens:node-lock-source" and value in ROOT_INSTALLED_LOCKS:
            return "installed"
    if any(p.get("name") == "bomlens:prep-step-applied" and p.get("value") == "npm-offline-cache" for p in meta_props):
        return "npm-cache"
    return None


def _dependent_counts(data):
    """How many components depend on each ref, from CycloneDX dependencies[].
    The root component and the scan target are what was scanned, not components
    that depend on something, so their edges are not counted."""
    skip = set()
    meta = _as_dict(_as_dict(data.get("metadata")).get("component"))
    for c in [meta] + _scan_targets(data) + list(_parts(data.get("components"))):
        for key in (c.get("bom-ref"), c.get("purl")):
            if isinstance(key, str) and key:
                skip.add(key)
    sources = {}
    for d in _dicts(data.get("dependencies")):
        source = d.get("ref")
        if not isinstance(source, str) or source in skip:
            continue
        for target in _as_list(d.get("dependsOn")):
            if isinstance(target, str) and target != source:
                sources.setdefault(target, set()).add(source)
    return sources


def _supplier_name(c):
    """CycloneDX component.supplier.name, or "" when the SBOM names none."""
    name = _as_dict(c.get("supplier")).get("name")
    return name.strip()[:200] if isinstance(name, str) else ""


def _has_hash(c):
    return any(
        isinstance(h.get("content"), str) and h.get("content").strip()
        for h in _dicts(c.get("hashes"))
    )


# Component properties the UI counts or links to from another screen.
_FLAGGED_PROPS = frozenset((
    ("bomlens:malicious", "true"),
    ("bomlens:eol", "true"),
    ("bomlens:currency:outdated", "true"),
    ("bomlens:declared", "true"),
    ("bomlens:layer", "vendored"),
))


def _is_malicious(c):
    """Whether enrich-malicious.sh flagged a component (bomlens:malicious=true)."""
    return any(
        p.get("name") == "bomlens:malicious" and p.get("value") == "true"
        for p in _dicts(c.get("properties"))
    )


def _nested_malicious(c):
    """The flagged components nested in a component, at any depth, the component
    itself left out. enrich-malicious.sh and evaluate-gate.sh read every depth,
    so a package nested in another one is flagged and fails the gate while no
    row of its own is listed."""
    found = []
    stack = list(reversed(_dicts(c.get("components"))))
    while stack:
        n = stack.pop()
        if _is_malicious(n):
            found.append(n)
        stack.extend(reversed(_dicts(n.get("components"))))
    return found


def _license_conflict(c):
    """The bomlens:licenseConflict verdict normalize-sbom.sh gave a component, or None."""
    return next(
        (
            p.get("value")
            for p in _dicts(c.get("properties"))
            if p.get("name") == "bomlens:licenseConflict"
        ),
        None,
    )


def _nested_license_conflicts(c):
    """The license conflicts nested in a component, at any depth, the component
    itself left out, as (component, verdict, why) in document order.
    normalize-sbom.sh stamps every depth and conflictCounts counts them, while
    no row of their own is listed. Only "incompatible" and "conditional": an
    "unknown" verdict is a gap in the data rather than a conflict to resolve."""
    found = []
    stack = list(reversed(_dicts(c.get("components"))))
    while stack:
        n = stack.pop()
        props = _dicts(n.get("properties"))
        verdict = _license_conflict(n)
        if verdict in ("incompatible", "conditional"):
            why = next(
                (p.get("value") for p in props if p.get("name") == "bomlens:licenseConflict:why"),
                "",
            )
            found.append((n, verdict, why if isinstance(why, str) else ""))
        stack.extend(reversed(_dicts(n.get("components"))))
    return found


def _component_risk(c, risk_by_purl, risk_by_nv):
    """The vulnerabilities of a component ({sev, count}), or None: the purl join,
    else (name, version), one index only so that the count is not doubled."""
    npurl = _norm_purl(c.get("purl"))
    risk = risk_by_purl.get(npurl) if npurl else None
    if risk is None:
        risk = risk_by_nv.get(((c.get("name") or "").lower(), c.get("version") or ""))
    return risk


def _rows_first(comps, risk_by_purl, risk_by_nv):
    """The order of a list too long to send whole. File entries go last: an image
    or root file system SBOM can start with thousands of them. The components
    another screen counts or links to (vulnerable, end of life, declared, AI
    models) go first. Stable otherwise."""
    def rank(c):
        if c.get("type") == "file":
            return 2
        if (
            c.get("type") in ("machine-learning-model", "data")
            or _component_risk(c, risk_by_purl, risk_by_nv)
            or any((p.get("name"), p.get("value")) in _FLAGGED_PROPS
                   for p in _dicts(c.get("properties")))
            or _nested_malicious(c)
            or _license_conflict(c) in ("incompatible", "conditional", "unknown")
            or _nested_license_conflicts(c)
        ):
            return 0
        return 1

    return sorted(comps, key=rank)


def _is_software_row(c):
    """Whether a listed row is a software component: not the scanned artifact of
    a received image or firmware SBOM, and not a file or an operating-system
    entry (sp_software in docker/lib/source-project.jq)."""
    return (not _is_structure_target(c)
            and c.get("type") not in ("file", "operating-system"))


def _software_count(comps):
    """The one component count the result screens, the Recent list, the
    diagnostics and the engine's closing summary share: the listed rows that are
    software components (_is_software_row). The rows themselves, files included,
    are counted apart (componentRows, fileEntries)."""
    return sum(1 for c in comps if isinstance(c, dict) and _is_software_row(c))


def sbom_summary(run_id, max_rows=MAX_COMPONENT_ROWS):
    """The SBOM as the result screens need it. Every count is over the whole SBOM;
    componentList holds at most max_rows components."""
    p = run_file(run_id, "_bom.json")
    if not p or not os.path.isfile(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    _set_aside_untrusted_marks(data, _untrusted_marks(run_id, p))
    comps = _sound_components(data)
    # A spec-shaped AI SBOM names the model as the document's own component
    # (metadata.component) and lists only its datasets under components[]. Such a
    # model would otherwise be missing from every model-driven view — the Models
    # section, the risk-verdict tile, the AI-scan detection — because all of them
    # read this list. Only such a root is folded in (_is_root_row): for every
    # other scan the root is the scanned project itself, which is not one of its
    # own components and must stay out of the count.
    _root = _as_dict(_as_dict(data.get("metadata")).get("component"))
    # A dataset scan is the same shape one level over: the published item IS the
    # document, components[] is empty, and without folding it in the scan reports
    # nothing at all. It qualifies on the marker the dataset collectors stamp, so
    # an ordinary SBOM that happens to carry a `data` root is not swept in.
    root_row = _is_root_row(_root)
    if root_row:
        # One row per bom-ref, the root and what it holds first
        # (sp_every_with_root in docker/lib/source-project.jq, which the AI
        # profile and the risk report count with): a later copy under one of
        # their bom-refs, a top-level one too, is not listed again.
        comps = [_root] + comps
    # AI usage items (bomlens:ai:usage) are listed apart in aiUsage below, not
    # as components: every count, KPI and row here is about packages, and a
    # source scan that calls a hosted model must not read as an AI model scan.
    # A project of a source tree is not a package either: what it holds is.
    # Models and datasets nested inside other components are listed and judged
    # like top-level ones (assess-ai-risk.sh stamps them at any depth).
    comps = [c for c in _packages_with_nested_ai(data, comps, root_row) if not _is_ai_usage(c)]
    # The scanned image, binary or firmware is not one of its own packages:
    # it is reported apart as scanTarget, not counted or listed.
    scan_target = _scan_target(data)
    comps = [c for c in comps if not _is_scan_target(c)]
    risk_by_purl, risk_by_nv = _component_risk_index(run_id)
    scope_by_ref, has_deps = _scope_index(data)
    dependents = _dependent_counts(data) if has_deps else {}
    rows = []
    # The same order whatever max_rows is, so that the short list is the start of
    # the long one.
    if len(comps) > MAX_COMPONENT_ROWS:
        comps = _rows_first(comps, risk_by_purl, risk_by_nv)
    dup_files = _dropped_duplicate_files(data)
    # Rows that share a bom-ref (a merge can list one twice): the first names them.
    dup_used = set()
    # A file a row already holds directly (a copy a layer root was flattened to)
    # is named there, not again on the row of the copy that was left out.
    # So is one that is a row of its own (a file a project or a scan target
    # was flattened to).
    held = {r["bom-ref"] for r in comps if isinstance(r.get("bom-ref"), str)}
    stack = [k for r in comps for k in _dicts(r.get("components"))]
    while stack:
        k = stack.pop()
        if not _is_nested_listed(k) and isinstance(k.get("bom-ref"), str):
            held.add(k["bom-ref"])
        stack.extend(_dicts(k.get("components")))
    for c in comps[:max_rows]:
        props = _dicts(c.get("properties"))
        vendored = any(
            p.get("name") == "bomlens:layer" and p.get("value") == "vendored"
            for p in props
        )
        # SCANOSS match confidence, surfaced read-only so a reviewer can eyeball it
        # (no accept/reject workflow — match triage belongs to TRUSCA).
        match = next(
            (p.get("value") for p in props if p.get("name") == "bomlens:scanoss:match"),
            "",
        )
        # Restrictive license class needing review (behavioral-use / non-commercial /
        # no-derivatives / proprietary), set by normalize-sbom.sh via the shared license-flags.jq classifier.
        review = next(
            (p.get("value") for p in props if p.get("name") == "bomlens:licenseReview"),
            "",
        )
        refs = _dicts(c.get("externalReferences"))
        source = next(
            (
                r.get("url")
                for r in refs
                if isinstance(r.get("url"), str)
                and r.get("type") in ("vcs", "distribution", "website")
            ),
            "",
        )
        # Proved present by ELF structure with no version recovered. It carries no
        # purl and no CPE, so no vulnerability database can be asked about it — a
        # clean vulnerability result does not cover it, and the row has to say so
        # rather than look like an ordinary component that happens to lack a
        # version field.
        presence_only = any(
            p.get("name") == "bomlens:evidenceGrade" and p.get("value") == "presence-only"
            for p in props
        )
        # A gcc finding whose only evidence is the compiler mark in the binaries.
        # Its version is real and its CVEs are matched, but the mark says what
        # built the binaries, not that gcc is installed.
        compiler_mark_only = any(
            p.get("name") == "bomlens:evidenceGrade" and p.get("value") == "compiler-mark"
            for p in props
        )
        row = {
            "name": c.get("name") or "",
            "version": c.get("version") or "",
            "group": c.get("group") or "",
            "purl": c.get("purl") or "",
            "type": c.get("type") or "",
            "licenses": _component_licenses(c),
            "vendored": vendored,
            "presenceOnly": presence_only,
            "compilerMarkOnly": compiler_mark_only,
            "matchConfidence": match,
            "source": source,
            "copyright": c.get("copyright") or "",
            # What the SBOM records about the component itself. The values (hashes,
            # CPE) are read from the SBOM by the UI when a row is opened; these
            # two only drive the "no supplier" and "no hash" filters.
            "supplier": _supplier_name(c),
            "hasHash": _has_hash(c),
        }
        bom_ref = c.get("bom-ref")
        if isinstance(bom_ref, str) and bom_ref:
            row["ref"] = bom_ref

        # How many components depend on this one. Omitted without a graph.
        if has_deps:
            users = set()
            for key in (bom_ref, c.get("purl")):
                if isinstance(key, str):
                    users |= dependents.get(key, set())
            row["dependents"] = len(users)

        # Scope: direct/transitive from the dependency graph (a component may be
        # addressed by bom-ref or purl). Omitted when the SBOM has no graph.
        if has_deps:
            scope = scope_by_ref.get(c.get("bom-ref")) or scope_by_ref.get(c.get("purl"))
            if scope:
                row["scope"] = scope

        # Risk: worst severity + count of vulnerabilities hitting this component.
        risk = _component_risk(c, risk_by_purl, risk_by_nv)
        if risk:
            row["maxSeverity"] = risk["sev"]
            row["vulnCount"] = risk["count"]

        if review:
            row["licenseReview"] = review

        # Added from a declaration file (sbom-declared.cdx.json / --components)
        # rather than found by the scan: bomlens:declared plus the origin the
        # declaration gave. Only the two values the step accepts are passed on.
        if any(p.get("name") == "bomlens:declared" and p.get("value") == "true" for p in props):
            origin = next(
                (p.get("value") for p in props if p.get("name") == "bomlens:origin"),
                "",
            )
            if origin in ("first-party", "third-party"):
                row["declaredOrigin"] = origin

        # Outbound-license conflict, set by normalize-sbom.sh only when the SBOM's
        # root component declares a license (--license / PROJECT_LICENSE). Absent
        # means "not assessed" — the UI says so rather than implying an all-clear.
        conflict = next(
            (
                p.get("value")
                for p in props
                if p.get("name") == "bomlens:licenseConflict"
            ),
            "",
        )
        # Known-malicious package (enrich-malicious.sh, bundled OSV snapshot).
        # Deliberately not folded into maxSeverity/vulnCount: this is not a flaw
        # to patch but a package to remove, so the UI must be able to show it
        # apart from the severity counts.
        malicious = any(
            p.get("name") == "bomlens:malicious" and p.get("value") == "true"
            for p in props
        )
        if malicious:
            row["malicious"] = True
            mal_id = next(
                (p.get("value") for p in props if p.get("name") == "bomlens:malicious:id"),
                "",
            )
            if mal_id:
                row["maliciousId"] = mal_id
            mal_src = next(
                (p.get("value") for p in props if p.get("name") == "bomlens:malicious:source"),
                "",
            )
            if mal_src:
                row["maliciousSource"] = mal_src
        # Flagged packages nested in this one, which have no row of their own:
        # named here as name@version, the label evaluate-gate.sh gives them.
        dup_here = None
        if isinstance(c.get("bom-ref"), str) and c["bom-ref"] not in dup_used:
            dup_used.add(c["bom-ref"])
            dup_here = [n for n in dup_files.get(c["bom-ref"], [])
                        if not (isinstance(n.get("bom-ref"), str) and n["bom-ref"] in held)]
        nested_mal = _with_dropped_files(_nested_malicious(c), dup_here, _is_malicious)
        if nested_mal:
            row["nestedMalicious"] = [
                (n.get("name") if isinstance(n.get("name"), str) and n.get("name") else "?")
                + "@"
                + (n.get("version") if isinstance(n.get("version"), str) and n.get("version") else "?")
                for n in nested_mal[:MAX_NESTED_MALICIOUS]
            ]
            if len(nested_mal) > MAX_NESTED_MALICIOUS:
                row["nestedMaliciousMore"] = len(nested_mal) - MAX_NESTED_MALICIOUS

        if conflict:
            row["licenseConflict"] = conflict
            why = next(
                (
                    p.get("value")
                    for p in props
                    if p.get("name") == "bomlens:licenseConflict:why"
                ),
                "",
            )
            if why:
                row["licenseConflictWhy"] = why
        # Conflicts nested in this component, which have no row of their own:
        # each with the fields the conflict list shows and filters by (name,
        # version, group, licenses, licenseReview) and its verdict and reason.
        nested_conf = _nested_license_conflicts(c)
        for n in _with_dropped_files([], dup_here,
                                     lambda x: _license_conflict(x) in ("incompatible", "conditional"),
                                     [k[0] for k in nested_conf]):
            nested_conf.append((n, _license_conflict(n), next(
                (p.get("value") for p in _dicts(n.get("properties"))
                 if p.get("name") == "bomlens:licenseConflict:why" and isinstance(p.get("value"), str)), "")))
        if nested_conf:
            entries = []
            for n, verdict, why in nested_conf[:MAX_NESTED_LICENSE_CONFLICT]:
                entry = {
                    "name": n.get("name") if isinstance(n.get("name"), str) else "",
                    "version": n.get("version") if isinstance(n.get("version"), str) else "",
                    "group": n.get("group") if isinstance(n.get("group"), str) else "",
                    "licenses": _component_licenses(n),
                    "verdict": verdict,
                    "why": why,
                }
                n_review = next(
                    (
                        p.get("value")
                        for p in _dicts(n.get("properties"))
                        if p.get("name") == "bomlens:licenseReview"
                    ),
                    "",
                )
                if isinstance(n_review, str) and n_review:
                    entry["licenseReview"] = n_review
                entries.append(entry)
            row["nestedLicenseConflict"] = entries
            if len(nested_conf) > MAX_NESTED_LICENSE_CONFLICT:
                row["nestedLicenseConflictMore"] = len(nested_conf) - MAX_NESTED_LICENSE_CONFLICT

        # End-of-life: set by enrich-eol.sh from a bundled endoflife.date snapshot.
        # "true"/"false"/"unknown" for a mapped component; absent for unmapped ones
        # (implicitly unknown). Surfaced read-only so a reviewer sees which runtimes
        # /frameworks are past upstream support (a risk distinct from CVEs).
        eol = next(
            (p.get("value") for p in props if p.get("name") == "bomlens:eol"), None
        )
        if eol:
            row["eol"] = eol
            eol_date = next(
                (p.get("value") for p in props if p.get("name") == "bomlens:eol:date"),
                None,
            )
            if eol_date:
                row["eolDate"] = eol_date

        # Version currency. bomlens:currency:* is offline (behind the latest patch
        # in the same cycle, from the endoflife snapshot). bomlens:staleness:* is
        # the opt-in deps.dev signal (absolute newest version, releases behind,
        # last-release date). Surfaced read-only.
        outdated = next(
            (
                p.get("value")
                for p in props
                if p.get("name") == "bomlens:currency:outdated"
            ),
            None,
        )
        if outdated:
            row["outdated"] = outdated
        latest_version = next(
            (p.get("value") for p in props if p.get("name") == "bomlens:staleness:latest"),
            None,
        ) or next(
            (
                p.get("value")
                for p in props
                if p.get("name") == "bomlens:currency:latestPatch"
            ),
            None,
        )
        if latest_version:
            row["latestVersion"] = latest_version
        releases_behind = next(
            (
                p.get("value")
                for p in props
                if p.get("name") == "bomlens:staleness:releasesBehind"
            ),
            None,
        )
        if releases_behind is not None:
            try:
                row["releasesBehind"] = int(releases_behind)
            except (TypeError, ValueError):
                pass
        last_released = next(
            (
                p.get("value")
                for p in props
                if p.get("name") == "bomlens:staleness:lastReleased"
            ),
            None,
        )
        if last_released:
            row["lastReleased"] = last_released

        # AI model/dataset risk verdict, stamped by assess-ai-risk.sh on
        # machine-learning-model and data components (license-terms registry +
        # HuggingFace file-scan / weight-format signals for models). Guidance,
        # not legal advice. Surfaced read-only and only for the AI component
        # types; an absent property means an absent field (the UI hides it).
        if c.get("type") in ("machine-learning-model", "data"):
            assessment = next(
                (
                    p.get("value")
                    for p in props
                    if p.get("name") == "bomlens:assessment:overall"
                ),
                None,
            )
            if assessment:
                row["assessment"] = assessment
            axes = next(
                (
                    p.get("value")
                    for p in props
                    if p.get("name") == "bomlens:assessment:axes"
                ),
                None,
            )
            if axes:
                row["assessmentAxes"] = axes
            reasons = next(
                (
                    p.get("value")
                    for p in props
                    if p.get("name") == "bomlens:assessment:reasons"
                ),
                None,
            )
            if reasons:
                row["assessmentReasons"] = reasons
            hf_status = next(
                (
                    p.get("value")
                    for p in props
                    if p.get("name") == "bomlens:hf:scan:status"
                ),
                None,
            )
            if hf_status:
                row["hfScanStatus"] = hf_status
            weight_formats = next(
                (
                    p.get("value")
                    for p in props
                    if p.get("name") == "bomlens:weights:formats"
                ),
                None,
            )
            if weight_formats:
                row["weightFormats"] = weight_formats

        rows.append(row)
    # suggest-identify-vendored: set by suggest-vendored.sh when the scan looks like
    # C/C++ embedded source with no package manager. Drives the result banner.
    meta_props = _dicts(_as_dict(data.get("metadata")).get("properties"))
    suggest = any(
        p.get("name") == "bomlens:suggest-identify-vendored" and p.get("value") == "true"
        for p in meta_props
    )
    # sbom-tool-degraded: set by entrypoint.sh when cdxgen couldn't run and the
    # scan fell back to syft (direct deps only): "oom", "disk-space", "network",
    # "tls-trust" (an untrusted certificate), "registry-auth" (a registry
    # refused the login), "npmrc-refused" (cdxgen refused the package install
    # because of a setting in the project's .npmrc that cdxgen refuses, such as
    # a proxy, CA, strict-ssl or prefix value), "cdxgen-crash" (cdxgen ran and
    # failed on its own: an internal exception,
    # or its own document validation rejecting the result) or the generic
    # "cdxgen-unavailable" (cdxgen never ran at all). Drives a result banner
    # so the thin dependency graph has a visible reason.
    degraded = next(
        (
            p.get("value")
            for p in meta_props
            if p.get("name") == "bomlens:sbom-tool-degraded"
        ),
        None,
    )
    # registry-refused: set by entrypoint.sh when cdxgen wrote an SBOM although
    # the package registry refused some downloads (HTTP 401/403), so some
    # dependencies may be missing. Supplier-controlled on an analyzed SBOM, so
    # only the one value the scanner writes is passed on. Drives a result notice.
    registry_refused = next(
        (
            p.get("value")
            for p in meta_props
            if p.get("name") == "bomlens:registry-refused"
        ),
        None,
    )
    registry_refused = "registry-auth" if registry_refused == "registry-auth" else None
    # detection: "static" when the scan read a lock file instead of building
    # (bomlens:detection, with the lock file's name in bomlens:detection-source).
    # The property can come from a supplier's SBOM, so only the one value this
    # scan writes is accepted and the source is cut to a file-name shape.
    detection = next(
        (p.get("value") for p in meta_props if p.get("name") == "bomlens:detection"),
        None,
    )
    detection = "static" if detection == "static" else None
    detection_source = None
    if detection:
        raw = next(
            (
                p.get("value")
                for p in meta_props
                if p.get("name") == "bomlens:detection-source"
            ),
            None,
        )
        if isinstance(raw, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", raw):
            detection_source = raw
    # build-tool choice: which of Maven or Gradle a folder with both was built
    # with (bomlens:build-tool-choice) and the reason in the same words the CLI
    # prints. Supplier-controlled like the properties above, so the tool is one of
    # two values and the reason a short line of plain characters.
    def _meta_prop(name):
        return next((p.get("value") for p in meta_props if p.get("name") == name), None)

    build_tool_choice = _meta_prop("bomlens:build-tool-choice")
    build_tool_choice = build_tool_choice if build_tool_choice in ("maven", "gradle") else None
    build_tool_why = None
    if build_tool_choice:
        raw = _meta_prop("bomlens:build-tool-choice-why")
        if isinstance(raw, str) and re.fullmatch(r"[A-Za-z0-9 .,;:()_/=<>'+-]{1,240}", raw):
            build_tool_why = raw
    # pipeline-step-failed: set by docker/lib/pipeline-step.sh's
    # mark_pipeline_warning for every best-effort post-process step that
    # failed (normalize, CPE/EOL/malicious enrichment, conformance, notice
    # generation and the like). A valid SBOM was still produced, but that
    # step's output may be missing. Unlike sbom-tool-degraded, this property
    # can appear more than once (one entry per failed step), so it is
    # collected, not looked up with next(). mark_pipeline_warning can also
    # record the same step twice (e.g. a re-analyzed document), so duplicates
    # are dropped, order preserved. Drives a result banner.
    pipeline_steps_seen = []
    for p in meta_props:
        if p.get("name") != "bomlens:pipeline-step-failed":
            continue
        value = p.get("value")
        if not value or value in pipeline_steps_seen:
            continue
        pipeline_steps_seen.append(value[:MAX_PIPELINE_STEP_LEN])
    pipeline_steps_failed_more = max(0, len(pipeline_steps_seen) - MAX_PIPELINE_STEPS)
    pipeline_steps_failed = pipeline_steps_seen[:MAX_PIPELINE_STEPS]
    version_source = _version_source(meta_props)
    # sbom-oversized: set by entrypoint.sh when the finished document is over
    # the same 100 MB budget this server's own upload path enforces (MAX_BYTES
    # above) — a scan run against --target never goes through that upload
    # check at all. Exposed here so a client reading a large document can warn
    # before it fetches + parses the whole thing; no banner reads it yet.
    oversized_bytes = next(
        (
            p.get("value")
            for p in meta_props
            if p.get("name") == "bomlens:sbom-oversized"
        ),
        None,
    )
    # Direct/transitive split across ALL components (not just the capped rows),
    # so the Overview dependency tile is accurate on large SBOMs too. Zero when
    # the SBOM has no dependency graph (flat firmware/image SBOMs).
    direct_count = transitive_count = 0
    if has_deps:
        for c in comps:
            if not isinstance(c, dict):
                continue
            sc = scope_by_ref.get(c.get("bom-ref")) or scope_by_ref.get(c.get("purl"))
            if sc == "direct":
                direct_count += 1
            elif sc == "transitive":
                transitive_count += 1
    # End-of-life counts across ALL components (not just the capped rows), so the
    # KPI is accurate on large SBOMs. eolCount = components flagged past upstream
    # support; atRiskCount = those that ALSO carry a vulnerability — the actionable
    # set, since an EOL component has no upstream patch coming for its CVEs.
    eol_count = at_risk_count = outdated_count = 0
    # Model risk verdict KPI across ALL model components (not just the capped
    # rows): how many machine-learning-model components carry each
    # bomlens:assessment:overall verdict. Datasets are excluded — the tile
    # answers "can I use these models". Omitted entirely when no model carries
    # a verdict, so non-AI scans see no AI tile.
    assess_counts = {"ok": 0, "conditional": 0, "caution": 0, "review": 0}
    assessed_models = 0
    for c in comps:
        if not isinstance(c, dict):
            continue
        cprops = _dicts(c.get("properties"))
        if c.get("type") == "machine-learning-model":
            overall = next(
                (
                    p.get("value")
                    for p in cprops
                    if p.get("name") == "bomlens:assessment:overall"
                ),
                None,
            )
            if overall in assess_counts:
                assess_counts[overall] += 1
                assessed_models += 1
        if any(
            p.get("name") == "bomlens:currency:outdated" and p.get("value") == "true"
            for p in cprops
        ):
            outdated_count += 1
        if not any(
            p.get("name") == "bomlens:eol" and p.get("value") == "true" for p in cprops
        ):
            continue
        eol_count += 1
        risk = _component_risk(c, risk_by_purl, risk_by_nv)
        if risk and risk.get("count", 0) > 0:
            at_risk_count += 1
    meta_comp = _as_dict(_as_dict(data.get("metadata")).get("component"))
    summary = {
        # The scanned artifact of a received image or firmware SBOM is listed
        # but not counted, as the conformance count leaves it out.
        "components": _software_count(comps),
        # Every row the list can show, files and operating-system entries
        # included: what "shown of total" and the table read. Not a component
        # count; `components` is that.
        "componentRows": sum(1 for c in comps if not _is_structure_target(c)),
        # The files among them, catalogued paths that are not components.
        "fileEntries": sum(1 for c in comps if not _is_structure_target(c) and c.get("type") == "file"),
        "componentList": rows,
        # The rows carry supplier and hasHash. A summary saved without this (an
        # older demo capture) cannot say a supplier or a hash is missing.
        "componentFields": True,
        "truncated": len(comps) > max_rows,
        "suggestIdentifyVendored": suggest,
        "sbomToolDegraded": degraded,
        "registryRefused": registry_refused,
        "detection": detection,
        "detectionSource": detection_source,
        "buildToolChoice": build_tool_choice,
        "buildToolChoiceWhy": build_tool_why,
        "pipelineStepsFailed": pipeline_steps_failed,
        "pipelineStepsFailedMore": pipeline_steps_failed_more,
        "firmwareScope": _firmware_scope(_as_dict(data.get("metadata"))),
        "sbomOversizedBytes": oversized_bytes,
        # CycloneDX root component type — drives the honest scan-kind subtitle and
        # works on re-open too, where the scan MODE isn't stored.
        "componentType": meta_comp.get("type") or _as_dict(scan_target).get("type"),
        # The scanned image, binary or firmware ({name, version, type, purl})
        # when the root is a product named by --project/--version and the
        # artifact sits under it (bomlens:scan-target). None otherwise.
        "scanTarget": _scan_target_info(scan_target),
        # Whether the scanned tree pinned the versions this SBOM reports, from
        # detect-version-pinning.sh. "unpinned" means the resolver picked what was
        # newest at scan time, so the versions shown are a fresh install's answer
        # rather than what is on the reader's machine — and the vulnerability
        # count carries the same gap. Absent when the tree could not be judged.
        "versionPinning": next(
            (
                p.get("value")
                for p in _as_list(meta_comp.get("properties"))
                if _as_dict(p).get("name") == "bomlens:source:versionPinning"
            ),
            None,
        ),
        # Where the root project's versions came from when that is not a fresh
        # resolution: "installed" (an installed Python environment, or the lock
        # file npm or pnpm wrote at install) or "npm-cache" (an offline npm
        # install resolved from npm's cache). None otherwise.
        "versionSource": version_source,
        "directCount": direct_count,
        "transitiveCount": transitive_count,
        "eolCount": eol_count,
        "atRiskCount": at_risk_count,
        "outdatedCount": outdated_count,
        # Counted over ALL components, not just the capped rows, so the figure is
        # right on a large SBOM. These have no version and so no advisory can be
        # looked up for them; the vulnerability panel says "0" about the rest of
        # the SBOM, not about these.
        "presenceOnlyCount": sum(
            1
            for c in comps
            if isinstance(c, dict)
            and any(
                p.get("name") == "bomlens:evidenceGrade" and p.get("value") == "presence-only"
                for p in _dicts(c.get("properties"))
            )
        ),
    }
    # Outbound license the project declares, and the conflict tally across ALL
    # components. Both omitted when nothing declared it — the UI then explains
    # how to turn the check on instead of showing an empty, all-clear table.
    outbound = next(
        (
            lic
            for lic in _component_licenses(meta_comp)
            if lic
        ),
        "",
    )
    if outbound:
        summary["outboundLicense"] = outbound
        conflict_counts = {"incompatible": 0, "conditional": 0, "unknown": 0, "compatible": 0}
        # Nested components count too, as normalize-sbom.sh stamps them and
        # evaluate-gate.sh counts them, once by bom-ref (_every_component).
        for c in _every_package(data):
            v = next(
                (
                    p.get("value")
                    for p in _dicts(c.get("properties"))
                    if p.get("name") == "bomlens:licenseConflict"
                ),
                None,
            )
            if v in conflict_counts:
                conflict_counts[v] += 1
        summary["conflictCounts"] = conflict_counts
    # Malicious-package count across ALL components, so the KPI is right on a
    # large SBOM too. Omitted when zero: the tile appears only when there is
    # something to act on, and its absence never claims the scan was clean —
    # the snapshot may simply not have been bundled.
    # Nested components count too, as evaluate-gate.sh counts them, once by
    # bom-ref (_every_component).
    malicious_count = sum(1 for c in _every_package(data) if _is_malicious(c))
    if malicious_count:
        summary["maliciousCount"] = malicious_count
    layer_findings = _layer_root_findings(data)
    if layer_findings:
        summary["layerRootFindings"] = layer_findings
    if assessed_models:
        summary["assessCounts"] = assess_counts
    # What the scanned code calls or configures in the way of AI (models,
    # AI services, MCP servers and configurations, instruction files). Omitted
    # when there is none, so a scan without it carries no empty section.
    ai_usage, ai_usage_truncated = _ai_usage_list(data)
    if ai_usage:
        summary["aiUsage"] = ai_usage
        if ai_usage_truncated:
            summary["aiUsageTruncated"] = True
    return summary


def _stat_sig(path):
    """(mtime_ns, size) for a file, or None. Full precision (unlike a
    1-second-truncated mtime) so two writes inside the same second can't
    produce a false cache hit."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


# {run id: (state of the files the list comes from, the GET /components answer)}.
# Two scans, the open one and the one it is compared with, and no more bytes than
# this between them: an answer that is larger alone is built for each request.
_ALL_COMPONENTS = OrderedDict()
_ALL_COMPONENTS_MAX = 2
_ALL_COMPONENTS_MAX_BYTES = 64 * 1024 * 1024
_ALL_COMPONENTS_LOCK = threading.Lock()


def _file_state(path):
    """What tells a file from another one put in its place, also one of the same
    size and modification time, or None."""
    try:
        st = os.stat(path)
    except (OSError, TypeError):
        return None
    return (path, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def all_components(run_id):
    """Every component row of a scan (up to MAX_ALL_COMPONENT_ROWS) as JSON bytes,
    or None without an SBOM. Kept until the SBOM or the security report changes."""
    # A second request for the same scan waits and reads the answer. One for
    # another scan does not wait for it.
    with _match_lock(("components", run_id)):
        state = [_file_state(run_file(run_id, suffix)) for suffix in ("_bom.json", "_security.json")]
        with _ALL_COMPONENTS_LOCK:
            hit = _ALL_COMPONENTS.pop(run_id, None)
            if hit and hit[0] == state:
                _ALL_COMPONENTS[run_id] = hit
                return hit[1]
        summary = sbom_summary(run_id, MAX_ALL_COMPONENT_ROWS)
        if summary is None:
            return None
        body = json.dumps({k: summary[k] for k in ("components", "componentRows", "componentList", "truncated")}).encode("utf-8")
        if len(body) <= _ALL_COMPONENTS_MAX_BYTES:
            with _ALL_COMPONENTS_LOCK:
                _ALL_COMPONENTS[run_id] = (state, body)
                while len(_ALL_COMPONENTS) > _ALL_COMPONENTS_MAX \
                        or sum(len(kept) for _, kept in _ALL_COMPONENTS.values()) > _ALL_COMPONENTS_MAX_BYTES:
                    _ALL_COMPONENTS.popitem(last=False)
        return body


def _has_matches(path):
    """True when a raw match result holds anything to review."""
    try:
        with open(path, "rb") as fh:
            data = json.load(fh)
    except (OSError, ValueError, RecursionError):
        return False
    return any(m.get("id") in ("file", "snippet")
               for matches in _as_dict(data).values() for m in _dicts(matches))


# {raw result path: (content digests, counts or None)}. A scan is opened far more
# often than its match result changes. A failure is remembered too, so a result
# that cannot be counted is not tried again on every open.
_MATCH_COUNTS_CACHE = {}
_MATCH_LOCKS = weakref.WeakValueDictionary()  # a lock goes when no request holds or awaits it
_MATCH_LOCKS_GUARD = threading.Lock()


def _match_lock(key):
    """One lock per key (a scan file, a scan's component list), so requests for
    different scans do not wait."""
    with _MATCH_LOCKS_GUARD:
        return _MATCH_LOCKS.setdefault(key, threading.Lock())


_MATCH_REVIEW = None
_MATCH_ORIGIN = None


def _match_review():
    """docker/lib/snippet-review.py as a module, loaded on first use."""
    global _MATCH_REVIEW
    if _MATCH_REVIEW is None:
        spec = importlib.util.spec_from_file_location(
            "snippet_review", os.path.join(LIB_DIR, "snippet-review.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MATCH_REVIEW = module
    return _MATCH_REVIEW


def _match_origin():
    """docker/lib/match-origin.py as a module, loaded on first use."""
    global _MATCH_ORIGIN
    if _MATCH_ORIGIN is None:
        spec = importlib.util.spec_from_file_location(
            "match_origin", os.path.join(LIB_DIR, "match-origin.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MATCH_ORIGIN = module
    return _MATCH_ORIGIN


def _match_file_url(raw, match):
    """The address of a match's original in the raw result; the queue the
    browser reads does not carry it."""
    for m in _dicts(raw.get(match.get("path"))):
        if m.get("file_hash") == match.get("hash") and isinstance(m.get("file_url"), str):
            return m["file_url"]
    return None


def _count_matches(raw, decisions=None):
    """The review script's counts (the same grouping as `queue`) as (dict or None,
    settled). settled is False for a failure that another try may not repeat (an
    OS error), so that it is not remembered."""
    try:
        got = _match_review().count_matches(raw, decisions)
        if got is not None:
            return _as_counts(got), True
        err, settled = "unreadable match result", False
    except OSError as exc:
        err, settled = exc, False
    except Exception as exc:  # a result the script cannot group must not break the scan view
        err, settled = exc, True
    sys.stderr.write("[ui] could not count the source matches in %s: %s\n" % (os.path.basename(raw), err))
    return None, settled


def _as_counts(got):
    """The numbers of a counts document and nothing else; raises when it is not one."""
    counts = {k: int(got[k]) for k in ("decide", "auto", "reference", "decided", "total")}
    counts["recheck"] = int(got.get("recheck", 0))
    counts["reasons"] = {str(k): int(v) for k, v in _as_dict(got.get("reasons")).items()}
    return counts


def _file_digest(path):
    """What a file holds. Two writes can share a modification time."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.digest()


def match_counts(raw, decisions=None):
    """How many sources of a raw match result wait for a decision and how many the
    review settles or only lists, after the decisions file when one is given.
    None when it cannot be computed; the review still opens."""
    # Held while counting: a second request for the same scan reads the cache
    # instead of counting it again.
    with _match_lock(raw):
        try:
            sig = tuple(_file_digest(p) for p in (raw, decisions) if p)
        except OSError:
            return None
        hit = _MATCH_COUNTS_CACHE.get(raw)
        if hit and hit[0] == sig:
            return hit[1]
        counts, settled = _count_matches(raw, decisions)
        if settled:
            _MATCH_COUNTS_CACHE[raw] = (sig, counts)
        return counts


def applied_match_counts(run_id, raw):
    """(applied, counts) for the last decisions file applied (POST
    /match-decisions). applied is False when none was, or the match result is
    newer. Applied with no counts means they could not be computed: the numbers
    from before any decision would be wrong, so none are shown."""
    p = run_file(run_id, "_match_counts.json")
    if not p:
        return False, None
    try:
        if os.stat(p).st_mtime_ns < os.stat(raw).st_mtime_ns:
            return False, None
    except OSError:
        return False, None
    try:
        with open(p, "rb") as fh:
            return True, _as_counts(_as_dict(json.load(fh)))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return True, None


def keep_match_counts(raw, decisions, kept, tmp):
    """Write what is left after `decisions` to `kept` and return it. Only the
    numbers are written, none of the decisions. When counting fails, an empty
    document takes its place and None is returned."""
    counts, _ = _count_matches(raw, decisions)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(counts or {}, fh)
        os.replace(tmp, kept)
    except OSError as err:
        sys.stderr.write("[ui] could not keep the match counts in %s: %s\n" % (os.path.basename(kept), err))
    return counts


# ---- in-app source match review ----
# The scan writes `_vendored_review.json` (the queue) and `_vendored_texts.json`
# (the file texts, by key). Decisions are saved beside them. None of the three is
# in ARTIFACT_SUFFIXES, so none is listed or bundled.


class MatchStoreFull(ValueError):
    """The saved decisions would pass MAX_MATCH_STORE_BYTES."""


def match_store_path(raw, suffix="_match_decisions.json"):
    """Where the decisions of the scan with this raw match result are saved, or
    another file of its review, inside the folder that holds it; None when that
    would leave the folder."""
    folder = os.path.dirname(raw)
    name = os.path.basename(raw)[: -len("_vendored_raw.json")] + suffix
    path = os.path.realpath(os.path.join(folder, name))
    if not path.startswith(os.path.realpath(folder) + os.sep):
        return None
    return path


def read_match_decisions(path):
    """(entries, version) of a saved decisions file; ([], 0) when there is none.
    The version is a number taken from the content, so it changes with every
    change. Raises ValueError or OSError on a file that cannot be used, which
    must then not be overwritten."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_MATCH_STORE_BYTES + 1)
    except FileNotFoundError:
        return [], 0
    if len(data) > MAX_MATCH_STORE_BYTES:
        raise ValueError("the saved decisions are too large")
    entries = json.loads(data.decode("utf-8-sig"))
    if not isinstance(entries, list) or not all(isinstance(d, dict) for d in entries):
        raise ValueError("the saved decisions are not a list")
    return entries, int(hashlib.sha256(data).hexdigest()[:12], 16) if entries else 0


def write_match_decisions(path, entries):
    """Replace the saved decisions in one step and return their new version."""
    data = (json.dumps(entries, ensure_ascii=False, indent=1) + "\n").encode("utf-8", "replace")
    if len(data) > MAX_MATCH_STORE_BYTES:
        raise MatchStoreFull("too many saved decisions")
    tmp = "%s.%s.tmp" % (path, secrets.token_hex(4))
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return int(hashlib.sha256(data).hexdigest()[:12], 16) if entries else 0


def note_applied_version(raw, version):
    """Keep which version of the saved decisions the reviewed SBOM was written
    from; None when it was not written from them."""
    path = match_store_path(raw, "_match_applied.json")
    if not path:
        return
    try:
        if version is None:
            os.remove(path)
            return
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"version": version}, fh)
    except FileNotFoundError:
        pass


def applied_version(raw):
    try:
        with open(match_store_path(raw, "_match_applied.json"), "rb") as fh:
            return _as_dict(json.load(fh)).get("version", 0)
    except (OSError, ValueError, TypeError):
        return 0


def match_carry_source(rid, review):
    """The scan an item of rid's review can take decisions from: the most recent
    earlier scan of the same project that saved decisions, as (scan row, saved
    entries). None when there is none. Earlier means before in (time, id) order,
    so two scans from the same second are never each other's source. Only scans
    the server lists (all of them, not just the recent ones) are looked at,
    never a path from the request."""
    rows = list_scans(limit=None)
    me = next((r for r in rows if r["id"] == rid), None)
    if not me or not me.get("project"):
        return None
    mine = (me["generatedAt"], me["id"])
    older = [r for r in rows if r["id"] != rid and not r.get("refused") and r.get("project") == me["project"]
             and (r["generatedAt"], r["id"]) < mine and scan_id_ok(r["id"])]
    for row in sorted(older, key=lambda r: (r["generatedAt"], r["id"]), reverse=True):
        files = match_review_files(row["id"])
        if not files:
            continue
        try:
            with _match_lock(files["store"]):
                entries, _ = read_match_decisions(files["store"])
        except (OSError, ValueError, RecursionError):
            continue
        if any(review.valid(d) and d["decision"] != "later" for d in entries):
            return row, entries
    return None


class _JsonFileCache:
    """JSON objects read from disk, kept while their file is unchanged, which
    means the same inode, size and modification time in nanoseconds. Up to
    `entries` files and `size` bytes of them on disk are kept, the most recently
    used first (the newest is always kept). A file is read under a lock of its
    own, so reading a large one does not hold up another."""

    def __init__(self, entries, size):
        self.entries, self.size = entries, size
        self.lock = threading.Lock()   # guards held and reading, never held over a read
        self.held = OrderedDict()      # path: (signature, document)
        self.reading = {}              # path: the lock of the read under way

    @staticmethod
    def _signature(st):
        return (st.st_ino, st.st_size, st.st_mtime_ns)

    def _kept(self, path):
        sig = self._signature(os.stat(path))
        with self.lock:
            hit = self.held.get(path)
            if not hit or hit[0] != sig:
                return None
            self.held.move_to_end(path)
            return hit[1]

    def get(self, path):
        doc = self._kept(path)
        if doc is not None:
            return doc
        with self.lock:
            gate = self.reading.setdefault(path, threading.Lock())
        with gate:
            try:
                # another request may have read it while this one waited
                doc = self._kept(path)
                if doc is not None:
                    return doc
                with open(path, "rb") as fh:
                    # of the file that is read, not of whatever has the name later
                    sig = self._signature(os.fstat(fh.fileno()))
                    doc = json.load(fh)
                if not isinstance(doc, dict):
                    raise ValueError("not an object")
                with self.lock:
                    self.held.pop(path, None)
                    self.held[path] = (sig, doc)
                    while len(self.held) > 1 and (len(self.held) > self.entries
                                                  or sum(v[0][1] for v in self.held.values()) > self.size):
                        self.held.popitem(last=False)
                return doc
            finally:
                with self.lock:
                    self.reading.pop(path, None)


# The queues, and the texts, which can be large.
_REVIEW_INDEXES = _JsonFileCache(4, 64 * 1024 * 1024)
_REVIEW_TEXTS = _JsonFileCache(2, 160 * 1024 * 1024)


def match_review_files(run_id):
    """The files of a scan's review: raw result, queue, texts and saved
    decisions. None when the scan kept no review data."""
    raw = run_file(run_id, "_vendored_raw.json")
    index = run_file(run_id, "_vendored_review.json")
    if not (raw and os.path.isfile(raw) and index and os.path.isfile(index)):
        return None
    store = match_store_path(raw)
    if not store:
        return None
    return {"raw": raw, "index": index, "texts": run_file(run_id, "_vendored_texts.json"), "store": store}


def _review_items(index):
    return [i for i in _as_list(index.get("items")) if isinstance(i, dict)]


def match_item_view(item, done):
    """An item of the queue with its state, decision and previous decision."""
    return _match_review().item_view(item, done)


def match_done(entries):
    """The saved decisions that count: the complete ones."""
    return [d for d in entries if _match_review().valid(d)]


def match_stored_entries(listed):
    """What is saved of a list of decisions: the known fields of each complete
    one, texts within their limits. Anything else is left out."""
    return [c for c in map(_match_review().clean_decision, listed) if c]


def match_item_views(items, done):
    """Every item of the queue with its state, decision and previous decision."""
    return [match_item_view(i, done) for i in items]


def match_review_numbers(items, done):
    """The counts of the queue and the tabs, which count each item once, by
    its state; counts are the ones the scan detail reports."""
    return {"counts": _match_review().tally(items, done), "tabs": _match_review().state_tabs(items, done)}


def match_carry_numbers(items, previous, entries, source_id):
    """What the decisions of an earlier scan do here: (usable, needs recheck,
    already decided, the entries to carry), given the saved entries."""
    return _match_review().carry_plan(items, previous, match_done(entries), source_id)


def match_apply_reviewed(document, raw, entries):
    """(reviewed SBOM, summary) for the saved entries; the SBOM is None when no
    decision holds for the scan."""
    return _match_review().apply_to_bom(document, raw, match_done(entries))


def match_import_refusal(listed, items, new=None):
    """Why a decisions file cannot be imported ("malformed" or "no_match"), or
    None, and the decisions that would be saved from it (given as `new` when
    the caller has them). With items None only "malformed" is looked for."""
    review = _match_review()
    if review.import_check(listed, None) == "malformed":
        return "malformed", []
    if new is None:
        new = match_stored_entries(listed)
    return review.import_check(listed, items, new), new


def match_review_summary(run_id, files, items, done):
    """The numbers of the queue and whether a reviewed SBOM is there."""
    out = dict(match_review_numbers(items, done), reviewed=None)
    path = run_file(run_id, "_bom.reviewed.json")
    if path and os.path.isfile(path):
        try:
            _, version = read_match_decisions(files["store"])
        except (OSError, ValueError, RecursionError):
            version = None
        out["reviewed"] = {"file": os.path.basename(path), "stale": applied_version(files["raw"]) != version}
    return out


def scanoss_status(run_id):
    """SCANOSS vendored-ID outcome for the UI, read from the vendored SBOM's
    metadata: 'unavailable' (search failed — rate limit / no network / no token),
    'no-match' (ran clean but found nothing vendored), or 'matched'. None when
    vendored identification wasn't run (no vendored artifact)."""
    p = run_file(run_id, "_vendored.cdx.json")
    if not p or not os.path.isfile(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    props = _dicts(_as_dict(data.get("metadata")).get("properties"))
    status = next(
        (x.get("value") for x in props if x.get("name") == "bomlens:scanoss:status"),
        None,
    )
    out = {"status": status, "count": len(_as_list(data.get("components")))}
    # Which match source the scan used, when it used the local database.
    source = run_match_source(run_id)
    if source:
        out["source"] = source
    raw = run_file(run_id, "_vendored_raw.json")
    if raw and os.path.isfile(raw) and _has_matches(raw):
        pages = {}
        for lang, suffix in (("en", "_vendored_review.html"), ("ko", "_vendored_review.ko.html")):
            page = run_file(run_id, suffix)
            if page and os.path.isfile(page):
                pages[lang] = os.path.basename(page)
        data = run_file(run_id, "_vendored_review.json")
        if data and os.path.isfile(data):
            out["reviewData"] = True
        if pages:
            out["review"] = pages
        if pages or out.get("reviewData"):
            store = match_store_path(raw)
            if out.get("reviewData") and store and os.path.isfile(store):
                counts = match_counts(raw, store)
            else:
                applied, counts = applied_match_counts(run_id, raw)
                if not applied:
                    counts = match_counts(raw)
            if counts:
                out["counts"] = counts
    return out


def yocto_vex_summary(run_id):
    """Build-time vulnerability judgements from a Yocto SPDX SBOM (ANALYZE only).

    Written by parse-yocto-spdx.py. The security report lists only what is still
    unresolved, so without these counts the UI cannot tell "this build patched
    12255 CVEs" from "we found nothing" — two very different statements. Absent
    (None) for every non-Yocto scan.
    """
    p = run_file(run_id, "_yocto_vex.json")
    if not p or not os.path.isfile(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None

    def _count(value):
        return value if isinstance(value, int) and value >= 0 else 0

    j = data.get("judgements") if isinstance(data.get("judgements"), dict) else {}
    return {
        "fixed": _count(j.get("fixed")),
        "notAffected": _count(j.get("notAffected")),
        "affected": _count(j.get("affected")),
        "unresolved": _count(data.get("unresolved")),
    }


COMPLETENESS_GRADES = ("complete", "partial", "unreliable")
MAX_COMPLETENESS_REASONS = 20  # reasons carried to the UI
MAX_COMPLETENESS_TEXT = 600    # one sentence (message / fix) in one language


def completeness_summary(run_id):
    """Result completeness the engine wrote (`_completeness.json`), or None.

    The grade and the sentences come from the engine (assess-completeness.sh and
    completeness-reasons.json); the UI never recomputes them, so the screen and
    the reports say the same thing. A file that is absent (an older result), of
    another schemaVersion or malformed gives None, and the UI then shows what it
    showed before. The file is read through run_file (traversal-safe) and every
    string is cut to a short single line: it can be derived from a supplier SBOM.
    """
    p = run_file(run_id, "_completeness.json")
    if not p or not os.path.isfile(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        return None
    grade = data.get("grade")
    if grade not in COMPLETENESS_GRADES:
        return None

    def _text(value, limit):
        # One plain line: control characters (C0, DEL, C1), line and paragraph
        # separators and bidirectional controls become spaces, so text from a
        # supplier's file cannot reorder what is shown.
        return re.sub("[\x00-\x1f\x7f-\x9f\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069]", " ",
                      str(value if value is not None else ""))[:limit]

    def _pair(value):
        v = value if isinstance(value, dict) else {}
        return {"en": _text(v.get("en"), MAX_COMPLETENESS_TEXT),
                "ko": _text(v.get("ko"), MAX_COMPLETENESS_TEXT)}

    label = data.get("gradeLabel") if isinstance(data.get("gradeLabel"), dict) else {}
    reasons = []
    for r in _as_list(data.get("reasons"))[:MAX_COMPLETENESS_REASONS]:
        if not isinstance(r, dict):
            continue
        rgrade = r.get("grade")
        reasons.append({
            "code": _text(r.get("code"), 60),
            "grade": rgrade if rgrade in COMPLETENESS_GRADES else "partial",
            "detail": _text(r.get("detail"), 200),
            "message": _pair(r.get("message")),
            "fix": _pair(r.get("fix")),
        })
    count = data.get("componentCount")
    return {
        "grade": grade,
        "gradeLabel": {"en": _text(label.get("en"), 40), "ko": _text(label.get("ko"), 40)},
        "componentCount": count if isinstance(count, int) and count >= 0 else 0,
        "reasons": reasons,
    }


def completeness_grade(run_id):
    """Only the grade, for the Recent list (None when there is no valid file)."""
    c = completeness_summary(run_id)
    return c["grade"] if c else None


def conformance_summary(run_id):
    """Supplier-SBOM conformance verdict (ANALYZE mode only)."""
    p = run_file(run_id, "_conformance.json")
    if not p or not os.path.isfile(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    # Per-check results drive the conformance / G7 section. The report is ours
    # (validate-sbom.sh), so it is trusted and already bounded, but normalize
    # defensively to a known shape and cap the missing lists.
    checks = []
    for c in (data.get("checks") or []):
        if not isinstance(c, dict):
            continue
        row = {
            "id": str(c.get("id") or ""),
            "label": str(c.get("label") or ""),
            "required": bool(c.get("required")),
            "status": str(c.get("status") or "warn"),
            "detail": str(c.get("detail") or ""),
            "missing": [str(m) for m in (c.get("missing") or [])][:MAX_CONFORMANCE_MISSING],
            "evidence": [str(e) for e in (c.get("evidence") or [])][:MAX_CONFORMANCE_MISSING],
            # G7 checks carry a cluster (metadata/slp/models/dp/infrastructure/sp/
            # kpi) and a data source (auto/inferred/declared/na); base format checks
            # leave these empty. Passed through so the UI can group by cluster and
            # badge how each element was satisfied. Dropped here => dropped from UI.
            "cluster": str(c.get("cluster") or ""),
            "source": str(c.get("source") or ""),
            # The Korean label the registry declares for this element. The JSON
            # contract stays English — that is deliberate and tested — so the
            # translation rides alongside rather than replacing it, and a client
            # rendering in Korean picks it up. Empty for the checks the scripts
            # write themselves, whose labels carry a threshold or a spec version
            # and so cannot be looked up whole.
            "labelKo": str(c.get("label_ko") or ""),
            # The detail line in Korean ("측정할 패키지 없음"), written by the same
            # join that fills label_ko. Without it a Korean reader got a Korean
            # requirement name followed by an English measurement.
            "detailKo": str(c.get("detail_ko") or ""),
            # Why an element is unjudgeable: "not-applicable" means this document
            # holds nothing to measure (an ML-BOM has no packages, so package
            # coverage says nothing about it). validate-sbom.sh sets it and the
            # CLI reports render those rows as N/A; without it here the UI drew
            # them as ordinary warnings and counted them into the mandatory
            # denominator and the "needs a person" tally.
            "naKind": str(c.get("naKind") or ""),
        }
        # Any check can carry a regulatory-crosswalk mapping (validate-sbom.sh
        # joins docker/lib/regulation-crosswalk.json by check id): the named
        # documentation obligations a gap in this check touches. G7 elements map to
        # the AI frameworks; the plain SBOM-format checks map to the CRA/NTIA SBOM
        # baselines. Informational only — it never changes a status. Preserved per
        # check so the UI can show "which regulation does this map to"; omitted when
        # absent.
        regs = [
            {
                "framework": str(r.get("framework") or ""),
                "ref": str(r.get("ref") or ""),
                "basis": str(r.get("basis") or ""),
                # Short display names (validate-sbom.sh joins them from the
                # crosswalk frameworks) so the UI can badge a check row with
                # "BSI TR-03183-2 Section 5.2.2" instead of the framework id.
                "short": str(r.get("short") or r.get("framework") or ""),
                "short_ko": str(r.get("short_ko") or r.get("short") or r.get("framework") or ""),
            }
            for r in (c.get("regulations") or [])
            if isinstance(r, dict)
        ][:MAX_CHECK_REGULATIONS]
        if regs:
            row["regulations"] = regs
        # Components the supplier gave a reason for instead of a version (the
        # versions-needed row of the skt-submission profile). The row can pass
        # while this list is non-empty, and the reviewer still needs to see it.
        # Only the three reasons validate-sbom.sh writes are accepted; omitted
        # when empty, like regulations.
        explained = [
            {"name": str(e.get("name") or ""), "reason": e.get("reason")}
            for e in _as_list(c.get("explained"))
            if isinstance(e, dict) and e.get("reason") in EXPLAINED_REASONS
        ][:MAX_CONFORMANCE_MISSING]
        if explained:
            row["explained"] = explained
        # Fill-in guidance for this element (validate-sbom.sh joins
        # docker/lib/g7-guidance.json by element id): the CycloneDX fragment that
        # would satisfy it, plus a reference link. Runs produced before the
        # guidance registry existed simply carry none, so treat it as optional.
        g = c.get("guidance")
        if isinstance(g, dict):
            snippet = str(g.get("snippet") or "")[:MAX_GUIDANCE_SNIPPET]
            doc_url = str(g.get("docUrl") or "")
            # The URL is rendered into an href; only accept an absolute https one
            # so a malformed report cannot turn it into a javascript: link.
            if not doc_url.startswith("https://"):
                doc_url = ""
            if snippet or doc_url:
                row["guidance"] = {"snippet": snippet, "docUrl": doc_url}
        # What a person has to establish for an element no scan can settle, and for
        # one that is checkable in a form this report cannot see — a signature
        # delivered beside the SBOM rather than inside it. The .md and .html
        # reports have carried these since they existed; the UI could not.
        rg = c.get("reviewGuide")
        if isinstance(rg, dict):
            how = str(rg.get("how") or "")[:MAX_GUIDANCE_SNIPPET]
            how_ko = str(rg.get("how_ko") or "")[:MAX_GUIDANCE_SNIPPET]
            rg_url = str(rg.get("docUrl") or "")
            if not rg_url.startswith("https://"):
                rg_url = ""
            if how or how_ko:
                row["reviewGuide"] = {"how": how, "howKo": how_ko, "docUrl": rg_url}
        checks.append(row)
    # pipelineStepsFailed/pipelineStepsFailedMore: validate-sbom.sh already
    # dedupes, orders, and caps these at MAX_PIPELINE_STEPS ids of
    # MAX_PIPELINE_STEP_LEN chars each, the same numbers this file uses for
    # pipeline_steps_seen above (kept in sync deliberately). Re-applied here
    # anyway, same as every other field in this function -- the report is ours,
    # but an older one predates this field entirely and reads as an absent key,
    # which must default to [] / 0 rather than surfacing as null.
    pipeline_steps_failed = [
        s[:MAX_PIPELINE_STEP_LEN] for s in _as_list(data.get("pipelineStepsFailed")) if isinstance(s, str)
    ][:MAX_PIPELINE_STEPS]
    pipeline_steps_failed_more = data.get("pipelineStepsFailedMore")
    if not isinstance(pipeline_steps_failed_more, int) or pipeline_steps_failed_more < 0:
        pipeline_steps_failed_more = 0
    out = {
        "result": data.get("result", "unknown"),
        "format": data.get("format", ""),
        "checks": checks,
        "pipelineStepsFailed": pipeline_steps_failed,
        "pipelineStepsFailedMore": pipeline_steps_failed_more,
    }
    # Result-quality signals (validate-sbom.sh cdx_signal and siblings). A report
    # from before they existed reads as absent keys, which stay absent so the UI
    # shows no warning rather than a false "empty result".
    signal = _conformance_quality_signal(data)
    if signal:
        out.update(signal)
    # Top-level regulatory crosswalk rollup (AI SBOMs only; validate-sbom.sh omits
    # the key entirely for non-AI SBOMs or when the crosswalk registry is absent).
    # Documentation-preparation view, not a compliance verdict. Surfaced as-is,
    # normalized defensively and capped.
    xwalk = _crosswalk_view(data.get("regulatoryCrosswalk"))
    if xwalk is not None:
        out["regulatoryCrosswalk"] = xwalk
    # The scan mode the submission profile judged this SBOM as, when it relaxed
    # some general rows for a firmware, root filesystem, binary or Yocto build
    # scan. The reviewer needs the basis next to the verdict; only those four
    # modes pass.
    judged = data.get("submissionJudgedAs")
    if judged in ("FIRMWARE", "ROOTFS", "BINARY", "YOCTO"):
        out["submissionJudgedAs"] = judged
    return out


def _conformance_quality_signal(data):
    """Validated copy of the report's emptyResult / softwareComponentCount /
    licenseCoverage fields; only the well-typed ones are returned."""
    out = {}

    def _count(v):
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None

    n = _count(data.get("softwareComponentCount"))
    if n is not None:
        out["softwareComponentCount"] = n
    empty = data.get("emptyResult")
    # Two fields that contradict each other are both untrustworthy; keep neither.
    # Only an empty result with packages counted is a contradiction: the count
    # leaves out what is not measured as a package (the input roots of a
    # merge), so a result that is not empty can count none.
    if isinstance(empty, bool):
        if n is None or not empty or n == 0:
            out["emptyResult"] = empty
        else:
            out.pop("softwareComponentCount", None)
    lc = data.get("licenseCoverage")
    if isinstance(lc, dict):
        declared, total = _count(lc.get("declared")), _count(lc.get("total"))
        pct = lc.get("pct")
        if declared is not None and total is not None and declared <= total:
            if pct is not None and not (
                isinstance(pct, int) and not isinstance(pct, bool) and 0 <= pct <= 100
            ):
                pct = None
            out["licenseCoverage"] = {"declared": declared, "total": total, "pct": pct}
    return out


def _crosswalk_view(xwalk):
    """Normalize a regulatoryCrosswalk object (top-level in _conformance.json and
    _ai-profile.json) to a bounded, known shape, or None when absent/empty.

    Shape: {disclaimer, frameworks:[{id,title,source,total,present,gap,review,
    elements:[{label,status,source,refs:[...]}]}]}. Trusted (our own generator)
    but capped so the SSE/scan payload stays light."""
    if not isinstance(xwalk, dict):
        return None
    frameworks = []
    for fw in (xwalk.get("frameworks") or []):
        if not isinstance(fw, dict):
            continue
        elements = []
        for e in (fw.get("elements") or [])[:MAX_CROSSWALK_ELEMENTS]:
            if not isinstance(e, dict):
                continue
            elements.append({
                "label": str(e.get("label") or ""),
                "status": str(e.get("status") or ""),
                "source": str(e.get("source") or ""),
                "refs": [str(x) for x in (e.get("refs") or [])][:MAX_CROSSWALK_REFS],
            })
        frameworks.append({
            "id": str(fw.get("id") or ""),
            "title": str(fw.get("title") or ""),
            "source": str(fw.get("source") or ""),
            "total": int(fw.get("total") or 0),
            "present": int(fw.get("present") or 0),
            "gap": int(fw.get("gap") or 0),
            "review": int(fw.get("review") or 0),
            # Stated by the report rather than inferred from the other three. A
            # consumer working it out as total - present - gap - review gets the
            # right number and the wrong name for it.
            "failed": int(fw.get("failed") or 0),
            "elements": elements,
        })
        if len(frameworks) >= MAX_CROSSWALK_FRAMEWORKS:
            break
    if not frameworks:
        return None
    return {
        "disclaimer": str(xwalk.get("disclaimer") or ""),
        "frameworks": frameworks,
    }


def ai_profile_summary(run_id):
    """AI compliance profile card summary (AI SBOMs only), read from the run's
    _ai-profile.json (generate-ai-profile.sh re-aggregates the conformance + SBOM
    artifacts; no new scan). Returns a light, card-sized rollup — the big arrays
    (g7.reviewItems, licenseReview.items, crosswalk elements) are dropped here to
    keep the SSE/scan payload small; the full detail lives in the artifact files
    the UI can download. None when no profile exists (i.e. not an AI SBOM)."""
    p = run_file(run_id, "_ai-profile.json")
    if not p or not os.path.isfile(p):
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    g7 = data.get("g7") or {}
    clusters = []
    for cl in (g7.get("clusters") or []):
        if not isinstance(cl, dict):
            continue
        clusters.append({
            "cluster": str(cl.get("cluster") or ""),
            "total": int(cl.get("total") or 0),
            "present": int(cl.get("present") or 0),
            "gap": int(cl.get("gap") or 0),
            "review": int(cl.get("review") or 0),
        })
    lic = data.get("licenseReview") or {}
    xwalk = data.get("regulatoryCrosswalk") or {}
    frameworks = []
    for fw in (xwalk.get("frameworks") or [])[:MAX_CROSSWALK_FRAMEWORKS]:
        if not isinstance(fw, dict):
            continue
        frameworks.append({
            "id": str(fw.get("id") or ""),
            "title": str(fw.get("title") or ""),
            "total": int(fw.get("total") or 0),
            "present": int(fw.get("present") or 0),
            "gap": int(fw.get("gap") or 0),
            "review": int(fw.get("review") or 0),
            # Stated by the report rather than inferred from the other three. A
            # consumer working it out as total - present - gap - review gets the
            # right number and the wrong name for it.
            "failed": int(fw.get("failed") or 0),
        })
    out = {
        "conformanceResult": str(data.get("conformanceResult") or "unknown"),
        "g7": {
            "total": int(g7.get("total") or 0),
            "auto": int(g7.get("auto") or 0),
            "present": int(g7.get("present") or 0),
            "gap": int(g7.get("gap") or 0),
            "review": int(g7.get("review") or 0),
            "clusters": clusters,
        },
        "licenseReview": {
            "total": int(lic.get("total") or 0),
            "behavioral": int(lic.get("behavioral") or 0),
            "nonCommercial": int(lic.get("nonCommercial") or 0),
            "noDerivatives": int(lic.get("noDerivatives") or 0),
            "proprietary": int(lic.get("proprietary") or 0),
        },
        "regulatoryCrosswalk": {
            "disclaimer": str(xwalk.get("disclaimer") or ""),
            "frameworks": frameworks,
        },
    }
    # Model risk assessment (assess-ai-risk.sh verdicts re-aggregated by
    # generate-ai-profile.sh with the registry's summaries/conditions).
    # Guidance, not legal advice — the disclaimer travels with the data.
    # Normalized defensively and capped; omitted on pre-feature profiles.
    assess = data.get("riskAssessment")
    if isinstance(assess, dict):
        raw_counts = assess.get("counts") if isinstance(assess.get("counts"), dict) else {}
        models = []
        for m in (assess.get("models") or [])[:MAX_ASSESS_MODELS]:
            if not isinstance(m, dict):
                continue
            raw_axes = m.get("axes") if isinstance(m.get("axes"), dict) else {}
            models.append({
                "name": str(m.get("name") or ""),
                "version": str(m.get("version") or ""),
                "license": str(m.get("license") or ""),
                "overall": str(m.get("overall") or ""),
                "usageContext": str(m.get("usageContext") or ""),
                # Only the axes actually evaluated for this model (empty-string
                # placeholders in the artifact are dropped).
                "axes": {
                    k: str(raw_axes.get(k))
                    for k in ("license", "security", "datasets")
                    if raw_axes.get(k)
                },
                "reasons": [str(r) for r in (m.get("reasons") or [])][:MAX_ASSESS_REASONS],
                "summary": str(m.get("summary") or ""),
                "summary_ko": str(m.get("summary_ko") or ""),
                "conditions": [
                    {
                        "id": str(cond.get("id") or ""),
                        "label": str(cond.get("label") or ""),
                        "label_ko": str(cond.get("label_ko") or ""),
                    }
                    for cond in (m.get("conditions") or [])
                    if isinstance(cond, dict)
                ][:MAX_ASSESS_CONDITIONS],
                "sourceUrls": [str(u) for u in (m.get("sourceUrls") or [])][:MAX_ASSESS_URLS],
            })
        out["riskAssessment"] = {
            "usageContext": str(assess.get("usageContext") or ""),
            "disclaimer": str(assess.get("disclaimer") or ""),
            "disclaimer_ko": str(assess.get("disclaimer_ko") or ""),
            "counts": {
                k: int(raw_counts.get(k) or 0)
                for k in ("ok", "conditional", "caution", "review")
            },
            "models": models,
        }
    return out


def _max_severity(security):
    """Highest severity with a non-zero count in a security summary, else None."""
    if not security:
        return None
    for s in SEVERITY_ORDER:
        if security.get(s, 0) > 0:
            return s
    return None


SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def running_scans():
    """Scans running now, newest first: id, project, version and start time.
    Read-only. Another tab joins one through GET /scan-attach?id=. A scan
    whose stream has sent its done event has stopped and is not listed, even
    while it still holds its folder for the cleanup that follows."""
    with _scan_lock:
        rows = [
            {"id": rid, **_scan_started.get(rid, {"project": rid, "version": "", "startedAt": 0})}
            for rid in _scan_active
            if not (rid in _scan_streams and _scan_streams[rid].ended_at is not None)
        ]
        for stale in [k for k in _scan_started if k not in _scan_active]:
            del _scan_started[stale]
        # The new-scan screen polls this, so ended streams are released here too.
        _prune_scan_streams()
    rows.sort(key=lambda r: r.get("startedAt", 0), reverse=True)
    return rows


def list_scans(limit=RECENT_SCANS_CAP):
    """Past scans in OUTPUT_DIR, newest first. Each scan is a run folder
    OUTPUT_DIR/<run_id>/ holding one *_bom.json (the id is the folder name); the
    legacy flat OUTPUT_DIR/{prefix}_bom.json layout is still listed too (id is the
    prefix), so pre-upgrade scans don't disappear. The real project/version come
    from the SBOM's metadata.component. Local files only; no account, no db."""
    # (mtime_ns, row): ordered by the full-precision stamp, not the whole
    # seconds of generatedAt. A run of scans finishing within one second all
    # share a generatedAt, and the newest of them must still come first and
    # stay inside the cap rather than fall wherever the directory order puts it.
    scans = []
    seen_slots = set()
    if not os.path.isdir(OUTPUT_DIR):
        return scans

    def add_scan(run_id, bom_path):
        bom_sig = _stat_sig(bom_path)
        if bom_sig is None:
            return
        # The row also reads the .scanmeta.json sidecar (inputSource below) and
        # _security.json (maxSeverity, via security_summary below), and both
        # can be written after the BOM's own last write -- a scan in progress
        # is listed here too (list_scans walks the whole OUTPUT_DIR, not just
        # finished runs), and Trivy finishes after the BOM's enrichment steps
        # are already done, so a request landing in that gap would otherwise
        # cache maxSeverity:null and never see the real verdict once it
        # arrives, since nothing else is expected to touch the BOM again.
        d = run_dir(run_id)
        meta_sig = _stat_sig(os.path.join(d, SCANMETA_NAME)) if d else None
        sec_path = run_file(run_id, "_security.json")
        sec_sig = _stat_sig(sec_path) if sec_path else None
        # The completeness file is written by the same finishing steps, so a row
        # cached before it landed must not outlive it.
        cmp_path = run_file(run_id, "_completeness.json")
        cmp_sig = _stat_sig(cmp_path) if cmp_path else None
        # Keyed by (run_id, bom_path), not run_id alone: the legacy flat layout
        # (OUTPUT_DIR/foo_1.0_bom.json) and the run-subfolder layout
        # (OUTPUT_DIR/foo_1.0/foo_1.0_bom.json) can both exist for the same id
        # at once, and list_scans() lists both -- a run_id-only key would let
        # one overwrite the other's cache slot and serve its row instead.
        # The mode recorded for this SBOM (outside the run folder) decides which
        # of its marks count, and is recorded when the scan ends, after the
        # BOM's last write: a row cached before then must not outlive it.
        rec_mode = _scan_mode(run_id, bom_path)
        cache_key = (bom_sig, meta_sig, sec_sig, cmp_sig, rec_mode)
        cache_slot = (run_id, bom_path)
        seen_slots.add(cache_slot)
        with _scans_cache_lock:
            cached = _scans_cache.get(cache_slot)
        if cached is not None and cached[0] == cache_key:
            # The cached dict itself, not a copy: cheap, but only safe because
            # nothing downstream ever mutates a row. Keep it that way.
            scans.append((bom_sig[0], cached[1]))
            return
        try:
            with open(bom_path) as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return
        # An untrusted (ANALYZE) SBOM can hold anything in components[]; read it as
        # sbom_summary does, so that one poisoned scan folder can't crash the whole
        # Recent list (list_scans walks every scan in OUTPUT_DIR) and the counts
        # agree.
        # A project of a source tree is not a package: what it holds is.
        if isinstance(data, dict):
            _set_aside_untrusted_marks(data, _untrusted_marks(run_id, bom_path))
        comps = _sound_components(data)
        meta = _as_dict(_as_dict(data.get("metadata")).get("component"))
        # A spec-shaped AI SBOM names the model as the document's own component
        # and lists only its datasets under components[]. Reading that array
        # alone, this list would neither recognise the scan as an AI one nor
        # count the model, and would disagree with the count sbom_summary shows
        # on the scan's own page. Fold a model root, or a dataset root a
        # collector marked, in by the same rule as sbom_summary (_is_root_row):
        # every other root is the scanned project itself, which is not one of
        # its own components and stays out. The root comes first, once by
        # bom-ref, and what it holds is listed after it, as sbom_summary lists
        # them.
        root_row = _is_root_row(meta)
        if root_row:
            comps = [meta] + comps
        # Nested models and datasets are counted as sbom_summary counts them.
        comps = _packages_with_nested_ai(data, comps, root_row)
        # AI usage items are not packages and do not make this an AI model
        # scan; leave them out exactly as sbom_summary does.
        comps = [c for c in comps if not _is_ai_usage(c)]
        # Nor is the scanned image, binary or firmware one of its own packages.
        scan_target = _scan_target(data)
        comps = [c for c in comps if not _is_scan_target(c)]
        comp_count = _software_count(comps)
        # The OWASP AIBOM generator names the root metadata.component after its
        # job id (job-<timestamp>), which is meaningless in the Recent list. For
        # AI scans, label by the model component instead.
        model = next(
            (c for c in comps if c.get("type") == "machine-learning-model"), None
        )
        if model:
            project = model.get("name") or run_id
            version = model.get("version") or ""
        else:
            project = meta.get("name") or run_id
            version = meta.get("version") or ""
        row = {
            "id": run_id,
            "project": project,
            "version": version,
            "components": comp_count,
            "maxSeverity": _max_severity(security_summary(run_id)),
            "isAiScan": any(c.get("type") == "machine-learning-model" for c in comps),
            # CycloneDX root component type — lets the Recent list label the scan
            # honestly (application/firmware/container/operating-system/data),
            # straight from what the SBOM declares.
            "componentType": meta.get("type") or _as_dict(scan_target).get("type"),
            # What the scan was actually pointed at, from the run-folder sidecar.
            # The root component type alone cannot tell an analyzed supplier SBOM
            # from a source scan: both end up as "application", so a submitted
            # SBOM was labelled Source. None for a pre-sidecar scan, where the
            # type falls back to the component type as before.
            "inputSource": (scanmeta(run_id) or {}).get("source"),
            # False when no scan on this computer recorded this SBOM's mode: a
            # result folder copied in, read as received (_scan_mode).
            "modeRecorded": rec_mode is not None,
            "generatedAt": bom_sig[0] // 1_000_000_000,
            # Grade only (complete / partial / unreliable); None when the scan
            # has no completeness file.
            "completeness": completeness_grade(run_id),
        }
        scans.append((bom_sig[0], row))
        with _scans_cache_lock:
            _scans_cache[cache_slot] = (cache_key, row)

    def add_refused(run_id):
        """A run stopped by a refused declaration: listed so it can be reopened,
        with no component count or severity (it produced no SBOM)."""
        hit = refused_scan_meta(run_id)
        if hit is None:
            return
        meta, refused = hit
        sig = _stat_sig(run_file(run_id, "_bom.refused.json"))
        if sig is None:
            return
        scans.append((sig[0], {
            "id": run_id,
            "project": str(meta.get("project") or run_id),
            "version": str(meta.get("version") or ""),
            "components": 0,
            "maxSeverity": None,
            "isAiScan": False,
            "componentType": None,
            "inputSource": meta.get("source"),
            "generatedAt": sig[0] // 1_000_000_000,
            "refused": True,
        }))

    for entry in os.listdir(OUTPUT_DIR):
        if entry.startswith("."):  # .uploads and other dotfiles are not scans
            continue
        full = os.path.join(OUTPUT_DIR, entry)
        if os.path.isdir(full):
            # New layout: a per-run subfolder; find its (unique) *_bom.json.
            d = run_dir(entry)
            if not d or not os.path.isdir(d):
                continue
            boms = sorted(glob.glob(os.path.join(d, "*_bom.json")))
            if boms:
                add_scan(entry, boms[0])
            else:
                add_refused(entry)
        elif os.path.isfile(full) and entry.endswith("_bom.json"):
            # Legacy flat layout: id is the {prefix}.
            add_scan(entry[: -len("_bom.json")], full)

    scans.extend(
        (row["generatedAt"] * 1_000_000_000, row)
        for row in list_cancelled_scans({row["id"] for _, row in scans})
    )
    scans.sort(key=lambda pair: pair[0], reverse=True)
    scans = [row for _, row in scans]
    # Drop any cache slot this walk did not encounter -- a scan removed
    # outside the UI (rm -rf on the output folder) has no /scan-delete call
    # to purge its slot otherwise, and it would sit in _scans_cache forever.
    with _scans_cache_lock:
        for slot in [k for k in _scans_cache if k not in seen_slots]:
            del _scans_cache[slot]
    return scans if limit is None else scans[:limit]


def _public_scan_config(meta):
    """The sidecar as the browser's `scanConfig`: the settings only. The outcome
    fields the diagnostics summary reads (mode, ok, errorMessage) stay
    server-side."""
    if not isinstance(meta, dict):
        return meta
    return {k: v for k, v in meta.items()
            if k not in ("mode", "ok", "errorMessage", "errorCode", "declarationRefused")}


def refused_scan_meta(run_id):
    """The saved refusal of a run whose declaration file was refused, or None.
    Needs both the sidecar's record and the kept _bom.refused.json."""
    meta = scanmeta(run_id) or {}
    refused = meta.get("declarationRefused")
    if not isinstance(refused, dict) or not run_file(run_id, "_bom.refused.json"):
        return None
    p = run_file(run_id, "_bom.refused.json")
    if not os.path.isfile(p):
        return None
    reasons = [str(r)[:300] for r in _as_list(refused.get("reasons")) if isinstance(r, str)]
    return meta, {"file": os.path.basename(p), "reasons": reasons[:MAX_DECLARED_REASONS]}


def scan_detail(run_id):
    """A past scan as a done-event payload (its own artifacts only)."""
    sbom = sbom_summary(run_id)
    if sbom is None:
        # A run stopped by a refused declaration has no _bom.json; reopen it
        # as the failed scan it was, so the refusal and its file stay reachable.
        hit = refused_scan_meta(run_id)
        if hit is None:
            return None
        meta, refused = hit
        return {
            "ok": False,
            "mode": None,
            "id": run_id,
            "results": list_results(run_id),
            "sbom": None,
            "security": None,
            "conformance": None,
            # The header names the project from here, since there is no SBOM;
            # a sidecar without the name falls back to the run folder's.
            "scanConfig": {"project": run_id, "version": "", **_public_scan_config(meta)},
            "scanWarnings": meta.get("warnings") or [],
            "errorMessage": meta.get("errorMessage"),
            # The sidecar key stays `errorCode` (older runs wrote it); the
            # payload field is `code`, like the stream's error and done events.
            "code": meta.get("errorCode"),
            "declarationRefused": refused,
        }
    return {
        "ok": True,
        "mode": None,
        "id": run_id,
        "results": list_results(run_id),
        "sbom": sbom,
        "security": security_summary(run_id),
        "conformance": conformance_summary(run_id),
        # What the engine wrote about how complete the result is; None for a
        # result without the file. Paired with the done-event payload below.
        "completeness": completeness_summary(run_id),
        # Yocto build-time VEX counts (Yocto SPDX input only); None otherwise.
        "yoctoVex": yocto_vex_summary(run_id),
        # AI compliance profile card (AI SBOMs only); None otherwise. Paired with
        # the done-event payload below — keep both in sync.
        "aiProfile": ai_profile_summary(run_id),
        # The SPDX 3.0.1 AI document's check (AI scans only); None otherwise.
        # Paired with the done-event payload below — keep both in sync.
        "spdx3": spdx3_summary(run_id),
        "scanoss": scanoss_status(run_id),
        # How the scan was launched (source + toggles), saved as a sidecar so the
        # UI can offer "re-scan with the same settings". None for pre-feature
        # scans that have no sidecar.
        "scanConfig": _public_scan_config(scanmeta(run_id)),
        # Warnings the scan emitted, recovered from the same sidecar so a
        # re-opened result says what a live one said.
        "scanWarnings": (scanmeta(run_id) or {}).get("warnings") or [],
        # False for a result folder no scan on this computer recorded the mode
        # of (copied in): its SBOM is read as received. Paired with the
        # done-event payload below.
        "modeRecorded": _mode_recorded(run_id),
    }


# --------------------------------------------------------------------------
# Diagnostics summary ("Report a problem")
#
# A short, plain-text summary a user reviews on screen and then pastes into an
# issue. Built ONLY from the fields listed below (an allowlist, not a filter over
# whatever a scan happened to record): tool/image versions, the container engine
# kind, the scan mode and non-secret options, the outcome per stage, and the
# collected [WARN]/[ERROR] text. It never carries source contents, the scanned
# path or URL, the project name, tokens, or a raw log. Free-text values are
# additionally masked by _redact_diagnostic_text (home-directory user names and
# credential-shaped text); that is a best-effort mask, so the panel tells the
# user to read the text before pasting it.
# --------------------------------------------------------------------------
_DIAG_OPTION_KEYS = (
    "notice", "security", "deepLicense", "identifyVendored", "matchPartial", "resolveModels",
    "byteStable", "deepCve", "reachability", "analyzeCpeIndex",
)
# Input kinds the server itself dispatches on. Anything else in a recorded scan
# (the value comes from the request) is shown as "other".
_DIAG_SOURCES = frozenset((
    "current-dir", "rootfs-dir", "scan-target-src", "yocto-build-dir",
    "docker-image", "git-url", "zip-upload", "package-upload", "sbom-upload",
    "firmware-upload", "model-upload", "ai-model", "ai-declare",
))
_DIAG_WORD_RE = re.compile(r"[A-Za-z0-9_.-]{1,40}")
# One warning or error line in the summary is cut here, so a single runaway line
# cannot make the summary (and the text box that shows it) huge.
_DIAG_LINE_MAX_CHARS = 300
_DIAG_ENGINE_TIMEOUT = 5
_DIAG_ENGINE_CACHE_SECONDS = 60


def _diag_image(ref, default):
    """An image reference for the summary. A reference that differs from the
    built-in default was set through the environment and can name an internal
    registry host, so only its tag and digest are kept."""
    if ref == default:
        return ref
    digest = ref.partition("@")[2]
    name = ref.partition("@")[0]
    tag = name.rpartition(":")[2] if ":" in name.rpartition("/")[2] else ""
    out = "<custom image>"
    if tag:
        out += ":" + tag
    if digest:
        out += "@" + digest
    return out


def _diag_clip(line):
    line = str(line)
    if len(line) > _DIAG_LINE_MAX_CHARS:
        return line[:_DIAG_LINE_MAX_CHARS - 3] + "..."
    return line


_diag_engine_cache = [0.0, ""]


def _diag_engine():
    """Cached for a minute, but only a real answer: `docker info` is a
    subprocess call and the summary is fetched each time a result screen is
    shown, while a transient failure must not stick."""
    now = time.monotonic()
    if _diag_engine_cache[1] and now - _diag_engine_cache[0] < _DIAG_ENGINE_CACHE_SECONDS:
        return _diag_engine_cache[1]
    value, answered = _diag_engine_probe()
    if answered:
        _diag_engine_cache[0], _diag_engine_cache[1] = now, value
    return value


def _diag_engine_probe():
    """(text, answered). The engine kind via the mounted socket. Only the server
    version, OS name, OS type and architecture are read: `docker info` also
    reports the engine's host name, which can contain a person's name, so it is
    not asked."""
    if not docker_cli_present():
        return "docker CLI not present in this image", False
    if not docker_capable():
        return "engine socket not mounted", False
    try:
        # Tab-separated: an OperatingSystem value can contain a "|".
        r = subprocess.run(
            ["docker", "info", "--format",
             "{{.ServerVersion}}\t{{.OperatingSystem}}\t{{.OSType}}\t{{.Architecture}}"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=_DIAG_ENGINE_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError):
        return "engine did not answer", False
    if r.returncode != 0:
        return "engine did not answer", False
    parts = r.stdout.decode("utf-8", "replace").strip().split("\t")
    if len(parts) != 4:
        return "engine did not answer", False
    return "server %s, %s (%s/%s)" % tuple(p.strip() for p in parts), True


_diag_sbom_cache = {}


def _diag_sbom_facts(run_id):
    """(component count, failed pipeline steps) for a run, or None without a
    readable BOM. Reads only what the summary needs instead of building the
    whole result summary, and remembers the answer per file version."""
    p = run_file(run_id, "_bom.json")
    if not p or not os.path.isfile(p):
        return None
    try:
        st = os.stat(p)
        # The recorded mode decides which marks count (_untrusted_marks).
        key = (p, st.st_mtime_ns, st.st_size, _scan_mode(run_id, p))
        if key in _diag_sbom_cache:
            return _diag_sbom_cache[key]
        with open(p) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    # Same package count as sbom_summary: what a source project holds, not the
    # project, and AI usage items are not components.
    if isinstance(data, dict):
        _set_aside_untrusted_marks(data, _untrusted_marks(run_id, p))
    top = _dicts(_as_dict(data).get("components"))
    meta = _as_dict(data.get("metadata"))
    root = _as_dict(meta.get("component"))
    if _is_root_row(root):
        # The root first, once by bom-ref, as sbom_summary lists it.
        comps = _source_packages([root] + top, root_first=True)
    else:
        comps = _source_packages(top)
    count = _software_count([c for c in comps if not _is_ai_usage(c)])
    steps = []
    for prop in _dicts(meta.get("properties")):
        v = prop.get("value")
        if prop.get("name") == "bomlens:pipeline-step-failed" and isinstance(v, str) \
                and v and v[:MAX_PIPELINE_STEP_LEN] not in steps:
            steps.append(v[:MAX_PIPELINE_STEP_LEN])
    if len(_diag_sbom_cache) > 32:
        _diag_sbom_cache.clear()
    _diag_sbom_cache[key] = (count, steps)
    return count, steps


def _redact_diagnostic_text(text):
    """Home-directory user names plus credential-shaped text. Long hex/base64
    runs are left alone on purpose: image digests and commit ids are not
    credentials and are what a maintainer needs to see."""
    # Home-directory names first, so the credential masks do not swallow a
    # whole path and leave a marker-less gap.
    text = str(text)
    for rx in _USER_PATH_RES:
        text = rx.sub(lambda m: m.group(1) + "***", text)
    return _mask_credentials(text)


def build_diagnostics(run_id=None, error=None):
    """The diagnostics summary as text, or None for a malformed run id.

    `run_id` is optional: without it (a scan that failed before it had a run
    folder) only the environment section is produced, plus `error` when given:
    the failure text the browser already shows for such a scan. It is masked and
    capped like every other line, and ignored when a run id is present (the run's
    own recorded error is used then)."""
    if run_id is not None and not scan_id_ok(run_id):
        return None
    lines = [
        "BomLens diagnostics",
        "app version: %s" % (os.environ.get("BOMLENS_VERSION") or "unknown"),
        "scanner image: %s" % _diag_image(
            SCANNER_IMAGE, "ghcr.io/sktelecom/bomlens:latest"),
        "firmware image: %s" % _diag_image(
            FIRMWARE_IMAGE, "ghcr.io/sktelecom/bomlens-firmware:latest"),
        "aibom image: %s" % _diag_image(
            AIBOM_IMAGE, "ghcr.io/sktelecom/bomlens-aibom:latest"),
        "deep-cve image: %s" % _diag_image(
            DEEP_CVE_IMAGE, "ghcr.io/sktelecom/bomlens-deep-cve:latest"),
        "container engine: %s" % _diag_engine(),
    ]
    if not run_id and error:
        lines.append("error:")
        lines.extend("  " + _diag_clip(ln)
                     for ln in str(error)[:_SCAN_ERROR_MAX_CHARS].splitlines())
    meta = scanmeta(run_id) if run_id else None
    if run_id and meta is None:
        lines.append("scan: no record found for this id")
    if meta:
        src = meta.get("source")
        lines.append("input: %s" % (src if src in _DIAG_SOURCES else "other"))
        mode = meta.get("mode")
        lines.append("mode: %s" % (
            mode if isinstance(mode, str) and _DIAG_WORD_RE.fullmatch(mode) else "unknown"))
        opts = ["%s=%s" % (k, "on" if meta.get(k) else "off")
                for k in _DIAG_OPTION_KEYS if k in meta]
        lines.append("options: %s" % (", ".join(opts) or "none recorded"))
        prof = meta.get("conformanceProfile")
        if isinstance(prof, str) and _DIAG_WORD_RE.fullmatch(prof):
            lines.append("conformance profile: %s" % prof)
        if "ok" in meta:
            lines.append("outcome: %s" % ("succeeded" if meta["ok"] else "failed"))
        stages = []
        facts = _diag_sbom_facts(run_id)
        if facts is not None:
            count, failed = facts
            stages.append("sbom generated: %d components" % count)
            stages.append("pipeline steps failed: %s" % (", ".join(failed) or "none"))
        else:
            stages.append("sbom generated: no")
        kinds = []
        for f in list_results(run_id):
            name = f["name"]
            for suf in ARTIFACT_SUFFIXES:
                if name.endswith(suf):
                    kinds.append(suf.lstrip("_"))
                    break
        stages.append("artifacts: %s" % (", ".join(kinds) or "none"))
        lines.append("stages:")
        lines.extend("  - " + s for s in stages)
        if meta.get("errorMessage"):
            lines.append("error:")
            lines.extend("  " + _diag_clip(ln)
                         for ln in str(meta["errorMessage"]).splitlines())
        warns = [w for w in _as_list(meta.get("warnings")) if isinstance(w, str)]
        lines.append("warnings: %s" % (len(warns) or "none"))
        lines.extend("  " + _diag_clip(w) for w in warns[:MAX_SCAN_WARNINGS])
    return _redact_diagnostic_text("\n".join(lines)) + "\n"


# --------------------------------------------------------------------------
# Upload handling
# --------------------------------------------------------------------------
def upload_token_dir(token):
    """Resolve UPLOAD_DIR/<token> for a well-formed token only, traversal-safe."""
    if not re.fullmatch(r"[0-9a-f]{32}", token or ""):
        return None
    base = os.path.realpath(os.path.join(UPLOAD_DIR, token))
    if not base.startswith(os.path.realpath(UPLOAD_DIR) + os.sep):
        return None
    return base


def resolve_upload(token):
    """Return the single uploaded file inside UPLOAD_DIR/<token>, traversal-safe."""
    base = upload_token_dir(token)
    if base is None:
        return None
    if not os.path.isdir(base):
        return None
    for name in os.listdir(base):
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return None


# A token a scan launch is CURRENTLY reading from is always removed in that
# scan's own `finally` block (above) the moment it ends, so it never needs a
# TTL. What has no other cleanup path is a token nobody ever launched a scan
# with -- the user uploaded a file, then closed the tab, picked a different
# file, or never clicked scan at all. UPLOAD_TTL_HOURS is generous on purpose:
# the only cost of leaving an abandoned upload around too long is disk space,
# while sweeping something too early -- if the "active" tracking below ever
# missed a case -- would delete a file mid-scan.
def _upload_ttl_seconds():
    """Hours from SBOM_UPLOAD_TTL_HOURS, clamped to at least 1 -- an empty,
    non-numeric, zero or negative value falls back to the 24h default rather
    than sweeping everything on the next call (0h) or crashing the server at
    import (a bad int())."""
    try:
        hours = int(os.environ.get("SBOM_UPLOAD_TTL_HOURS", "24"))
    except ValueError:
        hours = 24
    return max(hours, 1) * 3600


UPLOAD_TTL_SECONDS = _upload_ttl_seconds()
# Only entries shaped like something THIS server creates under UPLOAD_DIR are
# ever swept: a 32-hex upload token, or a "git-"+16-hex clone scratch dir
# (POST /scan-stream's git-url path, cleaned up in the same finally block as
# uploads but included here too as a safety net for an abnormal exit; also
# registered in _active_upload_tokens for the same reason a token is, so a
# clone that outlives the TTL is not deleted out from under a running scan).
# fullmatch, not match+$: match()+"$" still accepts a trailing newline.
#
# Deliberately out of scope: .srccopy/srccopy-<16hex> (new_source_copy_dir, the
# deep-copy and --exclude scratch dir; .srccopy-<16hex> before) lives under
# OUTPUT_DIR, not UPLOAD_DIR, so this sweep
# never walks into it at all -- it has no TTL of its own, only the same
# finally-block rmtree every cleanup_dir here relies on, so a process that
# dies mid-scan can leave a full source-tree copy behind permanently. Not
# folded into this sweep: reusing UPLOAD_TTL_SECONDS to walk OUTPUT_DIR
# itself would put every real scan's own output folder one regex mismatch
# away from the same delete path this function uses, which is a bigger risk
# than the leak it would fix.
_UPLOAD_ENTRY_RE = re.compile(r"(?:[0-9a-f]{32}|git-[0-9a-f]{16})")
_UPLOAD_SWEEP_INTERVAL_SECONDS = 300  # don't walk UPLOAD_DIR more than every 5 min
_upload_sweep_lock = threading.Lock()
_last_upload_sweep = 0.0


def _sweep_stale_uploads(now=None):
    """Remove UPLOAD_DIR entries older than the TTL that no active scan owns.

    Lazy rather than a background thread: this server is normally a single UI
    session's lifetime, not a long-running daemon, so a sweep triggered by
    real traffic (an upload, a /scans poll) is enough -- an idle process
    burns no cycles on a timer nobody is watching. Throttled so a burst of
    polling doesn't turn every request into a directory walk.

    Best-effort per entry, like the rest of this server's housekeeping
    (write_scanmeta, the SSE finally block's rmtree calls): a listing failure
    is fatal to this call (nothing to sweep), but one entry vanishing or
    becoming unreadable mid-loop must not abort the rest, and must not reset
    the shared throttle for another 5 minutes -- since the caller here is
    GET /scans and POST /upload, a request a user is actively waiting on, not
    a background job.
    """
    global _last_upload_sweep
    now = time.time() if now is None else now
    with _upload_sweep_lock:
        if now - _last_upload_sweep < _UPLOAD_SWEEP_INTERVAL_SECONDS:
            return
        _last_upload_sweep = now
    try:
        names = os.listdir(UPLOAD_DIR)
    except OSError:
        return  # UPLOAD_DIR missing/unreadable; nothing to sweep
    for name in names:
        if not _UPLOAD_ENTRY_RE.fullmatch(name):
            continue
        full = os.path.join(UPLOAD_DIR, name)
        try:
            if not os.path.isdir(full) or (now - os.path.getmtime(full)) <= UPLOAD_TTL_SECONDS:
                continue
            # Check-and-claim atomically under _scan_lock -- the same lock a
            # scan takes to add its token to _active_upload_tokens -- rather
            # than checking then releasing the lock before deleting: without
            # this, a scan could claim the token in the gap between "found
            # inactive" and "deleted", and lose the directory it just started
            # reading. The rename is the hand-off point: it makes `name` stop
            # matching _UPLOAD_ENTRY_RE and stop resolving via
            # upload_token_dir(), so either this sweep wins (a concurrent
            # claim then fails with a normal "uploaded file not found") or
            # the claim's `_active_upload_tokens.add()` happens first and
            # this check below sees it active and backs off -- never both.
            renamed = full + ".gone-" + secrets.token_hex(4)
            with _scan_lock:
                if name in _active_upload_tokens:
                    continue
                os.rename(full, renamed)
        except OSError:
            continue  # this entry only; one vanished/unreadable path must not
                       # abort the sweep (or reset the throttle) for the rest
        shutil.rmtree(renamed, ignore_errors=True)


def _parse_boundary(content_type):
    m = re.search(r"boundary=([^;]+)", content_type or "")
    if not m:
        return None
    b = m.group(1).strip().strip('"')
    return b.encode("latin-1") if b else None


def extract_file_part(rfile, length, boundary, dest_path):
    """Stream the single `file` part of a multipart body to dest_path.

    One pass, bounded memory (the pending window never exceeds ~64 KB + the
    boundary length). Returns the original client filename. Raises ValueError on
    a malformed body."""
    delim = b"--" + boundary
    remaining = length

    def read_chunk(n):
        nonlocal remaining
        n = min(n, remaining)
        if n <= 0:
            return b""
        d = rfile.read(n)
        remaining -= len(d)
        return d

    # Accumulate until we have the FILE part's header terminator. Other parts
    # (e.g. a text "kind" field) may precede it, so locate `filename=` first,
    # then the \r\n\r\n that closes that part's headers.
    buf = b""
    header_blob = rest = None
    while True:
        fpos = buf.find(b"filename=")
        if fpos != -1:
            term = buf.find(b"\r\n\r\n", fpos)
            if term != -1:
                header_blob = buf[:term]
                rest = buf[term + 4:]
                break
        chunk = read_chunk(8192)
        if not chunk:
            raise ValueError("no file part found")
        buf += chunk
        if len(buf) > (1 << 20):  # 1 MB of headers = abuse
            raise ValueError("multipart headers too large")

    fm = re.search(rb'filename="([^"]*)"', header_blob)
    filename = (fm.group(1).decode("utf-8", "replace") if fm else "upload.bin")

    closing = b"\r\n" + delim
    pending = rest
    with open(dest_path, "wb") as f:
        while True:
            idx = pending.find(closing)
            if idx != -1:
                f.write(pending[:idx])
                return filename
            # Flush all but a tail that might hold a partial boundary.
            if len(pending) > len(closing):
                safe = len(pending) - len(closing)
                f.write(pending[:safe])
                pending = pending[safe:]
            chunk = read_chunk(65536)
            if not chunk:
                f.write(pending)  # malformed; flush what we have
                return filename
            pending += chunk


# Characters Windows forbids in a filename/path component, plus backslash.
# zipfile.namelist() always reports members with forward slashes (the ZIP
# spec's own separator), so a member's zip-internal path never contains a
# backslash on its own -- but nothing stops a member's NAME (a path
# component between slashes) from containing one: extracting on Linux
# treats it as a literal character, not a separator, so "..\\evil.txt" is
# one harmless-looking filename here. It only becomes dangerous once this
# tree is bind-mounted back onto a Windows host: verified end to end in this
# session that Docker Desktop's Windows file-sharing silently DROPS these
# characters rather than rejecting them, so two differently-named members
# (e.g. "a:b.txt" and "ab.txt") can collide onto the same Windows filename
# -- and instead of one cleanly overwriting the other, the host-visible file
# ends up holding both members' content APPENDED together, silently, with
# no error anywhere in the pipeline.
_WINDOWS_ILLEGAL_PATH_CHARS = re.compile(r'[<>:"|?*\\\x00-\x1f]')


def safe_extract_zip(zip_path, dest_dir):
    """Extract a zip, rejecting absolute/traversal members (zip-slip) and
    members whose name would collide once this tree reaches a Windows host."""
    dest_real = os.path.realpath(dest_dir)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            target = os.path.realpath(os.path.join(dest_dir, member))
            if target != dest_real and not target.startswith(dest_real + os.sep):
                raise ValueError("unsafe path in archive: %s" % member)
            if _WINDOWS_ILLEGAL_PATH_CHARS.search(member):
                raise ValueError(
                    "archive member name is not Windows-safe: %s "
                    "(contains a character Windows forbids in a path)" % member
                )
        zf.extractall(dest_dir)


class PrepareInputError(Exception):
    """A scan input that could not be prepared (an archive that was refused or
    failed to extract, a clone that failed): `message` is the text the scan
    fails with, `key` the translation key for it (a failed clone), or None."""

    def __init__(self, message, key=None):
        super().__init__(message)
        self.message = message
        self.key = key


def extract_upload_archive(archive, dest, zip_only=False):
    """Extract an uploaded source archive (zip or tarball) into `dest`, with the
    checks the scan has always made: no absolute or traversal member, no member
    name Windows forbids, and for a tarball no link member leading out of the
    tree. A .zip (or any file with `zip_only`, a wheel) is read as a zip,
    anything else by tar. Raises PrepareInputError with the message the scan
    fails with.

    Runs where prepare_scan_input puts it: in a container of its own without
    the engine socket while this server holds it, otherwise here."""
    try:
        if zip_only or archive.lower().endswith((".zip",)):
            safe_extract_zip(archive, dest)
            return
        # tarballs: shell out to tar (present in the image), traversal-guarded
        listing = subprocess.run(["tar", "-tf", archive], stdout=subprocess.PIPE, text=True)
        if re.search(r"(^|\n)(/|.*\.\.(/|$))", listing.stdout or ""):
            raise PrepareInputError("unsafe path in archive")
        # Same Windows-safety check as safe_extract_zip: a tar member name can
        # carry a character Windows forbids in a path (backslash, colon, ...)
        # without tripping the POSIX-style traversal check above.
        bad = next((ln for ln in (listing.stdout or "").splitlines()
                    if _WINDOWS_ILLEGAL_PATH_CHARS.search(ln)), None)
        if bad is not None:
            raise PrepareInputError("archive member name is not Windows-safe: %s" % bad)
        # Reject a symlink/hardlink member whose target escapes the extraction
        # dir (a link "evil -> /etc" followed by "evil/x" writes through the
        # link). The name guard above misses these because the member names
        # themselves are benign; the verbose listing exposes the target, as
        # "name -> target" for a symbolic link and "name link to target" for a
        # hard link. -P lists each target as written: without it tar shows a
        # hard link's target with a leading / or ../ already removed.
        vlist = subprocess.run(["tar", "-tvPf", archive], stdout=subprocess.PIPE, text=True)
        for ln in (vlist.stdout or "").splitlines():
            for sep in (" -> ", " link to "):
                if sep in ln:
                    tgt = ln.split(sep, 1)[1].strip()
                    if tgt.startswith("/") or ".." in tgt.split("/"):
                        raise PrepareInputError("unsafe link in archive")
        subprocess.run(["tar", "-C", dest, "--no-same-owner", "-xf", archive], check=True)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        raise PrepareInputError("archive extraction failed: %s" % exc)


def clone_repository(clone_url, dest, git_ref, log):
    """`git clone` the repository into `dest` (shallow, one branch; a ref that
    is not a branch or tag is retried as a full clone and a checkout, as the
    CLI's --branch does). `log` takes the progress lines the scan shows.
    Raises PrepareInputError with the masked git output and its translation
    key when the clone fails."""
    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    clone_cmd = ["git", "clone", "--depth", "1", "--single-branch"]
    if git_ref:
        clone_cmd += ["--branch", git_ref]
    cp = subprocess.run(
        clone_cmd + ["--", clone_url, dest],
        env=git_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if cp.returncode != 0 and git_ref:
        # `clone --branch` resolves only a branch or a tag, so a commit id
        # fails here. Retry as a full clone and a local checkout, the same
        # fallback the CLI's --branch has.
        log("▶ Shallow clone of %s failed; retrying as a full clone ..." % git_ref)
        shutil.rmtree(dest, ignore_errors=True)
        cp = subprocess.run(
            ["git", "clone", "--", clone_url, dest],
            env=git_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if cp.returncode == 0:
            cp = subprocess.run(
                ["git", "-C", dest, "checkout", "--quiet", git_ref + "^{commit}", "--"],
                env=git_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
    if cp.returncode != 0:
        out = re.sub(r"x-access-token:[^@]*@", "x-access-token:***@", (cp.stdout or "").strip()[-500:])
        raise PrepareInputError("git clone failed: %s" % out, _classify_git_failure(out))


# The lines prepare_input_main prints for the server that started it: a log
# line, the refusal, or success. Every other line is ignored.
_PREPARE_LOG = "BOMLENS-PREPARE-LOG "
_PREPARE_FAIL = "BOMLENS-PREPARE-FAIL "
_PREPARE_OK = "BOMLENS-PREPARE-OK"
# The translation keys a failed clone may carry (_classify_git_failure).
_PREPARE_KEYS = ("run.errorGitNotFoundOrPrivate", "run.errorGitNetwork")


def prepare_input_main(argv):
    """`server.py --prepare-input extract <archive> <dest>` (`extract-zip` to
    read it as a zip whatever its name) or
    `server.py --prepare-input clone <dest> [<ref>]` (the URL on the first
    line of stdin, so a token in it is neither on a command line nor in the
    container's settings): the
    extraction or clone run in the container prepare_scan_input starts. The
    outcome goes to stdout in the _PREPARE_* lines."""
    def log(line):
        print(_PREPARE_LOG + json.dumps(line), flush=True)
    try:
        if len(argv) == 3 and argv[0] in ("extract", "extract-zip"):
            extract_upload_archive(argv[1], argv[2], zip_only=argv[0] == "extract-zip")
        elif len(argv) in (2, 3) and argv[0] == "clone":
            url = sys.stdin.readline().strip()
            if not url:
                raise PrepareInputError("git clone failed: no repository URL was given")
            clone_repository(url, argv[1], argv[2] if len(argv) == 3 else "", log)
        else:
            print("usage: server.py --prepare-input extract|extract-zip <archive> <dest> | clone <dest> [<ref>]",
                  file=sys.stderr)
            return 2
    except PrepareInputError as exc:
        print(_PREPARE_FAIL + json.dumps({"message": exc.message, "key": exc.key}), flush=True)
        return 1
    print(_PREPARE_OK, flush=True)
    return 0


def unsafe_prepared_entry(root, links_allowed):
    """The first entry below `root`, as a path relative to it, that a prepared
    input may not hold, or None: anything but a folder, a regular file and a
    link (a FIFO or a device file, which tar would make), and when
    `links_allowed` is False any link whose target is absolute or has a ..
    part (the rule the tarball listing check applies). `root` itself must be
    a folder ("." otherwise), and a folder that cannot be read counts as such
    an entry. The set-user-ID and set-group-ID bits of each regular file are
    cleared (a file whose bits cannot be cleared counts as such an entry).
    Read without following a link. Checked in this server after every extraction or clone, also one
    run in another container, so that container cannot leave what the checks
    there would have refused."""
    try:
        if not stat.S_ISDIR(os.lstat(root).st_mode):
            return "."
    except OSError:
        return "."
    unreadable = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable.append):
        if unreadable:
            break
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            try:
                st = os.lstat(path)
            except OSError:
                return os.path.relpath(path, root)
            if stat.S_ISLNK(st.st_mode):
                if links_allowed:
                    continue
                try:
                    tgt = os.readlink(path)
                except OSError:
                    return os.path.relpath(path, root)
                if tgt.startswith("/") or ".." in tgt.split("/"):
                    return os.path.relpath(path, root)
            elif stat.S_ISREG(st.st_mode):
                # A file set to run as its owner or group (tar keeps the bit
                # when it runs as root) keeps its content, not the bit.
                if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    # Opened without following a link and changed through
                    # that descriptor, so the file checked is the file changed.
                    try:
                        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
                    except PermissionError:
                        # A file its owner may not read (mode 4000): change it
                        # by path after checking again that it is this file.
                        try:
                            again = os.lstat(path)
                            if not stat.S_ISREG(again.st_mode) or \
                                    (again.st_dev, again.st_ino) != (st.st_dev, st.st_ino):
                                return os.path.relpath(path, root)
                            os.chmod(path, stat.S_IMODE(again.st_mode) & ~(stat.S_ISUID | stat.S_ISGID))
                        except OSError:
                            return os.path.relpath(path, root)
                        continue
                    except OSError:
                        return os.path.relpath(path, root)
                    try:
                        fst = os.fstat(fd)
                        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                            return os.path.relpath(path, root)
                        os.fchmod(fd, stat.S_IMODE(fst.st_mode) & ~(stat.S_ISUID | stat.S_ISGID))
                    except OSError:
                        return os.path.relpath(path, root)
                    finally:
                        os.close(fd)
            elif not stat.S_ISDIR(st.st_mode):
                return os.path.relpath(path, root)
    if unreadable:
        # A folder that cannot be read is not passed unseen.
        return os.path.relpath(getattr(unreadable[0], "filename", None) or root, root)
    return None


def scan_root_of(extract_dir):
    """If the extracted tree is a single wrapping dir, descend into it. A link
    is not descended into: the scan root stays a folder of the tree itself."""
    entries = [e for e in os.listdir(extract_dir) if not e.startswith(".")]
    if len(entries) == 1:
        wrap = os.path.join(extract_dir, entries[0])
        if os.path.isdir(wrap) and not os.path.islink(wrap):
            return wrap
    return extract_dir


def unsafe_top_level_links(root):
    """The names, sorted, of the entries at the top of a cloned tree that are
    links leading out of it (an absolute target, or one that resolves outside
    the tree). The same rule the tar listing check applies to archive members."""
    root_real = os.path.realpath(root)
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return []
    bad = []
    for name in names:
        path = os.path.join(root, name)
        if not os.path.islink(path):
            continue
        try:
            target = os.readlink(path)
        except OSError:
            bad.append(name)
            continue
        real = os.path.realpath(path)
        if os.path.isabs(target) or ".." in target.split("/") \
                or not (real == root_real or real.startswith(root_real + os.sep)):
            bad.append(name)
    return bad


def unsafe_top_level_link(root):
    """The name of the link out of a cloned tree that would become the scan
    root, or None: the tree's only entry that is not dot-named is such a link.
    scan_root_of does not descend into it, but a tree that holds nothing else
    has nothing to scan but the link."""
    entries = [e for e in os.listdir(root) if not e.startswith(".")] if os.path.isdir(root) else []
    bad = unsafe_top_level_links(root)
    if len(entries) == 1 and entries[0] in bad:
        return entries[0]
    return None


def host_path_of(container_path):
    """Map a path inside THIS container to the equivalent host path.

    The UI launches with `-v $(pwd):/src -v $(pwd):/host-output`, so both mount
    points resolve to the same host dir (SBOM_UI_HOST_DIR). The entrypoint needs
    the host path to bind-mount the scanned tree into the sibling cdxgen
    container. Returns "" when SBOM_UI_HOST_DIR is unset or the path falls
    outside the known mounts (the entrypoint then falls back to syft).
    """
    hostdir = os.environ.get("SBOM_UI_HOST_DIR", "")
    outdir = os.environ.get("SBOM_UI_OUTPUT_HOST_DIR", "") or hostdir
    if not hostdir:
        return ""
    # Normalize backslashes so the posixpath math below joins cleanly on Windows.
    # Only the SOURCE path still calls this — to signal to the entrypoint that the
    # scanned tree is under a mount we own (the sibling then inherits it via
    # --volumes-from; the returned value itself is no longer used as a mount source,
    # so its drive form no longer matters). No-op for POSIX host dirs.
    hostdir = hostdir.replace("\\", "/")
    p = os.path.normpath(container_path)
    outdir = outdir.replace("\\", "/")
    for base, host in ((OUTPUT_DIR, outdir), (SRC_DIR, hostdir)):
        b = os.path.normpath(base)
        if p == b:
            return host
        if p.startswith(b + os.sep):
            return os.path.join(host, os.path.relpath(p, b))
    return ""


def output_host_dir():
    """The host path of the results folder: SBOM_UI_OUTPUT_HOST_DIR when the
    launcher set one (the results folder differs from the launch folder), else
    the launch folder, which the older launchers mount as both."""
    return os.environ.get("SBOM_UI_OUTPUT_HOST_DIR", "") or os.environ.get("SBOM_UI_HOST_DIR", "")


def launch_is_output():
    """True when the folder the UI was launched in is the results folder."""
    host = os.environ.get("SBOM_UI_HOST_DIR", "")
    return bool(host) and host == output_host_dir()


def display_path_of(container_path):
    """The path to show a user for something inside this container.

    A folder the user picked is theirs, not ours: they know it as the host path
    they mounted (`--mount <dir>`, or the desktop app's Add folder), so print
    that. Extra scan roots carry their own host path; anything under /src maps
    through the launch folder. Falls back to the container path, which is at
    least true.
    """
    # Matched on the resolved path: a scan dir arrives realpath'd (safe_scan_dir)
    # while a mount is recorded as given, and on macOS those differ by /private.
    p = os.path.realpath(container_path)
    for root in EXTRA_SCAN_ROOTS:
        base = os.path.realpath(root["path"])
        host = root.get("hostPath") or ""
        if not host:
            continue
        if p == base:
            return host
        if p.startswith(base + os.sep):
            return _host_display_join(host, os.path.relpath(p, base))
    shown = host_path_of(p)
    if shown and _WINDOWS_HOST_PATH_RE.match(shown):
        return shown.replace("/", "\\")
    return shown or os.path.normpath(container_path)


# A Windows host path (C:\... or C:/...): shown with backslashes throughout.
_WINDOWS_HOST_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _host_display_join(host, rel):
    """host + rel for display, in the host's own separator: a Windows host path
    gets backslashes for the added part too, so the user sees one form."""
    if _WINDOWS_HOST_PATH_RE.match(host) or "\\" in host:
        return host.rstrip("\\/").replace("/", "\\") + "\\" + rel.replace("/", "\\")
    return os.path.join(host, rel)


# One scan at a time per source folder, shared with the command line: the lock
# scripts/bomlens.sh takes for its own source scans (take_source_lock there)
# and docker/entrypoint.sh takes for a SOURCE scan this server did not lock, in
# the same place and format. GUARD/<key>.lock is a directory holding the files
# pid and origin; this server writes its own process id and "container <this
# container's id>", a command-line scan writes "cli". The server takes the lock
# on the user's own folder before it copies the folder for the scan, and keeps
# it until the scan has ended, so a scan never copies or reads another scan's
# working files (a Cargo.lock a command-line build writes for a while). It
# hands the key to the entrypoint as BOMLENS_SOURCE_LOCK_HELD, which then does
# not wait on the lock this scan already holds.
SOURCE_LOCK_ENV = "BOMLENS_SOURCE_LOCK_HELD"
# How the leftovers of an earlier, interrupted scan of the folder were dealt
# with before the scan started (prepare_guard_state): "done" (none, or put
# back) or "left" (they stay, for the reason already in the log). The
# entrypoint then does not look again (setup_guard_state there).
GUARD_PREPARED_ENV = "BOMLENS_GUARD_PREPARED"
_GUARD_PREPARED_VALUES = ("done", "left")
_GUARD_PREPARED_LINE = "BOMLENS-GUARD-PREPARED "
_SOURCE_LOCK_KEY_RE = re.compile(r"[0-9a-f]{64}")
# The lock directories this server holds now (one per running scan that took
# one). A lock that names this server's process but is not here was left by a
# scan of this server that is gone (the server was restarted in the same
# container), and is taken over.
_held_source_locks = set()
_source_lock_mutex = threading.Lock()
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def guard_state_dir():
    """The host-persistent guard-state folder the launcher mounted
    (bomlens.sh --ui, the desktop app, bomlens-ui.bat), or None when there is
    none. BOMLENS_STATE_DIR points elsewhere for the contract tests."""
    override = os.environ.get("BOMLENS_STATE_DIR", "").strip()
    if override and os.path.isabs(override):
        return override if os.path.isdir(override) else None
    return "/bomlens-state" if os.path.isdir("/bomlens-state") else None


def source_lock_key(host_path):
    """The key of a folder's lock, from its host path, exactly as
    source_lock_key in scripts/bomlens.sh and docker/entrypoint.sh: the path
    in one form (backslashes become slashes, a Windows drive path is
    lower-cased in its ASCII letters, a trailing slash is dropped), then its
    SHA-256 in hex. Keep the three in step."""
    p = host_path.replace("\\", "/")
    if re.match(r"[A-Za-z]:(/|$)", p):
        p = p.translate(_ASCII_LOWER)
    while len(p) > 1 and p.endswith("/"):
        if re.fullmatch(r"[a-z]:/", p):
            break
        p = p[:-1]
    if re.fullmatch(r"[a-z]:", p):
        p += "/"
    return hashlib.sha256(p.encode("utf-8")).hexdigest()


def source_folder_host_path(container_dir):
    """The host path of a folder the user scans as source, in the form the
    command line keys its lock on, or "" when it is not known: an added folder
    (--mount, the desktop app's Add folder) maps through its recorded host
    path, the launch folder and its sub-folders through SBOM_UI_HOST_DIR.
    `container_dir` is SRC_DIR or a safe_scan_dir() result."""
    real = os.path.realpath(container_dir)
    picked = picked_scan_root(real)
    if picked is not None:
        host = (picked.get("hostPath") or "").replace("\\", "/")
        if not host:
            return ""
        rel = os.path.relpath(real, os.path.realpath(picked["path"]))
        if rel == ".":
            return host
        return host.rstrip("/") + "/" + rel.replace(os.sep, "/")
    base = os.path.realpath(SRC_DIR)
    if real != base and not real.startswith(base + os.sep):
        return ""
    return host_path_of(SRC_DIR if real == base else os.path.join(SRC_DIR, os.path.relpath(real, base)))


def _source_lock_dir(key):
    """GUARD/<key>.lock, or None without a guard-state folder or for a key
    that is not a SHA-256 in hex."""
    state = guard_state_dir()
    if not state or not _SOURCE_LOCK_KEY_RE.fullmatch(key or ""):
        return None
    base = os.path.realpath(state)
    path = os.path.realpath(os.path.join(base, key + ".lock"))
    if os.path.dirname(path) != base:
        return None
    return path


def _read_lock_field(lock_dir, name):
    try:
        with open(os.path.join(lock_dir, name), encoding="utf-8") as fh:
            return fh.read(256).strip()
    except (OSError, UnicodeDecodeError):
        return ""


def _local_pid_running(pid):
    """True unless process `pid` in this container is known to have ended."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return os.path.isdir("/proc/%d" % pid)
    except (PermissionError, OSError):
        return True
    return True


def _source_lock_holder_gone(lock_dir, pid, origin, self_id):
    """True when the scan that holds the lock is known to have ended.
    Unconfirmed counts as running. A command-line scan runs on the computer,
    where this container cannot see its process, so its lock is never taken
    over here (the next command-line scan of the folder does that)."""
    if not origin.startswith("container "):
        return False
    cid = origin[len("container "):].strip()
    if not re.fullmatch(r"[0-9a-f]{1,64}", cid):
        return False
    if self_id.startswith(cid) or cid.startswith(self_id):
        # A scan in this container: this server's own, or a scanner process
        # it started.
        if pid == os.getpid():
            with _source_lock_mutex:
                return lock_dir not in _held_source_locks
        return not _local_pid_running(pid)
    if not docker_capable():
        return False
    try:
        ps = subprocess.run(["docker", "ps", "-q", "--no-trunc", "--filter", "id=" + cid],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    if ps.returncode != 0:
        return False
    if not ps.stdout.strip():
        return True
    # The container runs; the scan in it may have ended while it stayed up.
    try:
        ex = subprocess.run(["docker", "exec", cid, "sh", "-c",
                             'kill -0 "$1" 2>/dev/null || [ -d "/proc/$1" ]', "_", str(pid)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return ex.returncode == 1


def _try_take_source_lock(lock_dir, self_id):
    """Make the lock directory and record this server in it. True on success."""
    with _source_lock_mutex:
        try:
            os.mkdir(lock_dir)
        except FileExistsError:
            return False
        try:
            with open(os.path.join(lock_dir, "pid"), "w", encoding="utf-8") as fh:
                fh.write("%d\n" % os.getpid())
            with open(os.path.join(lock_dir, "origin"), "w", encoding="utf-8") as fh:
                fh.write("container %s\n" % self_id)
        except OSError:
            pass
        _held_source_locks.add(lock_dir)
        return True


def _drop_lock_dir(lock_dir):
    shutil.rmtree(lock_dir, ignore_errors=True)


SOURCE_LOCK_CANCELLED = "cancelled"


def wait_for_source_lock(host_path, emit, cancelled, poll_seconds=1.0):
    """Wait for and take the lock of the source folder at `host_path` (a host
    path, see source_folder_host_path). `emit` gets the [INFO] lines the
    scanner itself prints for the same wait (same_folder_wait_event reads
    them), `cancelled` is asked between polls. Returns the lock directory when
    taken, None when the scan runs without one (no host path, no guard-state
    folder, or no container id another scan could look up: the entrypoint then
    says so), or SOURCE_LOCK_CANCELLED when the scan was stopped while it
    waited."""
    if not host_path:
        return None
    key = source_lock_key(host_path)
    lock_dir = _source_lock_dir(key)
    if lock_dir is None:
        return None
    self_id = _self_container_id()
    if not re.fullmatch(r"[0-9a-f]{12,64}", self_id or ""):
        return None
    said = False
    empty_polls = 0
    while True:
        if _try_take_source_lock(lock_dir, self_id):
            if said:
                emit("[INFO] The earlier scan of this folder has finished; this scan starts now.")
            return lock_dir
        pid_text = _read_lock_field(lock_dir, "pid")
        origin = _read_lock_field(lock_dir, "origin")
        pid = int(pid_text) if pid_text.isdigit() else None
        if pid is None:
            # Another scan made the lock a moment ago and has not written its
            # id yet; one left without an id for longer is taken over.
            empty_polls += 1
            if empty_polls >= 10:
                _drop_lock_dir(lock_dir)
                empty_polls = 0
                continue
        elif _source_lock_holder_gone(lock_dir, pid, origin, self_id):
            _drop_lock_dir(lock_dir)
            continue
        elif not said:
            if origin.startswith("container "):
                who = "a web UI scan"
            else:
                who = "a command-line scan, process %d on this computer" % pid
            emit("[INFO] Another scan of this folder is running (%s); this scan waits for it "
                 "to finish, so that neither one sees the other's build files. Cancel this "
                 "scan to stop waiting." % who)
            if not origin.startswith("container "):
                emit("[INFO]   If no command-line scan of this folder is running, one that was "
                     "stopped outright left its lock: the next command-line scan of the folder "
                     "clears it, or remove %s.lock from the BomLens guard state folder "
                     "(bomlens/scan-guard)." % key)
            said = True
        if cancelled():
            return SOURCE_LOCK_CANCELLED
        time.sleep(poll_seconds)
        if cancelled():
            return SOURCE_LOCK_CANCELLED


def guard_record_keys(host_path):
    """The keys a folder's leftover-cleanup record may have in the guard-state
    folder: source_lock_key of its host path (the one written now, the same
    for the command line and the web UI), then the SHA-256 of the path as
    written, which older versions used (guard_record_key_pick in
    entrypoint.sh and scripts/bomlens.sh)."""
    new = source_lock_key(host_path)
    old = hashlib.sha256(host_path.encode("utf-8", "surrogateescape")).hexdigest()
    return [new] if old == new else [new, old]


# The cleanup container a prepare-only run starts is named so (entrypoint.sh
# restore_guard_leftovers), and the record names it while it runs.
_GUARD_CLEANUP_RE = re.compile(r"bomlens-guard-[0-9]+-[0-9]+")


def _guard_restore_wait_seconds():
    """How long a cancelled scan waits for a running cleanup container before
    it frees the folder's lock (BOMLENS_GUARD_RESTORE_WAIT, 600 by default)."""
    try:
        return max(1, min(3600, int(os.environ.get("BOMLENS_GUARD_RESTORE_WAIT", "600"))))
    except ValueError:
        return 600


def _wait_guard_cleanup(state, keys, on_log):
    """After a cancel: when the folder's record names a cleanup container,
    wait for it to exit (at most _guard_restore_wait_seconds), so the lock is
    not freed while it still puts files back. Past that the lock is freed
    anyway: the record still names the container, and the next scan of the
    folder waits for it there."""
    for key in keys:
        owner_file = os.path.join(state, key, "owner")
        if os.path.islink(os.path.join(state, key)) or os.path.islink(owner_file):
            continue
        try:
            with open(owner_file, encoding="utf-8", errors="replace") as fh:
                name = fh.read(200).strip()
        except OSError:
            continue
        if not _GUARD_CLEANUP_RE.fullmatch(name):
            continue
        on_log("[INFO] Finishing the restore of the source folder (%s) before the scan stops ..." % name)
        try:
            subprocess.run(["docker", "wait", name], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=_guard_restore_wait_seconds())
        except (OSError, subprocess.SubprocessError):
            pass


def prepare_guard_state(env, on_log, cancel):
    """Before a SOURCE scan, deal with what an earlier, interrupted scan of the
    same folder left: wait for its build container if it still runs, then put
    the folder back with a cleanup container. The scanner's own code does it
    (run-scan with BOMLENS_GUARD_PREPARE_ONLY=1), started from here while this
    scan holds the folder's lock, and its lines go to `on_log` as the scan's
    own would. Sets GUARD_PREPARED_ENV in `env` from the answer, so the scan
    does not look again. With no record for the folder the answer is "done"
    without running anything. Without an answer (no guard-state folder, no
    docker command, a scanner that does not know the mode) nothing is set and
    the scan looks itself, as before. Returns False when `cancel()` turned
    true meanwhile: the run is stopped at once (also while it waits for an
    earlier build container), but a cleanup container it started is waited
    for (_wait_guard_cleanup), so the caller frees the lock after it."""
    host = env.get("SOURCE_ROOT_HOST") or ""
    state = guard_state_dir()
    if not host or not state:
        return True
    keys = guard_record_keys(host)
    if not any(os.path.lexists(os.path.join(state, k)) for k in keys):
        env[GUARD_PREPARED_ENV] = "done"
        return True
    answer = [None]

    def _line(ln):
        if isinstance(ln, str) and ln.startswith(_GUARD_PREPARED_LINE):
            value = ln[len(_GUARD_PREPARED_LINE):].strip()
            if value in _GUARD_PREPARED_VALUES:
                answer[0] = value
            return
        on_log(ln)

    penv = dict(env)
    penv.pop(GUARD_PREPARED_ENV, None)
    penv["BOMLENS_GUARD_PREPARE_ONLY"] = "1"
    _stream_cmd([RUN_SCAN], _line, cancel=cancel, env=penv)
    if cancel():
        # The cleanup container is not stopped with the run: it runs on to
        # the end of its restore, and the lock is held until then.
        _wait_guard_cleanup(state, keys, on_log)
        return False
    if answer[0]:
        env[GUARD_PREPARED_ENV] = answer[0]
    return True


# GUARD_PREPARED_ENV for a scan of a tree this server made for it and removes
# after it (a copy of a picked folder or of the launch folder without the
# excluded paths, an extracted upload, a clone): "left" makes every scanner
# version write no leftover-cleanup record and start no cleanup container. A
# record for such a tree could never be used, since the next scan of the same
# folder scans a new copy, and the user's own folder is never built in. The
# command line writes none for its clones, archives and copies either
# (setup_guard_state in scripts/bomlens.sh).
GUARD_NO_RECORD = "left"


def _guard_path_norm(path):
    """A recorded host path in the form source_lock_key compares (slashes,
    no trailing slash), with the letters of a Windows drive path lowered only
    for the comparison: (as written with slashes, as compared)."""
    p = path.replace("\\", "/")
    while len(p) > 1 and p.endswith("/") and not re.fullmatch(r"[A-Za-z]:/", p):
        p = p[:-1]
    cmp = p.translate(_ASCII_LOWER) if re.match(r"[A-Za-z]:(/|$)", p) else p
    return p, cmp


def guard_record_temp_tree(recorded):
    """The path here of the temporary tree a leftover-cleanup record names,
    when its host path is, through the results folder's host path
    (output_host_dir), exactly such a tree or a folder inside one:
    .uploads/<token>/extracted, .uploads/git-<16hex>, .srccopy/srccopy-<16hex>
    or .srccopy-<16hex>. None for every other path, whatever its state: a
    user's folder may be gone for a while only (a disk not plugged in, an
    empty mount point, a renamed folder), and its record holds the snapshot
    that puts its files back."""
    if not recorded or not (recorded.startswith("/") or re.match(r"[A-Za-z]:[\\/]", recorded)):
        return None
    host = output_host_dir()
    if not host or not os.path.isdir(OUTPUT_DIR):
        return None
    rec, rec_cmp = _guard_path_norm(recorded)
    h, h_cmp = _guard_path_norm(host)
    if not rec_cmp.startswith(h_cmp.rstrip("/") + "/"):
        return None
    parts = rec[len(h.rstrip("/")) + 1:].split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    if len(parts) >= 3 and parts[0] == ".uploads" and re.fullmatch(r"[0-9a-f]{32}", parts[1]) \
            and parts[2] == "extracted":
        n = 3
    elif len(parts) >= 2 and parts[0] == ".uploads" and re.fullmatch(r"git-[0-9a-f]{16}", parts[1]):
        n = 2
    elif len(parts) >= 2 and parts[0] == SOURCE_COPY_PARENT and re.fullmatch(r"srccopy-[0-9a-f]{16}", parts[1]):
        n = 2
    elif re.fullmatch(r"\.srccopy-[0-9a-f]{16}", parts[0]):
        n = 1
    else:
        return None
    return os.path.join(OUTPUT_DIR, *parts[:n])


def _guard_owner_running(owner):
    """True when the container a record names runs, or when that cannot be
    told (no docker command, the engine does not answer, a name this tool
    does not write)."""
    if not owner:
        return False
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", owner):
        return True
    try:
        r = subprocess.run(["docker", "ps", "--filter", "name=^%s$" % owner, "--format", "{{.Names}}"],
                           capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return True
    return r.returncode != 0 or bool(r.stdout.strip())


def sweep_orphan_guard_records():
    """Remove the leftover-cleanup records of this server's temporary trees
    (guard_record_temp_tree) that are gone, left by a scan stopped before it
    could clean up: a record written for a copy is never used again, since
    the next scan of the same folder scans a new copy. A record is kept when
    a scan holds the lock of either of its keys (guard_record_keys), when its
    container may still run, and always when it names any other folder.
    Returns the paths of the records removed."""
    state = guard_state_dir()
    removed = []
    if not state:
        return removed
    try:
        entries = list(os.scandir(state))
    except OSError:
        return removed
    for e in entries:
        try:
            if not _SOURCE_LOCK_KEY_RE.fullmatch(e.name) or not e.is_dir(follow_symlinks=False):
                continue
            pf, of = os.path.join(e.path, "path"), os.path.join(e.path, "owner")
            if os.path.islink(pf) or os.path.islink(of) or not os.path.isfile(pf):
                continue
            with open(pf, encoding="utf-8", errors="replace") as fh:
                recorded = fh.read(4096).strip()
            local = guard_record_temp_tree(recorded)
            if local is None or os.path.lexists(local):
                continue
            if any(os.path.lexists(os.path.join(state, key + ".lock"))
                   for key in [e.name] + guard_record_keys(recorded)):
                continue
            owner = ""
            if os.path.isfile(of):
                with open(of, encoding="utf-8", errors="replace") as fh:
                    owner = fh.read(256).strip()
            if _guard_owner_running(owner):
                continue
            shutil.rmtree(e.path, ignore_errors=True)
            removed.append(recorded)
        except OSError:
            continue
    return removed


def release_source_lock(lock_dir):
    """Free a lock wait_for_source_lock took, if it still names this server."""
    if not lock_dir:
        return
    with _source_lock_mutex:
        if lock_dir not in _held_source_locks:
            return
        _held_source_locks.discard(lock_dir)
        if _read_lock_field(lock_dir, "pid") == str(os.getpid()):
            _drop_lock_dir(lock_dir)


# Allowlist charsets for the image ref / model id / container name interpolated into
# the sibling docker-run command line. Each is enforced as an inline
# `re.fullmatch(<const>, value)` barrier in run_sibling_scan, in the same scope as the
# flow it gates: string substitution (re.sub) does NOT break command-injection taint, but
# a full-match guard the value must pass to reach the sink does. (Container paths — the
# output dir and the upload — are no longer bind-mounted by host path; they ride
# --volumes-from and are guarded by containment, see _path_under.)
_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]*")          # image ref
_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)?")
_CONTAINER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,120}")  # docker --name
_SIBLING_NAME_PREFIX = "bomlens-sib-"


def sibling_container_name(run_id, suffix=""):
    """The --name of a run's sibling container: "bomlens-sib-<run id><suffix>",
    within the 121 characters _CONTAINER_RE allows. A run id too long for that
    keeps its first characters and ends in a short hash of the whole id, so two
    long ids that share a start still get different names. The same run id gives
    the same name, which is how a cancel finds the container."""
    budget = 121 - len(_SIBLING_NAME_PREFIX) - len(suffix)
    key = run_id
    if len(key) > budget:
        key = key[:budget - 11] + "-" + hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:10]
    return _SIBLING_NAME_PREFIX + key + suffix

# scan-nvd-cpe.py (the deep-cve image's grype CPE-matching sidecar) emits
# `[deep-cve-progress] NN%` on stdout while it verifies grype's CPE matches
# against NVD (NVD_VERIFY=true only). Turned into an SSE `progress` event
# instead of a plain log line.
_DEEPCVE_PROGRESS_RE = re.compile(r"^\[deep-cve-progress\]\s+(\d+)%\s*$")

# Some pipeline tools (cdxgen's own notices, among others) color their stdout.
# The SSE log is plain text end to end, so a raw escape sequence survives as
# literal "[1;35m...[0m" once the terminal-only ESC byte is dropped somewhere
# upstream. Strip the whole CSI sequence before a line ever reaches on_log.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def _emit_or_log(line, on_log, on_deepcve_progress=None):
    """Route a captured child-process line to the right SSE channel.

    If the line is a deep-cve progress marker and on_deepcve_progress is given,
    emit the clamped (0..100) percent there. Any other line passes through to
    on_log unchanged, with any ANSI color codes stripped first."""
    line = _ANSI_RE.sub("", line)
    m = _DEEPCVE_PROGRESS_RE.match(line) if on_deepcve_progress is not None else None
    if m is not None:
        on_deepcve_progress(max(0, min(100, int(m.group(1)))))
        return
    on_log(line)


# Modes this dispatcher may launch as a sibling. A fixed allowlist (not the raw
# caller string) is interpolated into the docker-run command line, so the MODE
# argument can only ever be one of these literals. SOURCE/IMAGE/ROOTFS/BINARY are
# the deep-CVE-only sibling path (this image lacks grype but the deep-cve image
# has it); FIRMWARE/AIBOM/ANALYZE are the pre-existing tool-isolation siblings.
_SIBLING_MODES = ("FIRMWARE", "AIBOM", "ANALYZE", "SOURCE", "IMAGE", "ROOTFS", "BINARY", "MODELFILE",
                  "AIDECLARE", "DATASET")
# The modes that read a file or folder handed to this tool (or a model card)
# with the scanners and parsers of the pipeline. While this container holds the
# engine socket they never run here: they run in a sibling started from this
# container's own image (isolated_scan_sibling), with /dev/null over the socket
# path. SOURCE and IMAGE need the engine and stay as they are, except IMAGE
# scans of a target read without it (a saved image, registry:<name>) or of an
# image by name or docker: (saved from the engine first), which run in the
# same kind of sibling (see the scan handler).
_ISOLATED_MODES = ("ROOTFS", "BINARY", "ANALYZE", "FIRMWARE", "AIBOM", "MODELFILE", "AIDECLARE", "DATASET")
# The AI modes: the hub credential and endpoint reach their sibling.
_AI_SIBLING_MODES = ("AIBOM", "MODELFILE", "AIDECLARE", "DATASET", "ANALYZE")
# Files that tell this server it runs in a container: Docker writes
# /.dockerenv and Podman /run/.containerenv (in_container also reads
# /proc). SBOM_CONTAINER_MARKERS (a ':' list) replaces the whole check with
# these files, for the No-Docker contract tests only, like SBOM_DOCKER_SOCK;
# server-env only.
_CONTAINER_MARKERS_SET = "SBOM_CONTAINER_MARKERS" in os.environ
_CONTAINER_MARKERS = tuple(
    p for p in os.environ.get("SBOM_CONTAINER_MARKERS", "/.dockerenv:/run/.containerenv").split(":") if p)
# Engine variables an in-process run of a mode other than SOURCE and IMAGE
# does not get (see the scan handler).
_ENGINE_ENV_NAMES = ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")
# Operator settings (this server's own environment, never a request field) a
# sibling gets by name, as the in-process run inherited them: every name with
# one of these prefixes, and these names. Names run_sibling_scan already sets
# itself are left to it. The CA variables extra-ca.sh derives in this container
# are not here: the sibling's entrypoint builds its own from
# BOMLENS_EXTRA_CA_CERTS. Test fixture switches are never passed.
_OPERATOR_ENV_PREFIXES = ("ENRICH_", "LICENSE_REGISTRY", "UNPACK_MAX_", "FW_", "CVE_BIN_TOOL_",
                          "AIBOM_VERIFY_MAX_")
# COSIGN_KEY and COSIGN_PASSWORD go only to a signing run (run_sibling_scan).
_OPERATOR_ENV_NAMES = ("SOURCE_TREE_MAX", "SBOM_SIZE_CAP_BYTES", "SIGN_SBOM", "FETCH_LICENSE", "BINARY_FILE_DEDUP", "CPE_INDEX_SCOPE",
                       "AI_RISK_KNOWLEDGE", "HF_ENDPOINT", "BOMLENS_HF_API_BASE",
                       "BOMLENS_NO_COPYRIGHT", "BOMLENS_SKIP_DISK_CHECK")
# The Docker volume a sibling keeps Trivy's database in when this container has
# no Trivy cache of its own (TRIVY_CACHE_DIR, which bomlens.sh --ui sets with
# its SBOM_TRIVY_CACHE mount), so the database is downloaded once and not for
# every sibling scan.
TRIVY_CACHE_VOLUME = "bomlens-trivy-cache"
TRIVY_CACHE_TARGET = "/trivy-cache"


def engine_reachable():
    """The engine socket is mounted, or DOCKER_HOST names an engine (any
    scheme)."""
    return docker_capable() or bool(os.environ.get("DOCKER_HOST", "").strip())


def engine_open_to_containers():
    """True when DOCKER_HOST names an engine over plain TCP: a tcp:// (or
    http://) address with DOCKER_TLS_VERIFY unset, so no client certificate is
    asked for (the docker CLI turns TLS verification on for any non-empty
    value). A container this server starts reaches such an engine over the
    network as well as this server does, so no scan container is started then
    (see the scan handler and run_sibling_scan).
    This reads the client's settings only, not the engine's: it cannot tell
    whether the engine requires client certificates. An engine started with
    --tls but without --tlsverify accepts a client with none, so a scan
    container could still reach it. The containers stay out only when the
    engine requires TLS client certificates (they are not given
    DOCKER_CERT_PATH). An engine reached through a docker context is not read."""
    host = os.environ.get("DOCKER_HOST", "").strip().lower()
    return host.startswith(("tcp://", "http://")) and not os.environ.get("DOCKER_TLS_VERIFY", "")


# Why a scan that needs a container of its own does not start while
# engine_open_to_containers() holds; %s is the scan mode.
_OPEN_ENGINE_REFUSAL = (
    "This web UI reaches the Docker engine over TCP without TLS (DOCKER_HOST is a tcp:// address "
    "and DOCKER_TLS_VERIFY is not set). The separate container the %s scan runs in could reach "
    "that engine too, so the scan is not started. Mount the engine socket "
    "(/var/run/docker.sock) instead of setting DOCKER_HOST, or use an engine that requires TLS "
    "client certificates (DOCKER_TLS_VERIFY and DOCKER_CERT_PATH).")

# The warning of a source scan that reads the manifests only for that reason.
_OPEN_ENGINE_SOURCE_WARNING = (
    "[WARN] This web UI reaches the Docker engine over TCP without TLS (DOCKER_HOST is a tcp:// "
    "address and DOCKER_TLS_VERIFY is not set). A build container could reach that engine too, so "
    "this source scan starts none and reads the manifests and lock files only (direct "
    "dependencies where no lock file lists the rest). For a full build, mount the engine socket "
    "(/var/run/docker.sock) instead of setting DOCKER_HOST, or use an engine that requires TLS "
    "client certificates (DOCKER_TLS_VERIFY and DOCKER_CERT_PATH).")


# What in_container reads; module values so the contract tests can point them
# at fixtures. Never from a request.
_PROC_MOUNTINFO = "/proc/self/mountinfo"
_PROC1_CGROUP = "/proc/1/cgroup"
_K8S_SECRETS_DIR = "/var/run/secrets/kubernetes.io"
# /etc/hostname or /etc/hosts bind-mounted from a runtime's per-container
# folder: Docker and Podman (containers/<id>/), containerd and CRI-O sandboxes
# (sandboxes/<id>/), the kubelet (pods/<uid>/etc-hosts).
_RUNTIME_ETC_ROOT_RE = re.compile(
    r"containers/[0-9a-f]{64}/|sandboxes/[0-9a-f]{64}/|pods/[0-9a-f-]{36}/etc-hosts")


def _mountinfo_rows():
    """(mount point, root, filesystem type) of each mount of this process, from
    /proc/self/mountinfo; [] when it cannot be read."""
    rows = []
    try:
        with open(_PROC_MOUNTINFO, encoding="utf-8") as fh:
            for ln in fh:
                head, sep, tail = ln.partition(" - ")
                f = head.split()
                if len(f) > 4:
                    rows.append((f[4], f[3], tail.split()[0] if sep and tail.split() else ""))
    except OSError:
        pass
    return rows


def in_container():
    """True when this server runs in a container: a marker file (Docker's
    /.dockerenv, Podman's /run/.containerenv), a Kubernetes pod
    (KUBERNETES_SERVICE_HOST or its service account folder), /etc/hostname or
    /etc/hosts mounted from a runtime's per-container folder
    (_RUNTIME_ETC_ROOT_RE; on a host those folders appear only at their own
    paths), or PID 1 in a docker, containerd, Kubernetes or Podman cgroup. An
    LXC cgroup alone is not taken: a server run straight in an LXC guest that
    has its own Docker is a host run. With SBOM_CONTAINER_MARKERS set, only its
    files are looked at."""
    if any(os.path.exists(p) for p in _CONTAINER_MARKERS):
        return True
    if _CONTAINER_MARKERS_SET:
        return False
    if os.environ.get("KUBERNETES_SERVICE_HOST") or os.path.isdir(_K8S_SECRETS_DIR):
        return True
    for point, root, _fstype in _mountinfo_rows():
        if point in ("/etc/hostname", "/etc/hosts") and _RUNTIME_ETC_ROOT_RE.search(root):
            return True
    try:
        with open(_PROC1_CGROUP, encoding="utf-8") as fh:
            if re.search(r"docker|containerd|kubepods|libpod", fh.read()):
                return True
    except OSError:
        pass
    return False


def engine_socket_held():
    """True when this server runs in a container that can reach the engine.
    Outside a container (the contract tests, a developer running server.py on
    the host) a scan runs here: there is no container boundary to keep. The
    docker CLI is checked by the caller, which stops the scan without it."""
    return engine_reachable() and in_container()


_own_image_cache = []


def _own_image_ref():
    """The id of the image this container was started from (docker inspect
    .Image: sha256:<hex> on Docker, the bare hex on Podman), or None when it
    cannot be read. A sibling started from it runs exactly this build's
    pipeline, is never pulled and works offline."""
    if _own_image_cache:
        return _own_image_cache[0]
    cid = _self_container_id()
    if not cid:
        return None
    try:
        res = subprocess.run(["docker", "inspect", "-f", "{{.Image}}", cid],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    m = re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", res.stdout.strip())
    if m is None:
        return None
    _own_image_cache.append(m.group(0))
    return m.group(0)


def isolated_scan_sibling(mode, env):
    """The sibling an _ISOLATED_MODES scan, or an IMAGE scan of a target read
    without the engine (_sibling_needs_engine), runs in while this container
    holds the engine socket: (sibling dict, None), or (None, reason) when it
    cannot be started. The image is this container's own, except for firmware and AI
    model scans when this image lacks their tools (the firmware or AIBOM image,
    pulled on first use as before). The input is the one the mode reads."""
    own = False
    if mode == "FIRMWARE" and not firmware_capable():
        image = FIRMWARE_IMAGE
    elif mode == "AIBOM" and not aibom_capable():
        image = AIBOM_IMAGE
    else:
        image = _own_image_ref()
        own = True
        if image is None:
            if os.environ.get("DOCKER_HOST", "").strip():
                return None, ("Could not read which image this web UI runs from (docker inspect): "
                              "the engine DOCKER_HOST names does not hold this container, so the "
                              "%s scan is not started. Point DOCKER_HOST at the engine this web UI "
                              "runs on, or unset it." % mode.lower())
            return None, ("Could not read which image this web UI runs from (docker inspect), so "
                          "the %s scan is not started. Restart the web UI. Started without the "
                          "Docker socket, it runs this scan in its own container." % mode.lower())
    sib = {"image": image, "own_image": own}
    if mode == "ROOTFS":
        sib["target_dir"] = env.get("TARGET_DIR")
    elif mode in ("BINARY", "FIRMWARE", "MODELFILE"):
        sib["upload_file"] = env.get("TARGET_FILE")
    elif mode == "AIDECLARE":
        sib["upload_file"] = env.get("AI_DECLARATION_FILE")
    elif mode == "DATASET":
        sib["dataset_ref"] = env.get("DATASET_REF")
    elif mode == "ANALYZE":
        if env.get("ANALYZE_SBOM"):
            sib["upload_file"] = env["ANALYZE_SBOM"]
        else:
            sib["yocto_build_dir"] = env.get("YOCTO_BUILD_DIR")
    elif mode == "AIBOM":
        sib["model_id"] = env.get("MODEL_ID")
    elif mode == "IMAGE":
        sib["target_image"] = env.get("TARGET_IMAGE")
    elif mode == "SOURCE":
        # Only with the build broker (SOURCE_BROKER_ENV).
        sib["source_root"] = env.get("SOURCE_ROOT")
        sib["broker"] = True
        # Without the broker this scan runs in the web UI process, as before.
        sib["broker_required"] = True
    return sib, None
# The sibling modes whose scan talks to the Docker engine: SOURCE starts its
# own cdxgen container (and the leftover-cleanup one) and IMAGE reads an image
# from the engine and unpacks it for the file view. The others only read files
# and the network, so their sibling gets /dev/null where the socket would be.
# The command line gives the socket to the same two modes (scripts/bomlens.sh).
_SIBLING_ENGINE_MODES = ("SOURCE", "IMAGE")
# An IMAGE target the scanner tools read without the engine: a saved image
# (docker-archive:, oci-archive:, oci-dir:) and registry:<name>, which syft and
# Trivy pull themselves. A plain name or docker: may exist only in the engine,
# so those need it: the command line gives their scan the socket
# (image_needs_engine in scripts/bomlens.sh), and the web UI saves the image
# for a socketless sibling instead (image_saved_from_engine below). Both sibling and CLI mount the
# socket only at /var/run/docker.sock (a Podman compatibility socket reaches
# the scan there too), which is the one path the /dev/null cover replaces.
_IMAGE_NO_ENGINE_SCHEMES = ("docker-archive:", "oci-archive:", "oci-dir:", "registry:")


def _sibling_needs_engine(mode, target_image=None):
    """True when the sibling for `mode` (and, for IMAGE, its target) gets the
    engine socket; False gives it the /dev/null cover instead."""
    if mode not in _SIBLING_ENGINE_MODES:
        return False
    if mode == "IMAGE" and target_image and target_image.startswith(_IMAGE_NO_ENGINE_SCHEMES):
        return False
    return True


# An image given by name or with docker: does not keep the engine socket in
# the web UI either: this server reads it from the engine (pulling it through
# the engine first when it is not there, as the scan tools did) and saves it
# with docker save into a folder of its own, and the sibling gets that one
# file, read-only, with no socket (save_engine_image, run_sibling_scan's
# image_archive). The other schemes a scan tool names (podman:, containerd:,
# dir:, ...) are not saved this way and run as before.
_IMAGE_OTHER_SCHEMES = ("podman:", "containerd:", "docker-archive:", "oci-archive:", "oci-dir:",
                        "singularity:", "dir:", "file:", "registry:")
# The folder, in the guard-state folder (guard_state_dir), that holds each
# run's saved image in a folder named after the run, with the id of the web
# UI container that saved it, and of the Docker engine it runs on, in
# IMAGE_SAVE_OWNER_FILE. Without a guard-state folder it is in the uploads
# folder. When the web UI starts, a folder saved on the same engine whose web
# UI container no longer runs (or is this one, restarted) is removed
# (sweep_orphaned_image_saves); a folder older than
# IMAGE_SAVE_MAX_AGE_SECONDS, with or without an owner, is removed before
# the next save and when the web UI starts.
IMAGE_SAVE_DIRNAME = "image-save"
IMAGE_SAVE_FILENAME = "image.tar"
IMAGE_SAVE_OWNER_FILE = "owner"
_OWNER_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_ENGINE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,127}")
IMAGE_SAVE_MAX_AGE_SECONDS = 24 * 3600
# Free space asked for on top of the image's size before it is saved.
IMAGE_SAVE_HEADROOM_BYTES = 256 * 1024 * 1024
_REPO_DIGEST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]{0,254}@sha256:[0-9a-f]{64}")
_IMAGE_ID_RE = re.compile(r"sha256:[0-9a-f]{64}")


def image_saved_from_engine(target_image):
    """True for an image target this server saves from the engine for its
    sibling: a plain name or a docker: reference."""
    return bool(target_image) and (target_image.startswith("docker:")
                                   or not target_image.startswith(_IMAGE_OTHER_SCHEMES))


def image_save_root():
    """The folder that holds the saved images (IMAGE_SAVE_DIRNAME)."""
    state = guard_state_dir()
    base = os.path.realpath(state) if state else UPLOAD_DIR
    return os.path.join(base, IMAGE_SAVE_DIRNAME)


def sweep_image_saves(max_age=IMAGE_SAVE_MAX_AGE_SECONDS):
    """Remove the saved-image folders older than `max_age` seconds. Best
    effort; only names a run id can have are touched."""
    now = time.time()
    for _name, path in _image_save_folders():
        try:
            if now - os.stat(path).st_mtime > max_age:
                shutil.rmtree(path, ignore_errors=True)
        except OSError:
            pass


def _image_save_folders():
    """(name, path) of each run folder in image_save_root() this server may
    have made: a run id's shape, a folder, not a link."""
    root = image_save_root()
    try:
        names = os.listdir(root)
    except OSError:
        return []
    out = []
    for name in names:
        path = os.path.join(root, name)
        if (re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}", name) and not os.path.islink(path)
                and os.path.isdir(path)):
            out.append((name, path))
    return out


def _container_running(cid):
    """False when the engine says container `cid` does not run (stopped, or
    no such container); True when it runs or the engine cannot be asked, so
    a save is never removed on a guess."""
    try:
        res = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", cid],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return True
    if res.returncode == 0:
        return res.stdout.strip() != "false"
    return not re.search(r"no such (object|container)", res.stderr or "", re.I)


def engine_identity():
    """The Docker engine's own id (docker info's ID), or "" when it cannot be
    read."""
    try:
        res = subprocess.run(["docker", "info", "--format", "{{.ID}}"],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    out = res.stdout.strip() if res.returncode == 0 else ""
    return out if _ENGINE_ID_RE.fullmatch(out) else ""


def _read_image_save_owner(path):
    """(container id, engine id) from a saved-image folder's owner file, or
    None when it is missing or not in that shape."""
    try:
        with open(os.path.join(path, IMAGE_SAVE_OWNER_FILE), encoding="utf-8") as fh:
            data = json.loads(fh.read(1000))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    cid, engine = data.get("container"), data.get("engine")
    if not (isinstance(cid, str) and _OWNER_ID_RE.fullmatch(cid)
            and isinstance(engine, str) and _ENGINE_ID_RE.fullmatch(engine)):
        return None
    return cid, engine


def sweep_orphaned_image_saves():
    """At the web UI's start: remove each saved-image folder saved on this
    Docker engine whose owner (the web UI container that saved it) is this
    container, restarted, or a container that no longer runs. A folder with
    no readable owner, or saved on another engine (whose containers this
    engine cannot see), is left to sweep_image_saves. Another web UI that
    shares the state folder and still runs keeps its folders."""
    own = _self_container_id()
    engine = engine_identity()
    if not engine:
        return
    for _name, path in _image_save_folders():
        owner = _read_image_save_owner(path)
        if owner is None or owner[1] != engine:
            continue
        if owner[0] == own or not _container_running(owner[0]):
            shutil.rmtree(path, ignore_errors=True)


def inspect_engine_image(ref):
    """What the engine holds for the image `ref`: {"id", "repo_tags",
    "repo_digests", "size", "platform"}, or None when it has no such image
    (or cannot be asked). Tags and digests that are not plain references are
    dropped."""
    m = _REF_RE.fullmatch(ref or "")
    if m is None:
        return None
    try:
        res = subprocess.run(["docker", "image", "inspect", "--format", "{{json .}}", m.group(0)],
                             capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    try:
        data = json.loads((res.stdout.strip().splitlines() or [""])[0])
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("Id"), str):
        return None
    image_id = data["Id"] if _IMAGE_ID_RE.fullmatch(data["Id"]) else None
    if image_id is None:
        return None
    tags = [t for t in data.get("RepoTags") or [] if isinstance(t, str) and _REF_RE.fullmatch(t)]
    digests = [d for d in data.get("RepoDigests") or [] if isinstance(d, str) and _REPO_DIGEST_RE.fullmatch(d)]
    size = data.get("Size")
    parts = [data.get(k) for k in ("Os", "Architecture", "Variant")]
    platform = "/".join(p for p in parts if isinstance(p, str) and re.fullmatch(r"[a-z0-9._-]+", p))
    return {"id": image_id, "repo_tags": tags, "repo_digests": digests,
            "size": size if isinstance(size, int) and size >= 0 else 0, "platform": platform}


# What a failed pull through the engine means, by classify_pull_failure's key.
_ENGINE_PULL_FAILURE = {
    "auth": "access was denied. The registry gives the same answer when the image or repository "
            "does not exist as when it is private and needs a login (docker login).",
    "notfound": "no image has that name or tag.",
    "dns": "the registry host could not be found.",
    "proxy": "a proxy or certificate check blocked the connection.",
    "disk": "there is no space left on the disk of the Docker engine.",
    "timeout": "the registry did not answer in time.",
}


def _mib(n):
    return (max(0, n) + 1024 * 1024 - 1) // (1024 * 1024)


# On the containerd image store docker save writes compressed layers: the
# free space asked for is the image's size divided by this (measured ratios
# of size to saved file run from about 1.9 to 4.3).
IMAGE_SAVE_COMPRESSED_FACTOR = 2


def engine_uses_containerd_store():
    """True when the engine keeps images in the containerd image store
    (docker info's driver-type io.containerd.snapshotter.v1); False for the
    classic store or when it cannot be read."""
    try:
        res = subprocess.run(["docker", "info", "--format", "{{json .DriverStatus}}"],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    if res.returncode != 0:
        return False
    try:
        rows = json.loads(res.stdout.strip() or "null")
    except ValueError:
        return False
    return any(isinstance(r, list) and len(r) == 2 and r[0] == "driver-type"
               and r[1] == "io.containerd.snapshotter.v1" for r in rows or ())


def _image_save_place():
    """Where images are saved, in words for a message."""
    return "the web UI's state folder (scan-guard)" if guard_state_dir() else "the results folder"


def save_engine_image(target_image, run_id, on_log, on_progress=None, cancel=None):
    """Save the image a plain name or docker: reference names from the engine
    for the sibling of run `run_id`: pulled through the engine first when the
    engine does not have it, as the scan tools did, then written with docker
    save (by image id, so the file is the image inspected) to
    image_save_root()/<run_id>/image.tar. Returns ({"dir", "archive",
    "repo_digests", "repo_tags"}, None), or (None, reason) with nothing left
    behind; (None, None) when cancelled. The caller removes "dir" after the
    scan."""
    ref = target_image[len("docker:"):] if target_image.startswith("docker:") else target_image
    m = _REF_RE.fullmatch(ref)
    if m is None or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}", run_id or ""):
        return None, "The image reference cannot be saved for the scan container."
    ref = m.group(0)
    info = inspect_engine_image(ref)
    if info is None:
        on_log("[ui] %s is not in the Docker engine: pulling it through the engine..." % ref)
        code, key = _pull_image(ref, on_log, on_progress=on_progress, cancel=cancel)
        if cancel is not None and cancel():
            return None, None
        if code != 0:
            return None, "Could not pull the image %s through the Docker engine: %s" % (
                ref, _ENGINE_PULL_FAILURE.get(key, "see the scan log."))
        info = inspect_engine_image(ref)
        if info is None:
            return None, "The Docker engine pulled %s but does not list it, so it cannot be saved for the scan." % ref
    sweep_image_saves()
    root = image_save_root()
    try:
        os.makedirs(root, mode=0o700, exist_ok=True)
    except OSError as exc:
        return None, "Could not make a folder to save the image %s in (%s): %s" % (
            ref, root, exc.strerror or exc)
    # Path barrier: the run folder resolves strictly inside the save root
    # (run_id was checked above; realpath + containment also stops a link).
    real_root = os.path.realpath(root)
    folder = os.path.realpath(os.path.join(real_root, run_id))
    if not folder.startswith(real_root + os.sep):
        return None, "The image reference cannot be saved for the scan container."
    try:
        os.mkdir(folder, 0o700)
    except OSError as exc:
        return None, "Could not make a folder to save the image %s in (%s): %s" % (
            ref, root, exc.strerror or exc)
    archive = os.path.join(folder, IMAGE_SAVE_FILENAME)
    _owner, _engine = _self_container_id(), engine_identity()
    if _OWNER_ID_RE.fullmatch(_owner or "") and _engine:
        try:
            with open(os.path.join(folder, IMAGE_SAVE_OWNER_FILE), "w", encoding="utf-8") as fh:
                json.dump({"container": _owner, "engine": _engine}, fh)
        except OSError:
            pass

    def _drop():
        shutil.rmtree(folder, ignore_errors=True)

    # How much docker save writes: on the classic image store, the image's
    # layers as they are, about its size; on the containerd image store the
    # layers as the engine keeps them, compressed, which is often a third or
    # less of the size and cannot be read from the docker command. So the
    # classic store is checked against the size, and the containerd store
    # only against half of it (a save that still runs out of space stops
    # with that reason and leaves nothing behind, below).
    containerd_store = engine_uses_containerd_store()
    need = (info["size"] // IMAGE_SAVE_COMPRESSED_FACTOR if containerd_store else info["size"]) \
        + IMAGE_SAVE_HEADROOM_BYTES
    free = None
    if os.environ.get("BOMLENS_SKIP_DISK_CHECK") != "1":
        try:
            free = shutil.disk_usage(folder).free
        except OSError:
            free = None
        if free is not None and free < need:
            _drop()
            return None, ("Not enough free space to save the image %s for the scan container: it "
                          "needs at least %d MB in %s and %d MB are free. Free space on that disk, or set "
                          "BOMLENS_SKIP_DISK_CHECK=1 to skip this check." % (
                              ref, _mib(need), _image_save_place(), _mib(free)))
    on_log("▶ Saving %s (%s%d MB) from the Docker engine for the scan container" % (
        ref, (info["platform"] + ", ") if info["platform"] else "", _mib(info["size"])))
    tail = []

    def _line(text):
        tail.append(text)
        del tail[:-20]
        on_log(text)

    rc = _stream_cmd(["docker", "save", "-o", archive, info["id"]], _line, cancel=cancel)
    if cancel is not None and cancel():
        _drop()
        return None, None
    if rc != 0 or not os.path.isfile(archive) or os.path.islink(archive):
        _drop()
        text = "\n".join(tail)
        why = ("there is no space left in %s. Free space on that disk and scan again." % _image_save_place()
               if re.search(r"no space left on device|disk quota exceeded", text, re.I)
               else "docker save failed (see the scan log).")
        return None, "Could not save the image %s from the Docker engine for the scan container: %s" % (ref, why)
    return {"dir": folder, "archive": archive, "repo_digests": info["repo_digests"],
            "repo_tags": info["repo_tags"]}, None

# AI usage scenarios (the CLI's --usage) the model risk assessment may be scoped
# to; forwarded to assess-ai-risk.sh as AI_USAGE_CONTEXT. A closed allowlist:
# only one of these exact literals — never the request string — reaches the scan
# environment or a docker-run argv.
_USAGE_CONTEXTS = ("internal", "product", "redistribute", "outputs-only")
_CONFORMANCE_PROFILES = ("default", "skt-submission", "bsi-tr-03183-2")
# CycloneDX versions a scan may be asked to write (the CLI's --spec-version,
# docker/lib/cdx-version.sh). The same closed-allowlist rule as _USAGE_CONTEXTS:
# only one of these literals reaches the scan environment or a docker-run argv.
_CDX_SPEC_VERSIONS = ("1.6", "1.7")
_REPORT_LANGS = ("en", "ko")
_PCT_ENV_NAMES = ("PURL_MIN_PCT", "LICENSE_MIN_PCT", "HASH_MIN_PCT", "FIELD_MIN_PCT")


def _valid_image_ref(ref):
    """True for a plain image reference (registry/name[:tag][@digest]).

    The image comes from server env (SBOM_FIRMWARE_IMAGE / SBOM_AIBOM_IMAGE),
    not user input, but we still allowlist the charset so a misconfigured env
    can't smuggle a docker-run flag (no leading '-', no whitespace/separators).
    run_sibling_scan re-applies the same _REF_RE inline as the taint barrier."""
    return bool(ref) and _REF_RE.fullmatch(ref) is not None


def _valid_model_id(mid):
    """True for a HuggingFace model id (owner/name; owner optional).

    Shares _MODEL_RE with the inline barrier in run_sibling_scan, so the value
    that reaches the command line is charset-constrained (no leading '-', no
    whitespace, no path traversal) regardless of call site."""
    return bool(mid) and _MODEL_RE.fullmatch(mid) is not None


def _env_flag_value(value):
    """Sanitize a free-text value (project name/version, SBOM author) for a
    docker-run `-e KEY=<value>` argument.

    It is already a single argv element (subprocess is invoked with a list and
    shell=False, so it can never split into a new flag), but we additionally
    strip control characters and the few shell-significant bytes so the value
    that reaches the command line is a plain, bounded token. `,'()&` are kept
    despite being shell-significant elsewhere: a legal entity name commonly
    carries them ("SK Telecom Co., Ltd.", "(주)..."), none of them can split
    or extend the argv (still one list element, shell=False), and none of the
    downstream consumers re-parses this value as shell syntax (docker-run argv
    here; jq --arg in stamp-document-metadata.sh; bomlens.sh's own --sbom-author
    is verified end-to-end through its `eval "$DOCKER_MSYS"docker run ...
    $(printf ... %q ...)` path, which is exactly what %q exists to make safe)."""
    return re.sub(r"[^\w.+:/ @=&(),'-]", "", (value or ""))[:256]


def scan_identity(qs):
    """The project name and version of a request, reduced to what reaches a
    scan container (_env_flag_value), as every request that names a scan's
    files reads them: the scan itself, /scan-exists and the AI declaration
    check. A scan in this process, in a sibling or through the build broker
    then uses the same name, and the form asks about the folder the scan
    writes. ("", "") parts are missing."""
    def one(k):
        return _env_flag_value(((qs.get(k) or [""])[0]).strip()).strip()
    return one("project"), one("version")


def _env_contact_value(value):
    """_env_flag_value for a "Name <https://...>" or "Name <address@host>"
    value (SBOM author, product supplier): the same allowlist plus the angle
    brackets that mark the URL or email, which stamp-document-metadata.sh reads
    to record it. Like every other byte kept here, `<` and `>` stay inside the
    one argv element (shell=False) and reach the entrypoint as literal text."""
    return re.sub(r"[^\w.+:/ @=&(),'<>-]", "", (value or ""))[:256]


def _one_line_field(value, limit):
    """A free-text form field reduced to one bounded line: control characters
    (newlines included) become spaces, surrounding whitespace is dropped, and
    the result is cut to `limit` characters."""
    return re.sub(r"[\x00-\x1f\x7f]", " ", value or "").strip()[:limit]


# Declared components (scripts/bomlens.sh --components / --no-components).
# A source scan reads sbom-declared.cdx.json at its own root (entrypoint.sh).
# A Yocto build directory has no such default in the CLI, which takes the file
# with --components; the web UI cannot name a host file, so it reads the file
# of that name at the root of the build directory the user picked. The file is
# copied into the run folder under a fixed name, as the CLI mounts each
# --components file at a fixed container path: the scan never opens a path the
# request chose, and a name with a space cannot split the space-separated
# DECLARED_COMPONENTS_FILES list.
DECLARED_DEFAULT_NAME = "sbom-declared.cdx.json"
DECLARED_COPY_NAME = ".declared-components.cdx.json"
# What the refusal and warning messages call the file (DECLARED_COMPONENTS_LABELS).
DECLARED_YOCTO_LABEL = "sbom-declared.cdx.json (at the root of the scanned folder)"
# apply-declared-components.py refuses a file over 4 MiB. One byte more is
# copied, so it is that script, not this server, that says the file is too large.
_DECLARED_MAX_BYTES = 4 * 1024 * 1024
# How the declaration step prints each reason a file was refused.
_DECLARED_ERROR_RE = re.compile(r"^\[declared-components\] ERROR: (.+)$")
MAX_DECLARED_REASONS = 20
# The declaration step's environment, set by a scan request only.
DECLARED_ENV_NAMES = ("DECLARED_COMPONENTS_FILES", "DECLARED_COMPONENTS_LABELS",
                      "DECLARED_COMPONENTS_SKIP", "DECLARED_COMPONENTS_APPLIED")


def declared_source_path(build_dir):
    """The declaration file at the root of a build directory, or None when the
    joined path does not stay directly inside that directory. build_dir comes
    from safe_scan_dir; the check is repeated here at the point of use."""
    base = os.path.realpath(build_dir)
    src = os.path.normpath(os.path.join(base, DECLARED_DEFAULT_NAME))
    if not src.startswith(base + os.sep) or os.path.dirname(src) != base:
        return None
    return src


def stage_yocto_declaration(build_dir, run_out):
    """Copy sbom-declared.cdx.json from the root of a Yocto build directory into
    the run folder. Returns (copied path, None), (None, None) when the build
    directory has no such file, or (None, reason) when it has one that is not a
    regular file (a symbolic link is not followed: it could point anywhere)."""
    src = declared_source_path(build_dir)
    if src is None:
        return None, "is outside the scanned folder"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(src, flags)
    except FileNotFoundError:
        return None, None
    except OSError:
        if os.path.islink(src):
            return None, "is a symbolic link"
        return None, "cannot be read"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "is not a regular file"
        # A hard link is as good as a symbolic one at naming a file elsewhere.
        if st.st_nlink > 1:
            return None, "is a hard link (it has %d names)" % st.st_nlink
        with os.fdopen(fd, "rb") as fh:
            fd = None
            data = fh.read(_DECLARED_MAX_BYTES + 1)
    except OSError:
        return None, "cannot be read"
    finally:
        if fd is not None:
            os.close(fd)
    dst = os.path.join(run_out, DECLARED_COPY_NAME)
    try:
        # Written fresh, never through whatever already sits at that name.
        if os.path.lexists(dst):
            os.remove(dst)
        out_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(out_fd, "wb") as out:
            out.write(data)
    except OSError:
        return None, "could not be copied into the run folder"
    return dst, None


def _declaration_component_count(path):
    """How many components the staged declaration file lists (0 if unreadable)."""
    try:
        with open(path, encoding="utf-8") as fh:
            return len(_dicts(_as_dict(json.load(fh)).get("components")))
    except (OSError, ValueError, RecursionError):
        return 0


def declaration_applied(run_id):
    """Whether this run's SBOM carries a component the declaration step marked
    (bomlens:declared), top level or nested."""
    p = run_file(run_id, "_bom.json")
    if not p:
        return False
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, RecursionError):
        return False
    stack = list(_dicts(_as_dict(data).get("components")))
    while stack:
        c = stack.pop()
        if any(q.get("name") == "bomlens:declared" and q.get("value") == "true"
               for q in _dicts(c.get("properties"))):
            return True
        stack.extend(_dicts(c.get("components")))
    return False


def declaration_refused(run_id, reasons):
    """{"file": <name of the _bom.refused.json>, "reasons": [...]} when this
    run's declaration file was refused, else None. The file is what decides it:
    entrypoint.sh writes it only on that path."""
    p = run_file(run_id, "_bom.refused.json")
    if not p or not os.path.isfile(p):
        return None
    return {"file": os.path.basename(p), "reasons": list(reasons)}


def declared_refusal_reason(line):
    """The reason in one '[declared-components] ERROR: ...' log line, or None."""
    if not isinstance(line, str):
        return None
    m = _DECLARED_ERROR_RE.match(line.strip())
    # Credential masking only, as the log line itself gets: a reason names the
    # hash a build output really has, and _scrub_error_text would hide it.
    return _mask_credentials(m.group(1))[:300] if m else None


def _pct_env(name):
    """Read a conformance-threshold percentage (PURL/LICENSE/HASH/FIELD_MIN_PCT)
    from this process's own environment, validated to an int 0-100, or None if
    unset/not a plain integer/out of range.

    validate-sbom.sh reads these with `--argjson`, which crashes the whole
    conformance step on a non-numeric value (jq: "invalid JSON text passed to
    --argjson") and silently accepts a numeric-but-nonsensical one (150%,
    -5%) as a coverage floor no scan could ever clear or always clears. Both
    scan paths call this and only ever see None (key omitted, validate-sbom.sh
    falls back to its own default) or a value already known to be sane -- the
    bad-input case never reaches either path, rather than reaching one and not
    the other."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return None
    try:
        n = int(raw)
    except ValueError:
        return None
    return n if 0 <= n <= 100 else None


def _self_container_id():
    """This container's own id, for `docker run --volumes-from` (mirrors
    entrypoint.sh's self_container_id). Docker bind-mounts /etc/hostname et al. from
    /var/lib/docker/containers/<id>/, so the full id is in /proc/self/mountinfo
    regardless of cgroup version; fall back to $HOSTNAME (the short id by default)."""
    try:
        with open("/proc/self/mountinfo", encoding="utf-8") as fh:
            for line in fh:
                m = re.search(r"/containers/([0-9a-f]{64})/", line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return os.environ.get("HOSTNAME", "")


def _path_under(path, base):
    """True when `path` resolves inside `base` (both realpath'd) — the containment
    guard for a container path handed to a sibling via --volumes-from."""
    try:
        rp = os.path.realpath(path)
        rb = os.path.realpath(base)
    except OSError:
        return False
    return rp == rb or rp.startswith(rb + os.sep)


# The folders of the user's that the launchers mount into this container: the
# folder the web UI was started from (SRC_DIR), the results folder (/host-output
# or SBOM_OUTPUT_DIR, often the same host folder), the added scan targets under
# SCAN_TARGETS_PARENT and any other SBOM_UI_SCAN_ROOTS entry. The same list as
# entrypoint.sh's SIBLING_SCAN_BASES and SIBLING_SCAN_PARENTS, plus the extra
# scan roots and any mount inside one of these.
SCAN_TARGETS_PARENT = "/scan-targets"
_SIBLING_SOCKET = "/var/run/docker.sock"
# This container's mounts as the engine reports them (.Mounts), the options
# they were created with (.HostConfig.Mounts: a volume's sub-folder, a bind
# that leaves out the mounts below it) and its SELinux label, one JSON value a
# line.
_MOUNTS_TEMPLATE = '{{json .Mounts}}{{"\\n"}}{{json .HostConfig.Mounts}}{{"\\n"}}{{json .ProcessLabel}}'
# Bind propagation modes carried to a sibling; rprivate is the default.
_PROPAGATIONS = ("shared", "slave", "private", "rshared", "rslave")
# Container paths the launchers mount the tool's own folders and files at
# (the state folder, the caches, the CA bundle, the settings, the line index),
# any path starting with /bomlens- among them. A mount there is never taken
# for a folder of the user's because an SBOM_UI_SCAN_ROOTS entry (/, say)
# holds it.
_TOOL_MOUNT_PATHS = ("/trivy-cache", "/trivy-db", "/vendored-in", "/tmp/sbomhome", "/root/.gradle",
                     "/root/.cache", "/usr/local/cargo/registry")


# The tool's own mounts a build container reads (BuildBroker): the user's
# Maven, Gradle and npm settings and Maven local repository, the user's Gradle
# cache and wrapper distributions, and the package caches the launchers may
# give (bomlens.sh's CACHE_MOUNTS). Nothing else of this container's reaches a
# build: not the guard-state folder, the Trivy cache, a registry login for
# image scans or the extra CA bundle (BuildBroker hands it a copy).
_BUILD_MOUNT_PATHS = ("/bomlens-settings/m2", "/bomlens-settings/gradle", "/bomlens-settings/npm",
                      "/bomlens-user-cache", "/tmp/sbomhome", "/root/.gradle",
                      "/usr/local/cargo/registry")


def _tool_mount(dst):
    """True when the container path `dst` is one of the tool's own mounts."""
    if dst.startswith("/bomlens-"):
        return True
    paths = _TOOL_MOUNT_PATHS + (TRIVY_CACHE_TARGET, os.environ.get("TRIVY_CACHE_DIR") or "")
    # An empty value or the root (TRIVY_CACHE_DIR=/) names no tool mount.
    paths = [p.rstrip("/") for p in paths if p.rstrip("/")]
    return any(dst == p or dst.startswith(p + "/") for p in paths)


def _user_mount(dst):
    """True when the mount at container path `dst` is (in) one of the user's
    folders: the start folder, the results folder, the added scan targets, or
    an SBOM_UI_SCAN_ROOTS entry unless it is one of the tool's own mounts."""
    def _under(base):
        base = os.path.normpath(base)
        return dst == base or dst.startswith(base.rstrip("/") + "/")
    if any(_under(b) for b in (SRC_DIR, "/host-output", OUTPUT_DIR, SCAN_TARGETS_PARENT)):
        return True
    return not _tool_mount(dst) and any(_under(r["path"]) for r in EXTRA_SCAN_ROOTS)


def _path_identity(base, rel="", want_dir=True, keep=None):
    """(device, inode) of `base`/`rel`, reached from the folder `base` one
    name at a time without following a link, or None when a name is a link,
    is missing or is not of the kind wanted (a folder, else a regular file).
    With a list `keep`, the descriptor of that folder or file is left open
    and added to it, so its inode stays in use until the caller closes it."""
    o_path = getattr(os, "O_PATH", 0)
    try:
        fd = os.open(base, os.O_RDONLY | o_path | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        parts = [p for p in rel.split("/") if p]
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            flags = os.O_RDONLY | o_path | os.O_NOFOLLOW | os.O_CLOEXEC
            if want_dir or not last:
                flags |= os.O_DIRECTORY
            nfd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nfd
            st = os.fstat(fd)
            if not (stat.S_ISDIR(st.st_mode) if want_dir or not last else stat.S_ISREG(st.st_mode)):
                return None
        st = os.fstat(fd)
        if keep is not None:
            keep.append(fd)
            fd = -1
        return st.st_dev, st.st_ino
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


# File systems that may not keep inode numbers the same for a folder seen
# through two mounts (FUSE, 9p, virtiofs, Docker Desktop's file sharing,
# network file systems). A mount check on one of them warns instead of
# stopping the scan.
_SHARED_FS = frozenset(("fuse", "fuseblk", "vfat", "msdos", "exfat", "9p", "virtiofs", "fakeowner",
                        "grpcfuse", "osxfs", "drvfs",
                        "vboxsf", "prl_fs", "nfs", "nfs4", "cifs", "smb3", "smbfs", "sshfs", "ceph",
                        "glusterfs", "afs", "lustre", "gpfs"))


def _shared_fs(path):
    """True when the container path `path` is on one of _SHARED_FS (the file
    system of the longest mount point in /proc/self/mountinfo holding it)."""
    best, fstype = "", ""
    for mp, _root, fs in _mountinfo_rows():
        mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), mp)
        if ((mp == "/" or path == mp or path.startswith(mp.rstrip("/") + "/"))
                and len(mp) >= len(best)):
            best, fstype = mp, fs
    return fstype in _SHARED_FS or fstype.startswith("fuse.")


def _mount_check(path, ident):
    """A _SiblingMounts check: (path, device, inode, "warn" on a shared file
    system, else "strict")."""
    return (path,) + tuple(ident) + ("warn" if _shared_fs(path) else "strict",)


class _SiblingMounts(list):
    """The flags of _sibling_scan_mounts and _sibling_file_mount, with
    `checks`: (container path, device, inode, mode) of each folder or file of
    the user's the sibling is given, as this container sees it, and `fds`:
    descriptors of those folders and files, held open until close() (or until
    the list is dropped) so their inodes stay in use while the sibling
    starts. _sibling_entry has the sibling compare each with what it was
    given before the scan."""

    def __init__(self, flags=(), checks=(), fds=()):
        super().__init__(flags)
        self.checks = list(checks)
        self.fds = list(fds)

    def close(self):
        while self.fds:
            try:
                os.close(self.fds.pop())
            except OSError:
                pass

    def __del__(self):
        self.close()


# Run first in a sibling given folders of the user's: each path named in
# BOMLENS_MOUNT_CHECK_<n> ("device:inode:mode:path", n from 1 to
# BOMLENS_MOUNT_CHECKS) must be the folder or file that device and inode name.
# A mismatch stops the container, or only warns when mode is "warn" (a shared
# file system, _SHARED_FS). An image with no stat command skips the checks
# with a warning. The same text as entrypoint.sh's mount_check_prelude.
_MOUNT_CHECK_SH = (
    r'''case "${BOMLENS_MOUNT_CHECKS:-0}" in ''|*[!0-9]*) BOMLENS_MOUNT_CHECKS=0 ;; esac; if [ "${BOMLENS_MOUNT_CHECKS:-0}" -gt 0 ] && ! command -v stat >/dev/null 2>&1; then echo "[WARN] this image has no stat command, so the folders given to this container are not checked." >&2; BOMLENS_MOUNT_CHECKS=0; fi; _bmc_i=1; while [ "$_bmc_i" -le "${BOMLENS_MOUNT_CHECKS:-0}" ]; do eval "_bmc_c=\${BOMLENS_MOUNT_CHECK_$_bmc_i-}"; _bmc_w=${_bmc_c%%:*}; _bmc_c=${_bmc_c#*:}; _bmc_w=$_bmc_w:${_bmc_c%%:*}; _bmc_c=${_bmc_c#*:}; _bmc_m=${_bmc_c%%:*}; _bmc_p=${_bmc_c#*:}; _bmc_g=$(stat -L -c %d:%i -- "$_bmc_p" 2>/dev/null) || _bmc_g=; if [ -z "$_bmc_p" ] || [ "$_bmc_g" != "$_bmc_w" ]; then if [ "$_bmc_m" = warn ] && [ -n "$_bmc_p" ]; then echo "[WARN] $_bmc_p could not be confirmed as the folder the scan was set up with (its file system may not keep file numbers), so the scan goes on." >&2; else echo "[ERROR] $_bmc_p in this container is not the folder the scan was set up with, so the container stops. Start the scan again. If the folder was moved or replaced on the host, restart the web UI first." >&2; exit 1; fi; fi; unset "BOMLENS_MOUNT_CHECK_$_bmc_i"; _bmc_i=$((_bmc_i + 1)); done; unset BOMLENS_MOUNT_CHECKS _bmc_i _bmc_c _bmc_w _bmc_m _bmc_p _bmc_g'''
)


def _sibling_entry(checks, image, entrypoint, argv=()):
    """The end of a sibling's docker run: `entrypoint` of `image` with
    `argv`, run after the checks of _MOUNT_CHECK_SH when `checks` (see
    _SiblingMounts) name any path."""
    if not checks:
        return ["--entrypoint", entrypoint, image, *argv]
    out = ["-e", "BOMLENS_MOUNT_CHECKS=%d" % len(checks)]
    for i, (path, dev, ino, mode) in enumerate(checks, 1):
        out += ["-e", "BOMLENS_MOUNT_CHECK_%d=%d:%d:%s:%s" % (i, dev, ino, mode, path)]
    return out + ["--entrypoint", "/bin/sh", image, "-c", _MOUNT_CHECK_SH + '; exec "$@"',
                  "bomlens-mount-check", entrypoint, *argv]


def _asked_read_only(opts):
    """`opts` for a mount made read-only on request: the mounts below it are
    not left writable, whatever this container's mount does."""
    return dict(opts, ro_nonrecursive=False) if opts.get("ro_nonrecursive") else opts


def _mount_row(row):
    """(type, name, source, destination, rw, options) of a _container_mounts
    row; options is {} for a row without them."""
    kind, name, src, dst, rw = row[:5]
    return kind, name, src, dst, rw, (row[5] if len(row) > 5 else {})


def _sibling_file_mount(self_cid, path, why, bind_alone=False):
    """How a sibling gets the one file `path` (a signing key): [] when it lies
    on a mount of this container that is not one of the user's folders (that
    mount is given as it is), the --mount of that file alone, read-only, when
    it lies in a bind-mounted user folder, or None with the reason appended to
    `why`. With `bind_alone` (an image saved for the sibling, in the
    guard-state folder the sibling is not given) a file on any bind mount is
    bound alone. The path is taken as written: absolute, a regular file, with no
    link anywhere in it. The result is a _SiblingMounts whose checks name the
    file when it is bound alone."""
    def _refuse(reason):
        why.append(reason)
        return None
    if not path.startswith("/") or any(c in path for c in '"\n\r'):
        return _refuse("not an absolute path without quotes or line breaks")
    if os.path.realpath(path) != os.path.normpath(path) or os.path.normpath(path) != path:
        return _refuse("the path is reached through a link or has a . or .. part")
    if not os.path.isfile(path) or os.path.islink(path):
        return _refuse("not a regular file")
    rows = _container_mounts(self_cid)
    if rows is None:
        return _refuse("this container's mounts could not be read")
    best = None
    for row in rows:
        kind, _name, src, dst, _rw, opts = _mount_row(row)
        dst = (dst or "").rstrip("/") or "/"
        if (dst != "/" and (path == dst or path.startswith(dst + "/"))
                and (best is None or len(dst) > len(best[3]))):
            best = (kind, _name, src, dst, opts)
    if best is None:
        return _refuse("the file is on no mount")
    kind, _name, src, dst, opts = best
    if not _user_mount(dst) and not bind_alone:
        return _SiblingMounts() if kind in ("bind", "volume") else _refuse("the file is on a %s mount" % kind)
    if kind != "bind" or not src or any(c in src for c in '"\n\r'):
        return _refuse("the file lies in a folder that is not a plain bind mount")
    fds = []
    ident = _path_identity(dst, path[len(dst):], want_dir=False, keep=fds)
    if ident is None:
        return _refuse("the path is reached through a link or has a . or .. part")
    return _SiblingMounts(["--mount", _mount_spec("bind", src.rstrip("/") + path[len(dst):], path, True,
                                                  _asked_read_only(opts))],
                          [_mount_check(path, ident)], fds)


def _trivy_db_mounted():
    """True when a mount of this container provides Trivy's database: one at
    /trivy-db, or at Trivy's default cache folder ($XDG_CACHE_HOME/trivy, else
    ~/.cache/trivy), at a folder that holds it or inside it."""
    home = os.environ.get("HOME") or "/root"
    cache = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.join(home, ".cache"), "trivy")
    cache = os.path.normpath(cache)
    # A tmpfs there holds nothing a sibling could share, and is not carried.
    points = [mp for mp, _root, fstype in _mountinfo_rows() if fstype not in ("tmpfs", "ramfs")]
    for mp in points:
        if mp == "/trivy-db" or mp == cache or mp.startswith(cache + "/"):
            return True
        if mp not in ("/", home) and cache.startswith(mp.rstrip("/") + "/"):
            return True
    return False


def _mounted_here(path):
    """True when a mount of this container that a sibling is given (not a
    tmpfs) sits exactly at `path`."""
    return any(mp == path and fstype not in ("tmpfs", "ramfs") for mp, _root, fstype in _mountinfo_rows())


def _container_mounts(cid):
    """This container's mounts as (type, name, source, destination, rw,
    options) rows, from docker inspect, or None when they cannot be read or
    do not parse. A tab or a line break in a path leaves nothing of the list
    trusted. options: the bind propagation (when not the default), the
    SELinux relabel mode (z or Z) and, for a Z, the SELinux level of this
    container, a volume's sub-folder and no-copy flag, whether a bind leaves
    out the mounts below its folder, and for a read-only bind whether the
    mounts below it stay writable or are made read-only by force."""
    try:
        res = subprocess.run(["docker", "inspect", "-f", _MOUNTS_TEMPLATE, cid],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    lines = res.stdout.split("\n")
    try:
        points = json.loads(lines[0])
        specs = json.loads(lines[1]) if len(lines) > 1 and lines[1].strip() else None
        label = json.loads(lines[2]) if len(lines) > 2 and lines[2].strip() else ""
    except ValueError:
        return None
    if not isinstance(points, list) or not isinstance(specs, (list, type(None))):
        return None
    level = ""
    if isinstance(label, str):
        parts = label.split(":", 3)
        if len(parts) == 4 and re.fullmatch(r"s[0-9]+(-s[0-9]+)?(:c[0-9]+([.,]c[0-9]+)*)?", parts[3]):
            level = parts[3]
    by_target = {}
    for s in specs or ():
        if isinstance(s, dict) and isinstance(s.get("Target"), str) and isinstance(s.get("Type"), str):
            by_target[(s["Type"], s["Target"].rstrip("/") or "/")] = s
    rows = []
    for p in points:
        if not isinstance(p, dict):
            return None
        vals = ["" if p.get(k) is None else p.get(k)
                for k in ("Type", "Name", "Source", "Destination", "Mode", "Propagation")]
        if not all(isinstance(v, str) for v in vals) or not isinstance(p.get("RW"), bool):
            return None
        if any(c in v for v in vals for c in "\t\n\r"):
            return None
        kind, name, src, dst, mode, prop = vals
        spec = by_target.get((kind, dst.rstrip("/") or "/")) or {}
        vopts = spec.get("VolumeOptions") if isinstance(spec.get("VolumeOptions"), dict) else {}
        bopts = spec.get("BindOptions") if isinstance(spec.get("BindOptions"), dict) else {}
        flags = set(mode.split(","))
        subpath = vopts.get("Subpath") if isinstance(vopts.get("Subpath"), str) else ""
        relabel = "Z" if "Z" in flags else ("z" if "z" in flags else "")
        rows.append((kind, name, src, dst, p["RW"], {
            "propagation": prop if prop in _PROPAGATIONS else "",
            "relabel": relabel,
            "level": level if relabel == "Z" else "",
            "subpath": subpath,
            "nocopy": vopts.get("NoCopy") is True or "nocopy" in flags,
            "nonrecursive": bopts.get("NonRecursive") is True,
            "ro_nonrecursive": bopts.get("ReadOnlyNonRecursive") is True,
            "ro_force": bopts.get("ReadOnlyForceRecursive") is True,
        }))
    return rows


def _mount_spec(kind, source, target, readonly, opts=None):
    """One --mount value, each path a quoted CSV field so a comma is kept,
    with the options of _container_mounts a --mount can carry: a bind's
    propagation and recursion (bind-recursive: disabled for a bind that
    leaves out the mounts below its folder; for a read-only one, writable
    when the mounts below stay writable, readonly when they are made
    read-only by force, which needs bind-propagation=rprivate), a volume's
    sub-folder and no-copy flag. (An SELinux relabel has no --mount form;
    _sibling_scan_mounts gives the sibling this container's level.)"""
    opts = opts or {}
    extra = ""
    if kind == "bind":
        force = readonly and opts.get("ro_force") and not opts.get("nonrecursive")
        if force:
            extra += ",bind-propagation=rprivate"
        elif opts.get("propagation") in _PROPAGATIONS:
            extra += ",bind-propagation=%s" % opts["propagation"]
        if opts.get("nonrecursive"):
            extra += ",bind-recursive=disabled"
        elif force:
            extra += ",bind-recursive=readonly"
        elif readonly and opts.get("ro_nonrecursive"):
            extra += ",bind-recursive=writable"
    elif kind == "volume":
        if opts.get("subpath"):
            extra += ',"volume-subpath=%s"' % opts["subpath"]
        if opts.get("nocopy"):
            extra += ",volume-nocopy"
    return 'type=%s,"source=%s","target=%s"%s%s' % (kind, source, target,
                                                    ",readonly" if readonly else "", extra)


GUARD_STATE_MOUNT = "/bomlens-state"


def _sibling_scan_mounts(self_cid, wanted, why=None, guard_state=False, keep_only=None, build=False):
    """The --mount flags for a sibling container that leave it, of the user's
    folders, only the paths in `wanted`, a list of (container path, read_only).
    Used in place of --volumes-from: every other mount of this container (the
    guard-state folder, the CA bundle, the Trivy cache, ...) is given again as
    it is (bind mounts by their host folder, volumes by name and sub-folder,
    each with the options _mount_spec carries; the engine socket is left to
    the caller), and the user's folders are not given at all. Each wanted path
    inside one is bound at the same container path from the host folder
    docker inspect names for that mount, read-only when the mount is or when
    asked. A wanted path that is a whole user folder gives that mount. When a
    mount was made with an SELinux private label (Z), the sibling runs at this
    container's SELinux level, so it can read what this container can.

    The rules are entrypoint.sh's sibling_scan_mounts: a path is taken as
    written (absolute, with no . or .. part, no empty part) and must be an
    existing folder with no link in it below the mount that holds it, so its
    real path is that mount's real path joined with the rest. A path outside
    every user folder must not lead into one, and must lie on one of this
    container's other mounts (a folder in this container's own layer cannot
    be given; entrypoint.sh does not need this rule, its paths are mounts). A path in part of a volume (which
    cannot be bound alone) fails, as do unreadable mounts and a path with a
    double quote or a line break; so does any other mount of this container
    with a double quote or a line break in its path, since it cannot be given
    again as it is. On failure the result is None, and the caller does not
    start the sibling rather than start it with more. The reason, naming the
    container path (never the host path), is appended to the list `why`.

    The result is a _SiblingMounts: its checks name each bind-mounted folder
    of the user's the sibling is given, with the device and inode this
    container sees there (a path below a mount reached one name at a time
    without following a link).

    The guard-state folder (GUARD_STATE_MOUNT) is left out unless
    `guard_state` is set, for the one scan that needs it (a source scan in
    the deep CVE image, which starts the build container itself); it is then
    given with its run-records folder read-only over it, so no scan
    container can write the record of a run's mode (record_file_mode).

    With `keep_only` (a list of container paths), of the other mounts only
    those that hold one of these paths are given, read-only, and the
    guard-state folder is not (the input container, prepare_input_in_sibling).

    With `build`, of the other mounts only those at or below the settings and
    cache folders a build reads (_BUILD_MOUNT_PATHS) are given, each as it
    is, and the guard-state folder is not (the build container BuildBroker
    starts for a source scan, which --volumes-from gave every mount)."""
    def _refuse(reason, path=None):
        if why is not None:
            why.append(reason if path is None else "%s: %s" % (
                reason, path.replace("\n", "\\n").replace("\r", "\\r")))
        return None

    def _odd(value):
        return any(c in value for c in '"\n\r')

    _mounted_odd = "a mounted path contains a double quote or line break"
    rows = _container_mounts(self_cid)
    if rows is None:
        return _refuse("this container's mounts could not be read (docker inspect)")

    user, keep, kept_dsts = [], [], []
    # Descriptors kept by _path_identity; closed when this holder is dropped
    # (a refusal) unless handed to the result.
    held = _SiblingMounts()
    fds = held.fds
    level = ""
    for row in rows:
        kind, name, src, dst, rw, opts = _mount_row(row)
        if not dst:
            continue
        dst = dst.rstrip("/") or "/"
        if dst == _SIBLING_SOCKET:
            continue
        if _odd(dst):
            return _refuse(_mounted_odd, dst)
        if opts.get("level") and kind in ("bind", "volume"):
            level = opts["level"]
        if build and not _user_mount(dst) and not any(
                dst == b or dst.startswith(b + "/") for b in _BUILD_MOUNT_PATHS):
            continue
        if keep_only is not None and not _user_mount(dst):
            if not any(k == dst or k.startswith(dst.rstrip("/") + "/") for k in keep_only):
                continue
            if kind == "bind" and src and not _odd(src):
                keep.append(_mount_spec("bind", src, dst, True, _asked_read_only(opts)))
                kept_dsts.append(dst)
            elif kind == "volume" and name and not _odd(name) and not _odd(opts.get("subpath") or ""):
                keep.append(_mount_spec("volume", name, dst, True, _asked_read_only(opts)))
                kept_dsts.append(dst)
            continue
        if _user_mount(dst):
            user.append({"type": kind, "name": name, "src": src, "dst": dst, "rw": rw, "opts": opts,
                         "real": os.path.realpath(dst), "whole": None, "binds": []})
        elif dst == GUARD_STATE_MOUNT:
            if not guard_state:
                continue
            if kind != "bind" or not src or _odd(src):
                return _refuse("the guard-state folder is not a host folder", dst)
            if run_record_dir(create=True) is None:
                return _refuse("the run-records folder cannot be made", dst)
            keep.append(_mount_spec("bind", src, dst, not rw, opts))
            keep.append(_mount_spec("bind", src.rstrip("/\\") + "/" + RUN_RECORD_DIRNAME,
                                    dst + "/" + RUN_RECORD_DIRNAME, True, _asked_read_only(opts)))
            kept_dsts.append(dst)
        elif kind == "bind":
            if not src or _odd(src):
                return _refuse(_mounted_odd, dst)
            keep.append(_mount_spec("bind", src, dst, not rw, opts))
            kept_dsts.append(dst)
        elif kind == "volume":
            if not name or _odd(name) or _odd(opts.get("subpath") or ""):
                return _refuse(_mounted_odd, dst)
            keep.append(_mount_spec("volume", name, dst, not rw, opts))
            kept_dsts.append(dst)
        # Any other kind (tmpfs, ...) is not carried by --volumes-from either.

    asked = []
    for path, readonly in wanted:
        if not path:
            continue
        if _odd(path):
            return _refuse("the path contains a double quote or line break", path)
        if not path.startswith("/"):
            return _refuse("the path is not absolute", path)
        if path != "/":
            path = path.rstrip("/")
        if re.search(r"/\.\.?/|//", path + "/"):
            return _refuse("the path has a . or .. or empty part", path)
        if not os.path.isdir(path):
            return _refuse("the folder does not exist", path)
        real = os.path.realpath(path)
        best = None
        for m in user:
            if path == m["dst"] or path.startswith(m["dst"] + "/"):
                if best is None or len(m["dst"]) > len(best["dst"]):
                    best = m
        if best is None:
            # Outside the user's folders as written: it must not lead into one.
            if any(real == m["real"] or real.startswith(m["real"].rstrip("/") + "/") for m in user):
                return _refuse("the path is reached through a link", path)
            # Nor may it be on no mount at all: the sibling would not see it
            # (a results folder in this container's own layer, say).
            if not any(path == k or path.startswith(k.rstrip("/") + "/") for k in kept_dsts):
                return _refuse("the folder is not on a mount that can be given to the scan "
                               "container (mount it from the host)", path)
            continue
        asked.append((path, readonly))
        if path == best["dst"]:
            if real != best["real"]:
                return _refuse("the path is reached through a link", path)
            best["whole"] = readonly if best["whole"] is None else (best["whole"] and readonly)
            continue
        rel = path[len(best["dst"]) + 1:]
        if real != os.path.join(best["real"], rel):
            return _refuse("the path is reached through a link", path)
        if best["type"] != "bind" or not best["src"]:
            return _refuse("the path lies inside a Docker volume", path)
        if _odd(best["src"]):
            return _refuse(_mounted_odd, best["dst"])
        ident = _path_identity(best["dst"], rel, keep=fds)
        if ident is None:
            return _refuse("the path is reached through a link", path)
        for b in best["binds"]:
            if b[0] == path:
                b[2] = b[2] and readonly
                break
        else:
            best["binds"].append([path, best["src"].rstrip("/") + "/" + rel, readonly, ident])

    out, checks = [], []
    for spec in keep:
        out += ["--mount", spec]
    for m in user:
        whole = m["whole"]
        if whole is None:
            # A mount inside an asked path: part of what was asked, as this
            # container sees it.
            inside = [ro for p, ro in asked if m["dst"].startswith(p.rstrip("/") + "/")]
            if inside:
                whole = all(inside)
        if whole is not None:
            if m["type"] == "bind" and m["src"] and not _odd(m["src"]):
                ident = _path_identity(m["dst"], keep=fds)
                if ident is None:
                    return _refuse("the folder cannot be read", m["dst"])
                out += ["--mount", _mount_spec("bind", m["src"], m["dst"], whole or not m["rw"],
                                               _asked_read_only(m["opts"]) if whole else m["opts"])]
                checks.append(_mount_check(m["dst"], ident))
            elif (m["type"] == "volume" and m["name"] and '"' not in m["name"]
                  and not _odd(m["opts"].get("subpath") or "")):
                out += ["--mount", _mount_spec("volume", m["name"], m["dst"], whole or not m["rw"], m["opts"])]
            elif m["type"] in ("bind", "volume"):
                return _refuse(_mounted_odd, m["dst"])
            else:
                return _refuse("the folder is not a bind mount or a volume", m["dst"])
        for target, source, readonly, ident in m["binds"]:
            out += ["--mount", _mount_spec("bind", source, target, readonly or not m["rw"],
                                           _asked_read_only(m["opts"]) if readonly else m["opts"])]
            checks.append(_mount_check(target, ident))
    if level:
        # A mount made with a private SELinux label (Z) carries this
        # container's MCS categories, so a sibling at a level of its own
        # could not read it: the sibling runs at this container's level.
        out += ["--security-opt", "label=level:%s" % level]
    result = _SiblingMounts(out, checks)
    result.fds, held.fds = fds, []
    return result


def _sibling_input_folder(path):
    """The folder a sibling is given for an input: the path itself when it is a
    folder, otherwise the folder that holds the file (an upload's own token
    folder, or a Yocto document with the archive beside it)."""
    return path if os.path.isdir(path) else os.path.dirname(path)


def _signal_session(sid, sig):
    """Send `sig` to every process in session `sid` (a child started with
    start_new_session=True): its process group, and any group made inside it."""
    try:
        os.killpg(sid, sig)
    except OSError:
        pass
    pids = []
    try:
        pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        try:
            pids = [int(p) for p in subprocess.run(["ps", "-A", "-o", "pid="], capture_output=True,
                                                   text=True, timeout=5).stdout.split()]
        except (OSError, ValueError, subprocess.SubprocessError):
            pids = []
    for pid in pids:
        if pid == sid:
            continue
        try:
            if os.getsid(pid) == sid:
                os.kill(pid, sig)
        except OSError:
            pass


def run_deep_license_first(source_root, out_dir, project, version, env, on_log, cancel=None,
                           heartbeat=None):
    """Run deep-license.sh (scancode) in THIS container before a sibling that
    has no scancode (the deep-cve image) post-processes the same source tree.
    Writes <prefix>_scancode.json into out_dir and sets BOMLENS_DEEP_LICENSE_RC,
    BOMLENS_DEEP_LICENSE_STARTED and BOMLENS_DEEP_LICENSE_ENDED in env, which
    run_sibling_scan forwards so the sibling's entrypoint.sh records the step
    from them.

    scancode prints nothing while it runs, so `cancel()` is polled every
    second rather than per output line, and `heartbeat()` (an SSE comment, so
    a closed stream is noticed) is called every few seconds. On cancel every
    process of the script's session is sent SIGTERM (deep-license.sh stops
    scancode on it) and SIGKILL once CANCEL_GRACE_SECONDS have passed.
    Returns the exit code, or None when cancelled."""
    prefix = output_prefix(project, version)
    out = os.path.realpath(os.path.join(out_dir, prefix + "_scancode.json"))
    if not out.startswith(os.path.realpath(out_dir) + os.sep):
        on_log("[ERROR] The licence scan output path leaves the run folder; not running it.")
        return 1
    try:
        os.remove(out)
    except OSError:
        pass
    run_env = dict(env)
    run_env["DEEP_LICENSE_EXCLUDE"] = ("%s %s" % (env.get("SRC_TREE_EXCLUDE", ""), prefix)).strip()
    stamp = lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    started = stamp()
    on_log("[INFO] --deep-license with --deep-cve: running the licence scan here, then post-processing in the deep-cve image.")
    rc = 1
    cancelled = False
    try:
        proc = subprocess.Popen(["bash", os.path.join(LIB_DIR, "deep-license.sh"), source_root, out],
                                env=run_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, start_new_session=True)
    except OSError as exc:
        on_log("[WARN] the licence scan could not be started: %s" % exc)
        proc = None
    if proc is not None:
        lines = []
        lock = threading.Lock()

        def _read():
            for raw in proc.stdout:
                with lock:
                    lines.append(raw.rstrip("\n"))
        reader = threading.Thread(target=_read, daemon=True)
        reader.start()

        def _flush():
            with lock:
                pending = lines[:]
                del lines[:]
            for ln in pending:
                on_log(ln)

        def _signal(sig):
            # The script's session: its own process group, and the group
            # `timeout` makes for scancode inside it.
            _signal_session(proc.pid, sig)

        last_beat = time.monotonic()
        while True:
            try:
                proc.wait(timeout=1)
                break
            except subprocess.TimeoutExpired:
                pass
            _flush()
            if heartbeat and time.monotonic() - last_beat >= 5:
                heartbeat()
                last_beat = time.monotonic()
            if cancel and cancel():
                cancelled = True
                _signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=CANCEL_GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    _signal(signal.SIGKILL)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                # Anything still in the group (a scancode worker) goes too.
                _signal(signal.SIGKILL)
                break
        reader.join(timeout=5)
        _flush()
        rc = proc.returncode if proc.returncode is not None else 1
    if cancelled:
        on_log("[INFO] the licence scan was stopped (scan cancelled).")
        return None
    env["BOMLENS_DEEP_LICENSE_RC"] = str(rc if 0 <= rc <= 255 else 1)
    env["BOMLENS_DEEP_LICENSE_STARTED"] = started
    env["BOMLENS_DEEP_LICENSE_ENDED"] = stamp()
    return rc


def _ensure_sibling_image(image, own_image, on_log, on_progress=None, cancel=None):
    """Make a sibling's image present. Pull progress goes to the live log so
    the (heavy, one-time) firmware/aibom image download shows rather than a
    silent stall. This container's own image is never pulled: it is here, and
    an id has no registry; False when it is not in the engine."""
    if own_image:
        if not _sibling_image_present(image):
            on_log("[ui] cannot launch sibling: this container's own image %s is not "
                   "in the engine" % image)
            return False
    elif not _sibling_image_present(image):
        on_log("[ui] pulling %s (first run is large; one-time download)..." % image)
        # Through the same reader the pre-pull endpoint uses, so this path also
        # reports layer counts instead of stalling with only raw pull lines.
        _pull_image(image, on_log,
                    on_progress=(lambda snap: on_progress({"phase": "pull", **snap}))
                    if on_progress is not None else None,
                    cancel=cancel)
    else:
        # Already present is not the same as current: a stale `:latest` layer
        # from before a fix would otherwise run forever once cached. Bounded by
        # a stall timeout (see refresh_sibling_image_quietly), so this never
        # delays a scan by more than a few seconds on a normal or offline host.
        refresh_sibling_image_quietly(image, on_log)
    return True


# run_sibling_scan's answer when a source scan asked for with
# broker_required cannot use the build broker: nothing was started, and the
# caller runs the scan in its own process as before.
SIBLING_BROKER_UNAVAILABLE = -4


def run_sibling_scan(image, mode, out_dir, on_log, **kwargs):
    """_run_sibling_scan, and then the end of the build broker it started
    for a source scan (SourceBrokerRun.finish), however it returned."""
    holder, opened = [], []
    try:
        return _run_sibling_scan(image, mode, out_dir, on_log, _broker_holder=holder,
                                 _opened=opened, **kwargs)
    finally:
        for run in holder:
            run.finish()
        # Every folder and file held open for the mount checks, whichever way
        # the function returned.
        for part in opened:
            part.close()


def _run_sibling_scan(image, mode, out_dir, on_log, *, upload_file=None, model_id=None,
                      source_root=None, target_image=None, target_dir=None,
                      yocto_build_dir=None, own_image=False, dataset_ref=None,
                      extra_env=None, on_progress=None, on_deepcve_progress=None,
                      cancel=None, container_name=None, run_label=None, image_archive=None,
                      image_repo_digests=(), image_repo_tags=(), scan_id=None, broker=False,
                      broker_required=False, _broker_holder=None, _opened=None):
    """Run a firmware/aibom SBOM scan in a SIBLING container.

    The desktop app's base UI image is permissive-only (no GPL firmware tools,
    no heavy aibom deps), so when the user picks firmware/AI we hand the job to
    the dedicated firmware/aibom image launched via the mounted host Docker
    socket — the same sibling pattern entrypoint.sh uses for cdxgen language
    images. The sibling runs the FULL run-scan pipeline (generate + normalize +
    notice + security + sign) with MODE set, writing finished artifacts straight
    into the run's output dir, which is under THIS container's OUTPUT_DIR. So the
    base container just streams the sibling's log and then summarizes the
    artifacts exactly as it does for an in-process scan.

    The sibling sees files at the same container paths as this container: its
    mounts are this container's own, read with docker inspect, except that of
    the user's folders (the start folder, the results folder, the added scan
    targets) it gets only `out_dir` and its input (_sibling_scan_mounts). Each
    host folder is the one the engine already resolved, given as a quoted
    --mount field: a Windows drive path (C:/…) given as a -v spec would be
    split at its ':' by the in-container Linux docker CLI. When the mounts
    cannot be narrowed so, the sibling is not started (returns -1).
      out_dir      the run's output dir (HOST_OUTPUT_DIR / -w; == run_out)
      upload_file  the firmware/binary upload or an uploaded/found SBOM, read in
                   place as TARGET_FILE / ANALYZE_SBOM
      source_root  a source tree to scan, read in place as SOURCE_ROOT  [SOURCE, deep-cve only]
      target_dir   a directory to scan, read in place as TARGET_DIR    [ROOTFS, deep-cve only]
      yocto_build_dir a Yocto build directory with no SBOM, read in place as
                   YOCTO_BUILD_DIR (its manifests)                  [ANALYZE]
      dataset_ref  a dataset reference (hf:<owner>/<name>, a Figshare URL, DOI or
                   item number), forwarded as DATASET_REF           [DATASET]
      own_image    `image` is this container's own image id (_own_image_ref):
                   present by definition, so it is neither pulled nor refreshed
      target_image a container image reference, forwarded as TARGET_IMAGE (not a
                   path — validated against _REF_RE, not containment)  [IMAGE, deep-cve only]
      image_archive the image a plain-name or docker: target_image names, saved
                   from the engine (save_engine_image): given alone, read-only,
                   as TARGET_IMAGE_ARCHIVE, with image_repo_digests and
                   image_repo_tags (what the engine lists for it) as
                   TARGET_IMAGE_REPO_DIGESTS and TARGET_IMAGE_REPO_TAGS; the
                   sibling then gets no socket              [IMAGE]
      broker       a source scan asks this server for its build container
                   (SourceBrokerRun, BuildBroker) and gets no socket, when
                   the image knows the broker (its own image, or one with
                   BUILD_BROKER_LABEL) and the broker can be set up; else it
                   runs as before, with the reason in the log  [SOURCE]
    The host socket is mounted only for SOURCE (which launches its own
    cdxgen-language sibling in turn) and IMAGE (which reads the image from the
    engine) unless its target is read without the engine; FIRMWARE, AIBOM,
    ANALYZE, ROOTFS, BINARY and MODELFILE get /dev/null in its place
    (_SIBLING_ENGINE_MODES, _sibling_needs_engine). Nothing is started while
    the engine is reached over plain TCP (engine_open_to_containers).

    Returns the sibling's exit code, or -1 if docker could not be invoked.
    Streams every line (docker pull progress + scan log) through on_log so the
    SSE UX is identical to an in-process scan.
    """
    # Gate every user-influenced value with an inline full-match allowlist right
    # before it reaches the command line, and REBIND each name to the match's
    # group(0). The value that flows into the docker-run argv is then the freshly
    # extracted match, not the original (taint-carrying) string — a guard that
    # merely returns on a failed re.fullmatch but reuses the original variable
    # does NOT break command-injection taint, whereas `m.group(0)` does. The
    # charsets admit no leading '-', whitespace, ':' (which would split a -v
    # mount) or shell metacharacter.
    _m = _REF_RE.fullmatch(image) if image else None
    if _m is None:
        on_log("[ui] refusing to launch sibling: invalid image reference")
        return -1
    image = _m.group(0)
    if mode not in _SIBLING_MODES:
        on_log("[ui] refusing to launch sibling: unsupported mode")
        return -1
    # Pin MODE to the exact matched literal (drops the caller's string identity).
    mode = _SIBLING_MODES[_SIBLING_MODES.index(mode)]
    if engine_open_to_containers():
        on_log("[ERROR] " + _OPEN_ENGINE_REFUSAL % mode.lower())
        return -1
    # The sibling gets this container's mounts (_sibling_scan_mounts); we need its id.
    self_cid = _self_container_id()
    if not self_cid:
        on_log("[ui] cannot launch sibling: could not determine this container's id "
               "to read its mounts")
        return -1
    # out_dir and upload_file are container paths passed into the sibling's -w /
    # HOST_OUTPUT_DIR / TARGET_FILE (never a -v spec, so no ':' split concern; the
    # subprocess list carries them as single argv values, so no shell parsing). Guard
    # each by CONTAINMENT — it must resolve inside OUTPUT_DIR / UPLOAD_DIR — which also
    # keeps a traversal-crafted path from escaping the shared tree.
    if not out_dir or not _path_under(out_dir, OUTPUT_DIR):
        on_log("[ui] cannot launch sibling: output dir is outside OUTPUT_DIR")
        return -1
    # The file to analyze is normally an upload, but a Yocto build directory
    # supplies one the scanner found inside an allowed scan root instead. Both
    # reach the sibling at the same path (its folder is given to it), so the guard admits
    # either tree and nothing else.
    if upload_file is not None and not (
            _path_under(upload_file, UPLOAD_DIR)
            or any(_path_under(upload_file, r) for r in ALLOWED_SCAN_ROOTS)):
        on_log("[ui] refusing to launch sibling: input is outside the uploads dir "
               "and every scan root")
        return -1
    # source_root/target_dir are the deep-cve sibling's SOURCE/ROOTFS equivalents
    # of upload_file: container paths the sibling is given at the same path,
    # never a fresh -v spec. Same containment guard (SRC_DIR, UPLOAD_DIR — a
    # cloned/extracted/copied tree lives there — or any registered scan root).
    if source_root is not None and not (
            _path_under(source_root, SRC_DIR)
            or _path_under(source_root, UPLOAD_DIR)
            or any(_path_under(source_root, r) for r in ALLOWED_SCAN_ROOTS)):
        on_log("[ui] refusing to launch sibling: source root is outside every "
               "allowed scan root")
        return -1
    if target_dir is not None and not (
            _path_under(target_dir, SRC_DIR)
            or _path_under(target_dir, UPLOAD_DIR)
            or any(_path_under(target_dir, r) for r in ALLOWED_SCAN_ROOTS)):
        on_log("[ui] refusing to launch sibling: target directory is outside "
               "every allowed scan root")
        return -1
    # A Yocto build directory is a folder the user picked, so only a scan root.
    if yocto_build_dir is not None and not (
            mode == "ANALYZE"
            and any(_path_under(yocto_build_dir, r) for r in ALLOWED_SCAN_ROOTS)):
        on_log("[ui] refusing to launch sibling: build directory is outside "
               "every allowed scan root")
        return -1
    # The handler's charset for a dataset reference, again at the sink (rebind
    # to the match): no whitespace, no shell byte, no leading dash.
    if dataset_ref is not None:
        _m = re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/~-]{0,300}", dataset_ref) if mode == "DATASET" else None
        if _m is None:
            on_log("[ui] refusing to launch sibling: invalid dataset reference")
            return -1
        dataset_ref = _m.group(0)
    # target_image is a reference, not a path — it never touches a filesystem
    # containment check, only the same charset barrier as the sibling image
    # itself (rebind to the match, never the caller's string).
    if target_image is not None:
        _m = _REF_RE.fullmatch(target_image)
        if _m is None:
            on_log("[ui] refusing to launch sibling: invalid target image reference")
            return -1
        target_image = _m.group(0)
    # An image saved from the engine for this sibling: only in a run's folder
    # under image_save_root(), as save_engine_image writes it, for a target
    # that names an image in the engine. The repository digests and tags are
    # rebuilt from their full-match allowlists.
    saved_image_env = []
    if image_archive is not None:
        _root = image_save_root()
        _sv = re.fullmatch(re.escape(_root) + r"/[A-Za-z0-9][A-Za-z0-9._-]{0,200}/" + re.escape(IMAGE_SAVE_FILENAME),
                           image_archive)
        if (_sv is None or mode != "IMAGE" or target_image is None
                or not image_saved_from_engine(target_image)):
            on_log("[ui] refusing to launch sibling: the saved image is not one this server saved")
            return -1
        image_archive = _sv.group(0)
        _digests = [m.group(0) for m in (_REPO_DIGEST_RE.fullmatch(d) for d in image_repo_digests
                                         if isinstance(d, str)) if m]
        _tags = [m.group(0) for m in (_REF_RE.fullmatch(t) for t in image_repo_tags if isinstance(t, str)) if m]
        saved_image_env = ["-e", "TARGET_IMAGE_ARCHIVE=%s" % image_archive,
                           "-e", "TARGET_IMAGE_REPO_DIGESTS=%s" % " ".join(_digests),
                           "-e", "TARGET_IMAGE_REPO_TAGS=%s" % " ".join(_tags)]
    # Of the user's folders, the sibling gets only this run's folder and its
    # input (_sibling_scan_mounts), not the whole folder the UI was started
    # from, the whole results folder or the added folders. An input it only
    # reads is read-only; a source tree keeps its mount's mode, since the build
    # step of a source scan changes it and puts it back.
    wanted = [(out_dir, False)]
    if upload_file is not None:
        wanted.append((_sibling_input_folder(upload_file), True))
    if source_root is not None:
        wanted.append((source_root, False))
    if target_dir is not None:
        wanted.append((target_dir, True))
    if yocto_build_dir is not None:
        wanted.append((yocto_build_dir, True))
    # A saved image is a path in this container. An archive file is given alone,
    # read-only, at the same path (_sibling_file_mount: absolute, a regular file,
    # no link); an oci-dir folder is given as an input folder.
    _opened = [] if _opened is None else _opened

    def _held(m):
        # A _SiblingMounts whose descriptors run_sibling_scan closes.
        if isinstance(m, _SiblingMounts):
            _opened.append(m)
        return m

    archive_mount = []
    if target_image is not None and target_image.startswith(("docker-archive:", "oci-archive:", "oci-dir:")):
        _ar_kind, _ar_path = target_image.split(":", 1)
        _ar_why = []
        if _ar_kind == "oci-dir":
            if (_ar_path.startswith("/") and os.path.isdir(_ar_path) and not os.path.islink(_ar_path)
                    and os.path.normpath(_ar_path) == _ar_path):
                wanted.append((_ar_path, True))
            else:
                _ar_why.append("not an absolute folder path without a link or . or .. part")
        else:
            _am = _held(_sibling_file_mount(self_cid, _ar_path, _ar_why))
            if _am is not None:
                archive_mount = _am
        if _ar_why:
            on_log("[ERROR] the image archive %s cannot be given to the %s container, so it is not "
                   "started: %s." % (_ar_path.replace("\n", " "), mode.lower(), _ar_why[0]))
            return -1
    elif image_archive is not None:
        _ar_why = []
        _am = _held(_sibling_file_mount(self_cid, image_archive, _ar_why, bind_alone=True))
        if _am is None:
            on_log("[ERROR] the image saved from the Docker engine cannot be given to the image "
                   "container, so it is not started: %s." % _ar_why[0])
            return -1
        archive_mount = _am
    # An image scan's Docker config (DOCKER_CONFIG, registry credentials):
    # only the config.json in that folder is given, read-only, at the same
    # path, like BOMLENS_REGISTRY_AUTH_FILE below (a file in one of the
    # user's folders bound alone, one on another mount with that mount), so
    # the rest of the folder, which may be a whole folder of the user's, is
    # not. A folder with no such file, or a file the scan container could not
    # see, is not named to it, with a warning.
    docker_config_args = []
    _dc = os.environ.get("DOCKER_CONFIG", "")
    if mode == "IMAGE" and _dc and image_archive is None:
        _dwhy = []
        _dmount = _held(_sibling_file_mount(self_cid, _dc.rstrip("/") + "/config.json", _dwhy))
        if _dmount is None:
            on_log("[WARN] DOCKER_CONFIG (%s) cannot be given to the image container: its "
                   "config.json: %s. The image is read without the credentials in it."
                   % (_dc.replace("\n", " "), _dwhy[0] if _dwhy else "unknown reason"))
        else:
            docker_config_args = _held(_SiblingMounts(list(_dmount) + ["-e", "DOCKER_CONFIG"],
                                                      _dmount.checks, _dmount.fds))
            _dmount.fds = []
    # The image is made present here (instead of just before the launch)
    # only for a source scan that may use the build broker in an image not
    # this container's own: its label says whether it knows the broker.
    image_ready = False
    if broker and mode == "SOURCE" and source_root is not None and not own_image:
        _ensure_sibling_image(image, own_image, on_log, on_progress, cancel)
        image_ready = True

    # A source scan with the build broker: checked once the image is here.
    use_broker = False
    if broker and mode == "SOURCE" and source_root is not None:
        if own_image or image_has_build_broker(image):
            use_broker = True
        elif broker_required:
            on_log("[INFO] The build broker is not used for this scan (%s does not carry it); "
                   "it runs in this container as before." % image)
            return SIBLING_BROKER_UNAVAILABLE
        else:
            on_log("[INFO] %s does not carry the build broker, so this source scan container "
                   "is given the Docker socket as before." % image)
    # Signing (SIGN_SBOM=true, an operator setting): the key reaches the sibling
    # only then. A key file in one of the user's folders is bound alone,
    # read-only; one on another mount comes with that mount; a KMS or env://
    # reference is passed by name. A key that cannot be given leaves this SBOM
    # unsigned (the scan's sign step says so), never the scan stopped.
    sign_args = []
    if os.environ.get("SIGN_SBOM") == "true":
        _key = os.environ.get("COSIGN_KEY", "")
        if _key.startswith("/"):
            _kwhy = []
            _km = _held(_sibling_file_mount(self_cid, _key, _kwhy))
            if _km is None:
                on_log("[WARN] COSIGN_KEY (%s) cannot be given to the %s container: %s. This SBOM "
                       "is not signed." % (_key.replace("\n", " "), mode.lower(),
                                           _kwhy[0] if _kwhy else "unknown reason"))
            else:
                sign_args = _SiblingMounts(sign_args + _km + ["-e", "COSIGN_KEY"], _km.checks)
        elif _key:
            sign_args += ["-e", "COSIGN_KEY"]
        if "COSIGN_KEY" in sign_args and os.environ.get("COSIGN_PASSWORD"):
            sign_args += ["-e", "COSIGN_PASSWORD"]
    # Registry credentials for an image scan, which an in-process run read from
    # this server's environment: syft's SYFT_REGISTRY_* settings by name, the
    # Docker config given above (DOCKER_CONFIG), and the engine runner's
    # BOMLENS_REGISTRY_AUTH_FILE like a signing key (a file in one of the
    # user's folders bound alone, read-only). Only an IMAGE sibling gets them.
    auth_args = []
    if mode == "IMAGE" and image_archive is None:
        _auth = os.environ.get("BOMLENS_REGISTRY_AUTH_FILE", "")
        if _auth.startswith("/"):
            _awhy = []
            _amount = _held(_sibling_file_mount(self_cid, _auth, _awhy))
            if _amount is None:
                on_log("[WARN] BOMLENS_REGISTRY_AUTH_FILE (%s) cannot be given to the image "
                       "container: %s. The image is read without those credentials."
                       % (_auth.replace("\n", " "), _awhy[0] if _awhy else "unknown reason"))
            else:
                auth_args = _held(_SiblingMounts(list(_amount) + ["-e", "BOMLENS_REGISTRY_AUTH_FILE"],
                                                 _amount.checks, _amount.fds))
                _amount.fds = []
        for _k in sorted(os.environ):
            if (re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", _k)
                    and _k.startswith("SYFT_REGISTRY_")):
                auth_args += ["-e", _k]
    if model_id is not None:
        _m = _MODEL_RE.fullmatch(model_id)
        if _m is None:
            on_log("[ui] refusing to launch sibling: invalid model id")
            return -1
        model_id = _m.group(0)

    env = dict(os.environ)
    # The declaration step's inputs come from the request (extra_env) only, as
    # on the in-process path: an operator's own DECLARED_COMPONENTS_* never
    # decides what the sibling reads.
    for _dc_name in DECLARED_ENV_NAMES:
        env.pop(_dc_name, None)
    if extra_env:
        env.update(extra_env)

    # Normalize the boolean-ish flags to exactly "true"/"false".
    def _bool_env(key):
        return "true" if env.get(key, "true") == "true" else "false"

    # A deterministic --name lets us stop this exact sibling on cancel. Rebind to
    # the allowlist match so only a safe name reaches the argv (never the caller's
    # string). An invalid/absent name just means no --name (cancel can't reach it).
    safe_name = None
    if container_name:
        _nm = _CONTAINER_RE.fullmatch(container_name)
        safe_name = _nm.group(0) if _nm else None
    _sm = _SCAN_ID_RE.fullmatch(scan_id) if isinstance(scan_id, str) else None
    safe_scan_id = _sm.group(0) if _sm else None
    # The run id the container is labelled with (bomlens.run): the whole id, which
    # the name may have had to shorten. Without one, the id the name carries.
    safe_run = None
    if isinstance(run_label, str) and scan_id_ok(run_label):
        safe_run = run_label
    elif safe_name and safe_name.startswith(_SIBLING_NAME_PREFIX):
        safe_run = safe_name[len(_SIBLING_NAME_PREFIX):]

    # Trivy's cache: the one this container was given (TRIVY_CACHE_DIR, whose
    # mount comes with the others), by name; otherwise the TRIVY_CACHE_VOLUME
    # volume, so the database is not downloaded again for every sibling.
    if env.get("TRIVY_CACHE_DIR"):
        trivy_cache = ["-e", "TRIVY_CACHE_DIR"] + (
            ["-e", "TRIVY_CACHE_BACKEND"] if env.get("TRIVY_CACHE_BACKEND") else [])
    elif _mounted_here(TRIVY_CACHE_TARGET):
        trivy_cache = ["-e", "TRIVY_CACHE_DIR=%s" % TRIVY_CACHE_TARGET]
    elif _trivy_db_mounted():
        # A database the operator mounted at Trivy's own cache path (or at
        # /trivy-db) comes with the other mounts and is used as it is.
        trivy_cache = []
    else:
        trivy_cache = ["--mount", "type=volume,source=%s,target=%s" % (TRIVY_CACHE_VOLUME, TRIVY_CACHE_TARGET),
                       "-e", "TRIVY_CACHE_DIR=%s" % TRIVY_CACHE_TARGET]

    # The build broker for a source scan: set up now that the scan's
    # environment and labels are known. When it cannot be, the scan runs as
    # before (the socket and the guard-state folder), with the reason logged.
    broker_args = []
    if use_broker:
        _labels = {"owner": sibling_owner(),
                   "run": safe_run,
                   "scan": safe_scan_id}
        _brun, _bwhy = SourceBrokerRun.start(self_cid, source_root, out_dir, env,
                                             {k: v for k, v in _labels.items() if v}, on_log, cancel)
        if _brun is None and broker_required:
            on_log("[INFO] The build broker is not used for this scan (%s); it runs in this "
                   "container as before." % _bwhy)
            return SIBLING_BROKER_UNAVAILABLE
        if _brun is None:
            use_broker = False
            on_log("[INFO] The build broker is not used for this scan (%s), so the source scan "
                   "container is given the Docker socket as before." % _bwhy)
        else:
            (_broker_holder if _broker_holder is not None else []).append(_brun)
            broker_args = _brun.scan_args()
    why = []
    # A source scan that starts the build container itself keeps its guard
    # state for it (entrypoint.sh); no other mode is given the folder, nor a
    # source scan whose build this server starts (the broker).
    scan_mounts = _held(_sibling_scan_mounts(self_cid, wanted, why,
                                             guard_state=source_root is not None and not use_broker))
    if scan_mounts is None:
        on_log("[ERROR] could not limit the %s container to the scanned input and its "
               "result folder, so it is not started: %s."
               % (mode.lower(), why[0] if why else "unknown reason"))
        return -1

    args = [
        "docker", "run", "--rm",
        *(["--name", safe_name] if safe_name else []),
        # Labels that let the web UI remove this container on a cancel, at scan
        # end and at its own start (remove_labeled_containers).
        *(["--label", "%s=%s" % (SIBLING_LABEL_OWNER, sibling_owner())] if sibling_owner() else []),
        *(["--label", "%s=%s" % (SIBLING_LABEL_RUN, safe_run)] if safe_run and sibling_owner() else []),
        *(["--label", "%s=%s" % (SIBLING_LABEL_SCAN, safe_scan_id)] if safe_scan_id and sibling_owner() else []),
        # This container's mounts, with the user's folders narrowed to the run
        # folder and the input (_sibling_scan_mounts). Each host folder is the
        # one docker inspect names, given as a quoted --mount field, so a
        # Windows drive path is never split at its ':' as a -v spec would be.
        *scan_mounts,
        *archive_mount,
        # The engine socket only for a mode that uses it. For the others the
        # socket path is covered with /dev/null, as for the SPDX export below.
        *(["-v", "/var/run/docker.sock:/var/run/docker.sock"]
          if _sibling_needs_engine(mode, target_image) and image_archive is None and not use_broker
          else ["--mount", "type=bind,source=/dev/null,target=/var/run/docker.sock"]),
        *broker_args,
        *trivy_cache,
        *sign_args,
        *auth_args,
        *docker_config_args,
        "-e", "MODE=%s" % mode,  # mode ∈ _SIBLING_MODES (checked above)
        # Tells this run's entrypoint.sh it may sweep known-suffix leftovers of
        # an earlier scan of the same project/version before writing its own
        # artifacts: this caller (a current server.py) always finishes its own
        # run in one container, so nothing here is a stage-1 handoff the
        # cleanup could mistake for stale output. An old server.py never sends
        # this, and an entrypoint.sh built before it existed ignores it.
        "-e", "BOMLENS_ARTIFACT_CLEANUP=1",
        # So a cdxgen container this sibling starts carries the same labels
        # (see remove_labeled_containers). Both values are rebuilt here from a
        # checked hostname and the checked container name.
        *(["-e", "BOMLENS_OWNER=%s" % sibling_owner()] if sibling_owner() else []),
        *(["-e", "BOMLENS_RUN_ID=%s" % safe_run] if safe_run else []),
        *(["-e", "BOMLENS_SCAN_ID=%s" % safe_scan_id] if safe_scan_id else []),
        "-e", "PROJECT_NAME=%s" % _env_flag_value(env.get("PROJECT_NAME", "")),
        "-e", "PROJECT_VERSION=%s" % _env_flag_value(env.get("PROJECT_VERSION", "")),
        # Outbound license (SPDX id) for the license-conflict check. Sanitized the
        # same way as the project name; empty means the check stays off.
        "-e", "PROJECT_LICENSE=%s" % _env_flag_value(env.get("PROJECT_LICENSE", "")),
        # SBOM author (metadata.authors). Sanitized the same way; empty means
        # docmeta leaves the SBOM without one. ANALYZE is one of _SIBLING_MODES,
        # but harmless to forward regardless: the frontend never sends it for
        # ANALYZE (showSbomAuthor), and entrypoint.sh's own docmeta dispatch
        # already excludes ANALYZE (it converts a document we did not author).
        "-e", "SBOM_AUTHOR=%s" % _env_contact_value(env.get("SBOM_AUTHOR", "")),
        # Product supplier (metadata.component.supplier), "Name <url-or-email>".
        # Same handling as SBOM_AUTHOR; empty means docmeta writes no supplier.
        "-e", "PRODUCT_SUPPLIER=%s" % _env_contact_value(env.get("PRODUCT_SUPPLIER", "")),
        "-e", "HOST_OUTPUT_DIR=%s" % out_dir,  # container path, contained in OUTPUT_DIR
        "-e", "GENERATE_NOTICE=%s" % _bool_env("GENERATE_NOTICE"),
        "-e", "GENERATE_SECURITY=%s" % _bool_env("GENERATE_SECURITY"),
        # No GENERATE_SPDX: SPDX is exported on demand after the scan
        # (convert_bom_to_spdx), so the sibling never produces it.
        "-e", "GENERATE_REPORT=%s" % _bool_env("GENERATE_REPORT"),
        # Deep license (ScanCode) and reproducible output are plain form
        # toggles (see server's own env dict above), not gated to one sibling
        # mode here: entrypoint.sh already scopes DEEP_LICENSE to a source
        # scan with a present tree and skips it with a WARN when scancode isn't in the image
        # (it currently is not, in the published deep-cve image -- see
        # SBOM_DEEP_LICENSE in docker/Dockerfile), and BYTE_STABLE's
        # normalize-sbom.sh --stable runs unconditionally for every mode.
        # Leaving either unforwarded would silently drop a checkbox the reader
        # just turned on, the same bug class as CONFORMANCE_PROFILE above.
        # Not _bool_env: both are opt-in (off by default), and _bool_env
        # defaults a missing key to "true" -- the wrong direction here, same
        # reason UPLOAD_ENABLED below reads env.get(...) == "true" directly.
        "-e", "DEEP_LICENSE=%s" % ("true" if env.get("DEEP_LICENSE") == "true" else "false"),
        "-e", "BYTE_STABLE=%s" % ("true" if env.get("BYTE_STABLE") == "true" else "false"),
        # Security-report enrichment: an operator's own container environment,
        # not a request field (no web form checkbox for either). Both default
        # on and run unconditionally regardless of mode, same as
        # GENERATE_SECURITY above, so _bool_env's missing-key default of
        # "true" is the right one here (unlike DEEP_LICENSE/BYTE_STABLE above).
        # Leaving either unforwarded would silently re-enable it in the
        # sibling for an operator who turned it off (air-gapped network, no
        # EPSS/KEV or malicious-package lookup), the opposite direction from
        # the other toggles here but the same bug class.
        "-e", "SECURITY_ENRICH=%s" % _bool_env("SECURITY_ENRICH"),
        "-e", "ENRICH_MALICIOUS=%s" % _bool_env("ENRICH_MALICIOUS"),
        # deps.dev version-currency check: opt-in (off by default, needs
        # network), so an explicit env.get check like DEEP_LICENSE/BYTE_STABLE
        # above, not _bool_env.
        "-e", "STALENESS_ENRICH=%s" % ("true" if env.get("STALENESS_ENRICH") == "true" else "false"),
        # Repository resolution for a submitted SBOM: opt-in for the same
        # reason, and read the same way. entrypoint.sh runs it on the ANALYZE
        # path only, so passing it for every mode costs nothing.
        "-e", "PURL_RESOLVE=%s" % ("true" if env.get("PURL_RESOLVE") == "true" else "false"),
        # CPE index match for a submitted SBOM (upstream-table components only).
        "-e", "ANALYZE_CPE_INDEX=%s" % ("true" if env.get("ANALYZE_CPE_INDEX") == "true" else "false"),
        # Go reachability: the scan form's opt-in toggle, read the same way.
        "-e", "REACHABILITY=%s" % ("true" if env.get("REACHABILITY") == "true" else "false"),
        "-e", "BOMLENS_BUILD_TOOL=%s" % (
            env.get("BOMLENS_BUILD_TOOL") if env.get("BOMLENS_BUILD_TOOL") in ("maven", "gradle") else "auto"),
    ]
    # Free-form companions to PURL_RESOLVE: a namespace list and a time budget.
    # Passed by name so the value never reaches the argv, like API_KEY above,
    # and only when the host set them.
    for _k in ("PURL_RESOLVE_IGNORE", "PURL_RESOLVE_BUDGET"):
        if env.get(_k):
            args += ["-e", _k]
    # The deep-license limits, the same way: an operator's own settings,
    # passed by name and only when set.
    for _k in ("DEEP_LICENSE_MAX_FILES", "DEEP_LICENSE_TIMEOUT", "BOMLENS_DEEP_LICENSE_ALL"):
        if env.get(_k):
            args += ["-e", _k]
    # The licence scan this server ran first (run_deep_license_first): its
    # exit code, start and end time, re-formatted so only digits and the timestamp
    # shape reach the argv.
    _dlrc = re.fullmatch(r"[0-9]{1,3}", env.get("BOMLENS_DEEP_LICENSE_RC", ""))
    if mode == "SOURCE" and _dlrc:
        args += ["-e", "BOMLENS_DEEP_LICENSE_RC=%d" % int(_dlrc.group(0))]
        _dls = re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
                            env.get("BOMLENS_DEEP_LICENSE_STARTED", ""))
        if _dls:
            args += ["-e", "BOMLENS_DEEP_LICENSE_STARTED=%s" % _dls.group(0)]
        _dle = re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
                            env.get("BOMLENS_DEEP_LICENSE_ENDED", ""))
        if _dle:
            args += ["-e", "BOMLENS_DEEP_LICENSE_ENDED=%s" % _dle.group(0)]
    # Where the cdxgen images come from (a registry mirror) and the network
    # settings: proxy, Trivy's database, EPSS/KEV endpoints, the extra CA bundle
    # (the file itself reaches the sibling with this container's other mounts), and the
    # IMAGE/ROOTFS switch BOMLENS_OS_LICENSES and the ROOTFS/FIRMWARE switch
    # BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES. By name, when set.
    for _k in ("CDXGEN_IMAGE_PREFIX", "CDXGEN_TAG", "CDXGEN_ALLINONE", "CDXGEN_JAVA_IMAGE", "BOMLENS_OS_LICENSES",
               "BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES",
               "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
               "TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY", "TRIVY_SKIP_DB_UPDATE",
               "TRIVY_SKIP_JAVA_DB_UPDATE", "TRIVY_OFFLINE_SCAN", "TRIVY_USERNAME", "TRIVY_PASSWORD",
               "TRIVY_REGISTRY_TOKEN", "TRIVY_INSECURE", "BOMLENS_TRIVY_DB_MAX_AGE_DAYS",
               "BOMLENS_GRYPE_DB_MAX_AGE_DAYS", "GRYPE_DB_UPDATE_URL", "BOMLENS_GO_VULNDB",
               "BOMLENS_GO_VULNDB_MAX_AGE_DAYS", "BOMLENS_GO_VULNDB_URL", "BOMLENS_GO_VULNDB_PATH",
               "KEV_URL", "EPSS_API",
               "BOMLENS_EXTRA_CA_CERTS"):
        if env.get(_k):
            args += ["-e", _k]
    # The profile the caller resolved (see the main handler's per-mode default),
    # re-derived from a closed allowlist like AI_USAGE_CONTEXT below, never the
    # env string itself, so an unrecognized value cannot reach the docker-run
    # argv. ANALYZE with --deep-cve on a grype-less base image runs here, and a
    # missed forward would silently re-grade a submission-review scan against
    # the wrong thresholds instead of the skt-submission default it was launched
    # with.
    if env.get("CONFORMANCE_PROFILE") in _CONFORMANCE_PROFILES:
        args += ["-e", "CONFORMANCE_PROFILE=%s" % env["CONFORMANCE_PROFILE"]]
    # The CycloneDX version the request asked for, re-derived from the closed
    # allowlist the same way. Anything else forwards nothing and the sibling's
    # cdx-version.sh writes its own default, 1.6.
    if env.get("CYCLONEDX_SPEC_VERSION") in _CDX_SPEC_VERSIONS:
        args += ["-e", "CYCLONEDX_SPEC_VERSION=%s" % env["CYCLONEDX_SPEC_VERSION"]]
    # Same closed-allowlist re-derive as CONFORMANCE_PROFILE above, not the raw
    # env string: this decides which language the sibling's own generated
    # reports (notice, conformance, security, AI profile) render in.
    args += ["-e", "REPORT_LANG=%s" % (env.get("REPORT_LANG") if env.get("REPORT_LANG") in _REPORT_LANGS else "en")]
    # Conformance-threshold overrides: an operator's environment variable, not a
    # request field (no web form sets these), so read fresh from os.environ via
    # _pct_env the same way the in-process path does -- not the merged `env`
    # above, which may still carry extra_env's raw, unvalidated copy for a key
    # _pct_env rejected there. Omitted (not None) forwards nothing, same as an
    # unset var: validate-sbom.sh's own default (profile-driven for PURL_MIN_PCT,
    # fixed for the other three) applies identically on both paths.
    for _pct_name in _PCT_ENV_NAMES:
        _pct_val = _pct_env(_pct_name)
        if _pct_val is not None:
            args += ["-e", "%s=%d" % (_pct_name, _pct_val)]
    # Optional AI usage scenario for the model risk assessment: forwarded only on
    # the AIBOM path, and only as one of the fixed _USAGE_CONTEXTS literals (the
    # env string is compared, the allowlist literal is interpolated), so no
    # user-influenced text can reach the docker-run argv. Any other value is
    # simply not forwarded — assess-ai-risk.sh then runs without a scenario.
    # The modes the assessment runs in (entrypoint.sh): an AI scan, a received
    # SBOM and a source scan that resolved models. Not FIRMWARE, ROOTFS, BINARY
    # or IMAGE.
    for _uc in _USAGE_CONTEXTS if mode in _AI_SIBLING_MODES + ("SOURCE",) else ():
        if env.get("AI_USAGE_CONTEXT") == _uc:
            args += ["-e", "AI_USAGE_CONTEXT=%s" % _uc]
            break
    if mode == "AIBOM":
        # How far the dataset-source walk goes: an operator's environment
        # variable (no web form sets it), forwarded only as a re-formatted whole
        # number so nothing but digits reaches the docker-run argv. Unset or not
        # a number -> not forwarded, and enrich-aibom.sh keeps its own default.
        for _dn in ("AIBOM_DATASET_DEPTH", "AIBOM_DATASET_MAX_LOOKUPS"):
            _dv = os.environ.get(_dn, "").strip()
            if re.fullmatch(r"[0-9]{1,6}", _dv):
                args += ["-e", "%s=%d" % (_dn, int(_dv))]
    if upload_file is not None:
        # The folder that holds the upload (its token folder under UPLOAD_DIR, or
        # a Yocto document's folder) is given read-only at this same container
        # path, so it is read in place. Contained in UPLOAD_DIR (checked above) and passed as a single argv
        # value, so an odd upload filename cannot inject a flag or split a mount.
        # FIRMWARE reads it as TARGET_FILE; ANALYZE (deep-cve on an uploaded SBOM)
        # reads it as ANALYZE_SBOM.
        if mode == "AIDECLARE":
            args += ["-e", "AI_DECLARATION_FILE=%s" % upload_file]
        elif mode == "ANALYZE":
            args += ["-e", "ANALYZE_SBOM=%s" % upload_file]
            # A document found in a Yocto build directory: the sibling checks the
            # SBOM it writes, not the build's document (entrypoint.sh).
            if env.get("YOCTO_FROM_BUILD") == "true":
                args += ["-e", "YOCTO_FROM_BUILD=true"]
        else:
            args += ["-e", "TARGET_FILE=%s" % upload_file]
    if mode == "ANALYZE" and yocto_build_dir is not None:
        # The build's manifests (no SBOM in it); validated above, given read-only.
        args += ["-e", "YOCTO_BUILD_DIR=%s" % yocto_build_dir]
    if mode == "ANALYZE" and (yocto_build_dir is not None or (
            upload_file is not None and env.get("YOCTO_FROM_BUILD") == "true")):
        # The build directory's declaration file, copied into this run
        # folder (stage_yocto_declaration), which the sibling is given.
        # Only that one fixed path and the fixed label are forwarded.
        staged = os.path.join(out_dir, DECLARED_COPY_NAME)
        if env.get("DECLARED_COMPONENTS_FILES") == staged and os.path.isfile(staged):
            args += ["-e", "DECLARED_COMPONENTS_FILES=%s" % staged,
                     "-e", "DECLARED_COMPONENTS_LABELS=%s" % DECLARED_YOCTO_LABEL]
    if source_root is not None:
        # Read in place at the same path (validated above); mirrors upload_file.
        args += ["-e", "SOURCE_ROOT=%s" % source_root]
        # entrypoint.sh's SOURCE case only launches the cdxgen sibling when
        # SOURCE_ROOT_HOST is non-empty — its VALUE is unused there (mounts ride
        # --volumes-from of this sibling, not a host path), it is purely the "this tree is under
        # a mount we own" signal. Forward the same value this container computed
        # (already in env via extra_env) so the deep-cve sibling exercises the
        # same cdxgen path an in-process SOURCE scan does, instead of silently
        # falling back to syft (see host_path_of()).
        if env.get("SOURCE_ROOT_HOST"):
            args += ["-e", "SOURCE_ROOT_HOST=%s" % env["SOURCE_ROOT_HOST"]]
        # This scan holds its folder's lock: the sibling does not wait on it.
        held_key = env.get(SOURCE_LOCK_ENV, "")
        if _SOURCE_LOCK_KEY_RE.fullmatch(held_key):
            args += ["-e", "%s=%s" % (SOURCE_LOCK_ENV, held_key)]
            # The leftovers were dealt with before this scan (prepare_guard_state).
            if env.get(GUARD_PREPARED_ENV) in _GUARD_PREPARED_VALUES:
                args += ["-e", "%s=%s" % (GUARD_PREPARED_ENV, env[GUARD_PREPARED_ENV])]
    if target_dir is not None:
        args += ["-e", "TARGET_DIR=%s" % target_dir]
    if target_image is not None:
        # target_image passed _REF_RE above.
        args += ["-e", "TARGET_IMAGE=%s" % target_image] + saved_image_env
    # Deep CVE matching: forward the opt-in flag from a fixed literal (never the
    # env string), so the deep-cve image's scan-security.sh runs the grype
    # NVD-CPE sidecar. Every sibling mode except FIRMWARE/AIBOM may carry it —
    # those two use their own tools and never swap to the deep-cve image. The
    # image swap itself is the caller's (sibling["image"] == DEEP_CVE_IMAGE).
    if env.get("DEEP_CVE") == "true" and mode not in ("FIRMWARE", "AIBOM"):
        args += ["-e", "DEEP_CVE=true"]
        # NVD version-range verification for grype's nvd:cpe matches: opt-in,
        # meaningful only alongside DEEP_CVE (scan-security.sh only invokes
        # scan-nvd-cpe.py when grype ran under this same condition), so gate
        # it the same way. The key is a secret, forwarded by NAME ONLY like
        # SCANOSS_API_KEY/HF_TOKEN below so its value never reaches argv/`ps`
        # -- the verify script still runs without it, just against the
        # unauthenticated (lower rate limit) NVD API.
        if env.get("SECURITY_NVD_VERIFY") == "true":
            args += ["-e", "SECURITY_NVD_VERIFY=true"]
            if env.get("NVD_API_KEY"):
                args += ["-e", "NVD_API_KEY"]
    # Vendored-OSS identification (SCANOSS) can be enabled alongside deep-cve on
    # a source scan; forward the flag and, when set, the credential by NAME ONLY
    # (mirrors API_KEY/HF_TOKEN below — the value stays out of the argv/`ps`).
    if mode == "SOURCE":
        # The settings a source scan reads that a scan in this container had
        # in its environment: the request's detection choice and the pull
        # rule, each from a closed list, and the Android image name and
        # default level by name when they are well formed.
        args += ["-e", "DETECTION=%s" % ("build" if env.get("DETECTION") == "build" else "auto")]
        if env.get("SBOM_PULL") in ("never", "missing", "always"):
            args += ["-e", "SBOM_PULL=%s" % env["SBOM_PULL"]]
        if env.get("ANDROID_IMAGE_PREFIX") and _ANDROID_PREFIX_RE.fullmatch(env["ANDROID_IMAGE_PREFIX"]):
            args += ["-e", "ANDROID_IMAGE_PREFIX"]
        _aad = re.fullmatch(r"[0-9]{1,3}", env.get("ANDROID_API_DEFAULT", ""))
        if _aad:
            args += ["-e", "ANDROID_API_DEFAULT=%s" % _aad.group(0)]
        # --no-components: leave the tree's sbom-declared.cdx.json unread.
        if env.get("DECLARED_COMPONENTS_SKIP") == "1":
            args += ["-e", "DECLARED_COMPONENTS_SKIP=1"]
        if env.get("IDENTIFY_VENDORED") == "true":
            args += ["-e", "IDENTIFY_VENDORED=true"]
            if env.get("BOMLENS_MATCH_SOURCE") == "local":
                # The local match engine (or, when it is not available, an address that nothing
                # answers): never the server's own address, never a key, and the engine's network.
                env.pop("SCANOSS_API_KEY", None)
                _addr, _net, _vol = env.get("SCANOSS_API_URL", ""), env.get("BOMLENS_MATCH_NETWORK", ""), env.get("BOMLENS_MATCH_INDEX_VOLUME", "")
                if _MATCH_ADDRESS_RE.fullmatch(_addr):
                    args += ["-e", "BOMLENS_MATCH_SOURCE=local", "-e", "SCANOSS_API_URL=%s" % _addr]
                    if env.get("BOMLENS_MATCH_UNAVAILABLE") == "1":
                        args += ["-e", "BOMLENS_MATCH_UNAVAILABLE=1"]
                    if _DOCKER_NAME_RE.fullmatch(_net):
                        args += ["--network", _net]
                    if _DOCKER_NAME_RE.fullmatch(_vol):
                        args += ["-v", "%s:%s:ro" % (_vol, MATCH_INDEX_TARGET),
                                 "-e", "SCANOSS_VERSION_INDEX=%s/versions.sqlite3" % MATCH_INDEX_TARGET]
                    if os.environ.get("SCANOSS_VERSION_INDEX") and not _vol:
                        args += ["-e", "SCANOSS_VERSION_INDEX"]
            else:
                # The endpoint and the line index the server was started with, by name:
                # the index file reaches the sibling with this container's other mounts.
                for _k in ("SCANOSS_API_URL", "SCANOSS_VERSION_INDEX"):
                    if _env_set(_k):
                        args += ["-e", _k]
            if env.get("SCANOSS_SNIPPETS") == "true":
                args += ["-e", "SCANOSS_SNIPPETS=true", "-e", "BOMLENS_KEEP_MATCHES=true"]
        if _env_set("SCANOSS_API_KEY", env):
            args += ["-e", "SCANOSS_API_KEY"]
        # Hub lookup of the referenced models (opt-in). The token, when the
        # server has one, goes by NAME ONLY, as for the AI model scan below.
        if env.get("MODEL_RESOLVE") == "true":
            args += ["-e", "MODEL_RESOLVE=true"]
            if os.environ.get("HF_TOKEN"):
                args += ["-e", "HF_TOKEN"]
            # A hub mirror and the lookup limits the server was started with, by name.
            for _k in ("HF_ENDPOINT", "MODEL_RESOLVE_MAX", "MODEL_RESOLVE_BUDGET"):
                if os.environ.get(_k):
                    args += ["-e", _k]
    if model_id is not None:
        # model_id passed _MODEL_RE above.
        args += ["-e", "MODEL_ID=%s" % model_id]
    # A HuggingFace credential, when this container was launched with one, is
    # forwarded by NAME ONLY so the value stays out of the argv (and out of `ps`).
    # The UI never accepts a token over HTTP: there is no credential store here,
    # and a posted secret would linger in request logs and run state.
    if mode in _AI_SIBLING_MODES and os.environ.get("HF_TOKEN"):
        args += ["-e", "HF_TOKEN"]
    if dataset_ref is not None:
        args += ["-e", "DATASET_REF=%s" % dataset_ref]
    # The opt-in weight check of an AI model scan: an operator's setting, from a
    # fixed literal.
    if mode == "AIBOM" and env.get("VERIFY_MODEL_WEIGHTS") == "true":
        args += ["-e", "VERIFY_MODEL_WEIGHTS=true"]
    # Upload gate: the sibling runs the same entrypoint, which defaults
    # UPLOAD_ENABLED to true and then exits 1 without credentials — so a web-UI
    # firmware/AIBOM/ANALYZE scan (all sibling modes) would report failure even
    # though every artifact was generated. Forward the flag so the sibling is
    # generate-only by default (the UI reads results from run_out, it does not
    # upload from the sibling), matching the in-process path. When the user DID
    # configure an upload, forward the destination too, with the API key by NAME
    # ONLY — its value rides the subprocess env below, never the argv/`ps`.
    # Default OFF for the sibling (generate-only) unless the caller explicitly
    # enabled upload — _bool_env defaults a missing flag to "true", which is the
    # wrong direction here and would re-introduce the failing upload gate.
    args += ["-e", "UPLOAD_ENABLED=%s" % ("true" if env.get("UPLOAD_ENABLED") == "true" else "false")]
    if env.get("UPLOAD_ENABLED") == "true":
        if env.get("UPLOAD_TARGET") in ("dependency-track", "trusca"):
            args += ["-e", "UPLOAD_TARGET=%s" % env["UPLOAD_TARGET"]]
        if env.get("API_URL"):
            args += ["-e", "API_URL=%s" % _env_flag_value(env["API_URL"])]
        if env.get("API_KEY"):
            args += ["-e", "API_KEY"]  # name only; value in the subprocess env
        for _k in ("TRUSCA_PROJECT_ID", "TRUSCA_REF", "TRUSCA_RELEASE"):
            if env.get(_k):
                args += ["-e", "%s=%s" % (_k, _env_flag_value(env[_k]))]
    # Operator settings the in-process run inherited, by name (the values ride
    # the subprocess env), unless set above already.
    _set = {a.split("=", 1)[0] for a in args[1:]}
    for _k in sorted(os.environ):
        if (re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", _k) and _k not in _set and "FIXTURE" not in _k
                and (_k in _OPERATOR_ENV_NAMES or _k.startswith(_OPERATOR_ENV_PREFIXES))):
            args += ["-e", _k]
    # The sibling writes into the run's output dir; run-scan also cds there via cwd.
    # Each folder or file of the user's the sibling is given is checked there
    # first against what this container sees at that path (_sibling_entry).
    mount_checks = [c for part in (scan_mounts, archive_mount, sign_args, auth_args,
                                   docker_config_args)
                    for c in getattr(part, "checks", ())]
    args += ["-w", out_dir, *_sibling_entry(mount_checks, image, "/usr/local/bin/run-scan")]

    if not image_ready and not _ensure_sibling_image(image, own_image, on_log, on_progress, cancel):
        return -1

    on_log("[ui] launching %s in a sibling container (%s)..." % (mode.lower(), image))
    # Pass the assembled env (os.environ + extra_env) to the docker-run process so
    # a NAME-ONLY `-e API_KEY` / `-e HF_TOKEN` resolves the value from here instead
    # of the argv — keeping the upload token and HF token out of `ps`.
    try:
        return _stream_cmd(args, on_log, cancel=cancel,
                           container=safe_name, env=env,
                           on_deepcve_progress=on_deepcve_progress)
    finally:
        # The folders checked stay open until docker run has returned.
        for part in (scan_mounts, archive_mount, sign_args, auth_args, docker_config_args):
            if isinstance(part, _SiblingMounts):
                part.close()


SERVER_SCRIPT = os.path.abspath(__file__)
# Run in the clone's container before server.py: the extra CA bundle
# (BOMLENS_EXTRA_CA_CERTS) is trusted there as it is here, where entrypoint.sh
# set it up before it started this server, so a clone through a proxy that
# inspects TLS works the same.
# ---------------------------------------------------------------------------
# Build broker: the web UI side of docker/lib/build-broker.sh. A source scan
# that has no engine of its own (BOMLENS_BUILD_BROKER names a folder it can
# write) asks for the few engine operations it needs with request files; the
# server reads each one as untrusted input, checks every field against a
# closed list and, for a build, puts together the whole `docker run` itself:
# the folders, the environment, the user, the script and the labels are this
# server's, and the request can only pick a build image from the allowlist
# (build-images.txt and the operator's CDXGEN_* settings), a CycloneDX
# version and whether to hand over govulncheck. Nothing starts a broker yet:
# every scan runs as before, and BOMLENS_BUILD_BROKER never reaches a scan
# from this server's own environment.
BUILD_BROKER_ENV = "BOMLENS_BUILD_BROKER"
BUILD_IMAGES_FILE = os.path.join(LIB_DIR, "build-images.txt")
# The file the build writes the SBOM to in the scan's working folder, and
# where the build container finds the files this server hands it (the same
# names as build-broker.sh and entrypoint.sh).
BROKER_BOM_NAME = "bomlens-build.cdx.json"
BROKER_TOOLS_TARGET = "/bomlens-tools"
_BROKER_REQUEST_RE = re.compile(r"req-([1-9][0-9]{0,5})\.json")
_BROKER_MAX_REQUEST_BYTES = 64 * 1024
# Per scan: a build and its Java rerun, one pull (the rerun's image), and the
# image and engine queries; past _BROKER_MAX_REQUESTS request files are
# removed unread.
_BROKER_LIMITS = {"build": 2, "pull": 1, "query": 50}
_BROKER_MAX_REQUESTS = 64
# The folder is read as it is listed; past this many entries it is not read
# again for the scan (a scan flooding it with files).
_BROKER_MAX_ENTRIES = 256
_BROKER_MAX_CA_BYTES = 4 * 1024 * 1024
# Every operation and the exact fields it takes besides "op".
_BROKER_FIELDS = {
    "image-present": {"image": str},
    "engine-info": {},
    "pull": {"image": str},
    "build": {"image": str, "spec": str, "reachability": bool},
}
_BROKER_NAME_RE = re.compile(r"bomlens-sib-[0-9]+-[0-9]+")
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def load_build_images(path=None):
    """(languages, jdks, default jdk) from build-images.txt: the image name
    after the registry prefix, per language and per JDK version."""
    langs, jdks, default = {}, {}, None
    with open(path or BUILD_IMAGES_FILE, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if not parts or parts[0].startswith("#"):
                continue
            if parts[0] == "lang" and len(parts) >= 3:
                langs[parts[1]] = parts[2]
            elif parts[0] == "jdk" and len(parts) >= 3:
                jdks[parts[1]] = parts[2]
            elif parts[0] == "default-jdk" and len(parts) >= 2:
                default = parts[1]
    return langs, jdks, default


def _source_detect_default(name):
    """The default source-detect.sh gives a CDXGEN_* setting (the line
    `NAME="${NAME:-value}"`, which scripts/update-cdxgen-digests.sh reads too)."""
    try:
        with open(os.path.join(LIB_DIR, "source-detect.sh"), encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return ""
    m = re.search(r'^%s="\$\{%s:-([^}"]+)\}"' % (name, name), text, re.M)
    return m.group(1) if m else ""


def build_image_allowlist(env):
    """The images a brokered scan may name, for the scan environment `env`.

    Returns (build, pull, android): the set every image img_for_lang can pick
    (each language's image, each JDK's, the all-in-one image and a
    CDXGEN_JAVA_IMAGE that reads as an image reference), the set a pull may
    name (the JDK images java_retry_image picks; none when CDXGEN_JAVA_IMAGE is
    set, as there is no rerun then), and a pattern for the locally built
    Android SDK images. An image that could read as a docker flag is left out
    whatever the settings say."""
    prefix = env.get("CDXGEN_IMAGE_PREFIX") or "ghcr.io/cdxgen/"
    if not prefix.endswith("/"):
        prefix += "/"
    tag = env.get("CDXGEN_TAG") or _source_detect_default("CDXGEN_TAG")
    allinone = env.get("CDXGEN_ALLINONE") or _source_detect_default("CDXGEN_ALLINONE")
    langs, jdks, _default = load_build_images()

    def mirrored(ref):
        return prefix + ref[len("ghcr.io/cdxgen/"):] if ref.startswith("ghcr.io/cdxgen/") else ref

    jdk_images = {"%s%s:%s" % (prefix, n, tag) for n in jdks.values()}
    build = {"%s%s:%s" % (prefix, n, tag) for n in langs.values()} | jdk_images
    if allinone:
        build.add(mirrored(allinone))
    java = env.get("CDXGEN_JAVA_IMAGE") or ""
    override = bool(java) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]*", java) is not None
    if override:
        build.add(mirrored(java))
    pull = set() if override else set(jdk_images)
    build = {i for i in build if _REF_RE.fullmatch(i)}
    pull = {i for i in pull if _REF_RE.fullmatch(i)}
    android = re.compile(re.escape(env.get("ANDROID_IMAGE_PREFIX") or "bomlens-android-sdk") + r"[0-9]{1,3}:latest")
    return build, pull, android


class _BrokerCancelled(subprocess.SubprocessError):
    """A command the broker did not start because the scan was cancelled."""


def _broker_no_duplicates(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError("duplicate key")
        seen[k] = v
    return seen


class BrokerContext:
    """What the server decides for a brokered scan's builds; the request never
    sets any of it.

    broker_dir      the folder the scan writes its requests to (this server's path)
    env             the scan's environment: the docker client runs with it, and
                    the allowlist and stage 1's settings come from it
    src, out_dir    the scanned tree and the scan's working folder, as the build
                    container sees them
    mounts          the docker arguments that give the build container those
                    folders, made by the server (_sibling_scan_mounts with build)
    checks          the mount checks of those folders (_SiblingMounts.checks),
                    run by prep.sh before build-prep.sh
    tools_dir, tools_source
                    a folder the scan cannot write (this server's path and its
                    host path): build-prep.sh and the readers are copied there
                    and bound read-only at BROKER_TOOLS_TARGET
    guard_state, guard_source, guard_key, guard_prepared, source_root_host
                    the leftover-cleanup record (stage 2): written for each
                    build when prepare_guard_state answered done
    labels          the bomlens.* labels for the build container
    docker          the docker command
    """

    def __init__(self, broker_dir, env, src, out_dir, mounts=(), tools_dir=None, tools_source=None,
                 guard_state=None, guard_source=None, guard_key=None, guard_prepared=None,
                 source_root_host=None, labels=None, docker=("docker",), checks=()):
        self.broker_dir = broker_dir
        self.env = dict(env)
        self.env.pop(BUILD_BROKER_ENV, None)
        self.src = src
        self.out_dir = out_dir
        self.mounts = list(mounts)
        self.checks = list(checks)
        self.tools_dir = tools_dir
        self.tools_source = tools_source
        self.guard_state = guard_state
        self.guard_source = guard_source
        self.guard_key = guard_key
        self.guard_prepared = guard_prepared
        self.source_root_host = source_root_host
        self.labels = dict(labels or {})
        self.docker = list(docker)


class BuildBroker:
    """Answers one scan's requests (build-broker.sh). handle_pending() reads
    the requests waiting in the folder, oldest first; serve() does so until
    stopped. Every request read is answered, refused ones with the reason;
    an error while running or answering one is logged and the next is
    handled."""

    def __init__(self, ctx, on_log=None):
        self.ctx = ctx
        self.on_log = on_log or (lambda line: None)
        self.dir_fd = os.open(ctx.broker_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.allow_build, self.allow_pull, self.allow_android = build_image_allowlist(ctx.env)
        self.last_id = 0
        self.total = 0
        self.counts = {"build": 0, "pull": 0, "query": 0}
        # Request numbers whose entry could not be removed (a folder, say):
        # counted and answered once, then passed over.
        self.stuck = set()
        self.engine_info = None
        self.running = None
        self.proc = None
        self.aux = None
        self.cancelled = False
        self.stopped = False
        self._lock = threading.Lock()

    def close(self):
        if self.dir_fd is not None:
            os.close(self.dir_fd)
            self.dir_fd = None

    def _warn(self, text):
        self.on_log("[WARN] build broker: %s" % text)

    def serve(self, stop, interval=0.2):
        """Handle requests until `stop` is set, the scan is cancelled or the
        folder is flooded. An unexpected error is logged and serving goes on."""
        while not stop.is_set() and not self.cancelled and not self.stopped:
            self._handle_pending_logged()
            stop.wait(interval)
        if not self.cancelled and not self.stopped:
            self._handle_pending_logged()

    def _handle_pending_logged(self):
        try:
            self.handle_pending()
        except Exception as e:  # noqa: BLE001 - the thread must not die
            self._warn("an error while handling requests (%s); still serving." % e.__class__.__name__)

    def handle_pending(self):
        """Handle every request file now in the folder. Returns how many.
        Past _BROKER_MAX_ENTRIES entries the folder is not read again: the
        broker stops serving, and the scan's next request goes unanswered
        (its wait is bounded, build-broker.sh)."""
        if self.stopped:
            return 0
        ids, seen = [], 0
        try:
            with os.scandir(self.dir_fd) as it:
                for entry in it:
                    seen += 1
                    if seen > _BROKER_MAX_ENTRIES:
                        self.stopped = True
                        self._warn("more than %d files in the request folder; no more requests are taken for this scan." % _BROKER_MAX_ENTRIES)
                        return 0
                    m = _BROKER_REQUEST_RE.fullmatch(entry.name)
                    if m and int(m.group(1)) not in self.stuck:
                        ids.append(int(m.group(1)))
        except OSError:
            return 0
        ids.sort()
        for n in ids:
            if self.cancelled:
                break
            self._handle(n)
        return len(ids)

    def cancel(self):
        """Stop what this broker runs and take no more requests. A pull, a
        query or the free-space probe in progress is killed. A build not
        started yet does not start. For one whose docker client is running,
        `docker stop` (BOMLENS_CANCEL_GRACE, so build-prep.sh restores the
        tree) is sent once its container exists, which may be after the
        cancel (an image still being pulled), then the container is removed
        by name; this repeats until the client has returned, for at most
        BOMLENS_GUARD_RESTORE_WAIT (the same bound the web UI puts on waiting
        for a restore), after which the client is killed and the container
        removed."""
        with self._lock:
            self.cancelled = True
            name, proc, aux = self.running, self.proc, self.aux
        if aux is not None:
            aux.kill()
        if not name:
            return
        stopped = False
        deadline = time.monotonic() + _guard_restore_wait_seconds()
        while True:
            with self._lock:
                proc = self.proc or proc
                done = self.running != name
            if done or (proc is not None and proc.poll() is not None):
                return
            if not stopped:
                r = self._cleanup_docker(["stop", "-t", str(CANCEL_GRACE_SECONDS), name], CANCEL_GRACE_SECONDS + 30)
                stopped = r is not None and r.returncode == 0
                if not stopped:
                    # A container that is there but would not stop is removed.
                    r = self._cleanup_docker(["container", "inspect", "--format", "{{.Id}}", name], 30)
                    stopped = r is not None and r.returncode == 0
            if stopped:
                self._cleanup_docker(["rm", "-f", name], 60)
            if time.monotonic() > deadline:
                if proc is not None:
                    proc.kill()
                self._cleanup_docker(["rm", "-f", name], 60)
                return
            time.sleep(0.5)

    # -- reading and checking ------------------------------------------------

    def _unlink(self, name, n=None):
        try:
            os.unlink(name, dir_fd=self.dir_fd)
        except FileNotFoundError:
            pass
        except OSError:
            if n is not None:
                self.stuck.add(n)

    def _exists(self, name):
        try:
            os.stat(name, dir_fd=self.dir_fd, follow_symlinks=False)
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True

    def _read_request(self, name, n):
        """(request object, None) or (None, why it is refused). The file is
        removed either way (an entry that cannot be removed is not read
        again)."""
        try:
            st = os.stat(name, dir_fd=self.dir_fd, follow_symlinks=False)
        except OSError:
            self._unlink(name, n)
            return None, "the request could not be opened"
        if stat.S_ISLNK(st.st_mode):
            self._unlink(name, n)
            return None, "the request is a link"
        if not stat.S_ISREG(st.st_mode):
            self._unlink(name, n)
            return None, "the request is not a regular file"
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC,
                         dir_fd=self.dir_fd)
        except OSError as e:
            self._unlink(name, n)
            return None, ("the request is a link" if e.errno == errno.ELOOP else "the request could not be opened")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, "the request is not a regular file"
            if st.st_nlink != 1:
                return None, "the request has more than one name"
            if st.st_size > _BROKER_MAX_REQUEST_BYTES:
                return None, "the request is larger than 64 KiB"
            raw = b""
            while len(raw) <= _BROKER_MAX_REQUEST_BYTES:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
            if len(raw) > _BROKER_MAX_REQUEST_BYTES:
                return None, "the request is larger than 64 KiB"
        except OSError:
            return None, "the request could not be read"
        finally:
            os.close(fd)
            self._unlink(name, n)
        try:
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_broker_no_duplicates)
        except (UnicodeDecodeError, ValueError):
            return None, "the request is not one JSON object"
        if not isinstance(data, dict):
            return None, "the request is not one JSON object"
        return data, None

    def _check(self, data):
        """(operation, None) or (None, why the request is refused)."""
        op = data.get("op")
        if not isinstance(op, str) or op not in _BROKER_FIELDS:
            return None, "unknown operation"
        fields = _BROKER_FIELDS[op]
        if set(data) - {"op"} != set(fields):
            return None, "the %s request does not have exactly the fields %s" % (
                op, ", ".join(sorted(fields)) or "(none)")
        for key, kind in fields.items():
            value = data[key]
            if type(value) is not kind:
                return None, "%s has the wrong type" % key
            if kind is str and (len(value) > 300 or not value.isprintable()):
                return None, "%s is not a plain value" % key
        image = data.get("image")
        if op in ("image-present", "build"):
            if image not in self.allow_build and not self.allow_android.fullmatch(image):
                return None, "the image is not one a source scan builds in"
        if op == "pull":
            if (self.ctx.env.get("SBOM_PULL") or "missing") == "never":
                return None, "pulls are off (SBOM_PULL=never)"
            if image not in self.allow_pull:
                return None, "the image is not a Java image a rerun uses"
        if op == "build":
            if data["spec"] not in _CDX_SPEC_VERSIONS:
                return None, "unknown CycloneDX version"
            if data["reachability"] and self.ctx.env.get("REACHABILITY") != "true":
                return None, "--reachability is not on for this scan"
        return op, None

    def _handle(self, n):
        name = "req-%d.json" % n
        self.total += 1
        if self.total > _BROKER_MAX_REQUESTS:
            self._unlink(name, n)
            if self.total == _BROKER_MAX_REQUESTS + 1:
                self._warn("more than %d requests in one scan; the rest are removed unread." % _BROKER_MAX_REQUESTS)
            return
        data, why = self._read_request(name, n)
        if n <= self.last_id:
            why = "request number %d was used before" % n
        self.last_id = max(self.last_id, n)
        # An answer or output file already there was not written by this
        # server: nothing runs, and nothing is written over it.
        if self._exists("resp-%d.json" % n) or self._exists("log-%d.txt" % n):
            self._warn("request %d: an answer or output file was already there; the request is refused." % n)
            return
        op = None
        if why is None:
            op, why = self._check(data)
        if why is None:
            kind = op if op in ("build", "pull") else "query"
            if self.counts[kind] >= _BROKER_LIMITS[kind]:
                why = "more than %d %s requests in one scan" % (_BROKER_LIMITS[kind], kind)
            else:
                self.counts[kind] += 1
        if why is not None:
            self._warn("refused request %d: %s." % (n, why))
            result = {"ok": False, "error": why}
        else:
            try:
                result = self._run(n, op, data)
            except _BrokerCancelled:
                result = {"ok": False, "error": "the scan was cancelled"}
            except Exception as e:  # noqa: BLE001 - every request read is answered
                self._warn("request %d could not be run (%s)." % (n, e.__class__.__name__))
                result = {"ok": False, "error": "the operation could not be run (%s)" % e.__class__.__name__}
        try:
            self._respond(n, result)
        except Exception as e:  # noqa: BLE001 - one bad answer must not stop the broker
            self._warn("the answer to request %d could not be written (%s)." % (n, e.__class__.__name__))

    # -- answering ----------------------------------------------------------

    def _respond(self, n, obj):
        """Write resp-<n>.json: to a new file made here (O_EXCL, no link
        followed), then renamed into place; never over a file already there."""
        final = "resp-%d.json" % n
        if self._exists(final):
            self._warn("request %d: an answer file was already there; it is left as it is." % n)
            return False
        body = (json.dumps(obj, sort_keys=True) + "\n").encode("utf-8")
        for _ in range(5):
            tmp = ".resp-%d-%s.tmp" % (n, secrets.token_hex(8))
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=self.dir_fd)
            except FileExistsError:
                continue
            try:
                os.write(fd, body)
            finally:
                os.close(fd)
            try:
                os.rename(tmp, final, src_dir_fd=self.dir_fd, dst_dir_fd=self.dir_fd)
            except OSError:
                self._unlink(tmp)
                raise
            return True
        return False

    def _open_log(self, n):
        """log-<n>.txt, made here (O_EXCL, no link followed): a file object."""
        fd = os.open("log-%d.txt" % n, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=self.dir_fd)
        return os.fdopen(fd, "wb", buffering=0)

    # -- running --------------------------------------------------------------

    def _spawn(self, argv, timeout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
        """Run a command cancel() can kill (a pull, a query, the free-space
        probe, the environment names): none starts once the scan is
        cancelled."""
        with self._lock:
            if self.cancelled:
                raise _BrokerCancelled(argv)
            p = subprocess.Popen(argv, env=self.ctx.env, stdout=stdout, stderr=stderr)
            self.aux = p
        try:
            out, _err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            raise
        finally:
            with self._lock:
                if self.aux is p:
                    self.aux = None
        return subprocess.CompletedProcess(argv, p.returncode, out, None)

    def _docker(self, args, timeout=120, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
        return self._spawn(self.ctx.docker + args, timeout, stdout, stderr)

    def _quiet_docker(self, args, timeout):
        """A docker command whose failure, timeout or cancel does not matter:
        its output, or None."""
        try:
            return self._docker(args, timeout=timeout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return None

    def _cleanup_docker(self, args, timeout):
        """A docker command that stops or removes a build; it runs after a
        cancel too. Its output, or None."""
        try:
            return subprocess.run(self.ctx.docker + args, env=self.ctx.env, timeout=timeout, check=False,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return None

    def _run(self, n, op, data):
        if op == "image-present":
            r = self._docker(["image", "inspect", "--format", "{{.Id}}", data["image"]],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"ok": True, "present": r.returncode == 0}
        if op == "engine-info":
            if self.engine_info is None:
                self.engine_info = {"memBytes": self._engine_memory(), "freeMb": self._engine_free()}
            return dict(self.engine_info, ok=True)
        if op == "pull":
            with self._open_log(n) as log:
                r = self._docker(["pull", data["image"]], timeout=3600, stdout=log, stderr=subprocess.STDOUT)
            return {"ok": True, "pulled": r.returncode == 0}
        return self._build(n, data)

    def _engine_memory(self):
        r = self._quiet_docker(["info", "--format", "{{.MemTotal}}"], 30)
        v = r.stdout.decode("ascii", "replace").strip() if r is not None else ""
        return int(v) if r is not None and r.returncode == 0 and v.isdigit() else None

    def _engine_free(self):
        """engine_free_mb (source-detect.sh) for a container engine on Linux:
        the free space the root of a short container shows, with any image
        already here as the probe. The container carries this scan's labels
        and no network; measured once per scan."""
        r = self._quiet_docker(["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"], 30)
        probes = [p for p in (r.stdout.decode("utf-8", "replace").split() if r is not None else [])
                  if "<none>" not in p and _REF_RE.fullmatch(p)]
        if not probes:
            return None
        argv = ["run", "--rm", "--pull", "never", "--network", "none"]
        for key in ("owner", "run", "scan", "broker"):
            if self.ctx.labels.get(key):
                argv += ["--label", "bomlens.%s=%s" % (key, self.ctx.labels[key])]
        r = self._quiet_docker(argv + ["--entrypoint", "df", probes[0], "-Pm", "/"], 60)
        if r is None or r.returncode != 0:
            return None
        rows = r.stdout.decode("utf-8", "replace").replace("\r", "").splitlines()
        cols = rows[1].split() if len(rows) > 1 else []
        return int(cols[3]) if len(cols) > 3 and cols[3].isdigit() else None

    def _prep_env_names(self):
        """The names build_prep_env_args (source-detect.sh) passes, from the
        scan's environment: names only, their values come from that
        environment through the docker client."""
        script = os.path.join(LIB_DIR, "source-detect.sh")
        r = self._spawn(["bash", "-c", '. "$1"; build_prep_env_args', "_", script], 60, stdout=subprocess.PIPE)
        words = r.stdout.decode("utf-8", "replace").split()
        names = [w for w in words if w != "-e"]
        return [n for n in names if _ENV_NAME_RE.fullmatch(n)]

    def _hand_tools(self, reachability):
        """Copy build-prep.sh (after the mount checks, like write_prep_file),
        the two readers, the extra CA bundle and, for --reachability,
        govulncheck into tools_dir. Returns the -e arguments that name them
        in the build container."""
        d = self.ctx.tools_dir
        if not d or not self.ctx.tools_source:
            raise OSError("no folder to hand build-prep.sh over in")
        with open(os.path.join(LIB_DIR, "build-prep.sh"), encoding="utf-8") as f:
            prep = f.read()
        with open(os.path.join(d, "prep.sh"), "w", encoding="utf-8") as f:
            f.write(_MOUNT_CHECK_SH + "\n" + prep)
        args = []
        for lib, name, var in (("read-python-venv.py", "prep-venv.py", "BOMLENS_PYTHON_VENV_READER"),
                               ("identify-conda.py", "prep-conda.py", "BOMLENS_CONDA_READER")):
            if os.path.isfile(os.path.join(LIB_DIR, lib)):
                shutil.copyfile(os.path.join(LIB_DIR, lib), os.path.join(d, name))
                args += ["-e", "%s=%s/%s" % (var, BROKER_TOOLS_TARGET, name)]
        # The extra CA bundle is a path in this container; the build
        # container gets a copy, as it no longer shares this container's
        # mounts.
        ca = self.ctx.env.get("BOMLENS_EXTRA_CA_CERTS") or ""
        if ca:
            try:
                # Opened once (a link is followed, as the scan would), then
                # checked and read through that one descriptor.
                fd = os.open(ca, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > _BROKER_MAX_CA_BYTES:
                        raise OSError("not a regular file of at most 4 MiB")
                    data = b""
                    while len(data) <= _BROKER_MAX_CA_BYTES:
                        chunk = os.read(fd, 1024 * 1024)
                        if not chunk:
                            break
                        data += chunk
                    if len(data) > _BROKER_MAX_CA_BYTES:
                        raise OSError("larger than 4 MiB")
                finally:
                    os.close(fd)
                with open(os.path.join(d, "extra-ca.pem"), "wb") as f:
                    f.write(data)
                args += ["-e", "BOMLENS_EXTRA_CA_CERTS=%s/extra-ca.pem" % BROKER_TOOLS_TARGET]
            except OSError:
                self.on_log("[WARN] BOMLENS_EXTRA_CA_CERTS (%s) could not be handed to the cdxgen container; it runs without the extra CA bundle." % ca)
        nonce = ""
        tool = shutil.which("govulncheck") if reachability else None
        if tool:
            shutil.copyfile(tool, os.path.join(d, "govulncheck"))
            os.chmod(os.path.join(d, "govulncheck"), 0o700)
            nonce = secrets.token_hex(8)
            args += ["-e", "BOMLENS_REACHABILITY=true",
                     "-e", "BOMLENS_GOVULNCHECK=%s/govulncheck" % BROKER_TOOLS_TARGET,
                     "-e", "BOMLENS_REACHABILITY_NONCE=%s" % nonce]
        elif reachability:
            self.on_log("[WARN] --reachability: this image has no govulncheck to hand to the cdxgen container; the Go call analysis is skipped.")
        return args, nonce

    def _guard_record(self, name, image):
        """The leftover-cleanup record for this build (setup_guard_state's
        record in entrypoint.sh): its key, or None when there is none."""
        c = self.ctx
        if not (c.guard_state and c.guard_source and c.guard_key and c.source_root_host) \
                or c.guard_prepared != "done" or not re.fullmatch(r"[0-9a-f]{64}", c.guard_key):
            return None
        d = os.path.join(c.guard_state, c.guard_key)
        try:
            os.makedirs(os.path.join(d, "snap"), exist_ok=True)
            for fname, value in (("owner", name), ("path", c.source_root_host), ("image", image)):
                with open(os.path.join(d, fname), "w", encoding="utf-8") as f:
                    f.write(value + "\n")
        except OSError:
            return None
        return c.guard_key

    def _drop_guard_record(self, key, name):
        """drop_unused_guard_state: the record goes when no snapshot is left in
        it and it is still this build's."""
        if not key:
            return
        d = os.path.join(self.ctx.guard_state, key)
        try:
            with open(os.path.join(d, "owner"), encoding="utf-8") as f:
                owner = f.read().strip()
        except OSError:
            return
        if owner == name and not os.path.exists(os.path.join(d, "snap", "files.before")):
            shutil.rmtree(d, ignore_errors=True)

    def build_argv(self, name, cidfile, image, spec, guard_key, tool_args):
        """The stage 1 `docker run`, the same shape generate_sbom_cdxgen gives
        it, from this server's values and the three checked request fields."""
        c = self.ctx
        argv = c.docker + ["run", "-u", "0:0", "--name", name, "--cidfile", cidfile]
        for key in ("owner", "run", "scan", "broker"):
            if c.labels.get(key):
                argv += ["--label", "bomlens.%s=%s" % (key, c.labels[key])]
        argv += c.mounts
        argv += ["--mount", _mount_spec("bind", c.tools_source, BROKER_TOOLS_TARGET, True)]
        if guard_key:
            argv += ["--mount", _mount_spec("bind", "%s/%s/snap" % (c.guard_source.rstrip("/\\"), guard_key),
                                            "%s/%s" % (GUARD_STATE_MOUNT, guard_key), False)]
        # FETCH_LICENSE, PROJECT_NAME and PROJECT_VERSION as the scan's
        # entrypoint.sh has them: source-detect.sh turns an empty or unset
        # FETCH_LICENSE into true, and run_sibling_scan hands the scan the
        # project name and version through _env_flag_value.
        argv += ["-e", "HOME=/tmp/sbomhome",
                 "-e", "MAVEN_OPTS=-Duser.home=/tmp/sbomhome -Dmaven.repo.local=/tmp/sbomhome/.m2/repository",
                 "-e", "GOPATH=/tmp/sbomhome/go", "-e", "GOMODCACHE=/tmp/sbomhome/go/pkg/mod",
                 "-e", "GOCACHE=/tmp/sbomhome/go-build",
                 "-e", "FETCH_LICENSE=%s" % (c.env.get("FETCH_LICENSE") or "true"),
                 "-e", "PROJECT_NAME=%s" % _env_flag_value(c.env.get("PROJECT_NAME", "")),
                 "-e", "PROJECT_VERSION=%s" % _env_flag_value(c.env.get("PROJECT_VERSION", "")),
                 "-e", "HOST_GOTOOLCHAIN=%s" % c.env.get("GOTOOLCHAIN", ""), "-e", "GOPROXY", "-e", "GOSUMDB"]
        handed = {a.split("=", 1)[0] for a in tool_args if "=" in a}
        for n in self._prep_env_names():
            if n not in handed:
                argv += ["-e", n]
        if guard_key:
            argv += ["-e", "BOMLENS_GUARD_ID=%s" % guard_key]
        argv += tool_args
        # prep.sh starts with _MOUNT_CHECK_SH (_hand_tools).
        if c.checks:
            argv += ["-e", "BOMLENS_MOUNT_CHECKS=%d" % len(c.checks)]
            for i, (path, dev, ino, mode) in enumerate(c.checks, 1):
                argv += ["-e", "BOMLENS_MOUNT_CHECK_%d=%d:%d:%s:%s" % (i, dev, ino, mode, path)]
        argv += ["--entrypoint", "sh", image, "%s/prep.sh" % BROKER_TOOLS_TARGET,
                 c.src, "%s/%s" % (c.out_dir.rstrip("/"), BROKER_BOM_NAME), spec]
        return argv

    def _build(self, n, data):
        image, spec = data["image"], data["spec"]
        name = "bomlens-sib-%d-%d" % (os.getpid(), secrets.randbelow(10 ** 9))
        cancelled = {"ok": False, "error": "the scan was cancelled"}
        with self._lock:
            if self.cancelled:
                return cancelled
            self.running = name
        guard_key = None
        work = tempfile.mkdtemp(prefix="bomlens-broker-")
        cidfile = os.path.join(work, "cid")
        rc, oom, started = 1, False, False
        try:
            tool_args, nonce = self._hand_tools(data["reachability"])
            guard_key = self._guard_record(name, image)
            argv = self.build_argv(name, cidfile, image, spec, guard_key, tool_args)
            with self._open_log(n) as log:
                with self._lock:
                    if self.cancelled:
                        return cancelled
                    self.proc = subprocess.Popen(argv, env=self.ctx.env, stdout=log, stderr=subprocess.STDOUT)
                    started = True
                rc = self.proc.wait()
            cid = ""
            try:
                with open(cidfile, encoding="ascii") as f:
                    cid = f.read().strip()
            except OSError:
                pass
            if rc != 0 and cid:
                r = self._quiet_docker(["inspect", "-f", "{{.State.OOMKilled}}", cid], 30)
                oom = r is not None and r.stdout.decode("ascii", "replace").strip() == "true"
            self._quiet_docker(["rm", "-f", cid or name], 60)
        finally:
            with self._lock:
                self.running = None
                self.proc = None
                was_cancelled = self.cancelled
            # A container created after the cancel's removals (its client was
            # still pulling the image) goes now.
            if started and was_cancelled:
                self._cleanup_docker(["rm", "-f", name], 60)
            self._drop_guard_record(guard_key, name)
            shutil.rmtree(work, ignore_errors=True)
        return {"ok": True, "rc": rc, "oomKilled": oom, "reachabilityNonce": nonce}


# The web UI's switch for running a source scan in a sibling with no engine
# socket and the build broker (off unless set to 1 or true): the scan
# container gets BROKER_SCAN_TARGET, a folder of this run in the guard-state
# folder, and this server starts its build container. When the broker cannot
# be set up (source_broker_problem) the scan runs as before, with the reason
# in its log.
SOURCE_BROKER_ENV = "BOMLENS_SOURCE_BROKER"
BROKER_SCAN_TARGET = "/bomlens-broker"
# Each run's request and tools folders, in the guard-state folder:
# broker/<run>/req and broker/<run>/tools. A run's folder is removed when it
# ends; one older than BROKER_MAX_AGE_SECONDS (a server that stopped
# mid-scan) before the next run.
BROKER_STATE_DIRNAME = "broker"
BROKER_MAX_AGE_SECONDS = 24 * 3600
# The label an image built from this Dockerfile carries when its run-scan
# knows the broker (BOMLENS_BUILD_BROKER). A deep CVE image without it gets
# the engine socket as before.
BUILD_BROKER_LABEL = "com.sktelecom.sbom.build-broker"


def source_broker_wanted():
    """True when the operator switched the build broker on (SOURCE_BROKER_ENV)."""
    return os.environ.get(SOURCE_BROKER_ENV, "").strip().lower() in ("1", "true")


def _guard_state_host(self_cid):
    """The host folder of this container's guard-state mount, when it is a
    writable bind mount whose path a --mount can carry; else None."""
    for row in _container_mounts(self_cid) or ():
        kind, _name, src, dst, rw, _opts = _mount_row(row)
        if ((dst or "").rstrip("/") == GUARD_STATE_MOUNT and kind == "bind" and src and rw
                and not any(c in src for c in '"\n\r')):
            return src
    return None


def source_broker_problem(env, own_image=True):
    """Why the source scan with environment `env` cannot run in a sibling
    with the build broker, or None when it can. `own_image`: the sibling runs
    from this container's own image (not the deep CVE image)."""
    if not engine_socket_held():
        return "this web UI does not hold the Docker socket"
    if engine_open_to_containers():
        return "the Docker engine is reached over plain TCP"
    if not docker_cli_present():
        return "this web UI has no docker command"
    if not env.get("SOURCE_ROOT") or not env.get("SOURCE_ROOT_HOST"):
        return "the scanned folder is not in a folder shared with the Docker engine"
    if guard_state_dir() is None:
        return "the guard-state folder (%s) is not mounted" % GUARD_STATE_MOUNT
    cid = _self_container_id()
    if not cid:
        return "this container's id could not be read"
    if _guard_state_host(cid) is None:
        return "the guard-state folder is not a writable host folder"
    if own_image and _own_image_ref() is None:
        return "the image this web UI runs from could not be read (docker inspect)"
    return None


def image_has_build_broker(image):
    """True when `image` (present on the engine) carries BUILD_BROKER_LABEL."""
    try:
        r = subprocess.run(["docker", "image", "inspect", "--format",
                            '{{index .Config.Labels "%s"}}' % BUILD_BROKER_LABEL, image],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and r.stdout.strip() == "1"


# How often a run's folder is touched while its scan runs, so the sweep below
# never takes it for one a stopped server left.
BROKER_TOUCH_SECONDS = 600
# The label the scan container and its build containers carry with the name
# of their run folder.
BROKER_RUN_LABEL = "bomlens.broker"


def _broker_run_live(name):
    """True when a running container still carries the run folder's label,
    or when the engine cannot say (the folder is then kept). Containers with
    the label that are not running (exited, created, dead: a server that
    stopped mid-build) are removed first; only containers with that label."""
    flt = "label=%s=%s" % (BROKER_RUN_LABEL, name)
    try:
        stale = []
        for status in ("exited", "created", "dead"):
            r = subprocess.run(["docker", "ps", "-aq", "--filter", flt, "--filter", "status=" + status],
                               capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                return True
            stale += r.stdout.split()
        if stale:
            subprocess.run(["docker", "rm", "-f"] + stale, capture_output=True, text=True, timeout=60)
        r = subprocess.run(["docker", "ps", "-q", "--filter", flt],
                           capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return True
    return r.returncode != 0 or bool(r.stdout.strip())


def _sweep_broker_dirs(root):
    """Remove run folders under `root` older than BROKER_MAX_AGE_SECONDS
    (touched every BROKER_TOUCH_SECONDS while their scan runs) whose label no
    container carries."""
    now = time.time()
    try:
        entries = list(os.scandir(root))
    except OSError:
        return
    for e in entries:
        try:
            if e.is_dir(follow_symlinks=False) and now - e.stat(follow_symlinks=False).st_mtime > BROKER_MAX_AGE_SECONDS:
                if not _broker_run_live(e.name):
                    shutil.rmtree(e.path, ignore_errors=True)
            elif e.is_symlink():
                os.unlink(e.path)
        except OSError:
            pass


class SourceBrokerRun:
    """The build broker of one source scan that runs in a sibling: its
    folders, the BuildBroker served on a thread of its own, and a thread that
    passes a cancel on to BuildBroker.cancel() (which waits for the build's
    restore, so it never runs on the serving thread, busy with that build).
    start() sets it up or says why it cannot; scan_args() are the scan
    container's docker arguments; finish() stops both threads, stops a build
    still running, and removes the folders."""

    def __init__(self):
        self.root = None
        self.broker = None
        self.build_mounts = None
        self.stop = threading.Event()
        self.done = threading.Event()
        self.threads = []
        self.req_source = None
        self.name = None

    @classmethod
    def start(cls, self_cid, source_root, out_dir, env, labels, on_log, cancel=None):
        """(run, None), or (None, why the broker cannot be used). Nothing
        is left behind when it cannot."""
        run = cls()
        try:
            why = run._setup(self_cid, source_root, out_dir, env, labels, on_log)
        except (OSError, ValueError) as e:
            why = "its folders could not be made (%s)" % e.__class__.__name__
        if why is not None:
            run._cleanup()
            return None, why
        t = threading.Thread(target=run.broker.serve, args=(run.stop,), daemon=True)
        t.start()
        run.threads.append(t)
        w = threading.Thread(target=run._watch, args=(cancel,), daemon=True)
        w.start()
        run.threads.append(w)
        return run, None

    def _setup(self, self_cid, source_root, out_dir, env, labels, on_log):
        state = guard_state_dir()
        host = _guard_state_host(self_cid)
        if not state or not host:
            return "the guard-state folder is not a writable host folder"
        parent = os.path.join(state, BROKER_STATE_DIRNAME)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        if os.path.islink(parent) or not os.path.isdir(parent):
            return "the broker folder in the guard-state folder is not a folder"
        _sweep_broker_dirs(parent)
        name = "run-%s" % secrets.token_hex(8)
        self.name = name
        labels = dict(labels or {}, broker=name)
        self.root = os.path.join(parent, name)
        os.mkdir(self.root, 0o700)
        req, tools = os.path.join(self.root, "req"), os.path.join(self.root, "tools")
        os.mkdir(req, 0o700)
        os.mkdir(tools, 0o700)
        base = "%s/%s/%s" % (host.rstrip("/\\"), BROKER_STATE_DIRNAME, name)
        self.req_source = base + "/req"
        why = []
        self.build_mounts = _sibling_scan_mounts(self_cid, [(source_root, False), (out_dir, False)],
                                                 why, build=True)
        if self.build_mounts is None:
            return "the build container could not be limited to the scanned folder (%s)" % (
                why[0] if why else "unknown reason")
        key = source_lock_key(env["SOURCE_ROOT_HOST"]) if env.get("SOURCE_ROOT_HOST") else None
        ctx = BrokerContext(req, env, source_root, out_dir, mounts=list(self.build_mounts),
                            checks=self.build_mounts.checks, tools_dir=tools, tools_source=base + "/tools",
                            guard_state=state, guard_source=host, guard_key=key,
                            guard_prepared=env.get(GUARD_PREPARED_ENV),
                            source_root_host=env.get("SOURCE_ROOT_HOST"), labels=labels)
        self.broker = BuildBroker(ctx, on_log)
        return None

    def _watch(self, cancel, touch_every=None):
        """Until finish(): pass a cancel on to the broker, and touch the run
        folder every BROKER_TOUCH_SECONDS (the serving thread can be busy with
        one build for longer)."""
        touch_every = BROKER_TOUCH_SECONDS if touch_every is None else touch_every
        touched = time.monotonic()
        cancelled = False
        while not self.done.is_set():
            if time.monotonic() - touched >= touch_every:
                touched = time.monotonic()
                try:
                    os.utime(self.root)
                except OSError:
                    pass
            if cancel is not None and not cancelled:
                try:
                    cancelled = bool(cancel())
                except Exception:  # noqa: BLE001 - a broken callback is not a cancel
                    cancelled = False
                if cancelled:
                    self.broker.cancel()
            self.done.wait(0.2)

    def scan_args(self):
        """The scan container's broker folder and the variable that names it."""
        return ["--label", "%s=%s" % (BROKER_RUN_LABEL, self.name),
                "--mount", _mount_spec("bind", self.req_source, BROKER_SCAN_TARGET, False),
                "-e", "%s=%s" % (BUILD_BROKER_ENV, BROKER_SCAN_TARGET)]

    def finish(self):
        """Once the scan container has exited: answer what is left, stop a
        build still running (the scan container is gone), and clean up."""
        self.stop.set()
        self.done.set()
        serve = self.threads[0] if self.threads else None
        if serve is not None:
            serve.join(timeout=2)
            if serve.is_alive():
                self.broker.cancel()
                serve.join()
        for t in self.threads[1:]:
            t.join(timeout=5)
        self._cleanup()

    def _cleanup(self):
        if self.broker is not None:
            self.broker.close()
        if self.build_mounts is not None:
            self.build_mounts.close()
        if self.root:
            shutil.rmtree(self.root, ignore_errors=True)


_PREPARE_SH = ('[ ! -r "$BOMLENS_LIBDIR/extra-ca.sh" ] || { . "$BOMLENS_LIBDIR/extra-ca.sh"; '
               'extra_ca_trust; } >&2; exec python3 -I "$@"')


def prepare_input_isolated():
    """True when an upload is extracted and a repository cloned in a container
    of their own (prepare_input_in_sibling) rather than here: this server runs
    in a container that holds the engine socket, and the engine is not reached
    over plain TCP, where no container is started at all
    (engine_open_to_containers)."""
    return engine_socket_held() and not engine_open_to_containers()


def prepare_input_in_sibling(op, folder, on_log, *, archive=None, clone_url=None,
                             git_ref="", repo_dir=None, run_id=None, cancel=None):
    """Extract an uploaded archive (op "extract", or "extract-zip" for a wheel:
    `archive` into `folder`) or clone a repository (op "clone": `clone_url`
    into `folder`/repo, checking out `git_ref`) in a container of this
    server's own image without the engine socket, running prepare_input_main.
    Of the user's folders it is given only `folder` (written), the archive
    (read-only, alone) and, for a file:// repository, `repo_dir` (read-only);
    of this container's other mounts only those holding this script, the
    scanner library and the extra CA bundle, read-only. It runs without the
    capabilities a file tool does not need, and an extraction gets no
    network. The clone URL reaches it on stdin.
    Returns None on success, or the PrepareInputError the scan fails with.
    What the container left is checked here afterwards
    (unsafe_prepared_entry)."""
    what = "repository clone" if op == "clone" else "archive extraction"
    if not docker_cli_present():
        return PrepareInputError(
            "This web UI can reach the Docker engine but has no docker command to start the "
            "separate container the %s runs in, so it is not started. Use a BomLens "
            "image (it has the docker command), or start the web UI without the Docker socket "
            "and DOCKER_HOST." % what)
    image = _own_image_ref()
    if image is None:
        return PrepareInputError(
            "Could not read which image this web UI runs from (docker inspect), so the "
            "container the %s runs in is not started. Restart the web UI, or point "
            "DOCKER_HOST at the engine this web UI runs on." % what)
    self_cid = _self_container_id()
    if not self_cid:
        return PrepareInputError("could not determine this container's id, so the container "
                                 "the %s runs in is not started" % what)
    if not _path_under(folder, UPLOAD_DIR) or (archive is not None and not _path_under(archive, UPLOAD_DIR)):
        return PrepareInputError("refusing to start the %s container: path outside the uploads folder" % what)
    wanted = [(folder, False)]
    if repo_dir is not None:
        wanted.append((repo_dir, True))
    why = []
    keep = [SERVER_SCRIPT, LIB_DIR]
    if op == "clone" and os.environ.get("BOMLENS_EXTRA_CA_CERTS", "").startswith("/"):
        keep.append(os.environ["BOMLENS_EXTRA_CA_CERTS"])
    mounts = _sibling_scan_mounts(self_cid, wanted, why, keep_only=keep)
    if mounts is None:
        return PrepareInputError("could not limit the %s container to its own folder, so it is "
                                 "not started: %s." % (what, why[0] if why else "unknown reason"))
    parts = [mounts]
    try:
        if archive is not None:
            awhy = []
            amount = _sibling_file_mount(self_cid, archive, awhy)
            if amount is None:
                return PrepareInputError("the archive cannot be given to the archive extraction container, "
                                         "so it is not started: %s." % (awhy[0] if awhy else "unknown reason"))
            parts.append(amount)
        owner = sibling_owner()
        safe_name = None
        if run_id is not None and scan_id_ok(run_id):
            _nm = _CONTAINER_RE.fullmatch(sibling_container_name(run_id, "-input"))
            safe_name = _nm.group(0) if _nm else None
        env = dict(os.environ)
        env["BOMLENS_LIBDIR"] = LIB_DIR
        args = [
            "docker", "run", "--rm", "-i", "--init",
            *(["--name", safe_name] if safe_name else []),
            *(["--label", "%s=%s" % (SIBLING_LABEL_OWNER, owner)] if owner else []),
            *(["--label", "%s=%s" % (SIBLING_LABEL_RUN, run_id)] if owner and scan_id_ok(run_id or "") else []),
            *[a for p in parts for a in p],
            # As this server's own user, so what it writes is this server's to
            # remove at the end of the scan.
            "-u", "%d:%d" % (os.getuid(), os.getgid()),
            # Of root's capabilities, only the one for reading and writing
            # files that belong to another user (a host folder mapped to one).
            "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
            "--security-opt", "no-new-privileges", "--pids-limit", "512",
            # The engine socket this container has is not handed on.
            "--mount", "type=bind,source=/dev/null,target=%s" % _SIBLING_SOCKET,
            "-e", "BOMLENS_LIBDIR",
        ]
        if op in ("extract", "extract-zip"):
            args += ["--network", "none"]
            entry = ["python3", ["-I", SERVER_SCRIPT, "--prepare-input", op, archive, folder]]
        else:
            for _k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
                       "no_proxy"):
                if os.environ.get(_k):
                    args += ["-e", _k]
            # The extra CA bundle: on one of this container's other mounts it
            # came with that mount (keep_only above); in one of the user's
            # folders the file alone is bound, read-only. One that cannot be
            # given is named, with the reason, and the clone runs without it.
            _ca = os.environ.get("BOMLENS_EXTRA_CA_CERTS", "")
            if _ca:
                _cwhy = []
                _cmount = _sibling_file_mount(self_cid, _ca, _cwhy)
                if _cmount is None:
                    on_log("[WARN] BOMLENS_EXTRA_CA_CERTS (%s) cannot be given to the repository clone "
                           "container: %s. The clone does not trust that CA, so a server or proxy "
                           "whose certificate it signs fails TLS."
                           % (_ca.replace("\n", " "), _cwhy[0] if _cwhy else "unknown reason"))
                else:
                    parts.append(_cmount)
                    args += [a for a in _cmount] + ["-e", "BOMLENS_EXTRA_CA_CERTS"]
            argv = [SERVER_SCRIPT, "--prepare-input", "clone", os.path.join(folder, "repo")]
            if git_ref:
                argv.append(git_ref)
            entry = ["/bin/bash", ["-c", _PREPARE_SH, "bomlens-prepare", *argv]]
        checks = [c for p in parts for c in getattr(p, "checks", ())]
        args += ["-w", folder, *_sibling_entry(checks, image, entry[0], entry[1])]
        if not _sibling_image_present(image):
            return PrepareInputError("this container's own image %s is not in the engine, so the "
                                     "%s container is not started" % (image, what))
        outcome = []
        other = deque(maxlen=20)

        def _line(ln):
            if ln.startswith(_PREPARE_LOG):
                try:
                    text = json.loads(ln[len(_PREPARE_LOG):])
                except ValueError:
                    return
                if isinstance(text, str):
                    on_log(_mask_credentials(text)[:500])
            elif ln.startswith(_PREPARE_FAIL) and not outcome:
                try:
                    got = json.loads(ln[len(_PREPARE_FAIL):])
                except ValueError:
                    got = None
                if isinstance(got, dict) and isinstance(got.get("message"), str):
                    key = got.get("key")
                    outcome.append(PrepareInputError(_mask_credentials(got["message"])[:2000],
                                                     key if key in _PREPARE_KEYS else None))
            elif ln == _PREPARE_OK and not outcome:
                outcome.append(None)
            else:
                other.append(ln)

        # The URL (with a token in it, if one was given) on stdin: neither on
        # the docker command line nor in the container's settings.
        rc = _stream_cmd(args, _line, cancel=cancel, container=safe_name, env=env,
                         stdin_text=(clone_url + "\n") if op == "clone" else "")
    finally:
        for p in parts:
            if isinstance(p, _SiblingMounts):
                p.close()
    if cancel is not None and cancel():
        return PrepareInputError("the %s was stopped" % what)
    if rc == 0 and outcome and outcome[0] is None:
        return None
    if outcome and outcome[0] is not None:
        return outcome[0]
    tail = _mask_credentials(" ".join(other))[-500:] if other else "exit code %d" % rc
    if op != "clone":
        return PrepareInputError("archive extraction failed: %s" % tail)
    return PrepareInputError("git clone failed: %s" % tail, _classify_git_failure(tail))


def convert_bom_to_spdx(bom_path, spdx_path, stable, on_log, version="2.3"):
    """Convert a finished CycloneDX BOM to SPDX 2.3 or 3.0.1 JSON, on demand.

    The UI does not decide SPDX before a scan (the pipeline always writes
    CycloneDX); the user asks for the conversion from the results screen, so this
    runs against an already-produced BOM. lib/convert-to-spdx.sh is pure
    post-processing on one input file — the same helper entrypoint.sh runs for the
    CLI's --spdx, so both paths produce an identical file.

    Runs in-process when this image has syft (the scanner image does). Otherwise
    the work goes to a SIBLING scanner container, with the same mounts
    run_sibling_scan gives (_sibling_scan_mounts): of the user's folders only
    the BOM's folder (read-only) and the SPDX file's folder, at the same
    container paths. Returns the exit code, -1 if unavailable.

    Signing is deliberately not offered here: the UI has no signing toggle at all,
    so an on-demand SPDX is unsigned like every other UI-produced artifact. Use the
    CLI's `--spdx --sign` when a signature is required.
    """
    # Both paths are server-derived (run_file / a fixed suffix on its basename),
    # never request text — but they cross into an argv, so confirm containment.
    if not _path_under(bom_path, OUTPUT_DIR) or not _path_under(os.path.dirname(spdx_path), OUTPUT_DIR):
        on_log("[ui] refusing to convert: path outside the output dir")
        return -1
    args = [bom_path, spdx_path] + (["--stable"] if stable else [])
    script = SPDX_EXPORTS[version][0]

    if spdx_convert_capable():
        return _stream_cmd(["bash", os.path.join(LIB_DIR, script)] + args, on_log)

    if not (docker_cli_present() and docker_capable()):
        on_log("[ui] cannot export SPDX: no syft in this image and no docker socket")
        return -1
    if engine_open_to_containers():
        on_log("[ERROR] The Docker engine is reached over TCP without TLS, so the SPDX export "
               "container is not started. Mount the engine socket instead of setting "
               "DOCKER_HOST, or use an engine that requires TLS client certificates.")
        return -1
    # Same taint barrier as run_sibling_scan: rebind to the allowlist match so the
    # value reaching the argv is the freshly extracted one.
    _m = _REF_RE.fullmatch(SCANNER_IMAGE) if SCANNER_IMAGE else None
    if _m is None:
        on_log("[ui] refusing to launch sibling: invalid image reference")
        return -1
    image = _m.group(0)
    self_cid = _self_container_id()
    if not self_cid:
        on_log("[ui] cannot launch sibling: could not determine this container's id")
        return -1
    # The SPDX file's folder is written; the BOM's is only read (the same run
    # folder in practice, which then stays writable).
    why = []
    spdx_mounts = _sibling_scan_mounts(self_cid, [(os.path.dirname(spdx_path), False),
                                                  (os.path.dirname(bom_path), True)], why)
    if spdx_mounts is None:
        on_log("[ERROR] could not limit the SPDX export container to the SBOM's folder, so "
               "the export is not run: %s." % (why[0] if why else "unknown reason"))
        return -1
    if not _sibling_image_present(image):
        on_log("[ui] pulling %s (one-time download)..." % image)
        _pull_image(image, on_log)
    else:
        # Same staleness concern as run_sibling_scan's sibling, just far less
        # frequent (only when this image itself lacks syft, see the capability
        # note above).
        refresh_sibling_image_quietly(image, on_log)
    try:
        return _stream_cmd([
            "docker", "run", "--rm",
            *spdx_mounts,
            # The engine socket this container has is not handed on: the export
            # does not use it.
            "--mount", "type=bind,source=/dev/null,target=/var/run/docker.sock",
            "-w", os.path.dirname(bom_path),
            *_sibling_entry(getattr(spdx_mounts, "checks", ()), image, "bash",
                            ["/usr/local/lib/sbom/" + script]),
        ] + args, on_log)
    finally:
        if isinstance(spdx_mounts, _SiblingMounts):
            spdx_mounts.close()


# --------------------------------------------------------------------------
# Pulling a per-feature image, with progress
#
# Firmware analysis, AI-model SBOMs and deep CVE matching each live in their own
# image rather than in this one: the firmware tools are GPL-family, and the AI
# dependencies are heavy. Those images are pulled on the feature's first use,
# which used to mean a multi-minute stall in the middle of a scan with only raw
# `docker pull` lines to show for it. The endpoints below let the UI pull one
# ahead of time and show how far it has got, and the same progress reading is
# applied to the first-use pull so that path is no longer a silent wait either.
#
# The keys are a closed set. A request names a feature, never an image reference:
# the reference comes from this server's own environment, so no request can make
# the daemon pull something else.
# --------------------------------------------------------------------------
def _pullable_images():
    """Feature key -> image reference, from server env only.

    `scanner` is deliberately absent. SPDX conversion falls back to the scanner
    image, but every published image is built from the one Dockerfile and carries
    syft, so spdx_convert_capable() is true in every shipped arrangement and the
    fallback never runs. A key with no arrangement that reaches it would be UI
    that cannot be tested; the set is closed, so it can be added if one appears.
    """
    return {"firmware": FIRMWARE_IMAGE, "aibom": AIBOM_IMAGE, "deep-cve": DEEP_CVE_IMAGE}


# A layer status line from `docker pull`. Ported from electron/lib/pullprogress.mjs
# (the desktop app's start screen), which the frontend cannot import: the SPA and
# the Electron app are separate packages, and the line arrives here as a child
# process line anyway. The two must agree, so both are tested against the same
# captured transcript (tests/fixtures/docker-pull-nontty.txt).
#
# Only layer counts are reported. A non-TTY `docker pull` prints no byte totals
# and no percentage — those belong to the TTY progress bar — so a percentage here
# would be invented. Total layers are counted from every layer id that appears,
# not from "Pulling fs layer" lines, because docker omits that line for layers it
# already has. Completion is decided by the pull's exit code, not by the count.
_PULL_LAYER_RE = re.compile(r"^([0-9a-f]{6,}):\s+(.+?)\s*$")
_PULL_DONE_STATUSES = ("Pull complete", "Already exists")


class PullProgress:
    """Accumulates layer statuses. feed() returns a snapshot only when the count
    changed, so a caller can emit one event per real change."""

    def __init__(self):
        self._layers = {}
        self._last = ""

    def snapshot(self):
        complete = sum(1 for st in self._layers.values() if st in _PULL_DONE_STATUSES)
        return {"complete": complete, "total": len(self._layers)}

    def feed(self, line):
        m = _PULL_LAYER_RE.match(str(line))
        if m is None:
            return None
        # A TTY progress bar can reach us when someone pipes a console log in;
        # drop the "[===>   ] 12MB/120MB" tail and keep the status name.
        status = re.sub(r"\s*\[.*$", "", m.group(2)).strip()
        self._layers[m.group(1)] = status
        snap = self.snapshot()
        key = "%d/%d" % (snap["complete"], snap["total"])
        if key == self._last:
            return None
        self._last = key
        return snap


# Why a pull failed, as a key the UI translates. Ported from the same module.
# Order matters: the specific signals (disk, name resolution) are checked before
# the general ones, because a proxy performing TLS interception shows up as x509
# and a corporate proxy refusing the connection as 403 or proxyconnect.
def classify_pull_failure(log_tail="", reason="exit"):
    if reason == "timeout":
        return "timeout"
    s = str(log_tail)
    if re.search(r"no space left on device|disk quota exceeded", s, re.I):
        return "disk"
    if re.search(r"no such host|dial tcp: lookup|name resolution"
                 r"|Temporary failure in name resolution", s, re.I):
        return "dns"
    if re.search(r"proxyconnect|x509|certificate signed by unknown authority"
                 r"|certificate is not trusted|\b403\b|Forbidden|tls: (?:bad|failed)", s, re.I):
        return "proxy"
    # "manifest unknown" and "not found" name a missing image or tag on a registry
    # that answered. "pull access denied ... may require 'docker login'" is the
    # daemon's one sentence for both a missing repository and a refused login, so
    # it stays "auth" (the message tells the reader to check the name as well).
    if re.search(r"manifest unknown|manifest for \S+ not found|not found: manifest"
                 r"|no such image", s, re.I) and not re.search(r"unauthorized|denied", s, re.I):
        return "notfound"
    if re.search(r"unauthorized|authentication required|pull access denied|denied:", s, re.I):
        return "auth"
    return "unknown"


# How much of the pull log to keep for classify_pull_failure. A full pull log can
# run to megabytes.
_PULL_LOG_TAIL = 4096

# One pull per image at a time. ThreadingHTTPServer serves each request on its own
# thread, so without this two clicks would run two pulls of the same image. The
# daemon de-duplicates the layer downloads, so nothing breaks either way — there
# is simply no reason to run it twice.
_pull_lock = threading.Lock()
_pull_active = set()

# ---- Android SDK image: status, consent, build ----
#
# An Android (Gradle) source scan resolves transitive dependencies inside an image
# that carries the Android SDK. The SDK is not open source and its terms bar
# redistribution, so no such image is published: it is built on the user's own
# Docker engine, from the recipe in docker/android, after the user accepts Google's
# terms. The SDK itself is downloaded from Google by that build; nothing of it is
# shipped here. The recipe directory reaches this server through
# BOMLENS_ANDROID_BUILD_DIR (the desktop app and the Windows UI launcher mount it
# read-only); without it the build is reported as unavailable.
ANDROID_TERMS_URL = "https://developer.android.com/studio/terms"
ANDROID_ERROR_CODE = "ANDROID_SDK_IMAGE_MISSING"
ANDROID_TERMS_FILE = "android-sdk-terms.json"
_ANDROID_API_MIN, _ANDROID_API_MAX = 21, 99
_ANDROID_PREFIX_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
_ANDROID_MIRROR_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*")
_ANDROID_STEP_RE = re.compile(r"^#\d+ \[(?:[\w-]+ )?(\d+)/(\d+)\]")

# One build per API level at a time; the value is that build's cancel flag.
_android_build_lock = threading.Lock()
# One Android image build at a time on the whole server: the per-API check
# alone lets api=21..99 start 79 builds at once.
_android_build_active = {}


def _android_api_default():
    raw = (os.environ.get("ANDROID_API_DEFAULT") or "34").strip()
    return int(raw) if raw.isascii() and raw.isdigit() and _ANDROID_API_MIN <= int(raw) <= _ANDROID_API_MAX else 34


def parse_android_api(raw):
    """A compileSdk level from a request or a detection result, or None.

    Digits only, in a plausible range: the value becomes part of an image name and
    a docker build argument. An empty value means the default level."""
    raw = str(raw if raw is not None else "").strip()
    if not raw:
        return _android_api_default()
    if not (raw.isascii() and raw.isdigit() and len(raw) <= 3):
        return None
    n = int(raw)
    return n if _ANDROID_API_MIN <= n <= _ANDROID_API_MAX else None


def android_image_ref(api):
    """The local image name for one compileSdk level (same rule as the pipeline:
    ANDROID_IMAGE_PREFIX + level + :latest). None when the prefix is unusable."""
    prefix = os.environ.get("ANDROID_IMAGE_PREFIX") or "bomlens-android-sdk"
    if not _ANDROID_PREFIX_RE.fullmatch(prefix):
        return None
    ref = "%s%d:latest" % (prefix, api)
    return ref if _valid_image_ref(ref) else None


# The line the scan's own Android check writes (android_sdk_image_missing in
# source-detect.sh) when the SDK image for the tree is not on the engine.
_ANDROID_MISSING_LINE_RE = re.compile(
    r"\[ERROR\] ANDROID_SDK_IMAGE_MISSING: Android SDK image not found: ([A-Za-z0-9][A-Za-z0-9._/:@-]*)\s*$")


def android_missing_answer(api=None, image=None):
    """The structured error the web UI shows for a missing Android SDK image
    (the build offer after the terms), for a compileSdk level or for the
    image a scan named (_ANDROID_MISSING_LINE_RE). None when the image is not
    one android_image_ref gives."""
    if api is None and image:
        prefix = os.environ.get("ANDROID_IMAGE_PREFIX") or "bomlens-android-sdk"
        m = re.fullmatch(re.escape(prefix) + r"([0-9]{1,3}):latest", image)
        api = parse_android_api(m.group(1)) if m else None
    img = android_image_ref(api) if api is not None else None
    if not img or (image and image != img):
        return None
    return {
        "detail": ("The Android SDK image %s is not installed. It is built on this computer "
                   "once, after you accept Google's Android SDK terms." % img),
        "key": "androidSdkImageMissing", "code": ANDROID_ERROR_CODE,
        "consentRequired": not android_terms_accepted(), "api": api, "image": img,
        "termsUrl": ANDROID_TERMS_URL, "buildAvailable": android_build_available(),
        "hostBuildDir": android_host_build_dir(),
    }


def _android_state_dir():
    """Where per-user state lives: the host-persistent guard-state folder when the
    launcher mounted it, otherwise a hidden folder in the output directory (which
    is a host folder too)."""
    override = os.environ.get("BOMLENS_STATE_DIR", "").strip()
    if override and os.path.isabs(override):
        return override
    if os.path.isdir("/bomlens-state"):
        return "/bomlens-state"
    return os.path.join(OUTPUT_DIR, ".bomlens")


def android_terms_accepted():
    try:
        with open(os.path.join(_android_state_dir(), ANDROID_TERMS_FILE), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and data.get("accepted") is True and data.get("termsUrl") == ANDROID_TERMS_URL


def record_android_terms_acceptance():
    """Write the user's acceptance. Returns False when it could not be saved."""
    d = _android_state_dir()
    try:
        os.makedirs(d, exist_ok=True)
        final = os.path.join(d, ANDROID_TERMS_FILE)
        tmp = final + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"accepted": True, "termsUrl": ANDROID_TERMS_URL,
                       "acceptedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, fh)
        os.replace(tmp, final)
        return True
    except OSError:
        return False


def android_build_dir():
    """The mounted recipe directory when it holds a Dockerfile, else ''.

    The value comes from this server's own environment; it is resolved with
    realpath and must be an absolute path to a real directory."""
    raw = os.environ.get("BOMLENS_ANDROID_BUILD_DIR", "").strip()
    if not raw or not os.path.isabs(raw):
        return ""
    real = os.path.realpath(raw)
    return real if os.path.isfile(os.path.join(real, "Dockerfile")) else ""


def android_host_build_dir():
    """The host path of the launcher's own docker/android checkout, or ''.

    Only shown in the command the user can run by hand (the CLI prints the same
    local path); this server never reads or builds from it. bomlens.sh --ui
    passes it as BOMLENS_ANDROID_HOST_BUILD_DIR when its checkout holds the
    recipe. Accepted only as an absolute POSIX or Windows path with no control
    characters, so a stray value cannot inject text into the command."""
    raw = os.environ.get("BOMLENS_ANDROID_HOST_BUILD_DIR", "").strip()
    if not raw or len(raw) > 1024:
        return ""
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return ""
    if not (raw.startswith("/") or re.fullmatch(r"[A-Za-z]:[\\/].*", raw)):
        return ""
    return raw


def android_build_available():
    return bool(android_build_dir()) and docker_cli_present() and docker_capable()


def android_status(api):
    image = android_image_ref(api)
    present = bool(image) and _sibling_image_present(image)
    with _android_build_lock:
        building = api in _android_build_active
    return {
        "api": api,
        "image": image or "",
        "present": present,
        "termsAccepted": android_terms_accepted(),
        "termsUrl": ANDROID_TERMS_URL,
        "buildAvailable": android_build_available(),
        "building": building,
        "hostBuildDir": android_host_build_dir(),
    }


def detect_android_source(root):
    """The compileSdk level when `root` is an Android Gradle project, else None.

    Uses the pipeline's own detection (source-detect.sh) so the early check here
    and the scan agree. `root` is a directory this server resolved itself."""
    script = os.path.join(LIB_DIR, "source-detect.sh")
    if not root or not os.path.isfile(script) or not shutil.which("bash"):
        return None
    try:
        r = subprocess.run(
            ["bash", "-c", '. "$1"; [ "$(detect_lang "$2")" = android ] && android_api "$2"', "_", script, root],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return parse_android_api(r.stdout.decode("utf-8", "replace").strip() or None)


def build_android_image(api, on_log, on_progress=None, cancel=None):
    """Build the Android SDK image for one API level. Returns (ok, reason, detail).

    `reason` is None on success, else one of: no-consent, no-build-files, no-docker,
    busy, cancelled, sdk-install, disk, dns, proxy, auth, build-failed. Refuses without a saved
    acceptance of Google's terms, so no caller can build by skipping the check."""
    if not android_terms_accepted():
        return False, "no-consent", ""
    image = android_image_ref(api)
    ctx = android_build_dir()
    if not image or not ctx:
        return False, "no-build-files", ""
    if not (docker_cli_present() and docker_capable()):
        return False, "no-docker", ""
    flag = [False]
    with _android_build_lock:
        if _android_build_active:
            return False, "busy", ""
        _android_build_active[api] = flag
    tail = []
    try:
        args = ["docker", "build", "--progress=plain", "--build-arg", "ANDROID_API=%d" % api]
        mirror = os.environ.get("CDXGEN_IMAGE_PREFIX", "").strip()
        if mirror and _ANDROID_MIRROR_RE.fullmatch(mirror):
            args += ["--build-arg", "CDXGEN_IMAGE_PREFIX=%s" % mirror]
        args += ["-t", image, ctx]

        def line(text):
            tail.append(text)
            if sum(len(x) for x in tail) > _PULL_LOG_TAIL:
                del tail[0]
            m = _ANDROID_STEP_RE.match(text)
            if m and on_progress is not None:
                on_progress({"phase": "build", "step": int(m.group(1)), "steps": int(m.group(2))})
            on_log(text)

        code = _stream_cmd(args, line, cancel=lambda: flag[0] or bool(cancel and cancel()))
    finally:
        with _android_build_lock:
            _android_build_active.pop(api, None)
    if flag[0] or (cancel and cancel()):
        return False, "cancelled", ""
    if code == 0 and _sibling_image_present(image):
        return True, None, ""
    log_tail = "\n".join(tail)
    # The Dockerfile names its own SDK-install failure; it wins over the network
    # classes, since the same log can also hold a lookup error for the cause.
    reason = "sdk-install" if "sdk-install:" in log_tail else classify_pull_failure(log_tail, "exit")
    return False, ("build-failed" if reason == "unknown" else reason), _scrub_error_text(log_tail[-600:])


# Run folders currently being written. Two scans of the same project+version
# resolve to the same folder, and the artifacts inside are named from
# project/version rather than from the folder (entrypoint.sh), so the two
# containers write the same filenames in the same place. Post-processing
# rewrites each artifact in place — `jq … > tmp && mv tmp file` — so the moves
# interleave and the surviving file is a mixture of both runs. Measured: a
# project with log4j-core 2.14.1 reports 14 vulnerabilities when scanned alone
# and 0 in both tabs when scanned twice at once, because a security report
# written after the vulnerabilities were found is overwritten by the other run's
# earlier stage.
#
# Only concurrency is separated here. Re-scanning a finished project still
# overwrites, which is what the CLI does too (`--timestamp` opts out) and is a
# product decision rather than a correctness one.
_scan_lock = threading.Lock()
_scan_active = set()
# What each running scan is, for GET /running-scans: project, version and start
# time by run id. Written when the scan claims its folder; a row is shown only
# while its id is still in _scan_active, so it never needs its own release.
_scan_started = {}
# Upload tokens a scan is currently reading from, so the stale-upload sweep
# (below) can skip them regardless of age. Claimed/released alongside
# _scan_active, under the same lock -- an upload token has no lifecycle of its
# own outside of feeding exactly one scan launch.
_active_upload_tokens = set()


def _bounded_int_env(name, default, low, high):
    """An integer setting from the server's own environment, within [low, high];
    the default for anything else."""
    raw = os.environ.get(name, "").strip()
    if not re.fullmatch(r"[0-9]{1,6}", raw):
        return default
    return max(low, min(high, int(raw)))


# A running scan's stream can be followed by more than the tab that started it
# (GET /scan-attach): a reloaded tab, or another one. The events are kept in a
# bounded buffer per scan so a tab that joins late is shown the log so far, and
# then follows it. Only log and error events are kept, oldest first out past
# either cap; the last progress event, a same-folder wait still under way
# (`waiting`) and the final done event are kept apart.
SCAN_REPLAY_MAX_EVENTS = 5000
SCAN_REPLAY_MAX_BYTES = 1024 * 1024
# Error events pushed out of the buffer are still replayed, up to this many.
SCAN_REPLAY_MAX_ERRORS = 20
# Tabs that may follow one scan at once, besides the one that started it.
SCAN_ATTACH_MAX_CLIENTS = 8
# Events waiting for one following tab. A tab that falls this far behind is
# dropped (its stream ends) rather than holding the scan up.
SCAN_ATTACH_QUEUE_MAX = 2000
# A finished scan's stream stays joinable this long, so a tab that asks just
# after the end still gets the log and the done event.
SCAN_ATTACH_LINGER_SECONDS = 60
# Seconds a scan keeps running with no tab following it, so a reload (or a
# second tab opened right after the first was closed) can join it again. Past
# this, it is cancelled as a closed tab always was.
SCAN_REATTACH_GRACE_SECONDS = _bounded_int_env("BOMLENS_REATTACH_GRACE", 30, 0, 600)


class _ScanFollower:
    """One tab following a running scan through GET /scan-attach."""

    def __init__(self):
        self.events = queue.Queue(maxsize=SCAN_ATTACH_QUEUE_MAX)
        self.dropped = False


class _ScanBroadcast:
    """The events of one running scan: a bounded replay buffer and the tabs
    following it. The thread running the scan publishes; it writes to the tab
    that started the scan itself, and hands every event to each follower's
    queue, which that follower's own request thread drains."""

    def __init__(self, run_id, info):
        self.run_id = run_id
        self.info = dict(info)
        self._lock = threading.Lock()
        self._events = deque()
        self._bytes = 0
        self.dropped_lines = 0
        self._kept_errors = []
        self._progress = None
        self._waiting = None
        self._done = None
        self._followers = set()
        self.owner_alive = True
        self._unwatched_since = None
        self._cancel = threading.Event()
        self.ended_at = None

    def publish(self, event, payload):
        """Record one event and hand it to every follower."""
        with self._lock:
            if event == "done":
                self._done = payload
                self.ended_at = time.monotonic()
            elif event == "progress":
                self._progress = payload
            elif event == "waiting":
                # Only a wait still under way is replayed to a joining tab.
                try:
                    still = json.loads(payload).get("waiting") is True
                except (ValueError, AttributeError):
                    still = False
                self._waiting = payload if still else None
            else:
                self._events.append((event, payload))
                self._bytes += len(payload)
                while self._events and (len(self._events) > SCAN_REPLAY_MAX_EVENTS
                                        or self._bytes > SCAN_REPLAY_MAX_BYTES):
                    old_event, old_payload = self._events.popleft()
                    self._bytes -= len(old_payload)
                    if old_event == "error":
                        if len(self._kept_errors) < SCAN_REPLAY_MAX_ERRORS:
                            self._kept_errors.append((old_event, old_payload))
                    else:
                        self.dropped_lines += 1
            for f in list(self._followers):
                try:
                    f.events.put_nowait((event, payload))
                except queue.Full:
                    f.dropped = True
                    self._followers.discard(f)
                    self._note_unwatched()

    def attach(self):
        """Join the stream: (follower, replay), or None when the scan already
        has as many followers as it may. The replay is everything kept so far,
        taken under the same lock publish() holds, so no event falls between
        the replay and the live part. A scan that has ended returns no
        follower, and its replay ends with the done event."""
        with self._lock:
            if self._done is None and len(self._followers) >= SCAN_ATTACH_MAX_CLIENTS:
                return None
            replay = list(self._kept_errors) + list(self._events)
            if self._waiting is not None and self._done is None:
                replay.append(("waiting", self._waiting))
            if self._progress is not None:
                replay.append(("progress", self._progress))
            if self._done is not None:
                replay.append(("done", self._done))
                return None, replay, self.dropped_lines
            follower = _ScanFollower()
            self._followers.add(follower)
            self._unwatched_since = None
            return follower, replay, self.dropped_lines

    def detach(self, follower):
        with self._lock:
            self._followers.discard(follower)
            self._note_unwatched()

    def owner_gone(self):
        """The tab that started the scan closed or reloaded."""
        with self._lock:
            self.owner_alive = False
            self._note_unwatched()

    def _note_unwatched(self):
        # Caller holds the lock.
        if not self.owner_alive and not self._followers and self._unwatched_since is None:
            self._unwatched_since = time.monotonic()

    def request_cancel(self):
        """Ask the scan to stop. True the first time only, and only while it
        runs, so two tabs cancelling at once stop it once."""
        with self._lock:
            if self._done is not None or self._cancel.is_set():
                return False
            self._cancel.set()
            return True

    def cancel_requested(self):
        return self._cancel.is_set()

    def finish(self, run_id):
        """Make sure the stream ends with a done event, so no follower waits
        on a scan whose thread has already left."""
        with self._lock:
            ended = self._done is not None
        if not ended:
            self.publish("done", json.dumps({
                "ok": False, "id": run_id, "results": [], "sbom": None,
                "security": None, "conformance": None,
                "cancelled": self._cancel.is_set()}))

    def should_stop(self, grace=None):
        """Cancelled on request, or no tab has followed it for the grace."""
        if self._cancel.is_set():
            return True
        grace = SCAN_REATTACH_GRACE_SECONDS if grace is None else grace
        with self._lock:
            since = self._unwatched_since
        return since is not None and time.monotonic() - since >= grace


# Run id -> _ScanBroadcast, for the scans running now and the ones that ended
# less than SCAN_ATTACH_LINGER_SECONDS ago. Guarded by _scan_lock.
_scan_streams = {}


def _prune_scan_streams():
    """Drop the streams of scans that ended past the linger. Caller holds
    _scan_lock."""
    now = time.monotonic()
    for rid in [k for k, b in _scan_streams.items()
                if b.ended_at is not None and now - b.ended_at > SCAN_ATTACH_LINGER_SECONDS]:
        del _scan_streams[rid]


def scan_stream_for(run_id):
    """The stream of a running (or just ended) scan, or None. The id must
    already have passed scan_id_ok; it is only ever a dictionary key here."""
    with _scan_lock:
        _prune_scan_streams()
        return _scan_streams.get(run_id)


def client_local_now(tz_offset, now_utc=None):
    """The time the user sees, from the browser's Date.getTimezoneOffset().

    The container runs in UTC, so datetime.now() here is not the user's clock.
    The offset is minutes to ADD to local time to get UTC (positive west of
    UTC, as JavaScript reports it). Only a plain integer within the real range
    (UTC-12 to UTC+14, so -840..720) is accepted; anything else returns None
    and the caller keeps the server's own clock."""
    raw = str(tz_offset or "").strip()
    if not re.fullmatch(r"-?[0-9]{1,3}", raw):
        return None
    minutes = int(raw)
    if not -840 <= minutes <= 720:
        return None
    base = now_utc or datetime.now(timezone.utc)
    return (base - timedelta(minutes=minutes)).replace(tzinfo=None)


def claim_run_id(prefix, active, now=None, force_suffix=False):
    """Pick a free run folder for `prefix`, given the folders in flight.

    Pure so the collision cases can be tested without a server. `active` is the
    set of run ids currently being written; the caller adds the returned id to
    it under the same lock, or the next request will pick the same name.

    The timestamp alone is not enough: it is second-resolution, and simultaneous
    tabs are exactly the case this exists for. Three tabs at once would give the
    second and third the same suffix, so a counter breaks the remaining tie.
    """
    if not force_suffix and prefix not in active:
        return prefix
    stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M%S")
    base = "%s_%s" % (prefix, stamp)
    candidate = base
    n = 2
    while candidate in active:
        candidate = "%s-%d" % (base, n)
        n += 1
    return candidate


def _pull_image(image, on_log, on_progress=None, cancel=None):
    """Pull an image, reporting layer progress. Returns (exit code, failure key).

    The failure key is None on success. Log lines that are not layer status lines
    pass through to on_log, so the existing live-log behaviour is unchanged for
    anything the progress reader does not recognise.
    """
    if not _valid_image_ref(image):
        on_log("[ui] refusing to pull: invalid image reference")
        return -1, "unknown"
    prog = PullProgress()
    tail = []

    def line(text):
        tail.append(text)
        if sum(len(x) for x in tail) > _PULL_LOG_TAIL:
            del tail[0]
        snap = prog.feed(text) if on_progress is not None else None
        if snap is not None:
            on_progress(snap)
        else:
            on_log(text)

    code = _stream_cmd(["docker", "pull", image], line, cancel=cancel)
    if code == 0:
        return 0, None
    return code, classify_pull_failure("\n".join(tail), "exit")


# The architecture this daemon reports, normalized to the spelling manifest
# platform entries use (arm64/amd64, not uname's aarch64/x86_64), so
# _image_download_bytes() can pick the size for what would actually be pulled.
# Only a value actually read from `docker version` is cached: the daemon does
# not change architecture mid-process, but the daemon itself (Docker Desktop,
# Colima) may not be up yet on the first call, e.g. right after the web UI or
# the desktop app starts. Caching that failure's "amd64" fallback would show
# the wrong size for the rest of the process on an arm64 host; instead each
# failed call returns "amd64" for that one call only and tries again next time.
_host_arch_cache = None

_ARCH_ALIASES = {
    "x86_64": "amd64",
    "x86-64": "amd64",
    "aarch64": "arm64",
}


def _host_docker_architecture():
    global _host_arch_cache
    if _host_arch_cache is not None:
        return _host_arch_cache
    if shutil.which("docker"):
        try:
            r = subprocess.run(["docker", "version", "--format", "{{.Server.Arch}}"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=10)
            if r.returncode == 0:
                out = r.stdout.decode("utf-8", "replace").strip()
                if out:
                    arch = _ARCH_ALIASES.get(out, out)
                    _host_arch_cache = arch
                    return arch
        except (OSError, subprocess.SubprocessError):
            pass
    return "amd64"


# Compressed download size for an image, read from the registry manifest, or None.
#
# This is the number of bytes the user waits for, which is what they need before
# deciding to start. It is NOT the installed size: the manifest carries compressed
# layer sizes only, and the on-disk size after extraction is not derivable from
# them. Measured on the published images: firmware downloads 0.42 GB and installs
# 1.81 GB, the AI image downloads 3.76 GB and installs 10.8 GB. So the UI says
# what the download is and does not guess at the rest.
#
# Cached because it is a network round trip; the value for a tag changes only when
# the tag is republished, and a stale value costs a wrong size estimate, not a
# wrong action. Not cached, however, when the size was picked using an amd64
# guess because the host architecture itself could not be read (see
# _host_docker_architecture): that guess is not a fact about the manifest, and
# caching it would show the wrong size for the rest of the process on an arm64
# host that just started before its own Docker daemon was up.
_download_size_cache = {}


def _image_download_bytes(image):
    if image in _download_size_cache:
        return _download_size_cache[image]
    size = None
    cache_result = True
    if _valid_image_ref(image) and shutil.which("docker"):
        try:
            r = subprocess.run(["docker", "manifest", "inspect", "--verbose", image],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=30)
            if r.returncode == 0:
                data = json.loads(r.stdout.decode("utf-8", "replace"))
                entries = data if isinstance(data, list) else [data]
                by_arch = {}
                for e in entries:
                    desc = (e.get("Descriptor") or {})
                    plat = (desc.get("platform") or {})
                    layers = ((e.get("SchemaV2Manifest") or {}).get("layers") or [])
                    total = sum(int(l.get("size") or 0) for l in layers)
                    if total <= 0:
                        continue
                    arch = plat.get("architecture") if plat else None
                    by_arch.setdefault(arch or "amd64", total)
                # A multi-arch tag lists every platform; the one that matters is
                # the one this daemon would actually pull. A manifest that has
                # not published that architecture yet (firmware/deep-cve before
                # their arm64 rollout) falls back to the amd64 size, the same
                # estimate this returned before host architecture matching.
                # _host_arch_cache is set only when the architecture was
                # actually read, so it also tells us whether that fallback (if
                # any) is a confirmed fact about the manifest or a guess made
                # because the read itself failed just now.
                host_arch = _host_docker_architecture()
                cache_result = _host_arch_cache is not None
                size = by_arch.get(host_arch) or by_arch.get("amd64")
        except (OSError, ValueError, subprocess.SubprocessError):
            size = None
    if cache_result:
        _download_size_cache[image] = size
    return size


def _sibling_image_present(image):
    try:
        r = subprocess.run(["docker", "image", "inspect", image],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return r.returncode == 0
    except OSError:
        return False


# refresh_sibling_image_quietly's stall/absolute timeouts, overridable only for
# tests (a stalled fake `docker pull` must give up in well under a second, not
# the real-world default). Never documented; not a user-facing switch — this
# just re-times a pull the tool already performs, it does not add a new one.
_SIBLING_REFRESH_STALL_SECS = float(os.environ.get("_SIBLING_REFRESH_STALL_SECS", "12"))
_SIBLING_REFRESH_MAX_SECS = float(os.environ.get("_SIBLING_REFRESH_MAX_SECS", str(45 * 60)))


def refresh_sibling_image_quietly(image, on_log, stall_secs=None, max_secs=None):
    """Best-effort background refresh of a sibling image already present locally.

    _sibling_image_present only means the tag was pulled at SOME point; a report
    can update this app and still run a scan against a sibling image `docker
    pull` never refreshed since (a stale `:latest` layer cached from before a
    fix — see _sibling_image_version's docstring, which reports that mismatch
    but never corrects it). This re-runs `docker pull` for the same reference
    right before use, so the very next scan runs the currently published image
    instead of whatever was cached on first use.

    Mirrors the desktop app's refreshImageInBackground (electron/lib/container.mjs
    pullImage + BACKGROUND_REFRESH_STALL_MS): bounded by STALL, not by elapsed
    time. An up-to-date pull prints one line and exits well under a second; an
    offline/blocked registry never prints anything and is killed after
    `stall_secs`. A genuinely slow-but-progressing download (real new layers)
    resets the stall timer on every output line, so this never cuts off a real
    refresh — `max_secs` is only a runaway backstop.

    Best-effort and silent either way: this never raises, has no return value,
    and the caller never checks one — every outcome (up to date, offline, timed
    out, a real refresh) ends with the caller proceeding on whatever image is on
    disk. Only a single diagnostic line goes to on_log, so a report of "the scan
    used an old image" can be traced without a return value to plumb through.
    """
    if stall_secs is None:
        stall_secs = _SIBLING_REFRESH_STALL_SECS
    if max_secs is None:
        max_secs = _SIBLING_REFRESH_MAX_SECS
    if not _valid_image_ref(image):
        return
    try:
        proc = subprocess.Popen(
            ["docker", "pull", image], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
    except OSError:
        return

    prog = PullProgress()
    last_activity = [time.monotonic()]
    refreshing = [False]

    def _reader():
        try:
            for raw in proc.stdout:
                last_activity[0] = time.monotonic()
                for piece in raw.rstrip("\n").split("\r"):
                    if piece and prog.feed(piece) is not None:
                        refreshing[0] = True
        except (OSError, ValueError):
            pass

    reader = threading.Thread(target=_reader, daemon=True)
    reader.start()

    started = time.monotonic()
    stalled = False
    while proc.poll() is None:
        now = time.monotonic()
        if now - last_activity[0] > stall_secs or now - started > max_secs:
            stalled = True
            proc.kill()
            break
        time.sleep(0.2)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    reader.join(timeout=2)

    if stalled or proc.returncode != 0:
        on_log("[ui] background refresh of %s skipped (offline or no update)" % image)
    elif refreshing[0]:
        on_log("[ui] refreshed %s to the latest published layers" % image)


# Reads the version baked into a LOCALLY PRESENT sibling image, the same way
# this container reports its own via BOMLENS_VERSION. A reporter can update the
# app and still run a scan against a sibling image `docker pull` never
# refreshed (a stale `:latest` layer cached from before a fix) — the app's own
# version then looks current while the image that actually ran the scan is
# not. Call only after _sibling_image_present(image) is true; there is nothing
# to inspect otherwise.
def _sibling_image_version(image):
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{json .Config.Env}}", image],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
        )
        if r.returncode != 0:
            return ""
        for entry in json.loads(r.stdout.decode("utf-8", "replace")) or []:
            if entry.startswith("BOMLENS_VERSION="):
                return entry.split("=", 1)[1]
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return ""


# Containers this web UI starts for a scan carry these labels, so a cancel (and
# the cleanup at server start and scan end) removes exactly its own and never
# another run's or another UI container's: bomlens.owner (this container's
# hostname, unique per UI container), bomlens.run (the run id, which a later
# scan of the same project and version reuses) and bomlens.scan (a random id
# of the one scan, so the removal that goes on after a cancel never reaches
# the next scan of that name).
SIBLING_LABEL_OWNER = "bomlens.owner"
SIBLING_LABEL_RUN = "bomlens.run"
SIBLING_LABEL_SCAN = "bomlens.scan"
_SCAN_ID_RE = re.compile(r"[0-9a-f]{32}")
# After a cancel signal, how long the scan script gets to stop its own sibling
# before the server removes the labelled containers itself. It is past
# BOMLENS_CANCEL_GRACE on purpose: build-prep.sh restores the user's source
# folder while the sibling is stopping, and a forced removal must never cut
# that short.
CANCEL_FORCE_SECONDS = CANCEL_GRACE_SECONDS + 5


def sibling_owner():
    """This UI container's label value: its hostname, reduced to the charset
    a docker label value and the run-scan environment both take."""
    try:
        name = socket.gethostname()
    except OSError:
        name = ""
    return re.sub(r"[^A-Za-z0-9_.-]", "", name)[:64]


def remove_run_containers_after_cancel(run_id, scan_id, quiet=3.0, limit=20.0, sleep=time.sleep,
                                      clock=time.monotonic):
    """After a cancel: remove the containers labelled with run `run_id` and
    scan `scan_id` until none has turned up for `quiet` seconds, or for
    `limit` seconds at most. A cancel that stops a docker run client while
    the engine creates its container leaves that container created after the
    client is gone, never started, so --rm does not remove it either. Only
    this scan's containers are matched: a new scan of the same name has its
    own scan id."""
    if not (isinstance(scan_id, str) and _SCAN_ID_RE.fullmatch(scan_id)):
        return
    start = last = clock()
    while True:
        if remove_labeled_containers(run_id, scan_id=scan_id):
            last = clock()
        now = clock()
        if now - last >= quiet or now - start >= limit:
            return
        sleep(1)


def remove_labeled_containers(run_id=None, timeout=60, scan_id=None):
    """`docker rm -f` every container labelled as started by this UI container
    (and, with run_id, by that one run; with scan_id, by that one scan).
    Best-effort: returns the number of ids removed, 0 when docker is absent or
    nothing matched. Only label matches are removed."""
    owner = sibling_owner()
    if not owner or shutil.which("docker") is None:
        return 0
    if run_id is not None and not scan_id_ok(run_id):
        return 0
    if scan_id is not None and not (isinstance(scan_id, str) and _SCAN_ID_RE.fullmatch(scan_id)):
        return 0
    cmd = ["docker", "ps", "-aq", "--filter", "label=%s=%s" % (SIBLING_LABEL_OWNER, owner)]
    if run_id is not None:
        cmd += ["--filter", "label=%s=%s" % (SIBLING_LABEL_RUN, run_id)]
    if scan_id is not None:
        cmd += ["--filter", "label=%s=%s" % (SIBLING_LABEL_SCAN, scan_id)]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
        ids = [i for i in r.stdout.decode("utf-8", "replace").split() if re.fullmatch(r"[0-9a-f]{6,64}", i)]
        if r.returncode != 0 or not ids:
            return 0
        subprocess.run(["docker", "rm", "-f"] + ids, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=timeout)
        return len(ids)
    except (OSError, subprocess.SubprocessError):
        return 0


def folder_signature(run_out):
    """{name: (inode, mtime_ns, size)} of what a run folder holds. Compared by
    discard_cancelled_run, so a file an earlier scan left and this run rewrote
    under the same name counts as this run's."""
    sig = {}
    try:
        names = os.listdir(run_out)
    except OSError:
        return sig
    for name in names:
        try:
            st = os.lstat(os.path.join(run_out, name))
        except OSError:
            continue
        sig[name] = (st.st_ino, st.st_mtime_ns, st.st_size if stat.S_ISREG(st.st_mode) else 0)
    return sig


# A cancelled scan leaves no run folder (discard_cancelled_run), so the list of
# scans would not know it ever ran. A one-line record per run id is kept apart,
# in a dot-prefixed folder of the results folder, so the list can say
# "cancelled" until the entry is dismissed or the scan is run again.
CANCELLED_DIR = ".cancelled"


def cancelled_record_path(run_id):
    """OUTPUT_DIR/.cancelled/<run_id>.json, resolved strictly inside the
    .cancelled folder (id allow-list, then realpath containment), or None."""
    if not scan_id_ok(run_id):
        return None
    out = os.path.realpath(OUTPUT_DIR)
    base = os.path.realpath(os.path.join(out, CANCELLED_DIR))
    if not base.startswith(out + os.sep):
        return None
    path = os.path.realpath(os.path.join(base, run_id + ".json"))
    if not path.startswith(base + os.sep):
        return None
    return path


def write_cancelled_record(run_id, config):
    """Keep what the list needs to show a cancelled scan: what it was called and
    where it came from. `config` is the scan configuration, which holds no
    secrets (see write_scanmeta). Best effort: a failure must not matter."""
    path = cancelled_record_path(run_id)
    if path is None:
        return
    record = {
        "project": str(config.get("project") or run_id)[:200],
        "version": str(config.get("version") or "")[:200],
        "source": str(config.get("source") or "")[:40],
        "sourceLabel": str(config.get("sourceLabel") or "")[:500],
        "cancelledAt": int(time.time()),
    }
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(record, f)
        os.replace(tmp, path)
    except OSError:
        pass


def remove_cancelled_record(run_id):
    path = cancelled_record_path(run_id)
    if path is None:
        return
    try:
        os.remove(path)
    except OSError:
        pass


def list_cancelled_scans(known_ids):
    """Rows for the cancelled scans whose id has no scan of its own in the
    list (a later run of the same name replaces the record)."""
    rows = []
    out = os.path.realpath(OUTPUT_DIR)
    base = os.path.realpath(os.path.join(out, CANCELLED_DIR))
    if not base.startswith(out + os.sep) or not os.path.isdir(base):
        return rows
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return rows
    for name in names:
        if not name.endswith(".json"):
            continue
        rid = name[: -len(".json")]
        if rid in known_ids:
            continue
        path = cancelled_record_path(rid)
        if path is None:
            continue
        try:
            with open(path, encoding="utf-8") as f:
                rec = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(rec, dict):
            continue
        at = rec.get("cancelledAt")
        rows.append({
            "id": rid,
            "project": str(rec.get("project") or rid),
            "version": str(rec.get("version") or ""),
            "components": 0,
            "maxSeverity": None,
            "isAiScan": False,
            "componentType": None,
            "inputSource": rec.get("source") or None,
            "generatedAt": at if isinstance(at, int) else 0,
            "cancelled": True,
        })
    return rows


def discard_cancelled_run(run_out, before):
    """Remove what a cancelled scan wrote into its run folder: every entry that
    is new or changed against `before` (folder_signature taken before the
    run), then the folder itself when nothing is left. run_out is a run_dir()
    result; each entry is checked to stay inside OUTPUT_DIR again before it is
    removed."""
    try:
        names = os.listdir(run_out)
    except OSError:
        return
    now = folder_signature(run_out)
    for name in names:
        if name in before and now.get(name) == before[name]:
            continue
        path = os.path.join(run_out, name)
        if not _path_under(path, OUTPUT_DIR):
            continue
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)
        except OSError:
            pass
    try:
        os.rmdir(run_out)
    except OSError:
        pass


def _peer_closed(conn):
    """True once the client has closed its side of the connection. A scan that
    prints nothing never writes to the stream, so a closed tab would otherwise
    go unnoticed until the next output line."""
    try:
        if hasattr(select, "poll"):
            # poll has no descriptor-number limit, unlike select.
            poller = select.poll()
            poller.register(conn.fileno(), select.POLLIN)
            if not poller.poll(0):
                return False
        else:
            readable, _, _ = select.select([conn], [], [], 0)
            if not readable:
                return False
        return conn.recv(1, socket.MSG_PEEK) == b""
    except (BlockingIOError, InterruptedError):
        return False
    except ValueError:
        # Cannot tell; a wrong "closed" would delete a running scan's folder.
        return False
    except OSError:
        return True


def _cancel_watch(proc, cancel, stop_fn):
    """Watch `cancel()` once a second while `proc` runs and call stop_fn() the
    first time it turns true, even when the process prints nothing (a silent
    image pull or build). Returns the Event that ends the watch."""
    ended = threading.Event()

    def _run():
        while not ended.wait(1.0):
            if proc.poll() is not None:
                return
            if cancel():
                stop_fn()
                return
    threading.Thread(target=_run, daemon=True).start()
    return ended


def _stream_cmd(args, on_log, cancel=None, container=None, env=None,
                on_deepcve_progress=None, stdin_text=None):
    """Run a command, streaming combined stdout/stderr line-by-line to on_log.
    Returns the exit code, or -1 if the binary could not be launched.

    rich (used by the firmware tools) rewrites the same terminal line via '\\r',
    so a single read can carry several logical lines; split on '\\r' and route
    each non-empty piece through _emit_or_log so progress markers are caught.

    When `cancel()` turns true mid-stream (the client closed the SSE), stop the
    named sibling container with `docker stop` (giving its own cleanup a
    CANCEL_GRACE_SECONDS grace period, same as every other cancel path) and
    terminate the local docker-run process, escalating to a hard kill if
    either one is still around once that grace period elapses, so a
    cancelled firmware/AI scan doesn't keep running detached. `cancel()` is
    also polled once a second from a watcher thread, so a command that prints
    nothing (an image pull) stops as well."""
    try:
        # Its own session, so a cancel reaches the command's children too. A
        # child that keeps the output pipe open (a shell that did not exec its
        # last command) would otherwise hold the reader until it ended itself.
        proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE if stdin_text is not None else None,
            text=True, bufsize=1, env=env, start_new_session=True,
        )
    except OSError as exc:
        on_log("[ui] failed to launch: %s" % exc)
        return -1
    # `stdin_text` (a secret kept off the command line and out of the
    # container's settings) is written once and the pipe closed.
    if stdin_text is not None:
        try:
            proc.stdin.write(stdin_text)
            proc.stdin.close()
        except OSError:
            pass
    stop_once = threading.Lock()
    stopped = [False]

    def _stop():
        with stop_once:
            if stopped[0]:
                return
            stopped[0] = True
        if container:
            try:
                subprocess.run(["docker", "stop", "-t", str(CANCEL_GRACE_SECONDS), container],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError:
                pass
        _signal_session(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=CANCEL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        # Whatever is left in the session goes now, which also closes the pipe.
        _signal_session(proc.pid, signal.SIGKILL)

    watch = _cancel_watch(proc, cancel, _stop) if cancel else None
    for raw in proc.stdout:
        for piece in raw.rstrip("\n").split("\r"):
            if piece:
                _emit_or_log(piece, on_log, on_deepcve_progress)
        if cancel and cancel():
            _stop()
            break
    proc.wait()
    if watch is not None:
        watch.set()
    return proc.returncode


# ---------------------------------------------------------------------------
# External vulnerability lookup (GET /advisory, GET /package-advisories)
#
# BomLens is account-free and stateless by design (no disk cache, no db), so
# this talks to OSV.dev on every miss and keeps nothing but a short in-memory
# TTL cache. Overridable so the No-Docker contract test can point it at a
# stub, exactly like SBOM_DOCKER_SOCK does for the docker socket check.
# ---------------------------------------------------------------------------
OSV_API_BASE = os.environ.get("OSV_API_BASE", "https://api.osv.dev")
OSV_TIMEOUT = 6
OSV_MAX_BODY = 4 * 1024 * 1024
OSV_USER_AGENT = "bomlens/%s (+https://github.com/sktelecom/bomlens)" % (
    os.environ.get("BOMLENS_VERSION") or "dev"
)

_ADVISORY_ID_PREFIXES = ("CVE-", "GHSA-", "GO-", "PYSEC-", "RUSTSEC-", "OSV-", "GSD-", "MAL-")
_ADVISORY_ID_CHARSET = re.compile(r"[A-Za-z0-9.-]+")

# The web-form ecosystem slug -> the spelling OSV's schema requires. Rejecting
# anything outside this map means the ecosystem value that reaches the OSV
# request body is always one of these eight literals, never request input.
_OSV_ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "PyPI",
    "maven": "Maven",
    "go": "Go",
    "cargo": "crates.io",
    "rubygems": "RubyGems",
    "packagist": "Packagist",
    "nuget": "NuGet",
}


def _advisory_id_ok(vuln_id):
    """CVE-2021-44228 / GHSA-.../ GO-.../ etc: a known advisory-namespace prefix,
    the charset OSV ids are drawn from, and a length that can't smuggle a header
    or a path through urllib.parse.quote."""
    return (
        isinstance(vuln_id, str)
        and 0 < len(vuln_id) <= 64
        and _ADVISORY_ID_CHARSET.fullmatch(vuln_id) is not None
        and vuln_id.startswith(_ADVISORY_ID_PREFIXES)
    )


# CVSS 3.1 Base Score, computed from OSV's own vector string.
#
# OSV carries the vector but never the number, and the CVSS 3.1 base equation
# (section 7.1 of the spec) is closed-form arithmetic on metrics that vector
# already states — nothing here is invented, only decoded.
_CVSS31_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS31_AC = {"L": 0.77, "H": 0.44}
_CVSS31_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS31_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS31_UI = {"N": 0.85, "R": 0.62}
_CVSS31_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _cvss31_roundup(value):
    """The spec's Roundup(): one decimal place, always rounding up at the third,
    via integer cents so float error can't tip a .x0 either way."""
    int_value = int(round(value * 100000))
    if int_value % 10000 == 0:
        return int_value / 100000
    return (int_value // 10000 + 1) / 10.0


def _cvss31_base_score(vector):
    """The Base Score for a bare 'CVSS:3.x/AV:.../...' string, or None when it
    is not a complete CVSS 3.x base vector (a temporal/environmental-only
    string, or a metric this parses does not recognize)."""
    if not isinstance(vector, str) or not vector.startswith("CVSS:3."):
        return None
    metrics = {}
    for part in vector.split("/")[1:]:
        k, _, v = part.partition(":")
        if k:
            metrics[k] = v
    try:
        av = _CVSS31_AV[metrics["AV"]]
        ac = _CVSS31_AC[metrics["AC"]]
        ui = _CVSS31_UI[metrics["UI"]]
        scope = metrics["S"]
        pr = (_CVSS31_PR_CHANGED if scope == "C" else _CVSS31_PR_UNCHANGED)[metrics["PR"]]
        c = _CVSS31_CIA[metrics["C"]]
        i = _CVSS31_CIA[metrics["I"]]
        a = _CVSS31_CIA[metrics["A"]]
    except KeyError:
        return None
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    total = impact + exploitability
    if scope == "C":
        total *= 1.08
    return _cvss31_roundup(min(total, 10.0))


def _cvss31_severity(score):
    """The standard CVSS 3.1 qualitative bins (spec section 5)."""
    if score is None:
        return "UNKNOWN"
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def _osv_cvss_vectors(vuln):
    """(CVSS_V3 vector or '', CVSS_V4 vector or '') from OSV's severity[]."""
    v3 = v4 = ""
    for s in _dicts(vuln.get("severity")):
        score = s.get("score")
        if not isinstance(score, str):
            continue
        if s.get("type") == "CVSS_V3" and not v3:
            v3 = score
        elif s.get("type") == "CVSS_V4" and not v4:
            v4 = score
    return v3, v4


def _osv_severity_cvss(vuln):
    """(severity, cvss, cvssVector) per the priority in the module docstring
    above _osv_advisory_view: a vendor-stated qualitative rating first, then a
    Base Score computed from a CVSS_V3 vector, then a CVSS_V4 vector shown
    without a computed score (no v4 calculator here), then nothing."""
    v3, v4 = _osv_cvss_vectors(vuln)
    ds_severity = _as_dict(vuln.get("database_specific")).get("severity")
    if isinstance(ds_severity, str) and ds_severity.strip():
        return ds_severity.strip().upper(), None, (v3 or v4)
    if v3:
        score = _cvss31_base_score(v3)
        if score is not None:
            return _cvss31_severity(score), score, v3
    if v4:
        return "UNKNOWN", None, v4
    return "UNKNOWN", None, ""


def _osv_advisory_view(vuln):
    """One OSV vulnerability record, reshaped for the UI: bounded lists, a
    decoded severity/score, and only fields OSV actually sent."""
    severity, cvss, vector = _osv_severity_cvss(vuln)
    affected = []
    for a in _dicts(vuln.get("affected")):
        pkg = _as_dict(a.get("package"))
        entry = {"ecosystem": pkg.get("ecosystem") or "", "name": pkg.get("name") or ""}
        ranges = _dicts(a.get("ranges"))
        if ranges:
            entry["ranges"] = ranges
        versions = [str(v) for v in _as_list(a.get("versions"))]
        if versions:
            entry["versions"] = versions
        affected.append(entry)
    return {
        "id": str(vuln.get("id") or ""),
        "found": True,
        "severity": severity,
        "cvss": cvss,
        "cvssVector": vector,
        "title": str(vuln.get("summary") or ""),
        "description": str(vuln.get("details") or "")[:MAX_VULN_DESC],
        "aliases": [str(a) for a in _as_list(vuln.get("aliases"))],
        "withdrawn": "withdrawn" in vuln,
        "modified": str(vuln.get("modified") or ""),
        "published": str(vuln.get("published") or ""),
        "refs": [
            r.get("url") for r in _dicts(vuln.get("references")) if isinstance(r.get("url"), str)
        ][:MAX_VULN_REFS],
        "affected": affected,
        "source": "osv",
    }


class _OsvNotFound(Exception):
    """OSV answered 404 -- a real "no such advisory", not a failure."""


class _OsvOffline(Exception):
    """The network itself did not work (DNS, connection refused, timeout)."""


class _OsvUpstreamError(Exception):
    """OSV answered, but not with a usable 2xx JSON body."""


class _OsvNoRedirect(urllib.request.HTTPRedirectHandler):
    """OSV_API_BASE names the exact host to talk to; a redirect off it is
    treated as an upstream failure, never followed."""

    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


_OSV_OPENER = urllib.request.build_opener(_OsvNoRedirect)


def _osv_call(method, path, body=None):
    """One request to OSV_API_BASE + path. Raises _OsvNotFound / _OsvOffline /
    _OsvUpstreamError (see above); returns the parsed JSON body otherwise."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"User-Agent": OSV_USER_AGENT}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(OSV_API_BASE + path, data=data, headers=headers, method=method)
    try:
        with _OSV_OPENER.open(req, timeout=OSV_TIMEOUT) as resp:
            raw = resp.read(OSV_MAX_BODY + 1)
    except urllib.error.HTTPError as err:
        if err.code == 404:
            raise _OsvNotFound() from err
        raise _OsvUpstreamError("HTTP %s" % err.code) from err
    except (urllib.error.URLError, OSError) as err:
        raise _OsvOffline(str(err)) from err
    if len(raw) > OSV_MAX_BODY:
        raise _OsvUpstreamError("response too large")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as err:
        raise _OsvUpstreamError(str(err)) from err


# Process-memory-only TTL cache, never disk: BomLens keeps no server state
# between requests, so the one exception (a few minutes of lookup results) has
# to stay small and bounded rather than grow into the db this project refuses
# to have. Keys: a normalized advisory id, or (ecosystem, name, version).
_LOOKUP_CACHE = OrderedDict()
_LOOKUP_CACHE_LOCK = threading.Lock()
_LOOKUP_CACHE_MAX = 128
_LOOKUP_CACHE_TTL = 300

# OSV documents no rate limit, but an unbounded fan-out from one browser tab
# (a component table with hundreds of rows, each firing a lookup) would still
# be rude to a public, free service. Caps concurrent outbound calls; a request
# that can't get a slot fails fast rather than queuing behind the other three.
_LOOKUP_GATE = threading.BoundedSemaphore(4)


def _lookup_cache_get(key):
    now = time.monotonic()
    with _LOOKUP_CACHE_LOCK:
        hit = _LOOKUP_CACHE.get(key)
        if hit is None:
            return None
        expires, value = hit
        if expires < now:
            del _LOOKUP_CACHE[key]
            return None
        _LOOKUP_CACHE.move_to_end(key)
        return value


def _lookup_cache_put(key, value):
    with _LOOKUP_CACHE_LOCK:
        _LOOKUP_CACHE[key] = (time.monotonic() + _LOOKUP_CACHE_TTL, value)
        _LOOKUP_CACHE.move_to_end(key)
        while len(_LOOKUP_CACHE) > _LOOKUP_CACHE_MAX:
            _LOOKUP_CACHE.popitem(last=False)


# ---- The local match engine of a scan with vendored identification ----
# docker/lib/match-engine-hold.sh starts it (the same functions as the command
# line) and holds it while this process keeps the helper's input open. A dead
# server, a cancel, a failure and a closed tab all end the hold, and with it
# the engine.
MATCH_HOLD = os.environ.get("SBOM_MATCH_HOLD") or os.path.join(LIB_DIR, "match-engine-hold.sh")
MATCH_HOLD_START_SECONDS = 900
_MATCH_ADDRESS_RE = re.compile(r"http://[A-Za-z0-9][A-Za-z0-9_.-]{0,100}:5443/scan/direct")
_DOCKER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
MATCH_INDEX_TARGET = "/vendored-in/match-index"


def match_engine_setting():
    """BOMLENS_MATCH_ENGINE as on the command line: "" (automatic) or "off"; None for any other value."""
    value = os.environ.get("BOMLENS_MATCH_ENGINE", "")
    return value if value in ("", "off") else None


def match_engine_scope():
    """How the local engine can be used from here: "run" (this container holds the
    engine socket), "tcp" (the engine is reached over plain TCP, so no container is
    started), or "none" (no socket: a scan goes as it did before)."""
    if not engine_socket_held() or not docker_cli_present():
        return "none"
    return "tcp" if engine_open_to_containers() else "run"


# The helper processes that have not ended yet, also those already cleaning up, so a
# shutdown can end them all at once and wait for them. A hold that
# starts after the shutdown began is refused.
_match_holds = set()
_match_holds_lock = threading.Lock()
_match_shutdown = [False]


def _env_set(name, env=None):
    """True when the variable holds more than blanks: a blank value counts as unset."""
    return bool(((os.environ if env is None else env).get(name) or "").strip())


class MatchEngineHold:
    """One helper process and the engine it holds."""

    def __init__(self, image, join, snippets):
        self.proc = None
        self.result = None
        with _match_holds_lock:
            if _match_shutdown[0]:
                self.result = {"state": "unavailable", "why": "the web UI is shutting down"}
                return
            self._start(image, join, snippets)
            if self.proc is not None:
                _match_holds.add(self.proc)

    def _start(self, image, join, snippets):
        cmd = ["bash", MATCH_HOLD, "run", "--image", image, "--ui-id", _self_container_id(),
               "--snippets", "true" if snippets else "false"]
        if join:
            cmd += ["--join", join]
        env = {k: v for k, v in os.environ.items() if not k.startswith("SCANOSS_")}
        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL, env=env, text=True,
                                         start_new_session=True)  # a terminal's Ctrl-C reaches it through this server only
        except OSError as exc:
            self.result = {"state": "unavailable", "why": "the match engine helper could not start: %s" % exc}

    def wait_ready(self, cancel, seconds=MATCH_HOLD_START_SECONDS):
        """The helper's one JSON line; stops the helper when the scan is cancelled first."""
        if self.result is not None:
            return self.result
        box = queue.Queue()
        threading.Thread(target=lambda: box.put(self.proc.stdout.readline()), daemon=True).start()
        end = time.monotonic() + seconds
        line = None
        while line is None:
            try:
                line = box.get(timeout=1)
            except queue.Empty:
                if cancel() or time.monotonic() > end:
                    break
        doc = None
        try:
            doc = json.loads(line) if line else None
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or doc.get("state") not in ("local", "none", "unavailable", "unsupported", "off", "invalid"):
            # A cancel during the start ends the helper at once: it may be in the middle of an image pull.
            self.stop(fast=cancel())
            why = "the scan was stopped" if cancel() else "the match engine helper gave no answer"
            doc = {"state": "unavailable", "why": why}
        self.result = doc
        return doc

    def stop(self, fast=False):
        """Close the helper's input: it removes the engine and its network, then ends.
        With fast, it is told to end now (TERM) instead."""
        with _match_holds_lock:
            proc, self.proc = self.proc, None
        if proc is None:
            return
        try:
            self._end(proc, fast)
        finally:
            with _match_holds_lock:
                _match_holds.discard(proc)

    @staticmethod
    def _end(proc, fast):
        if fast:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=30 if fast else 90)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
        for stream in (proc.stdout,):
            try:
                stream.close()
            except OSError:
                pass


def shutdown_match_holds(seconds=8):
    """Ends every helper at once and in parallel (TERM), so the engines are gone before this
    container is. Holds that start later are refused."""
    with _match_holds_lock:
        _match_shutdown[0] = True
        procs = list(_match_holds)
    for proc in procs:
        try:
            proc.terminate()
        except OSError:
            pass
    end = time.monotonic() + seconds
    for proc in procs:
        try:
            proc.wait(timeout=max(0.1, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
        except OSError:
            pass
    with _match_holds_lock:
        _match_holds.difference_update(procs)
    return len(procs)


def _on_terminate(signum, _frame):
    # PID 1 in the container: without a handler the signal does nothing, and the engines outlive it.
    # More signals (a second Ctrl-C, a launcher that also runs docker stop) do not cut the cleanup short.
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, signal.SIG_IGN)
    try:
        shutdown_match_holds()
    finally:
        os._exit(128 + signum)  # as without a handler: the launchers tell a stop from a normal end by it


# What match_engine_apply may set or remove in a scan's environment.
MATCH_ENGINE_ENV = ("SCANOSS_API_URL", "SCANOSS_API_KEY", "SCANOSS_SNIPPETS", "BOMLENS_KEEP_MATCHES",
                    "BOMLENS_MATCH_SOURCE", "BOMLENS_MATCH_UNAVAILABLE", "BOMLENS_MATCH_NETWORK",
                    "BOMLENS_MATCH_INDEX_VOLUME", "BOMLENS_MATCH_RUN_ID", "BOMLENS_MATCH_UI_ID",
                    "BOMLENS_MATCH_LOOKUP_IMAGE")


def match_engine_apply(env, doc, sibling_scan):
    """Puts the outcome of the helper into the scan's environment. Nothing here ever
    leaves the address empty: an empty one is the public service. The key goes, as on
    the command line. Returns (scan log lines, record for the run)."""
    lines = [m for m in doc.get("messages", []) if isinstance(m, str)]
    state = doc.get("state")
    address = doc.get("address")
    if not (isinstance(address, str) and _MATCH_ADDRESS_RE.fullmatch(address)):
        address = "http://match-engine:5443/scan/direct"
        if state == "local":
            state = "unavailable"
    if state in ("local", "unavailable"):
        env["BOMLENS_MATCH_SOURCE"] = "local"
        env["SCANOSS_API_URL"] = address
        env.pop("SCANOSS_API_KEY", None)
        if state == "unavailable":
            env["BOMLENS_MATCH_UNAVAILABLE"] = "1"
    record = {"source": "local" if state == "local" else state}
    if state == "local":
        record["edition"], record["version"] = str(doc.get("edition") or ""), str(doc.get("version") or "")
        net = doc.get("network")
        if sibling_scan and isinstance(net, str) and _DOCKER_NAME_RE.fullmatch(net):
            env["BOMLENS_MATCH_NETWORK"] = net
        if doc.get("dropSnippets"):
            env["SCANOSS_SNIPPETS"] = "false"
            env["BOMLENS_KEEP_MATCHES"] = "false"
        index = doc.get("indexVolume")
        if index and not os.environ.get("SCANOSS_VERSION_INDEX") and isinstance(index, str) and _DOCKER_NAME_RE.fullmatch(index):
            if sibling_scan:
                env["BOMLENS_MATCH_INDEX_VOLUME"] = index
            else:
                # The scan runs in this container, which cannot mount the volume: it asks a short container of
                # the same image (match-index-lookup.py). The run and container ids label that container as
                # the engine's, so the engine's cleanup and the sweep remove it.
                run, ui = doc.get("runId"), doc.get("uiId") or _self_container_id()
                if isinstance(run, str) and re.fullmatch(r"[0-9]{1,12}-[0-9]{1,12}-[0-9]{1,12}", run) and ui:
                    env["BOMLENS_MATCH_INDEX_VOLUME"] = index
                    env["BOMLENS_MATCH_RUN_ID"], env["BOMLENS_MATCH_UI_ID"] = run, ui
                    env["BOMLENS_MATCH_LOOKUP_IMAGE"] = _own_image_ref() or SCANNER_IMAGE
                else:
                    lines.append("[vendored] WARN: the line index could not be used for this scan; versions are as the engine gives them.")
    elif state == "unavailable" and doc.get("why"):
        record["why"] = str(doc["why"])[:300]
    return lines, record


def sweep_match_engines():
    """At start: removes the engines of UI containers that are gone or stopped, and the ones an earlier run
    of this container left (it has the same id after a restart)."""
    if match_engine_scope() != "run":
        return
    # The sweep and the lookup run no container, so the image only has to be a name.
    image = SCANNER_IMAGE
    try:
        subprocess.run(["bash", MATCH_HOLD, "sweep", "--own", "--image", image, "--ui-id", _self_container_id()],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.SubprocessError):
        pass


_match_lookup_cache = [0.0, None]
_match_lookup_lock = threading.Lock()
MATCH_LOOKUP_SECONDS = 20


_MATCH_TCP_WHY = "this web UI reaches the Docker engine over plain TCP"


def match_engine_lookup():
    """The installed database, read from the volume labels (no container runs):
    state local, none or unavailable. Over plain TCP an installed one cannot be used."""
    local = {"state": "unavailable", "why": "the installed database could not be read"}
    try:
        res = subprocess.run(["bash", MATCH_HOLD, "lookup", "--image", SCANNER_IMAGE],
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        doc = json.loads(res.stdout.strip().splitlines()[-1]) if res.stdout.strip() else None
        if isinstance(doc, dict) and doc.get("state") in ("local", "none", "unavailable"):
            local = {"state": doc["state"], "edition": doc.get("edition") or "", "version": doc.get("version") or "",
                     "why": doc.get("why") or ""}
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        pass
    if local["state"] == "local" and match_engine_scope() == "tcp":
        local = {"state": "unavailable", "why": _MATCH_TCP_WHY}
    return local


def match_engine_status():
    """GET /match-engine: where the fingerprints of a scan with vendored identification go, for the scan form.
    Read from the volume labels, no container runs; kept for a few seconds."""
    setting = match_engine_setting()
    out = {"address": _env_set("SCANOSS_API_URL"),
           "envKey": _env_set("SCANOSS_API_KEY"),
           "engine": "invalid" if setting is None else ("off" if setting == "off" else "auto"),
           "local": None}
    if setting is None or setting == "off" or out["address"] or out["envKey"]:
        return out
    scope = match_engine_scope()
    if scope == "none":
        return out
    # One lookup at a time: the others wait for it and use its answer.
    with _match_lookup_lock:
        now = time.monotonic()
        if _match_lookup_cache[1] is None or now - _match_lookup_cache[0] >= MATCH_LOOKUP_SECONDS:
            _match_lookup_cache[1] = match_engine_lookup()
            _match_lookup_cache[0] = time.monotonic()
        out["local"] = _match_lookup_cache[1]
    return out


def run_match_source(run_id):
    """What a past run's identification used (from its scan sidecar), or None."""
    meta = scanmeta(run_id)
    src = meta.get("matchSource") if meta else None
    return src if isinstance(src, dict) else None


# Single-use private-repo tokens, stashed via POST /git-cred so the secret
# never travels in the scan-stream querystring (which could be logged/cached).
_GIT_CREDS = {}

# The SCANOSS token a web-UI user entered for a scan, by run id, kept in this
# process only (never written to disk or into results). The originals of that
# scan's matches are fetched with it; match-origin.py sends it only to the host
# that scan used, never to the public OSSKB service.
_SCAN_SCANOSS_KEYS = {}


def keep_scan_scanoss_key(run_id, token):
    """Remember the token of this run, or forget the one an earlier scan of it had."""
    if token:
        _SCAN_SCANOSS_KEYS[run_id] = token
    else:
        _SCAN_SCANOSS_KEYS.pop(run_id, None)


def origin_env(run_id):
    """The environment the originals of a run are fetched with: the server's, with the run's token if it had one."""
    if (run_match_source(run_id) or {}).get("source") == "local":
        # The scan used the local database: no key goes anywhere, and the public service is not asked.
        env = {k: v for k, v in os.environ.items() if k not in ("SCANOSS_API_KEY", "SCANOSS_API_URL")}
        env["BOMLENS_MATCH_SOURCE"] = "local"
        return env
    token = _SCAN_SCANOSS_KEYS.get(run_id)
    return dict(os.environ, SCANOSS_API_KEY=token) if token else os.environ


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # close-terminated; fine for one SSE per scan

    def _send(self, code, body, ctype="application/json", headers=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    # ---- GET ----
    def do_GET(self):
        if not _host_allowed(self.headers.get("Host")):
            self._send(403, json.dumps({"error": "bad host"}))
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/results":
            qs = urllib.parse.parse_qs(parsed.query)
            self._send(200, json.dumps(list_results((qs.get("id") or [""])[0] or None)))
        elif path == "/download-all":
            self._download_all(urllib.parse.parse_qs(parsed.query))
        elif path == "/match-engine":
            self._send(200, json.dumps(match_engine_status()))
        elif path == "/capabilities":
            self._send(200, json.dumps({
                # `firmware`/`aibom` are the input-gating flags the frontend reads:
                # true when the input type is offerable here, whether the tools are
                # built into THIS image (run in-process) or reachable by launching
                # the firmware/aibom image as a SIBLING container (docker socket).
                "firmware": firmware_usable(),
                "scanoss": scanoss_capable(),
                # No sibling fallback (see deep_license_capable): false hides the
                # toggle outright rather than promising a pull that never comes.
                "deepLicense": deep_license_capable(),
                # Go reachability (govulncheck) for a source or binary scan.
                "reachability": reachability_capable(),
                "docker": docker_capable(),
                "aibom": aibom_usable(),
                # Deep CVE matching (maven NVD-CPE via grype) offered on uploaded
                # SBOMs: grype in THIS image, or reachable via the deep-cve sibling.
                "deepCve": deep_cve_usable(),
                # Whether the offer is satisfied by a sibling container (the desktop
                # app's permissive-only base UI image) — the frontend shows a
                # one-time "pulling the image" notice for the first sibling run.
                "firmwareSibling": not firmware_capable() and docker_cli_present() and docker_capable(),
                "aibomSibling": not aibom_capable() and docker_cli_present() and docker_capable(),
                "deepCveSibling": not deep_cve_capable() and docker_cli_present() and docker_capable(),
                # SPDX is exported on demand from the results screen (GET
                # /spdx-export), not chosen before a scan, so the frontend gates
                # the export button on this rather than on a scan-form toggle.
                "spdxExport": spdx_convert_usable(),
                # The SPDX 3.0.1 choice beside it, for a software scan.
                "spdx3Export": spdx3_convert_usable(),
                # The SPDX 3.0.1 AI document and its declaration screens.
                "spdx3": spdx3_usable(),
                # A model described from the declaration alone (new-scan tile).
                "aiDeclare": ai_declare_usable(),
                "spdxSibling": not spdx_convert_capable() and docker_cli_present() and docker_capable(),
                # Whether a HuggingFace credential was handed to this container, so
                # the UI can say that private/gated models resolve. A boolean only —
                # the token itself is never exposed over the API.
                "hfAuth": bool(os.environ.get("HF_TOKEN")),
                # Gates GET /advisory and /package-advisories: false means those
                # two return 403 without ever reaching OSV.dev (air-gapped run).
                "externalLookup": external_lookup_capable(),
                # Whether this launch can build the Android SDK image (recipe mounted
                # and a reachable Docker). Per-level state: GET /android-sdk-status.
                "androidSdkBuild": android_build_available(),
                "firmwareImage": FIRMWARE_IMAGE,
                "aibomImage": AIBOM_IMAGE,
                "deepCveImage": DEEP_CVE_IMAGE,
                # The image's own version, as the publish workflow stamped it
                # (empty on a local build, which the UI reads as "unknown" and
                # says nothing rather than inventing a number).
                "version": os.environ.get("BOMLENS_VERSION", ""),
                "hostDir": os.environ.get("SBOM_UI_HOST_DIR", ""),
                # Where the results are kept on the host, and whether that is the
                # launch folder itself (the desktop app mounts one folder as both).
                # A launch folder that is the results folder is not a project to
                # scan, so the form does not default to it.
                "outputHostDir": output_host_dir(),
                "launchIsOutput": launch_is_output(),
                # Extra --mount scan targets the rootfs-dir input can pick
                # from: container path (what the scan request sends) + host
                # path (what the user recognizes).
                "scanRoots": EXTRA_SCAN_ROOTS,
            }))
        elif path in ("/spdx-export", "/vex-export", "/spdx3-export", "/ai-declaration-template"):
            # All write a file into the output folder over GET, so they get
            # the same Origin check /scan-stream does.
            if not _origin_allowed(self.headers.get("Origin")):
                self._send(403, json.dumps({"error": "bad origin"}))
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if path == "/spdx-export":
                self._spdx_export(qs)
            elif path == "/vex-export":
                self._vex_export(qs)
            elif path == "/spdx3-export":
                self._spdx3_export(qs)
            else:
                self._ai_declaration_template(qs)
        elif path == "/spdx3-map":
            self._spdx3_map()
        elif path == "/file":
            self._serve_file(urllib.parse.parse_qs(parsed.query))
        elif path == "/project-info":
            self._project_info(urllib.parse.parse_qs(parsed.query))
        elif path == "/scan-exists":
            self._scan_exists(urllib.parse.parse_qs(parsed.query))
        elif path == "/running-scans":
            self._send(200, json.dumps(running_scans()))
        elif path == "/scans":
            self._send(200, json.dumps(list_scans()))
            # After the response: this is the Recent-scans sidebar's own poll,
            # and an abandoned-upload rmtree can be large (an extracted tree).
            _sweep_stale_uploads()
        elif path == "/scan":
            self._serve_scan(urllib.parse.parse_qs(parsed.query))
        elif path == "/components":
            self._serve_components(urllib.parse.parse_qs(parsed.query))
        elif path == "/diagnostics":
            self._serve_diagnostics(urllib.parse.parse_qs(parsed.query))
        elif path == "/scan-stream":
            # A scan is a side-effecting action reachable only over GET (an
            # EventSource cannot issue POST), so it needs the CSRF check GET
            # requests otherwise skip. Host was already checked above; Origin
            # catches a cross-site page whose browser still sends this
            # server's own address as Host.
            if not (_origin_allowed(self.headers.get("Origin")) and _fetch_site_ok(self.headers)):
                self._send(403, json.dumps({"error": "bad origin"}))
                return
            self._scan_stream(urllib.parse.parse_qs(parsed.query))
        elif path == "/scan-attach":
            # Read-only, but it is the scan log: the same checks as the stream
            # that started it.
            if not (_origin_allowed(self.headers.get("Origin")) and _fetch_site_ok(self.headers)):
                self._send(403, json.dumps({"error": "bad origin"}))
                return
            self._scan_attach(urllib.parse.parse_qs(parsed.query))
        elif path in ("/match-review", "/match-review/text", "/match-review/carry"):
            # They carry the scanned sources, so a page of another site gets nothing.
            if not (_origin_allowed(self.headers.get("Origin")) and _fetch_site_ok(self.headers)):
                self._send(403, json.dumps({"error": "bad origin"}))
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if path == "/match-review":
                self._match_review_get(qs)
            elif path == "/match-review/carry":
                self._match_review_carry_get(qs)
            else:
                self._match_review_text(qs)
        elif path == "/android-sdk-status":
            self._android_sdk_status(urllib.parse.parse_qs(parsed.query))
        elif path == "/android-sdk-build-stream":
            # Starts a multi-GB build, so Origin-less requests are refused too.
            if not _strict_fetch_origin_ok(self.headers):
                self._send(403, json.dumps({"error": "bad origin"}))
                return
            self._android_sdk_build_stream(urllib.parse.parse_qs(parsed.query))
        elif path == "/image-status":
            self._image_status(urllib.parse.parse_qs(parsed.query))
        elif path == "/pull-stream":
            # Starts a docker pull, so it gets the /scan-stream checks.
            if not (_origin_allowed(self.headers.get("Origin")) and _fetch_site_ok(self.headers)):
                self._send(403, json.dumps({"error": "bad origin"}))
                return
            self._pull_stream(urllib.parse.parse_qs(parsed.query))
        elif path == "/advisory":
            self._advisory(urllib.parse.parse_qs(parsed.query))
        elif path == "/package-advisories":
            self._package_advisories(urllib.parse.parse_qs(parsed.query))
        else:
            self._serve_static(path)

    # ---- POST ----
    def do_POST(self):
        if not _host_allowed(self.headers.get("Host")):
            self._send(403, json.dumps({"error": "bad host"}))
            return
        if not _origin_allowed(self.headers.get("Origin")):
            self._send(403, json.dumps({"error": "bad origin"}))
            return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/upload":
            self._upload(urllib.parse.parse_qs(parsed.query))
        elif parsed.path == "/git-cred":
            self._git_cred()
        elif parsed.path == "/android-sdk-consent":
            self._android_sdk_consent()
        elif parsed.path == "/android-sdk-build-cancel":
            self._android_sdk_build_cancel(urllib.parse.parse_qs(parsed.query))
        elif parsed.path == "/scan-delete":
            self._scan_delete(urllib.parse.parse_qs(parsed.query))
        elif parsed.path == "/scan-cancel":
            self._scan_cancel(urllib.parse.parse_qs(parsed.query))
        elif parsed.path == "/vex-verdict":
            self._vex_verdict_save(urllib.parse.parse_qs(parsed.query))
        elif parsed.path == "/match-decisions":
            self._match_decisions(urllib.parse.parse_qs(parsed.query))
        elif parsed.path in ("/match-review/decisions", "/match-review/import", "/match-review/apply",
                             "/match-review/origin", "/match-review/carry"):
            if not _fetch_site_ok(self.headers):
                self._send(403, json.dumps({"error": "bad origin"}))
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/match-review/decisions":
                self._match_review_decide(qs)
            elif parsed.path == "/match-review/import":
                self._match_review_import(qs)
            elif parsed.path == "/match-review/origin":
                self._match_review_origin(qs)
            elif parsed.path == "/match-review/carry":
                self._match_review_carry_post(qs)
            else:
                self._match_review_apply(qs)
        elif parsed.path == "/vex-import":
            self._vex_import(urllib.parse.parse_qs(parsed.query))
        elif parsed.path == "/ai-declaration":
            self._ai_declaration_save(urllib.parse.parse_qs(parsed.query))
        elif parsed.path == "/ai-declaration-check":
            self._ai_declaration_check(urllib.parse.parse_qs(parsed.query))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def _project_info(self, qs):
        """GET /project-info?source=&target= : what the folder to scan says about
        itself (its version, and sub-folders that are projects of their own).
        The folder is resolved here, never taken from the request as a path."""
        if not _origin_allowed(self.headers.get("Origin")):
            self._send(403, json.dumps({"error": "bad origin"}))
            return
        source = (qs.get("source") or [""])[0]
        target = (qs.get("target") or [""])[0]
        if source == "current-dir":
            scan_dir = os.path.realpath(SRC_DIR) if os.path.isdir(SRC_DIR) else None
        elif source in ("rootfs-dir", "scan-target-src"):
            scan_dir = safe_scan_dir(target)
        else:
            scan_dir = None
        if not scan_dir:
            self._send(404, json.dumps({"error": "folder not found"}))
            return
        info = project_info(scan_dir)
        info.update(prescan_advisory(info))
        self._send(200, json.dumps(info))

    def _scan_exists(self, qs):
        """GET /scan-exists?project=&version= : whether a finished scan with the
        name this project and version would get is already in the results, so
        the form can ask before it is overwritten (the CLI does overwrite)."""
        project, version = scan_identity(qs)
        if not project or not version:
            self._send(400, json.dumps({"error": "project and version required"}))
            return
        rid = output_prefix(project, version)
        d = run_dir(rid)
        exists = bool(d and os.path.isdir(d) and glob.glob(os.path.join(d, "*_bom.json")))
        with _scan_lock:
            running = rid in _scan_active
        self._send(200, json.dumps({"exists": exists, "id": rid, "running": running}))

    def _scan_cancel(self, qs):
        """POST /scan-cancel?id= : stop a running scan, from any tab. The first
        request answers cancelling:true; one that arrives while the scan is
        already stopping answers cancelling:false. 404 when no scan of that id
        is running."""
        sid = (qs.get("id") or [""])[0]
        if not scan_id_ok(sid):
            self._send(400, json.dumps({"error": "invalid id"}))
            return
        broadcast = scan_stream_for(sid)
        if broadcast is None or broadcast.ended_at is not None:
            self._send(404, json.dumps({"error": "no running scan", "cancelling": False}))
            return
        self._send(200, json.dumps({"cancelling": broadcast.request_cancel()}))

    def _scan_attach(self, qs):
        """GET /scan-attach?id= : SSE, follow a scan another request started.
        Sends a `started` event (id, project, version, startedAt, attached and
        how many early log lines the buffer no longer holds), the kept events
        in order, then the live ones until the done event. A scan that ended
        less than SCAN_ATTACH_LINGER_SECONDS ago replays to its done event.
        Closing this stream does not stop the scan."""
        sid = (qs.get("id") or [""])[0]
        if not scan_id_ok(sid):
            self._send(400, json.dumps({"error": "invalid id"}))
            return
        broadcast = scan_stream_for(sid)
        if broadcast is None:
            self._send(404, json.dumps({"error": "no running scan"}))
            return
        joined = broadcast.attach()
        if joined is None:
            self._send(429, json.dumps({"error": "too many tabs follow this scan"}))
            return
        follower, replay, dropped = joined
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()

            def write(event, payload):
                self.wfile.write(("event: %s\ndata: %s\n\n" % (event, payload)).encode("utf-8"))
                self.wfile.flush()

            write("started", json.dumps(dict(broadcast.info, id=sid, attached=True, droppedLines=dropped)))
            for event, payload in replay:
                write(event, payload)
            if follower is None:
                return
            beats = 0
            while True:
                try:
                    event, payload = follower.events.get(timeout=1.0)
                except queue.Empty:
                    if follower.dropped or _peer_closed(self.connection):
                        return
                    beats += 1
                    if beats % 5 == 0:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                    continue
                write(event, payload)
                if event == "done":
                    return
        except (BrokenPipeError, ConnectionResetError, ValueError):
            return
        finally:
            if follower is not None:
                broadcast.detach(follower)

    def _scan_delete(self, qs):
        """Delete one past scan. New layout: remove the whole run folder
        OUTPUT_DIR/<id>/. Legacy flat layout: remove every {id}_* artifact.
        Local-only housekeeping (no account/db); the id is a validated run id."""
        sid = (qs.get("id") or [""])[0]
        if not scan_id_ok(sid):
            self._send(400, json.dumps({"error": "bad scan id"}))
            return
        removed = 0
        d = run_dir(sid)
        if d and os.path.isdir(d):
            # run_dir re-resolved {sid} with realpath and confirmed it stays
            # strictly inside OUTPUT_DIR (never OUTPUT_DIR itself), so the
            # recursive delete cannot escape the boundary.
            removed = sum(
                1 for n in os.listdir(d)
                if os.path.isfile(os.path.join(d, n)) and n.endswith(ARTIFACT_SUFFIXES)
            )
            shutil.rmtree(d, ignore_errors=True)
        else:
            for suf in ARTIFACT_SUFFIXES:
                # safe_prefix_path re-resolves {sid}{suf} with realpath and
                # confirms it stays inside OUTPUT_DIR, so the delete cannot escape
                # even though scan_id_ok already allowlisted the id. It also makes
                # the boundary explicit to static analysis.
                p = safe_prefix_path(sid, suf)
                if p and os.path.isfile(p):
                    try:
                        os.remove(p)
                        removed += 1
                    except OSError:
                        pass
        remove_cancelled_record(sid)
        keep_scan_scanoss_key(sid, None)
        with _scans_cache_lock:
            # Keyed by (run_id, bom_path), so both layouts' slots for this id
            # are dropped (harmless if only one ever existed).
            for slot in [k for k in _scans_cache if k[0] == sid]:
                del _scans_cache[slot]
        self._send(200, json.dumps({"deleted": sid, "removed": removed}))

    def _vex_verdict_save(self, qs):
        """Record a supplier's own triage of one CVE against one component
        (POST /vex-verdict?id=<scan id>): affected / not_affected / fixed /
        under_investigation, with an optional note. Stored separately from the
        vendor/advisory `Status` Trivy reports (security_summary keeps both,
        VulnerabilitiesTable.tsx shows both) and never rewrites the SBOM or the
        Trivy report.

        The first write endpoint whose body can change something on disk, so
        every check below runs before the write it guards, in order: scan id,
        then body size, then JSON shape, then each field, and only then the
        sidecar path is resolved and the file replaced atomically. A rejection
        at any step touches nothing that was already on disk."""
        sid = (qs.get("id") or [""])[0]
        if not scan_id_ok(sid):
            self._send(400, json.dumps({"error": "bad scan id"}))
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 8192:
            self._send(400, json.dumps({"error": "bad request"}))
            return
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, OSError):
            self._send(400, json.dumps({"error": "invalid JSON"}))
            return
        if not isinstance(data, dict):
            self._send(400, json.dumps({"error": "invalid JSON"}))
            return

        def field(key):
            v = data.get(key)
            return v.strip() if isinstance(v, str) else ""

        # The CVE id shares its shape with GET /advisory's: same namespace
        # prefixes, same charset, same length cap. Reusing the check keeps the
        # two endpoints from drifting on what an "id" is allowed to look like.
        cve = data.get("cve")
        if not _advisory_id_ok(cve):
            self._send(400, json.dumps({"error": "bad cve id"}))
            return
        state = data.get("state")
        if state not in VEX_STATES:
            self._send(400, json.dumps({"error": "bad state"}))
            return
        purl, pkg, installed = field("purl"), field("pkg"), field("installed")
        if len(purl) > 512 or len(pkg) > 512 or len(installed) > 128:
            self._send(400, json.dumps({"error": "bad request"}))
            return
        if not purl and not (pkg and installed):
            self._send(400, json.dumps({"error": "purl or pkg+installed required"}))
            return
        detail = data.get("detail", "")
        if not isinstance(detail, str) or len(detail) > MAX_VEX_DETAIL:
            self._send(400, json.dumps({"error": "bad detail"}))
            return

        target = vex_sidecar_write_path(sid)
        if not target:
            self._send(404, json.dumps({"error": "scan not found"}))
            return

        norm = _norm_purl(purl) if purl else ""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with _vex_write_lock:
            verdicts = _load_vex_verdicts(sid)
            match = None
            for existing in verdicts:
                if existing.get("cve") != cve:
                    continue
                if norm:
                    old = _purl_for_legacy(existing.get("purl") or "")
                    if _norm_purl(existing.get("purl") or "") == norm or (
                        old and old == _legacy_purl(purl)
                    ):
                        match = existing
                        break
                elif (
                    not existing.get("purl")
                    and (existing.get("pkg") or "").lower() == pkg.lower()
                    and (existing.get("installed") or "") == installed
                ):
                    match = existing
                    break
            record = {
                "purl": purl,
                "pkg": pkg,
                "installed": installed,
                "cve": cve,
                "state": state,
                "detail": detail,
                "source": "user",
                # Preserved across an edit to the same verdict; only updatedAt
                # moves, so a supplier can tell "recorded" from "last touched".
                "firstRecordedAt": (match or {}).get("firstRecordedAt") or now,
                "updatedAt": now,
            }
            if match is not None:
                verdicts[verdicts.index(match)] = record
            else:
                verdicts.append(record)
            tmp_path = target + ".tmp"
            try:
                with open(tmp_path, "w", encoding="utf-8") as fh:
                    json.dump({"verdicts": verdicts}, fh, indent=2)
                    fh.write("\n")
                os.replace(tmp_path, target)
            except OSError:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
                self._send(500, json.dumps({"error": "could not save"}))
                return
        self._send(200, json.dumps({"ok": True, "verdict": record}))

    def _vex_import(self, qs):
        """Read a CycloneDX VEX document the supplier sent (POST /vex-import?id=
        <scan id>, the document as the request body) and keep the statements
        that apply to this scan's SBOM, in `<prefix>_vex_imported.json`.

        The user's own judgements (`_vex.json`) are never touched, and importing
        again replaces the previous received file. A document that describes a
        different product or version than the scanned SBOM is refused (409) and
        nothing is written. Every check runs before the write it guards."""
        rid = (qs.get("id") or [""])[0]
        if not scan_id_ok(rid):
            self._send(400, json.dumps({"error": "bad scan id"}))
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_VEX_IMPORT_BYTES:
            self._send(413 if length > MAX_VEX_IMPORT_BYTES else 400,
                       json.dumps({"error": "bad request size"}))
            return
        bom = run_file(rid, "_bom.json")
        if not bom or not os.path.isfile(bom):
            self._send(404, json.dumps({"error": "no CycloneDX SBOM for this scan"}))
            return
        script = os.path.join(LIB_DIR, "import-vex.py")
        if not os.path.isfile(script):
            self._send(503, json.dumps({"error": "VEX import is not available here"}))
            return
        try:
            body = self.rfile.read(length)
        except OSError:
            self._send(400, json.dumps({"error": "could not read the request"}))
            return
        out = bom[: -len("_bom.json")] + "_vex_imported.json"
        token = secrets.token_hex(4)
        src, tmp = "%s.%s.in" % (out, token), "%s.%s.tmp" % (out, token)
        try:
            with open(src, "wb") as fh:
                fh.write(body)
            # The marks of the SBOM are read by the mode the run was recorded
            # with (import-vex.py scan_targets), not by this server's own MODE.
            r = subprocess.run(
                [sys.executable, script, bom, src, tmp],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
                env=dict(os.environ, MODE=_scan_mode(rid, bom) or ""),
            )
            result = {}
            try:
                result = json.loads(r.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
            except (ValueError, IndexError):
                pass
            if r.returncode == 2 or result.get("error") == "invalid":
                self._send(400, json.dumps({"error": "not a CycloneDX VEX document"}))
                return
            if r.returncode == 4:
                self._send(413, json.dumps({"error": "this VEX holds too many statements"}))
                return
            if r.returncode == 3:
                sys.stderr.write("[ui] VEX import refused for %s: document is for %s, scan is %s\n" % (
                    rid, result.get("vexProduct"), result.get("scanProduct")))
                self._send(409, json.dumps({
                    "error": "this VEX describes a different product",
                    "vexProduct": result.get("vexProduct"),
                    "scanProduct": result.get("scanProduct"),
                    **({"reason": result["reason"][:300]} if isinstance(result.get("reason"), str) else {}),
                }))
                return
            if r.returncode != 0 or not os.path.isfile(tmp):
                raise OSError(r.stderr.decode("utf-8", "replace")[-500:])
            imported = int(result.get("imported", 0))
            if imported == 0:
                self._send(422, json.dumps({
                    "error": "no statement in this VEX applies to a component of this SBOM",
                    "unmatched": int(result.get("unmatched", 0)),
                    "ignored": int(result.get("ignored", 0)),
                }))
                return
            os.replace(tmp, out)
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            sys.stderr.write("[ui] VEX import failed for %s: %s\n" % (rid, err))
            self._send(500, json.dumps({"error": "VEX import failed"}))
            return
        finally:
            for leftover in (src, tmp):
                try:
                    os.remove(leftover)
                except OSError:
                    pass
        stmts, source = _load_vex_received(rid)
        self._send(200, json.dumps({
            "imported": imported,
            "unmatched": int(result.get("unmatched", 0)),
            "ignored": int(result.get("ignored", 0)),
            "source": source,
            "statements": stmts,
            "results": list_results(rid),
        }))

    def _git_cred(self):
        """Stash a private-repo token; return a single-use credId."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 8192:
            self._send(400, json.dumps({"error": "bad credential request"}))
            return
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
            token = (data.get("token") or "").strip()
        except (ValueError, OSError):
            self._send(400, json.dumps({"error": "invalid JSON"}))
            return
        if not token:
            self._send(400, json.dumps({"error": "token required"}))
            return
        cid = secrets.token_hex(16)
        _GIT_CREDS[cid] = token
        self._send(200, json.dumps({"credId": cid}))

    def _upload(self, qs):
        kind = (qs.get("kind") or [""])[0]
        if kind not in MAX_BYTES:
            self._send(400, json.dumps({"error": "unknown upload kind"}))
            return
        ctype = self.headers.get("Content-Type", "")
        if not ctype.startswith("multipart/form-data"):
            self._send(400, json.dumps({"error": "expected multipart/form-data"}))
            return
        boundary = _parse_boundary(ctype)
        if not boundary:
            self._send(400, json.dumps({"error": "missing multipart boundary"}))
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            self._send(411, json.dumps({"error": "Content-Length required"}))
            return
        if length > MAX_BYTES[kind]:
            # Name the limit and the actual size: "too large" alone leaves the user
            # guessing whether trimming helps or the file is simply unsupported.
            self._send(413, json.dumps({
                "error": "file too large for %s: %.1f MB (limit %d MB)" % (
                    kind, length / (1024.0 * 1024.0), MAX_BYTES[kind] // (1024 * 1024)
                )
            }))
            return

        token = secrets.token_hex(16)
        dest_dir = os.path.join(UPLOAD_DIR, token)
        os.makedirs(dest_dir, exist_ok=True)
        tmp_path = os.path.join(dest_dir, "_incoming")
        try:
            filename = extract_file_part(self.rfile, length, boundary, tmp_path)
        except (ValueError, OSError) as exc:
            shutil.rmtree(dest_dir, ignore_errors=True)
            self._send(400, json.dumps({"error": "upload parse failed: %s" % exc}))
            return

        safe_fn = os.path.basename(filename) or "upload.bin"
        # Strip only what is genuinely unsafe: characters Windows forbids in a
        # filename (this upload can be bind-mounted back onto a Windows host
        # via Docker Desktop) and C0 control characters, plus trailing dots/
        # spaces (Windows silently strips those, so keeping them invites a
        # mismatch between what this server wrote and what a Windows-side
        # tool sees). An ASCII-only allowlist used to sit here and collapsed
        # any non-ASCII name (a Korean filename, the common case for this
        # product's users, not an edge case) to a run of underscores.
        safe_fn = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", safe_fn).strip(". ") or "upload.bin"
        lower = safe_fn.lower()
        if not lower.endswith(UPLOAD_EXTS[kind]):
            shutil.rmtree(dest_dir, ignore_errors=True)
            self._send(415, json.dumps({
                "error": "unsupported file type for %s (got %s)" % (kind, safe_fn)
            }))
            return
        if kind == "sbom":
            refused = check_uploaded_sbom(tmp_path, lower)
            if refused:
                shutil.rmtree(dest_dir, ignore_errors=True)
                self._send(422, json.dumps({"error": refused[1], "code": refused[0]}))
                return
        if kind == "sbom" and lower.endswith(".xml"):
            # CycloneDX XML is read (docker/lib/cdx-xml-to-json.py). Any other XML,
            # SPDX RDF/XML in practice, is refused here rather than in the
            # container: accepting it would only spend a scan to fail, and the
            # answer names the format and the fix instead of "unsupported file
            # type". Only the namespace is checked here; the converter is what
            # validates the document.
            try:
                with open(tmp_path, "rb") as fh:
                    head = fh.read(4096)
            except OSError:
                head = b""
            # UTF-16 (BOM or not) puts a NUL between every character of the
            # namespace, so drop them before looking; the converter decodes
            # such a document properly.
            if b"cyclonedx.org/schema/bom" not in head.replace(b"\x00", b""):
                shutil.rmtree(dest_dir, ignore_errors=True)
                self._send(415, json.dumps({
                    "error": "Only CycloneDX XML is read, and %s is not one. "
                             "SPDX RDF/XML is not supported yet: export SPDX or "
                             "CycloneDX JSON and upload that." % safe_fn
                }))
                return
        final_path = os.path.join(dest_dir, safe_fn)
        os.replace(tmp_path, final_path)
        self._send(200, json.dumps({"token": token, "filename": safe_fn, "kind": kind}))
        # After the response, not before: an abandoned-upload rmtree can be
        # large (an extracted tree), and this request is the one the user is
        # staring at a progress bar for.
        _sweep_stale_uploads()

    def _serve_static(self, path):
        rel = path.lstrip("/") or "index.html"
        distroot = os.path.realpath(DIST_DIR)
        target = os.path.realpath(os.path.join(DIST_DIR, rel))
        inside = target == distroot or target.startswith(distroot + os.sep)
        if not inside or not os.path.isfile(target):
            target = os.path.join(DIST_DIR, "index.html")  # SPA fallback
        if not os.path.isfile(target):
            self._send(503, json.dumps({"error": "UI bundle not built"}))
            return
        ctype = STATIC_CTYPES.get(
            os.path.splitext(target)[1], "application/octet-stream"
        )
        with open(target, "rb") as f:
            self._send(200, f.read(), ctype)

    def _spdx_export(self, qs):
        """Convert a finished scan's CycloneDX BOM to SPDX on demand: 2.3, or
        3.0.1 with ?version=3.0.1.

        SPDX is a format conversion of an artifact the scan already produced, so
        asking for it up front (as a scan option) only forced users to re-run a
        whole scan when they decided later. The converted file lands in the run
        folder under the name the pipeline would have used, which is already in
        ARTIFACT_SUFFIXES — so it joins the results listing and the download
        bundle with no further wiring.

        Idempotent: an existing SPDX file is returned as-is rather than rebuilt.
        Responds with the new artifact's name plus the refreshed results listing.
        """
        rid = (qs.get("id") or [""])[0]
        if not scan_id_ok(rid):
            self._send(400, json.dumps({"error": "invalid scan id"}))
            return
        version = (qs.get("version") or ["2.3"])[0]
        if version not in SPDX_EXPORTS:
            self._send(400, json.dumps({"error": "unsupported SPDX version"}))
            return
        bom = run_file(rid, "_bom.json")
        if not bom or not os.path.isfile(bom):
            self._send(404, json.dumps({"error": "no CycloneDX SBOM for this scan"}))
            return
        spdx = bom[: -len("_bom.json")] + SPDX_EXPORTS[version][1]
        source = (scanmeta(rid) or {}).get("source")
        if version == "3.0.1" and source in ("ai-model", "model-upload", "ai-declare"):
            self._send(400, json.dumps({"error": "an AI scan has its own SPDX 3.0.1 document"}))
            return

        if not os.path.isfile(spdx):
            if not (spdx_convert_usable() if version == "2.3" else spdx3_convert_usable()):
                self._send(503, json.dumps({"error": "SPDX export is not available here"}))
                return
            # Match the original scan's reproducibility setting so the converted
            # file is what a --byte-stable run would have written.
            stable = bool((scanmeta(rid) or {}).get("byteStable"))
            log = []
            rc = convert_bom_to_spdx(bom, spdx, stable, log.append, version)
            if rc != 0 or not os.path.isfile(spdx):
                sys.stderr.write("[ui] SPDX export failed for %s:\n%s\n" % (rid, "\n".join(log)))
                self._send(500, json.dumps({"error": "SPDX conversion failed"}))
                return

        self._send(200, json.dumps({
            "name": os.path.basename(spdx),
            "results": list_results(rid),
        }))

    # ---- SPDX 3.0.1 AI document --------------------------------------------
    def _spdx3_paths(self, rid):
        """(bom, folder, prefix, declaration) for a scan, or None after a reply.
        A scan still running owns its folder (and may be rewriting the SBOM),
        so it is answered 409 before anything is read or written."""
        if not scan_id_ok(rid):
            self._send(400, json.dumps({"error": "invalid scan id"}))
            return None
        bom = run_file(rid, "_bom.json")
        if not bom or not os.path.isfile(bom):
            self._send(404, json.dumps({"error": "no CycloneDX SBOM for this scan"}))
            return None
        if not spdx3_usable():
            self._send(503, json.dumps({"error": "the SPDX 3.0.1 AI document is not available here"}))
            return None
        if self._spdx3_busy(rid):
            return None
        folder = os.path.dirname(bom)
        prefix = os.path.basename(bom)[: -len("_bom.json")]
        return bom, folder, prefix, os.path.join(folder, prefix + "_ai-declaration.json")

    def _spdx3_busy(self, rid):
        with _scan_lock:
            busy = rid in _scan_active
        if busy:
            self._send(409, json.dumps({"error": "this scan is still running"}))
        return busy

    def _spdx3_run(self, args):
        """Run the converter; None when it could not run or ran too long."""
        script = os.path.join(LIB_DIR, SPDX3_CONVERTER)
        try:
            return subprocess.run([sys.executable, script] + args,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        except (OSError, subprocess.SubprocessError) as err:
            sys.stderr.write("[ui] SPDX 3.0.1 converter did not finish: %s\n" % err)
            return None

    def _spdx3_convert(self, rid, bom, folder, prefix, decl):
        """Write the document and its check; call with _spdx3_lock held.
        Returns "ok", "noai" (the SBOM holds no model or dataset) or "fail".

        A kept declaration the scan no longer matches does not stop the
        document: --declaration-fallback writes it without the declaration and
        the check records why, which spdx3_summary then reports. A signature
        the CLI's --sign made over the earlier document no longer verifies once
        the document changes, so it is removed rather than left to mislead."""
        args = ["convert", "--bom", bom, "--out-dir", folder, "--prefix=" + prefix]
        if (scanmeta(rid) or {}).get("byteStable"):
            args.append("--stable")
        if os.path.isfile(decl):
            args += ["--declaration", decl, "--declaration-fallback"]
        doc = os.path.join(folder, prefix + "_bom.spdx3.json")
        before = _sha256_file(doc)
        r = self._spdx3_run(args)
        if r is None:
            return "fail"
        if r.returncode == 3:
            return "noai"
        ok = r.returncode == 0
        if r.returncode == 2:
            # 2 is also what argparse exits with on a usage error; with the
            # fallback a refusal still writes a fresh check saying "refused".
            ok = ((spdx3_summary(rid) or {}).get("declaration", {}).get("state") == "refused"
                  and spdx3_up_to_date(bom, decl, os.path.join(folder, prefix + "_spdx3-check.json")))
        if not ok or not os.path.isfile(doc):
            sys.stderr.write("[ui] SPDX 3.0.1 conversion failed for %s (exit %s): %s\n"
                             % (rid, r.returncode, r.stderr.decode("utf-8", "replace")[-500:]))
            return "fail"
        sig = doc + ".sig"
        if os.path.isfile(sig) and _sha256_file(doc) != before:
            try:
                os.remove(sig)
            except OSError:
                pass
        return "ok"

    def _spdx3_reply(self, rid, outcome, name):
        if outcome == "noai":
            self._send(409, json.dumps({"error": "this scan holds no AI model or dataset"}))
        elif outcome != "ok":
            self._send(500, json.dumps({"error": "SPDX 3.0.1 conversion failed"}))
        else:
            self._send(200, json.dumps({"name": name, "results": list_results(rid),
                                        "spdx3": spdx3_summary(rid)}))

    def _spdx3_export(self, qs):
        """Write a scan's SPDX 3.0.1 AI document (GET /spdx3-export?id=).

        Unlike /spdx-export, an existing document is rebuilt when it no longer
        matches the SBOM, the saved declaration or this converter (by the
        digests its check recorded): the declaration keeps changing after the
        scan, and the document must follow it. Otherwise the file on disk is
        returned as it is. Responds with the document's name, the refreshed
        results listing and the check summary."""
        rid = (qs.get("id") or [""])[0]
        paths = self._spdx3_paths(rid)
        if paths is None:
            return
        bom, folder, prefix, decl = paths
        doc = os.path.join(folder, prefix + "_bom.spdx3.json")
        outcome = "ok"
        with _spdx3_lock:
            check = os.path.join(folder, prefix + "_spdx3-check.json")
            if not (os.path.isfile(doc) and spdx3_up_to_date(bom, decl, check)):
                outcome = self._spdx3_convert(rid, bom, folder, prefix, decl)
        self._spdx3_reply(rid, outcome, os.path.basename(doc))

    def _ai_declaration_template(self, qs):
        """Write the empty declaration for a scan (GET /ai-declaration-template?id=),
        rebuilt on every call: it lists what the current SBOM has."""
        rid = (qs.get("id") or [""])[0]
        paths = self._spdx3_paths(rid)
        if paths is None:
            return
        bom, folder, prefix, _ = paths
        r = self._spdx3_run(["template", "--bom", bom, "--out-dir", folder, "--prefix=" + prefix])
        if r is not None and r.returncode == 3:
            self._send(409, json.dumps({"error": "this scan holds no AI model or dataset"}))
            return
        if r is None or r.returncode != 0:
            self._send(500, json.dumps({"error": "could not write the empty declaration"}))
            return
        self._send(200, json.dumps({"name": prefix + "_ai-declaration.template.json",
                                    "results": list_results(rid)}))

    def _ai_declaration_save(self, qs):
        """Save the publisher's declaration for a scan (POST /ai-declaration?id=,
        the declaration as the request body) and rewrite the SPDX 3.0.1 document
        with it. The declaration is checked against the scan first; a refused one
        is answered 422 with the reasons and nothing is written. A scan still
        running owns its folder, so saving into it is refused (409), checked
        again just before the write since the check can take a while."""
        rid = (qs.get("id") or [""])[0]
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_AI_DECLARATION_BYTES:
            self._send(413 if length > MAX_AI_DECLARATION_BYTES else 400,
                       json.dumps({"error": "bad request size"}))
            return
        paths = self._spdx3_paths(rid)
        if paths is None:
            return
        bom, folder, prefix, decl = paths
        try:
            body = self.rfile.read(length)
        except OSError:
            self._send(400, json.dumps({"error": "could not read the request"}))
            return
        tmp = "%s.%s.tmp" % (decl, secrets.token_hex(4))
        try:
            with open(tmp, "wb") as fh:
                fh.write(body)
            r = self._spdx3_run(["check", "--bom", bom, "--declaration", tmp])
            if r is not None and r.returncode == 3:
                self._send(409, json.dumps({"error": "this scan holds no AI model or dataset"}))
                return
            if r is not None and r.returncode == 2:
                try:
                    reasons = json.loads(r.stdout.decode("utf-8", "replace")).get("refused")
                except (ValueError, AttributeError):
                    reasons = None
                # 2 without the converter's own refusal is a usage error, not a verdict.
                if isinstance(reasons, list):
                    self._send(422, json.dumps({"error": "declaration refused",
                                                "reasons": [str(x)[:500] for x in reasons[:50]]}))
                    return
            if r is None or r.returncode != 0:
                self._send(500, json.dumps({"error": "the declaration could not be checked"}))
                return
            with _spdx3_lock:
                if self._spdx3_busy(rid):
                    return
                os.replace(tmp, decl)
                outcome = self._spdx3_convert(rid, bom, folder, prefix, decl)
        except OSError as err:
            sys.stderr.write("[ui] AI declaration save failed for %s: %s\n" % (rid, err))
            self._send(500, json.dumps({"error": "could not save"}))
            return
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        self._spdx3_reply(rid, outcome, prefix + "_bom.spdx3.json")

    def _ai_declaration_check(self, qs):
        """Check a declaration for a model described from it alone, before any
        upload or scan (POST /ai-declaration-check?project=&version=, the
        declaration as the body). The same check the scan start makes, answered
        while the questions are still open so the answers are not lost:
        200 {ok: true}, or 422 with the reasons."""
        # The name the scan will use (scan_identity); the length limit is
        # checked on what was sent.
        raw_project = (qs.get("project") or [""])[0].strip()
        raw_version = (qs.get("version") or [""])[0].strip()
        project, version = scan_identity(qs)
        if not project or not version or len(raw_project) > 200 or len(raw_version) > 200:
            self._send(400, json.dumps({"error": "project and version are required"}))
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_AI_DECLARATION_BYTES:
            self._send(413 if length > MAX_AI_DECLARATION_BYTES else 400,
                       json.dumps({"error": "bad request size"}))
            return
        if not ai_declare_usable():
            self._send(503, json.dumps({"error": "not available here"}))
            return
        try:
            body = self.rfile.read(length)
        except OSError:
            self._send(400, json.dumps({"error": "could not read the request"}))
            return
        work = tempfile.mkdtemp(prefix="decl-in-")
        try:
            path = os.path.join(work, "declaration.json")
            with open(path, "wb") as fh:
                fh.write(body)
            reasons = _declaration_refusal(path, project, version)
        except OSError:
            reasons = ["the declaration could not be checked"]
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if reasons:
            self._send(422, json.dumps({"error": "declaration refused", "reasons": reasons[:50]}))
        else:
            self._send(200, json.dumps({"ok": True}))

    def _spdx3_map(self):
        """The field mapping the declaration screens draw their questions from."""
        path = os.path.join(LIB_DIR, SPDX3_MAP)
        try:
            with open(path, encoding="utf-8") as fh:
                body = fh.read()
            json.loads(body)
        except (OSError, ValueError):
            self._send(503, json.dumps({"error": "the SPDX 3.0.1 mapping is not available here"}))
            return
        self._send(200, body)

    def _vex_export(self, qs):
        """Write the judgements recorded for a scan as a CycloneDX VEX document
        (GET /vex-export?id=<scan id>) so they can be handed to another tool.

        Unlike /spdx-export this rebuilds the file on every call: it reflects
        the `_vex.json` sidecar, which keeps changing after the scan, and it
        survives a re-scan while the file itself does not. The document lands
        in the run folder under a name already in ARTIFACT_SUFFIXES, so it joins
        the results listing and the download bundle. Responds with the new
        artifact's name plus the refreshed results listing.
        """
        rid = (qs.get("id") or [""])[0]
        if not scan_id_ok(rid):
            self._send(400, json.dumps({"error": "invalid scan id"}))
            return
        bom = run_file(rid, "_bom.json")
        if not bom or not os.path.isfile(bom):
            self._send(404, json.dumps({"error": "no CycloneDX SBOM for this scan"}))
            return
        sidecar = run_file(rid, "_vex.json")
        if not sidecar or not _load_vex_verdicts(rid):
            self._send(404, json.dumps({"error": "no judgements recorded for this scan"}))
            return
        script = os.path.join(LIB_DIR, "export-vex.py")
        if not os.path.isfile(script):
            self._send(503, json.dumps({"error": "VEX export is not available here"}))
            return
        out = bom[: -len("_bom.json")] + "_vex.cdx.json"
        # A name of its own per request: the server is threaded, so two exports
        # of one scan must not write the same temporary file.
        tmp = "%s.%s.tmp" % (out, secrets.token_hex(4))
        try:
            r = subprocess.run(
                [sys.executable, script, bom, sidecar, tmp],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
            )
            if r.returncode != 0 or not os.path.isfile(tmp):
                raise OSError(r.stderr.decode("utf-8", "replace")[-500:])
            counts = json.loads(r.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
            exported, skipped = int(counts["exported"]), int(counts["skipped"])
            if exported == 0:
                os.remove(tmp)
                self._send(422, json.dumps({
                    "error": "none of the judgements match a component in the SBOM",
                    "skipped": skipped,
                }))
                return
            os.replace(tmp, out)
        except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as err:
            try:
                os.remove(tmp)
            except OSError:
                pass
            sys.stderr.write("[ui] VEX export failed for %s: %s\n" % (rid, err))
            self._send(500, json.dumps({"error": "VEX export failed"}))
            return
        self._send(200, json.dumps({
            "name": os.path.basename(out),
            "exported": exported,
            "skipped": skipped,
            "results": list_results(rid),
        }))

    def _serve_file(self, qs):
        rid = (qs.get("id") or [""])[0]
        name = (qs.get("name") or [""])[0]
        # run_artifact_path joins the run folder (OUTPUT_DIR/<id>/<name>) and
        # realpath-checks the boundary, with a flat OUTPUT_DIR/<name> fallback for
        # pre-upgrade scans (and when no id is supplied by an older frontend).
        path = run_artifact_path(rid, name)
        # Compared without case: a bind-mounted folder may not tell cases apart.
        if not path or not os.path.isfile(path) or any(
                s in os.path.basename(p).lower() for p in (name, path) for s in REVIEW_PRIVATE_FILES):
            self._send(404, json.dumps({"error": "not found"}))
            return
        if name.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif name.endswith(".json") or name.endswith(".sig"):
            ctype = "application/json"
        else:
            ctype = "text/plain; charset=utf-8"
        headers = ()
        # Whether the web UI may read the bomlens:source-project,
        # bomlens:layerRoot and bomlens:scan-target marks of this SBOM
        # (sbomGraph.ts loadSbom): only when the run's recorded mode wrote
        # them, as recorded for this file's own bytes, never from the file
        # itself.
        if name.endswith(("_bom.json", "_bom.reviewed.json")):
            untrusted = _untrusted_marks(rid, path)
            target_marks = "trusted"
            if "bomlens:scan-target" in untrusted:
                if _has_structure_target(path):
                    target_marks = "structure"
                else:
                    target_marks = "untrusted"
            headers = ((SOURCE_MARKS_HEADER,
                        "untrusted" if "bomlens:source-project" in untrusted else "trusted"),
                       (LAYER_MARKS_HEADER,
                        "untrusted" if "bomlens:layerRoot" in untrusted else "trusted"),
                       (TARGET_MARKS_HEADER, target_marks))
        # The review page is built from what the match service returned and quotes
        # the sources: it runs in its own origin, with no way to call this server.
        if path.endswith(("_vendored_review.html", "_vendored_review.ko.html")):
            headers = (("Content-Security-Policy", REVIEW_PAGE_CSP),
                       ("X-Content-Type-Options", "nosniff"))
        with open(path, "rb") as f:
            self._send(200, f.read(), ctype, headers)

    def _match_decisions(self, qs):
        """POST /match-decisions?id=<scan id>, the decisions file as the body:
        write `<prefix>_bom.reviewed.json`, a copy of the scan's SBOM with the
        decisions applied, and `<prefix>_match_counts.json`, how many sources are
        left. The SBOM and reports of the scan are left as they are."""
        rid = (qs.get("id") or [""])[0]
        if not scan_id_ok(rid):
            self._send(400, json.dumps({"error": "bad scan id"}))
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_MATCH_DECISIONS_BYTES:
            self._send(413 if length > MAX_MATCH_DECISIONS_BYTES else 400,
                       json.dumps({"error": "bad request size"}))
            return
        try:
            body = self.rfile.read(length)
            if not isinstance(json.loads(body.decode("utf-8-sig")), list):
                raise ValueError("not a list")
        except (OSError, ValueError, RecursionError):
            self._send(400, json.dumps({"error": "not a decisions file"}))
            return
        bom = run_file(rid, "_bom.json")
        raw = run_file(rid, "_vendored_raw.json")
        if not (bom and os.path.isfile(bom) and raw and os.path.isfile(raw)):
            self._send(404, json.dumps({"error": "this scan kept no match result"}))
            return
        script = os.path.join(LIB_DIR, "snippet-review.py")
        out = bom[: -len("_bom.json")] + "_bom.reviewed.json"
        token = secrets.token_hex(4)
        src, tmp = "%s.%s.in" % (out, token), "%s.%s.tmp" % (out, token)
        status, result = 500, {"error": "could not apply the decisions"}
        # One apply at a time per scan, so the reviewed SBOM and the counts on
        # disk always come from the same decisions file.
        with _match_lock(out):
            try:
                with open(src, "wb") as fh:
                    fh.write(body.decode("utf-8-sig").encode("utf-8"))
                with open(tmp, "wb") as fh:
                    r = subprocess.run([sys.executable, script, "apply-bom", bom, raw, src],
                                       stdout=fh, stderr=subprocess.PIPE, timeout=60)
                lines = r.stderr.decode("utf-8", "replace").strip().splitlines()
                if r.returncode == 3:
                    status, result = 400, {"error": "not a decisions file"}
                elif r.returncode == 2:
                    status, result = 422, {"error": "no decision in this file applies to this scan"}
                elif r.returncode != 0:
                    raise OSError("\n".join(lines)[-500:])
                else:
                    applied = json.loads(lines[-1])
                    os.replace(tmp, out)
                    # Derived from the scan's SBOM, so read by its mode.
                    record_file_mode(out, _scan_mode(rid, bom))
                    # Internal to the UI: the name is not in ARTIFACT_SUFFIXES,
                    # so it is not listed or bundled.
                    counts = keep_match_counts(raw, src, bom[: -len("_bom.json")] + "_match_counts.json", tmp)
                    if counts:
                        applied["counts"] = counts
                    applied["file"] = os.path.basename(out)
                    status, result = 200, applied
            except (OSError, ValueError, IndexError, subprocess.SubprocessError) as err:
                sys.stderr.write("[ui] match decisions failed for %s: %s\n" % (rid, err))
            finally:
                for leftover in (src, tmp):
                    try:
                        os.remove(leftover)
                    except OSError:
                        pass
        if status == 200:
            self._keep_applied_decisions(rid, body)
            result["results"] = list_results(rid)
        self._send(status, json.dumps(result))

    def _keep_applied_decisions(self, rid, body):
        """Add a decisions file applied through /match-decisions to the saved
        decisions, so the review screen and the counts agree with it. A scan
        with no review screen saves nothing: nothing there could take a decision
        back."""
        files = match_review_files(rid)
        if not files:
            return
        try:
            listed = json.loads(body.decode("utf-8-sig"))
            new = match_stored_entries(listed)
            with _match_lock(files["store"]):
                entries, version = read_match_decisions(files["store"])
                if _match_review().merge_decisions(entries, new):
                    version = write_match_decisions(files["store"], entries)
                # the reviewed SBOM came from the uploaded file alone, where
                # an entry repeated right after itself changes nothing
                once = []
                _match_review().merge_decisions(once, new)
                same = list(map(_match_review().decision_body, entries)) == list(map(_match_review().decision_body, once))
                note_applied_version(files["raw"], version if same else None)
        except (OSError, ValueError, RecursionError) as err:
            sys.stderr.write("[ui] could not save the applied decisions of %s: %s\n" % (rid, err))

    # ---- in-app source match review ----
    def _review_send(self, code, doc):
        self._send(code, json.dumps(doc), headers=(("X-Content-Type-Options", "nosniff"),
                                                   ("Cache-Control", "no-store")))

    def _review_files(self, qs):
        """The scan id and its review files, or None after answering 400 or 404."""
        rid = (qs.get("id") or [""])[0]
        if not scan_id_ok(rid):
            self._review_send(400, {"error": "bad scan id"})
            return None
        files = match_review_files(rid)
        if not files:
            self._review_send(404, {"error": "this scan kept no review data", "code": "no_review_data"})
            return None
        return rid, files

    def _review_body(self, limit, required=True):
        """The request body as JSON: (True, value), or (False, None) after
        answering 400 or 413."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length > limit:
            self._review_send(413, {"error": "request too large"})
        elif length == 0 and not required:
            return True, None
        elif length <= 0:
            self._review_send(400, {"error": "bad request size"})
        else:
            try:
                return True, json.loads(self.rfile.read(length).decode("utf-8-sig"))
            except (OSError, ValueError, RecursionError):
                self._review_send(400, {"error": "invalid JSON"})
        return False, None

    def _review_failed(self, rid, err):
        sys.stderr.write("[ui] source match review failed for %s: %s\n" % (rid, err))
        self._review_send(500, {"error": "could not read or save the review"})

    def _match_review_get(self, qs):
        """GET /match-review?id=<scan id>: the queue with the saved decisions.
        With summary=1, its numbers only: no items, tree or decisions."""
        found = self._review_files(qs)
        if not found:
            return
        rid, files = found
        try:
            index = _REVIEW_INDEXES.get(files["index"])
            with _match_lock(files["store"]):
                entries, version = read_match_decisions(files["store"])
            done = match_done(entries)
            items = _review_items(index)
            doc = {"id": rid, "version": version}
            if (qs.get("summary") or [""])[0] != "1":
                doc.update({"name": index.get("name") or "",
                            "items": match_item_views(items, done),
                            "tree": _as_list(index.get("tree")),
                            "originTrees": _as_dict(index.get("originTrees")), "decisions": done})
            doc.update(match_review_summary(rid, files, items, done))
        except Exception as err:  # a damaged queue or decisions file must not drop the connection
            self._review_failed(rid, err)
            return
        self._review_send(200, doc)

    def _match_review_text(self, qs):
        """GET /match-review/text?id=<scan id>&key=<key>: one file's text. The
        key is only looked up, among the keys the queue names; it is never made
        into a path."""
        found = self._review_files(qs)
        if not found:
            return
        rid, files = found
        key = (qs.get("key") or [""])[0]
        try:
            index = _REVIEW_INDEXES.get(files["index"])
            named = {f.get(k) for i in _review_items(index) for f in _dicts(i.get("files"))
                     for k in ("textKey", "originKey")}
            text = None
            if key and key in named and files["texts"] and os.path.isfile(files["texts"]):
                text = _as_dict(_REVIEW_TEXTS.get(files["texts"]).get("texts")).get(key)
        except Exception as err:
            self._review_failed(rid, err)
            return
        if not isinstance(text, str):
            self._review_send(404, {"error": "no text under this key"})
            return
        self._review_send(200, {"key": key, "text": text})

    def _match_review_decide(self, qs):
        """POST /match-review/decisions?id=<scan id> with {"version", "entry"}
        to append one decision, or {"version", "undo": true} to take the last
        one back. 409 when the saved decisions are no longer at `version`."""
        found = self._review_files(qs)
        if not found:
            return
        rid, files = found
        ok, body = self._review_body(MAX_MATCH_DECISION_BYTES)
        if not ok:
            return
        body = _as_dict(body)
        version, undo = body.get("version"), body.get("undo") is True
        review = _match_review()
        entry = None if undo else review.clean_decision(body.get("entry"))
        if entry:
            entry.pop("carried_from", None)   # only the carry endpoint says where a decision came from
        if not isinstance(version, int) or isinstance(version, bool) or not (undo or entry):
            self._review_send(400, {"error": "a version and either a complete decision or undo are required"})
            return
        try:
            items = _review_items(_REVIEW_INDEXES.get(files["index"]))
            with _match_lock(files["store"]):
                entries, current = read_match_decisions(files["store"])
                if version != current:
                    self._review_send(409, {"error": "the decisions changed elsewhere", "version": current})
                    return
                if undo:
                    if not entries:
                        self._review_send(400, {"error": "there is no decision to undo"})
                        return
                    entry = entries.pop()
                    item = review.item_of(entry, items)
                else:
                    full, item = review.resolve_decision(entry, items)
                    if item is None:
                        self._review_send(422, {"error": "the decision does not match any item of this scan"})
                        return
                    entry = full
                    entry["at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    entries.append(entry)
                version = write_match_decisions(files["store"], entries)
            done = match_done(entries)
            doc = {"version": version, "entry": entry, "item": match_item_view(item, done) if item else None,
                   # every item the entry names: an unpinned one can be about several
                   "items": [match_item_view(i, done) for i in items if review.same_key(entry, i)]}
            doc.update(match_review_summary(rid, files, items, done))
        except MatchStoreFull as err:
            self._review_send(413, {"error": str(err)})
            return
        except Exception as err:
            self._review_failed(rid, err)
            return
        self._review_send(200, doc)

    def _match_review_import(self, qs):
        """POST /match-review/import?id=<scan id>, a decisions file as the body:
        add its decisions to the saved ones."""
        found = self._review_files(qs)
        if not found:
            return
        rid, files = found
        ok, body = self._review_body(MAX_MATCH_STORE_BYTES)
        if not ok:
            return
        refusal, new = match_import_refusal(body, None)
        if refusal == "malformed":
            self._review_send(400, {"error": "not a decisions file"})
            return
        try:
            items = _review_items(_REVIEW_INDEXES.get(files["index"]))
            # an entry for an item whose files changed counts: it is shown for another look
            if match_import_refusal(body, items, new)[0] == "no_match":
                self._review_send(422, {"error": "no decision in this file applies to this scan"})
                return
            with _match_lock(files["store"]):
                entries, version = read_match_decisions(files["store"])
                added = _match_review().merge_decisions(entries, new)
                if added:
                    version = write_match_decisions(files["store"], entries)
            done = match_done(entries)
            doc = {"version": version, "added": added, "skipped": len(body) - len(new)}
            doc.update(match_review_summary(rid, files, items, done))
        except MatchStoreFull as err:
            self._review_send(413, {"error": str(err)})
            return
        except Exception as err:
            self._review_failed(rid, err)
            return
        self._review_send(200, doc)

    def _match_review_carry_get(self, qs):
        """GET /match-review/carry?id=<scan id>: what the decisions of the most
        recent earlier scan of the same project would do here, or {"from": null}."""
        found = self._review_files(qs)
        if not found:
            return
        rid, files = found
        review = _match_review()
        try:
            source = match_carry_source(rid, review)
            if not source:
                self._review_send(200, {"from": None})
                return
            row, previous = source
            items = _review_items(_REVIEW_INDEXES.get(files["index"]))
            with _match_lock(files["store"]):
                entries, _ = read_match_decisions(files["store"])
            usable, recheck, decided, _ = match_carry_numbers(items, previous, entries, row["id"])
        except Exception as err:
            self._review_failed(rid, err)
            return
        self._review_send(200, {"from": {"id": row["id"], "project": row["project"], "version": row["version"]},
                                "usable": usable, "needsRecheck": recheck, "alreadyDecided": decided})

    def _match_review_carry_post(self, qs):
        """POST /match-review/carry?id=<scan id> with {"version"}: add the
        decisions of the earlier scan that still hold here, marked with where they
        came from. The ones that need another look are left out. 409 when the
        saved decisions are no longer at `version`."""
        found = self._review_files(qs)
        if not found:
            return
        rid, files = found
        ok, body = self._review_body(4096)
        if not ok:
            return
        version, shown = _as_dict(body).get("version"), _as_dict(body).get("from")
        if not isinstance(version, int) or isinstance(version, bool) or not isinstance(shown, str):
            self._review_send(400, {"error": "a version and the scan shown to carry from are required"})
            return
        review = _match_review()
        try:
            source = match_carry_source(rid, review)
            if not source:
                self._review_send(404, {"error": "no earlier scan of this project has saved decisions",
                                        "code": "no_carry_source"})
                return
            row, previous = source
            if row["id"] != shown:
                self._review_send(409, {"error": "the earlier scan to carry from has changed",
                                        "code": "carry_source_changed"})
                return
            items = _review_items(_REVIEW_INDEXES.get(files["index"]))
            with _match_lock(files["store"]):
                entries, current = read_match_decisions(files["store"])
                if version != current:
                    self._review_send(409, {"error": "the decisions changed elsewhere", "version": current})
                    return
                _, _, _, carry = match_carry_numbers(items, previous, entries, row["id"])
                kept = len(entries)
                added = review.merge_decisions(entries, carry)
                if added:
                    current = write_match_decisions(files["store"], entries)
                carried = entries[kept:]
            done = match_done(entries)
            doc = {"version": current, "added": added, "entries": carried,
                   "from": {"id": row["id"], "project": row["project"], "version": row["version"]}}
            doc.update(match_review_summary(rid, files, items, done))
        except MatchStoreFull as err:
            self._review_send(413, {"error": str(err)})
            return
        except Exception as err:
            self._review_failed(rid, err)
            return
        self._review_send(200, doc)

    def _match_review_apply(self, qs):
        """POST /match-review/apply?id=<scan id>: write
        `<prefix>_bom.reviewed.json`, the scan's SBOM with the saved decisions
        applied. A `version` in the body is checked like on a decision."""
        found = self._review_files(qs)
        if not found:
            return
        rid, files = found
        ok, body = self._review_body(4096, required=False)
        if not ok:
            return
        bom = run_file(rid, "_bom.json")
        if not (bom and os.path.isfile(bom)):
            self._review_send(404, {"error": "this scan has no SBOM", "code": "no_sbom"})
            return
        review = _match_review()
        out = bom[: -len("_bom.json")] + "_bom.reviewed.json"
        tmp = "%s.%s.tmp" % (out, secrets.token_hex(4))
        try:
            items = _review_items(_REVIEW_INDEXES.get(files["index"]))
            with _match_lock(files["store"]):
                entries, version = read_match_decisions(files["store"])
                expected = _as_dict(body).get("version")
                if expected is not None and expected != version:
                    self._review_send(409, {"error": "the decisions changed elsewhere", "version": version})
                    return
                done = match_done(entries)
                with open(bom, encoding="utf-8-sig") as fh:
                    document = json.load(fh)
                raw = review.read_raw(files["raw"])
                if raw is None or not isinstance(document, dict):
                    raise ValueError("unreadable SBOM or match result")
                reviewed, applied = match_apply_reviewed(document, raw, entries)
                if reviewed is None:
                    self._review_send(422, {"error": "no saved decision applies to this scan"})
                    return
                with _match_lock(out):
                    with open(tmp, "w", encoding="utf-8", errors="replace") as fh:
                        json.dump(reviewed, fh, ensure_ascii=False, indent=2)
                        fh.write("\n")
                    os.replace(tmp, out)
                    # Derived from the scan's SBOM, so read by its mode.
                    record_file_mode(out, _scan_mode(rid, bom))
                    note_applied_version(files["raw"], version)
            doc = dict(applied, version=version, file=os.path.basename(out))
            doc.update(match_review_summary(rid, files, items, done))
            doc["results"] = list_results(rid)
        except Exception as err:
            self._review_failed(rid, err)
            return
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        self._review_send(200, doc)

    # ---- the matched original, fetched when asked for (match-origin.py) ----
    def _match_review_origin(self, qs):
        """POST /match-review/origin?id=<scan id> with {"item": <item id>,
        "file": <position in item.files>}: the original file of one match. The
        request names no address; they all come from the scan's match result."""
        found = self._review_files(qs)
        if not found:
            return
        rid, files = found
        ok, body = self._review_body(4096)
        if not ok:
            return
        body = _as_dict(body)
        ident, position = body.get("item"), body.get("file")
        if not isinstance(ident, str) or type(position) is not int or position < 0:
            self._review_send(400, {"error": "an item and a file position are required"})
            return
        try:
            items = _review_items(_REVIEW_INDEXES.get(files["index"]))
            item = next((i for i in items if match_item_view(i, [])["id"] == ident), None)
            listed = _dicts(item.get("files")) if item else []
            cache = match_store_path(files["raw"], _match_origin().CACHE_SUFFIX)
            if position >= len(listed) or not cache:
                self._review_send(404, {"error": "no such file in this review", "code": "not_found"})
                return
            match = dict(listed[position])
            match["file"] = match.get("origin_file")
            match["file_url"] = _match_file_url(_REVIEW_INDEXES.get(files["raw"]), match)
        except Exception as err:
            self._review_failed(rid, err)
            return
        # a client that left (the screen moved on) is not waited or downloaded for
        gone = lambda: _peer_closed(self.connection)
        try:
            text, source, cached = _match_origin().original(match, cache, env=origin_env(rid), gone=gone)
        except _match_origin().OriginError as err:
            if gone():
                return
            self._review_send(err.status, {"error": err.message, "code": err.code})
            return
        except Exception as err:
            self._review_failed(rid, err)
            return
        self._review_send(200, {"item": ident, "file": position, "text": text,
                                "source": source, "cached": cached})

    def _serve_scan(self, qs):
        """Re-open a past scan by id (its {prefix}). Traversal-safe."""
        sid = (qs.get("id") or [""])[0]
        if not scan_id_ok(sid):
            self._send(400, json.dumps({"error": "invalid scan id"}))
            return
        detail = scan_detail(sid)
        if detail is None:
            self._send(404, json.dumps({"error": "not found"}))
            return
        self._send(200, json.dumps(detail))

    def _serve_components(self, qs):
        """Every component row of a scan (up to MAX_ALL_COMPONENT_ROWS), for a
        scan whose /scan answer holds only the first MAX_COMPONENT_ROWS."""
        sid = (qs.get("id") or [""])[0]
        if not scan_id_ok(sid):
            self._send(400, json.dumps({"error": "invalid scan id"}))
            return
        body = all_components(sid)
        if body is None:
            self._send(404, json.dumps({"error": "not found"}))
            return
        self._send(200, body)

    def _serve_diagnostics(self, qs):
        """Plain-text diagnostics summary for the Report-a-problem panel. Read
        only, nothing is sent anywhere; the browser shows it and the user
        decides whether to copy it."""
        sid = (qs.get("id") or [""])[0] or None
        text = build_diagnostics(sid, (qs.get("error") or [""])[0])
        if text is None:
            self._send(400, json.dumps({"error": "invalid scan id"}))
            return
        self._send(200, json.dumps({"text": text}))

    def _download_all(self, qs=None):
        """Bundle one scan's generated artifacts into one in-memory zip.

        Artifacts are reports/JSON and stay small, so building the zip in a
        BytesIO and sending it with a fixed Content-Length fits the server's
        close-terminated model (no chunked transfer). With ?id=<run_id> only that
        scan's run folder is bundled; without an id (or for a pre-upgrade scan)
        the legacy flat layout is used. Only files already whitelisted by
        list_results() are added — no new path is exposed.
        """
        rid = ((qs or {}).get("id") or [""])[0]
        files = list_results(rid or None)
        if not files:
            self._send(404, json.dumps({"error": "no artifacts to download"}))
            return

        # Zip name from the shared "{project}_{version}" prefix; fall back to a
        # generic name if the artifacts don't share one.
        first = files[0]["name"]
        prefix = first
        for suf in ARTIFACT_SUFFIXES:
            if first.endswith(suf):
                prefix = first[: -len(suf)]
                break
        prefix = prefix.strip("._")
        zip_name = (prefix + "_sbom-artifacts.zip") if prefix else "sbom-artifacts.zip"

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in files:
                path = run_artifact_path(rid, f["name"])
                if path and os.path.isfile(path):
                    zf.write(path, arcname=f["name"])
        body = buf.getvalue()

        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header(
            "Content-Disposition", 'attachment; filename="%s"' % zip_name
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---- Android SDK image (see the block above build_android_image) ----
    def _android_api_param(self, qs):
        api = parse_android_api((qs.get("api") or [""])[0])
        if api is None:
            self._send(400, json.dumps({"error": "bad api level"}))
        return api

    def _android_sdk_status(self, qs):
        api = self._android_api_param(qs)
        if api is not None:
            self._send(200, json.dumps(android_status(api)))

    def _android_sdk_consent(self):
        """Record that the user accepted Google's Android SDK terms. The body must
        be {"accept": true, "termsUrl": <the terms URL that was shown>}."""
        try:
            n = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(n).decode("utf-8")) if 0 < n <= 4096 else None
        except (ValueError, OSError):
            body = None
        if not (isinstance(body, dict) and body.get("accept") is True
                and body.get("termsUrl") == ANDROID_TERMS_URL):
            self._send(400, json.dumps({"error": "accept must be true and termsUrl must be the shown terms"}))
            return
        if not record_android_terms_acceptance():
            self._send(500, json.dumps({"error": "could not save the acceptance"}))
            return
        self._send(200, json.dumps({"termsAccepted": True, "termsUrl": ANDROID_TERMS_URL}))

    def _android_sdk_build_cancel(self, qs):
        api = self._android_api_param(qs)
        if api is None:
            return
        with _android_build_lock:
            flag = _android_build_active.get(api)
            if flag is not None:
                flag[0] = True
        self._send(200, json.dumps({"api": api, "cancelling": flag is not None}))

    def _android_sdk_build_stream(self, qs):
        api = self._android_api_param(qs)
        if api is None:
            return
        # No acceptance on file: refuse before any stream or build starts.
        if not android_terms_accepted():
            self._send(403, json.dumps({"error": "terms not accepted", "code": "ANDROID_SDK_TERMS_REQUIRED",
                                        "termsUrl": ANDROID_TERMS_URL}))
            return
        image = android_image_ref(api) or ""

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        disconnected = [False]

        def sse(event, payload):
            try:
                self.wfile.write(("event: %s\ndata: %s\n\n" % (event, payload)).encode("utf-8"))
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                disconnected[0] = True

        if image and _sibling_image_present(image):
            sse("done", json.dumps({"ok": True, "api": api, "image": image, "alreadyPresent": True}))
            return
        sse("log", json.dumps("[ui] building %s ..." % image))
        # Closing the stream cancels the build, like the pull stream.
        ok, reason, detail = build_android_image(
            api,
            lambda ln: sse("log", json.dumps(ln)),
            on_progress=lambda snap: sse("progress", json.dumps(snap)),
            cancel=lambda: disconnected[0],
        )
        out = {"ok": ok, "api": api, "image": image}
        if not ok:
            out["reason"] = reason
            if detail:
                out["detail"] = detail
        sse("done", json.dumps(out))

    # ---- per-feature image: status and pull (SSE) ----
    #
    # Kept out of /capabilities on purpose. That response is fetched on every app
    # load and adds no subprocess calls today; and its value would go stale the
    # moment a pull finished, since nothing re-fetches it.
    def _image_status(self, qs):
        key = ((qs.get("image") or [""])[0]).strip()
        images = _pullable_images()
        if key not in images:
            self._send(400, json.dumps({"error": "unknown image"}))
            return
        image = images[key]
        out = {"image": image, "present": _sibling_image_present(image)}
        if out["present"]:
            version = _sibling_image_version(image)
            if version:
                out["version"] = version
        else:
            size = _image_download_bytes(image)
            if size:
                out["downloadBytes"] = size
        self._send(200, json.dumps(out))

    def _pull_stream(self, qs):
        key = ((qs.get("image") or [""])[0]).strip()
        images = _pullable_images()
        if key not in images:
            self._send(400, json.dumps({"error": "unknown image"}))
            return
        # The reference is this server's own env value for the requested feature,
        # never the request string.
        image = images[key]

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

        disconnected = [False]

        def sse(event, payload):
            try:
                self.wfile.write(("event: %s\ndata: %s\n\n" % (event, payload)).encode("utf-8"))
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                disconnected[0] = True

        if _sibling_image_present(image):
            sse("done", json.dumps({"ok": True, "image": image, "alreadyPresent": True}))
            return

        with _pull_lock:
            if image in _pull_active:
                sse("busy", json.dumps({"image": image}))
                sse("done", json.dumps({"ok": False, "image": image, "reason": "busy"}))
                return
            _pull_active.add(image)
        try:
            sse("log", json.dumps("[ui] pulling %s ..." % image))
            # Closing the stream stops the pull. Layers already fetched stay in the
            # daemon's cache, so pressing the button again resumes rather than
            # starting over.
            code, reason = _pull_image(
                image,
                lambda ln: sse("log", json.dumps(ln)),
                on_progress=lambda snap: sse("progress", json.dumps({"phase": "pull", **snap})),
                cancel=lambda: disconnected[0],
            )
        finally:
            with _pull_lock:
                _pull_active.discard(image)
        if code == 0:
            sse("done", json.dumps({"ok": True, "image": image}))
        else:
            sse("done", json.dumps({"ok": False, "image": image, "reason": reason}))

    # ---- external vulnerability lookup (OSV.dev) ----
    def _advisory(self, qs):
        if not external_lookup_capable():
            self._send(403, json.dumps({"error": "disabled"}))
            return
        vuln_id = (qs.get("id") or [""])[0]
        if not _advisory_id_ok(vuln_id):
            self._send(400, json.dumps({"error": "invalid id"}))
            return
        cache_key = ("advisory", vuln_id)
        cached = _lookup_cache_get(cache_key)
        if cached is not None:
            self._send(200, json.dumps(cached))
            return
        if not _LOOKUP_GATE.acquire(blocking=False):
            self._send(503, json.dumps({"error": "busy"}))
            return
        try:
            vuln = _osv_call("GET", "/v1/vulns/" + urllib.parse.quote(vuln_id, safe=""))
        except _OsvNotFound:
            result = {"id": vuln_id, "found": False, "source": "osv"}
            _lookup_cache_put(cache_key, result)
            self._send(200, json.dumps(result))
            return
        except _OsvOffline:
            self._send(503, json.dumps({"error": "offline"}))
            return
        except _OsvUpstreamError:
            self._send(502, json.dumps({"error": "upstream"}))
            return
        finally:
            _LOOKUP_GATE.release()
        if not isinstance(vuln, dict):
            self._send(502, json.dumps({"error": "upstream"}))
            return
        result = _osv_advisory_view(vuln)
        _lookup_cache_put(cache_key, result)
        self._send(200, json.dumps(result))

    def _package_advisories(self, qs):
        if not external_lookup_capable():
            self._send(403, json.dumps({"error": "disabled"}))
            return
        slug = (qs.get("ecosystem") or [""])[0]
        name = (qs.get("name") or [""])[0]
        version = (qs.get("version") or [""])[0]
        ecosystem = _OSV_ECOSYSTEMS.get(slug)
        if (
            not ecosystem or not name or not version
            or len(name) > 255 or len(version) > 256
            or any(ord(c) < 0x20 for c in name) or any(ord(c) < 0x20 for c in version)
        ):
            self._send(400, json.dumps({"error": "invalid request"}))
            return
        cache_key = ("package", ecosystem, name, version)
        cached = _lookup_cache_get(cache_key)
        if cached is not None:
            self._send(200, json.dumps(cached))
            return
        if not _LOOKUP_GATE.acquire(blocking=False):
            self._send(503, json.dumps({"error": "busy"}))
            return
        try:
            data = _osv_call(
                "POST", "/v1/query",
                {"package": {"name": name, "ecosystem": ecosystem}, "version": version},
            )
        except _OsvNotFound:
            # /v1/query answers "nothing found" with an empty body, not a 404;
            # this branch exists only in case that ever changes upstream.
            data = {}
        except _OsvOffline:
            self._send(503, json.dumps({"error": "offline"}))
            return
        except _OsvUpstreamError:
            self._send(502, json.dumps({"error": "upstream"}))
            return
        finally:
            _LOOKUP_GATE.release()
        if not isinstance(data, dict):
            self._send(502, json.dumps({"error": "upstream"}))
            return
        items = [_osv_advisory_view(v) for v in _dicts(data.get("vulns"))[:MAX_VULN_ROWS]]
        result = {
            "found": bool(items),
            "items": items,
            "truncated": bool(data.get("next_page_token")),
        }
        _lookup_cache_put(cache_key, result)
        self._send(200, json.dumps(result))

    # ---- scan stream (SSE) ----
    def _scan_stream(self, qs):
        def g(k, d=""):
            return (qs.get(k) or [d])[0]

        # Reduced once here to what reaches a scan container (scan_identity),
        # so a scan in this process, in a sibling or through the build broker
        # sees the same name and version, and names its files the same way.
        project, version = scan_identity(qs)
        if not project or not version:
            self._send(400, json.dumps({"error": "project and version required"}))
            return

        source = g("source", "current-dir").strip() or "current-dir"
        # Not an input the form offers: it is what a folder scan turned out to be,
        # recorded in the scan config. A re-scan of one replays the folder, so
        # take it back to the directory input it came from and let the detection
        # below decide again — the folder may have been rebuilt, or cleaned.
        if source == "yocto-build-dir":
            source = "rootfs-dir"
        target = g("target").strip()
        token = g("token").strip()
        # Optional outbound license (--license on the CLI) enabling the
        # license-conflict check. Free text by nature (any SPDX id), so it is
        # bounded here and sanitized again at the docker-run boundary; an empty
        # value simply leaves the check off.
        outbound_license = g("license").strip()[:64]

        # Optional SBOM author (--sbom-author on the CLI): the organisation or
        # person running this scan, recorded on metadata.authors. Free text (a
        # legal entity name), bounded here and sanitized again at the docker-run
        # boundary; an empty value leaves the SBOM without one. The frontend
        # hides this field for ANALYZE, but a direct API call could still send
        # it, so it stays here rather than in a per-mode branch: entrypoint.sh's
        # own docmeta dispatch is what actually excludes ANALYZE.
        sbom_author = _one_line_field(g("sbom_author"), 128)

        # Optional product supplier (--supplier on the CLI), written as
        # "Name <https://...>" or "Name <address@host>" and recorded on
        # metadata.component.supplier. Handled like the SBOM author: one bounded
        # line here, sanitized again at the docker-run boundary, and an empty
        # value writes no supplier. Longer cap than the author, since it
        # carries a URL.
        supplier = _one_line_field(g("supplier"), 256)

        # CycloneDX version of the SBOM (--spec-version on the CLI): 1.6 (the
        # default, also when the field is not sent) or 1.7. Anything else is
        # refused before the stream starts, and the allowlist literal, not the
        # request string, is what reaches the scan environment. The frontend
        # hides the choice for ANALYZE, which converts a document someone else
        # wrote; the value is harmless there.
        spec_version = g("spec_version").strip() or "1.6"
        if spec_version not in _CDX_SPEC_VERSIONS:
            self._send(400, json.dumps(
                {"error": "invalid spec_version (expected 1.6|1.7)"}))
            return
        spec_version = _CDX_SPEC_VERSIONS[_CDX_SPEC_VERSIONS.index(spec_version)]

        # Branch, tag or commit to scan for a git URL (--branch on the CLI).
        # Passed to git as an argument after `--branch`, never through a shell, but
        # a value that starts with '-' or carries '..' is refused all the same.
        git_ref = g("git_ref").strip() if source == "git-url" else ""
        if git_ref and (not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/@+-]{0,199}$", git_ref)
                        or ".." in git_ref):
            self._send(400, json.dumps({"error": "invalid git_ref"}))
            return

        # Which build tool a folder with both pom.xml and build.gradle is built
        # with (--build-tool on the CLI); only these three literals are accepted.
        build_tool = g("build_tool", "auto").strip() or "auto"
        if build_tool not in ("auto", "maven", "gradle"):
            self._send(400, json.dumps(
                {"error": "invalid build_tool: use auto, maven or gradle"}))
            return

        # Paths to leave out of a source scan (--exclude on the CLI), one per line.
        scan_exclude, bad_exclude = parse_scan_exclude(g("exclude"))
        if scan_exclude is None:
            self._send(400, json.dumps({"error": "invalid exclude path: %s" % bad_exclude[:80]}))
            return
        if source not in ("current-dir", "git-url", "zip-upload", "scan-target-src"):
            scan_exclude = []

        # A root filesystem picked with the deep-scan toggle on (source
        # scan-target-src, the form's default) is scanned as a root filesystem,
        # as bomlens.sh scans a folder of this shape unless --as-source is given.
        # A source scan of it finds nothing: its packages are listed in its
        # package database, not in a manifest. "as_source=true" keeps the source
        # scan (the --as-source equivalent). The scan is then recorded as the
        # directory input it ran as, so the recent list and a re-scan name it by
        # what it was. Excludes, the build tool, reachability and deep license
        # do not apply to it, so none is recorded.
        rootfs_rerouted = False
        dropped_source_options = False
        if source == "scan-target-src" and g("as_source") != "true":
            _rf_dir = safe_scan_dir(target)
            if _rf_dir and _is_rootfs_dir(_rf_dir):
                rootfs_rerouted = True
                source = "rootfs-dir"
                dropped_source_options = bool(scan_exclude) or g("reachability") == "true" \
                    or g("deep_license") == "true" or build_tool != "auto"
                scan_exclude = []
                build_tool = "auto"

        # Leave sbom-declared.cdx.json unread (--no-components on the CLI): at
        # the root of a source tree, and at the root of a Yocto build directory,
        # where the web UI reads it in place of --components (see
        # stage_yocto_declaration). A plain boolean; anything but "true" reads it.
        no_components = g("no_components") == "true"

        # Optional AI usage scenario (--usage on the CLI) scoping the model risk
        # assessment. Closed allowlist: an out-of-list value is refused before
        # the stream starts, and the literal REBOUND from _USAGE_CONTEXTS (never
        # the request string) is what reaches the scan environment.
        usage = g("usage").strip()
        if usage:
            if usage not in _USAGE_CONTEXTS:
                self._send(400, json.dumps(
                    {"error": "invalid usage (expected internal|product|"
                              "redistribute|outputs-only)"}))
                return
            usage = _USAGE_CONTEXTS[_USAGE_CONTEXTS.index(usage)]

        # Conformance profile: "" means the caller did not choose one (the
        # per-mode default below applies). An unrecognized value is a client
        # bug, not a reason to fail the scan. Warn and fall back to "", the same
        # rule bomlens.sh applies to an unknown --conformance-profile.
        conformance_profile = g("conformance_profile").strip()
        if conformance_profile and conformance_profile not in _CONFORMANCE_PROFILES:
            print(f"[WARN] conformance_profile '{conformance_profile}' not "
                  f"recognized; using the per-mode default.", file=sys.stderr)
            conformance_profile = ""

        # Report language (--lang on the CLI): which language the pipeline's own
        # generated prose renders in (notice, conformance, security, AI-profile
        # reports; the model/dataset risk assessment's reason sentences). The
        # request decides it, not this server's own locale -- the web UI sends
        # whatever language its shell is currently showing. Anything outside the
        # closed allowlist, or absent, is English; a typo in a query param is
        # not a reason to fail a scan.
        report_lang = g("lang").strip()
        if report_lang not in _REPORT_LANGS:
            report_lang = "en"

        # Per-run output folder OUTPUT_DIR/<run_id>/ (matches bomlens.sh). The
        # default run_id is the {prefix}; with ?timestamp=true the folder name
        # gets a _{YYYYMMDD-HHMMSS} suffix so repeat scans don't overwrite each
        # other. Files inside stay named by the {prefix} (entrypoint.sh uses
        # PROJECT/VERSION), so the folder name and the file prefix can differ.
        prefix = output_prefix(project, version)
        # Claim the folder under the lock and register it in the same breath: a
        # request that only checked would hand the same name to whatever arrived
        # while it was deciding. Released in the `finally` below, on every exit
        # including the client closing the stream mid-scan — a name left behind
        # would push every later scan of that project onto a suffixed folder for
        # the life of the process.
        with _scan_lock:
            run_id = claim_run_id(prefix, _scan_active,
                                  now=client_local_now(g("tz_offset")),
                                  force_suffix=g("timestamp") == "true")
            _scan_active.add(run_id)
            _scan_started[run_id] = {
                "project": project[:120], "version": version[:60],
                "startedAt": int(time.time()),
            }
            # Joinable by another tab (GET /scan-attach) while it runs. A
            # scan of the same id that ended a moment ago is replaced. Whether
            # it asked for deep CVE matching goes along: a joining tab shows
            # that step only then, as the starting tab does.
            _prune_scan_streams()
            broadcast = _ScanBroadcast(
                run_id, dict(_scan_started[run_id], deepCve=g("deep_cve") == "true"))
            _scan_streams[run_id] = broadcast
            if token:
                _active_upload_tokens.add(token)
        scan_claimed = run_id
        # This one scan's id, on its containers' bomlens.scan label.
        scan_id = secrets.token_hex(16)
        # A scan of this name is running again: the record of an earlier cancel
        # of it no longer says anything.
        remove_cancelled_record(run_id)
        # Route through run_dir so the same path-injection barrier the read side
        # uses (scan_id_ok allowlist + realpath boundary) gates makedirs. run_id
        # already derives from the sanitized project/version, but resolving it
        # here keeps the write path traversal-safe and analyzer-visible.
        run_out = run_dir(run_id)
        if run_out is None:
            # Claimed above, so release it here: this path returns before the
            # try/finally that would otherwise do it.
            with _scan_lock:
                _scan_active.discard(scan_claimed)
                _active_upload_tokens.discard(token)
                if _scan_streams.get(run_id) is broadcast:
                    del _scan_streams[run_id]
            self._send(400, json.dumps({"error": "invalid run id"}))
            return
        # Claimed above but the try/finally that normally releases both
        # _scan_active and _active_upload_tokens does not start until the SSE
        # loop below. A client that closes the connection during header write
        # (BrokenPipeError) would otherwise leak the upload token as "active"
        # forever, permanently exempting it from the stale-upload sweep --
        # exactly the abandoned-tab case that sweep exists to catch. So this
        # span gets its own release-then-reraise, same as the run_out is None
        # branch above.
        try:
            os.makedirs(run_out, exist_ok=True)
            # What the folder held before this run (an earlier scan of the same
            # project and version), so a cancel removes only this run's files.
            pre_existing = folder_signature(run_out)
            # The SBOM an earlier run left here, by its bytes: if this run ends
            # without writing its own, that one must not be recorded as this
            # run's (recorded before the done event below).
            _prior_boms = sorted(glob.glob(os.path.join(run_out, "*_bom.json")))
            prior_bom_digest = _sbom_digest(_prior_boms[0]) if _prior_boms else None
            scan_ended = threading.Event()
            watcher_ref = [None]
            cancel_state = {"decided": False, "cancelled": False, "ok": False}

            def decide_cancel(ok_):
                """Fix, once, whether this run was cancelled: it was told to
                stop (a tab cancelled it, or no tab followed it for the grace)
                before it ended, and it did not finish ok. The
                watcher is stopped first, so the closing of the stream that
                follows the done event is never read as a cancel."""
                scan_ended.set()
                w = watcher_ref[0]
                if w is not None and w is not threading.current_thread():
                    w.join(timeout=3)
                if not cancel_state["decided"]:
                    cancel_state["decided"] = True
                    cancel_state["ok"] = bool(ok_)
                    cancel_state["cancelled"] = bool(disconnected[0]) and not ok_
                return cancel_state["cancelled"]

            # What to show as this scan's provenance when `target` cannot say it.
            # An upload arrives as an opaque token, so the name the user picked is
            # only knowable here; a folder scan has no target at all, so name the
            # host folder it was launched from (or the mount it selected). Falls
            # back to empty, which the UI reads as "nothing honest to show".
            source_label = ""
            if token:
                uploaded = resolve_upload(token)
                if uploaded:
                    source_label = os.path.basename(uploaded)
            elif source == "current-dir":
                source_label = os.environ.get("SBOM_UI_HOST_DIR", "")
            elif source in ("rootfs-dir", "scan-target-src"):
                source_label = scan_source_label(source, target)

            # Record how this scan was launched (source + non-secret feature toggles)
            # so the UI can offer "re-scan with the same settings". Saved into the run
            # folder as a dot-prefixed sidecar that stays out of the artifact listing
            # and downloads. Tokens/credentials (token, cred, scanoss_cred, gitToken)
            # are deliberately omitted — never persist secrets here.
            scan_config = {
                "source": source,
                "target": target,
                # What the user actually picked, when `target` cannot say it: the
                # uploaded file's name, or the folder a mounted scan ran against.
                # The Overview prints this as the scan's provenance. Kept out of
                # `target` because "re-scan" refills the form from `target`, and an
                # upload has to be chosen again rather than retyped.
                "sourceLabel": source_label,
                "project": project,
                "version": version,
                "notice": g("notice", "true") == "true",
                "security": g("security", "true") == "true",
                "deepLicense": g("deep_license") == "true",
                "identifyVendored": g("identify_vendored") == "true",
                "matchPartial": g("identify_vendored") == "true" and g("match_partial") == "true",
                # Ask the Hugging Face hub about the models the code references
                # (source scans only; cleared below for any other mode).
                "resolveModels": g("resolve_models") == "true",
                "byteStable": g("byte_stable") == "true",
                "deepCve": g("deep_cve") == "true",
                "reachability": g("reachability") == "true",
                "analyzeCpeIndex": g("analyze_cpe_index") == "true",
                # How a source scan finds its dependencies: "build" never reads a
                # lock file statically, anything else is "auto" (the default).
                "detection": "build" if g("detection") == "build" else "auto",
                "buildTool": build_tool,
                "sbomAuthor": sbom_author,
                "supplier": supplier,
                "specVersion": spec_version,
                "gitRef": git_ref,
                "exclude": scan_exclude,
                "noComponents": no_components,
                # Kept so a re-scan with the same settings keeps the source scan of a
                # root-filesystem-shaped folder.
                "asSource": g("as_source") == "true",
            }
            write_scanmeta(run_out, scan_config)

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
        except Exception:
            with _scan_lock:
                _scan_active.discard(scan_claimed)
                _active_upload_tokens.discard(token)
                if _scan_streams.get(run_id) is broadcast:
                    del _scan_streams[run_id]
            raise

        # Set when the scan is to stop: a tab asked for it (POST /scan-cancel),
        # or no tab has followed it for SCAN_REATTACH_GRACE_SECONDS (the tab
        # that started it closed and none joined). The watcher below sets it, so
        # the scan loop can stop the subprocess instead of running it to the end.
        disconnected = [False]

        # The watcher thread below pings from a second thread, so writes to the
        # stream take turns.
        write_lock = threading.Lock()

        def owner_write(event, payload):
            # Only the tab that started the scan; a failed write means it closed
            # or reloaded, which starts the grace rather than stopping the scan.
            if not broadcast.owner_alive:
                return
            try:
                with write_lock:
                    self.wfile.write(("event: %s\ndata: %s\n\n" % (event, payload)).encode("utf-8"))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ValueError):
                broadcast.owner_gone()

        def sse(event, payload):
            # Kept for a tab that joins later, handed to the ones following it,
            # and written to the tab that started the scan.
            broadcast.publish(event, payload)
            owner_write(event, payload)

        def sse_ping():
            # An SSE comment line: EventSource ignores it, and a write to a
            # closed stream marks the starting tab as gone.
            if not broadcast.owner_alive:
                return
            try:
                with write_lock:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ValueError):
                broadcast.owner_gone()

        # The run id comes first, so the tab can cancel this scan by id and put
        # it in the address for a reload to join again. Not kept for a replay:
        # /scan-attach sends its own.
        owner_write("started", json.dumps(dict(broadcast.info, id=run_id, attached=False, droppedLines=0)))

        def record_outcome(ok_, error_text=None, warnings=None, refused=None, error_code=None):
            """Save how this run ended into the run folder's sidecar, for the
            diagnostics summary (GET /diagnostics). Written from a COPY of
            scan_config: the settings echoed back to the browser (`scanConfig`)
            stay exactly the settings, not the outcome. The error text is
            masked and length-capped here, before it is ever stored."""
            meta = dict(scan_config)
            meta["mode"] = mode
            meta["ok"] = ok_
            if (cancel_state["cancelled"] if cancel_state["decided"]
                    else (disconnected[0] and not ok_)):
                # The client went away before the scan finished.
                meta["cancelled"] = True
            if error_text:
                meta["errorMessage"] = _scrub_error_text(str(error_text))[:_SCAN_ERROR_MAX_CHARS]
            if error_code:
                meta["errorCode"] = error_code
            if warnings:
                meta["warnings"] = warnings
            if refused:
                # Reopens the refusal card (scan_detail) and lists the run.
                meta["declarationRefused"] = refused
            write_scanmeta(run_out, meta)

        def fail(msg, key=None, code=None):
            # `key`, when set, names an i18n key the frontend can show as a
            # friendly headline (msg stays available as the collapsible raw
            # detail); every other caller passes only msg, so `key` is null
            # and the frontend falls back to showing msg exactly as before.
            # `code`, when set, is a machine-readable cause from KNOWN_ERROR_CODES
            # for an app that shows its own guidance; null for every other caller.
            sse("error", json.dumps({"detail": msg, "key": key, "code": code}))
            record_outcome(False, msg, error_code=code)
            sse("done", json.dumps({"ok": False, "id": run_id, "results": list_results(run_id),
                                    "sbom": None, "security": None, "conformance": None,
                                    "code": code}))

        def _deep_cve_route(mode, sibling_extra):
            """Decide how MODE should carry the opt-in deep_cve request, once the
            mode's own dispatch has finished (env["DEEP_CVE"] is already set from
            the request, see below).

            Mirrors the sbom-upload branch's own inline version of this choice:
            in-process when this image already has grype, a sibling on the
            deep-cve image when Docker is reachable, or a reported failure
            otherwise. Returns the `sibling` dict to use (possibly unchanged /
            None), or None to signal that fail() was already called and the
            caller should return immediately.
            """
            if env.get("DEEP_CVE") != "true":
                return None
            if deep_cve_capable():
                return None  # in-process; DEEP_CVE rides the in-process env as-is
            if docker_cli_present() and docker_capable():
                return {"image": DEEP_CVE_IMAGE, **sibling_extra}
            fail("Deep CVE matching requires Docker (to run the deep-cve image) "
                 "or relaunching the UI from the deep-cve image.")
            return "stop"

        # Build the run-scan environment + working dir for the chosen source.
        env = os.environ.copy()
        # The declaration step's inputs come from this request only, never from
        # whatever this server's own environment happens to carry.
        for _dc_name in DECLARED_ENV_NAMES:
            env.pop(_dc_name, None)
        # Set only when this scan took its folder's lock (hold_source_folder).
        env.pop(SOURCE_LOCK_ENV, None)
        # Set only from prepare_guard_state.
        env.pop(GUARD_PREPARED_ENV, None)
        env.pop("BOMLENS_GUARD_PREPARE_ONLY", None)
        # Set only for a scan this server brokers builds for (BuildBroker).
        env.pop(BUILD_BROKER_ENV, None)
        # Settings meant for tests never reach a scan.
        for _test_name in [n for n in env if n.startswith("BOMLENS_TEST_")]:
            env.pop(_test_name)
        env.update({
            # Tells this run's entrypoint.sh it may sweep known-suffix
            # leftovers of an earlier scan of the same project/version before
            # writing its own artifacts (same reasoning as the sibling-
            # container -e flag of the same name above).
            "BOMLENS_ARTIFACT_CLEANUP": "1",
            "PROJECT_NAME": project,
            "PROJECT_VERSION": version,
            "PROJECT_LICENSE": outbound_license,
            "SBOM_AUTHOR": sbom_author,
            "PRODUCT_SUPPLIER": supplier,
            # Allowlisted above. Always set, so an operator's own
            # CYCLONEDX_SPEC_VERSION in this container does not override the
            # version the form shows.
            "CYCLONEDX_SPEC_VERSION": spec_version,
            "REPORT_LANG": report_lang,
            "UPLOAD_ENABLED": "false",
            "HOST_OUTPUT_DIR": run_out,
            # entrypoint.sh's own cdxgen-sibling cancel handler uses the same
            # grace as this server's cancel paths below, so a cancel behaves
            # consistently whether the SSE stream reads it out of run-scan's
            # child (this branch) or a firmware/AI sibling container.
            "BOMLENS_CANCEL_GRACE": str(CANCEL_GRACE_SECONDS),
            # The labels entrypoint.sh puts on its cdxgen sibling, so a cancel
            # or the end of this scan removes that container by label.
            "BOMLENS_OWNER": sibling_owner(),
            "BOMLENS_RUN_ID": run_id,
            "BOMLENS_SCAN_ID": scan_id,
            "GENERATE_NOTICE": "true" if g("notice", "true") == "true" else "false",
            # Go reachability marks rows of the security report, so it turns
            # that report on, as the CLI's --reachability does.
            "GENERATE_SECURITY": "true" if (g("security", "true") == "true"
                                            or g("reachability") == "true") else "false",
            # Go reachability (govulncheck), opt-in: it reads the Go
            # vulnerability database online. entrypoint.sh runs it for SOURCE
            # and BINARY only, so another input simply records it as unused.
            "REACHABILITY": "true" if g("reachability") == "true" else "false",
            # No GENERATE_SPDX: the UI exports SPDX on demand from the results
            # screen (GET /spdx-export) instead of deciding before the scan.
            "GENERATE_REPORT": "true",  # 오픈소스위험분석보고서: default-on (mirrors CLI)
            "DEEP_LICENSE": "true" if g("deep_license") == "true" else "false",
            # Vendored-OSS identification (SCANOSS). SCANOSS_API_URL/KEY, if set in
            # the server's environment, pass through via env.copy() above.
            "IDENTIFY_VENDORED": "true" if g("identify_vendored") == "true" else "false",
            # Partial matches (line fingerprints are sent to the match service),
            # only with the option above; the result is kept for the review page.
            "SCANOSS_SNIPPETS": "true" if (g("identify_vendored") == "true" and g("match_partial") == "true") else "false",
            "BOMLENS_KEEP_MATCHES": "true" if (g("identify_vendored") == "true" and g("match_partial") == "true") else "false",
            # Hub lookup of the models a source scan references (resolve-models.py).
            # Dropped again for every mode but SOURCE once the mode is known.
            "MODEL_RESOLVE": "true" if g("resolve_models") == "true" else "false",
            "BYTE_STABLE": "true" if g("byte_stable") == "true" else "false",
            # CPE index match for a submitted SBOM, opt-in. entrypoint.sh reads it
            # on the ANALYZE path only.
            "ANALYZE_CPE_INDEX": "true" if g("analyze_cpe_index") == "true" else "false",
            # Source scans read a lock file that covers the tree instead of building
            # (entrypoint.sh, DETECTION). "build" is the form's way to turn that off;
            # only these two literals are ever passed on.
            "DETECTION": "build" if g("detection") == "build" else "auto",
            # Maven or Gradle for a folder that has both; validated above, so only
            # one of three literals is ever passed on.
            "BOMLENS_BUILD_TOOL": build_tool,
            # Opt-in deep CVE matching (maven NVD-CPE via grype). Consumed by
            # scan-security.sh in the deep-cve image; a plain boolean from a fixed
            # literal, no user text. SECURITY_NVD_VERIFY stays off (network/NVD key).
            "DEEP_CVE": "true" if g("deep_cve") == "true" else "false",
        })
        # Conformance-threshold overrides (PURL/LICENSE/HASH/FIELD_MIN_PCT): no
        # web form sets these, an operator does, as plain environment variables
        # on this server's own container (see docs/reference/docker-image.md).
        # env.copy() above already carries whatever was set, but unvalidated --
        # re-set each from _pct_env's validated read, and drop it when invalid,
        # so this path and the sibling one (run_sibling_scan) see identically
        # sane input rather than one crashing validate-sbom.sh's jq and the
        # other quietly falling back to a default.
        for _pct_name in _PCT_ENV_NAMES:
            _pct_val = _pct_env(_pct_name)
            if _pct_val is None:
                env.pop(_pct_name, None)
            else:
                env[_pct_name] = str(_pct_val)
        # Allowlisted above (and rebound to the _USAGE_CONTEXTS literal). Set
        # only when given: assess-ai-risk.sh treats the absent var as "no
        # scenario" and reports every binding condition instead.
        if usage:
            env["AI_USAGE_CONTEXT"] = usage
        # Optional SCANOSS token (single-use, stashed via POST /git-cred). Lets a
        # web-UI user supply a SCANOSS key, since the public OSSKB service is
        # suspended. Overrides any key from the server environment, for the scan
        # and for downloading its originals (origin_env).
        scanoss_cred = g("scanoss_cred").strip()
        tok = _GIT_CREDS.pop(scanoss_cred, None) if scanoss_cred else None
        if tok:
            env["SCANOSS_API_KEY"] = tok
        keep_scan_scanoss_key(run_id, tok)
        # A blank key or address is no setting: it is not passed to the scan.
        for _blank in ("SCANOSS_API_KEY", "SCANOSS_API_URL"):
            if _blank in env and not _env_set(_blank, env):
                del env[_blank]
        # Optional upload: push the generated SBOM to Dependency-Track or TRUSCA.
        # The API token is a secret, so it arrives as a single-use credId (stashed
        # via POST /git-cred), never in the scan-stream query string — same as
        # scanoss_cred. The non-secret fields (target, url, project id) are plain
        # params. Upload turns on only when fully specified; a partially-filled
        # form leaves the scan generate-only rather than failing the run. The
        # server URL and token are used for this run only and never persisted.
        upload_target = g("upload_target").strip()
        if upload_target in ("dependency-track", "trusca"):
            upload_url = g("upload_url").strip()
            upload_cred = g("upload_cred").strip()
            api_key = _GIT_CREDS.pop(upload_cred, None) if upload_cred else None
            trusca_pid = g("trusca_project_id").strip()
            if upload_url and api_key and (upload_target != "trusca" or trusca_pid):
                env["UPLOAD_ENABLED"] = "true"
                env["UPLOAD_TARGET"] = upload_target
                env["API_URL"] = upload_url
                env["API_KEY"] = api_key
                if upload_target == "trusca":
                    env["TRUSCA_PROJECT_ID"] = trusca_pid
        cwd = run_out
        cleanup_dir = None
        # The folder an image scan's copy of the image was saved in
        # (save_engine_image), removed when the run ends.
        image_save_dir = [None]
        # The local match engine this scan holds (MatchEngineHold), stopped when the scan ends.
        match_hold = [None]
        mode = None
        # The source folder's lock while this scan holds it (hold_source_folder),
        # freed when the scan ends.
        source_lock_ref = [None]

        def stop_cancelled():
            """End a scan stopped before it started (while it waited for its
            folder, or while its input was prepared): the done event."""
            decide_cancel(False)
            record_outcome(False)
            sse("done", json.dumps({"ok": False, "id": run_id, "results": list_results(run_id),
                                    "sbom": None, "security": None, "conformance": None,
                                    "cancelled": cancel_state["cancelled"]}))

        def prepare_input(op, folder, root, **kw):
            """Extract the uploaded archive (op "extract", "extract-zip") into
            `folder`, or clone the repository (op "clone") into `root`: in a
            container of its own without the engine socket while this server
            holds it (prepare_input_isolated), otherwise here; what an
            extraction or that container left is checked here
            (unsafe_prepared_entry). True when done; otherwise
            the scan has ended (failed, or stopped) and False."""
            def log(ln):
                sse("log", json.dumps(ln))
            isolated = prepare_input_isolated()
            if isolated:
                why = prepare_input_in_sibling(op, folder, log, run_id=run_id,
                                               cancel=lambda: disconnected[0], **kw)
            else:
                try:
                    if op == "clone":
                        clone_repository(kw["clone_url"], root, kw.get("git_ref", ""), log)
                    else:
                        extract_upload_archive(kw["archive"], folder, zip_only=op == "extract-zip")
                    why = None
                except PrepareInputError as exc:
                    why = exc
            # git makes no FIFO or device file, so a clone here is not walked.
            if why is None and (isolated or op != "clone"):
                bad = unsafe_prepared_entry(root, links_allowed=op == "clone")
                if bad is not None:
                    why = PrepareInputError("unsafe entry in %s: %s" % (
                        "repository" if op == "clone" else "archive", bad))
            if why is None:
                return True
            if disconnected[0]:
                stop_cancelled()
            else:
                fail(why.message, why.key)
            return False

        def hold_source_folder(container_dir=None, host_path=None):
            """Wait for and take the lock of the folder the user picked, before
            anything copies or reads it (or of the folder at `host_path`, an
            extracted upload or a clone). The wait is told the way the scanner
            tells it: its [INFO] line in the log and a `waiting` event after it.
            False when the scan was stopped while it waited (the done event has
            then been sent)."""
            def emit(ln):
                sse("log", json.dumps(ln))
                waiting_ = same_folder_wait_event(ln)
                if waiting_ is not None:
                    sse("waiting", json.dumps(waiting_))
            if host_path is None:
                host_path = source_folder_host_path(container_dir)
            held = wait_for_source_lock(host_path, emit, lambda: disconnected[0])
            if held == SOURCE_LOCK_CANCELLED:
                stop_cancelled()
                return False
            if held:
                source_lock_ref[0] = held
                env[SOURCE_LOCK_ENV] = os.path.basename(held)[:-len(".lock")]
            return True

        # When set, run the scan in a SIBLING container (firmware/aibom image)
        # instead of in-process run-scan. dict: {image, upload_file?, model_id?}.
        sibling = None

        # A folder the user pointed at can be a Yocto build directory. Asked here
        # rather than inside each branch so both folder inputs — a directory
        # target and a picked scan-target folder — answer it the same way, and so
        # the answer is known before the per-source dispatch below.
        yocto_dir = None
        if source in ("rootfs-dir", "scan-target-src"):
            _picked = safe_scan_dir(target)
            if _picked and is_yocto_build_dir(_picked):
                yocto_dir = _picked

        # Notice a closed tab within a second even while the scan prints
        # nothing, and, once no tab has followed the scan for the grace (or a
        # tab cancelled it), stop the containers it started
        # (CANCEL_FORCE_SECONDS).
        def _watch_client():
            beats = 0
            while not scan_ended.wait(1.0):
                if disconnected[0]:
                    return
                if broadcast.owner_alive and _peer_closed(self.connection):
                    broadcast.owner_gone()
                if broadcast.should_stop():
                    disconnected[0] = True
                    return
                beats += 1
                if beats % 5 == 0:
                    sse_ping()

        watcher_ref[0] = threading.Thread(target=_watch_client, daemon=True)
        watcher_ref[0].start()

        try:
            if yocto_dir is not None:
                # Analyze what the build published, not the tree it published
                # from: a directory scan of a build directory reports sysroots
                # and native build tools that never ship in the image. Joins the
                # ANALYZE path, so conformance, notice, security and the risk
                # report behave exactly as they do for an uploaded SBOM.
                shown = display_path_of(yocto_dir)
                sse("log", json.dumps("▶ Yocto build directory: %s" % shown))
                candidates = yocto_spdx_candidates(yocto_dir)
                doc = yocto_pick_spdx(candidates)
                if not doc and yocto_manifest_in(yocto_dir):
                    # No SPDX, but a build records what it shipped anyway: the
                    # image package manifest, license.manifest and cve-check's
                    # report. Read those rather than refuse — scanning the build
                    # tree as a directory would report sysroots and native build
                    # tools that never ship in the image.
                    sse("log", json.dumps(
                        "▶ No SPDX in this build; reading the manifests it wrote instead. "
                        "Components and licenses come from the image and license manifests, "
                        "and vulnerabilities from cve-check when the build ran it. For "
                        'CPE-accurate matching, rebuild with INHERIT += "create-spdx-3.0".'))
                    mode = "ANALYZE"
                    env["MODE"] = "ANALYZE"
                    env["YOCTO_BUILD_DIR"] = yocto_dir
                    env["GENERATE_NOTICE"] = "true"
                    env["GENERATE_SECURITY"] = "true"
                    scan_config["source"] = "yocto-build-dir"
                    scan_config["sourceLabel"] = shown
                    write_scanmeta(run_out, scan_config)
                elif not doc:
                    fail("This is a Yocto build directory, but it holds neither an SPDX "
                         "SBOM nor an image package manifest to read. "
                         'Add INHERIT += "create-spdx-3.0" and INHERIT += "vex" to '
                         "conf/local.conf and build the image again — the SBOM then "
                         "appears as tmp/deploy/images/<machine>/<image>.rootfs.spdx.json "
                         "and this folder can be scanned as it is. If the build writes "
                         "its images somewhere else, upload that document with the SBOM "
                         "input instead. Scanning the build tree as a directory is not "
                         "offered as a fallback: it reports sysroots and native build "
                         "tools that never ship in the image.")
                    return
                if doc:
                    if len(candidates) > 1:
                        sse("log", json.dumps(
                            "▶ Several image SBOMs in this build directory — analyzing by SPDX "
                            "version first (3.x carries the installed set and the build's CVE "
                            "verdicts), then by which was written last:"))
                        for cand in candidates:
                            sse("log", json.dumps(
                                "    %s%s" % (os.path.relpath(cand, yocto_dir),
                                              "  <- analyzing this one" if cand == doc else "")))
                    if doc.endswith(".spdx.tar.zst"):
                        sse("log", json.dumps(
                            "▶ SPDX 2.x build: the packages come from inside this archive. "
                            "Vulnerabilities are matched from the CPEs, since only SPDX 3.0 "
                            "records which CVEs a recipe patched — "
                            'INHERIT += "create-spdx-3.0" adds that on 5.0 Scarthgap and later.'))
                    elif is_spdx2_doc(doc):
                        # An SPDX 2.x image document is only an index; its packages are
                        # in the archive beside it, which the parser reads when present.
                        archive = doc[: -len(".spdx.json")] + ".spdx.tar.zst"
                        if os.path.isfile(archive):
                            sse("log", json.dumps(
                                "▶ SPDX 2.x build: the packages come from %s beside the image "
                                "document. Vulnerabilities are matched from the CPEs, since only "
                                "SPDX 3.0 records which CVEs a recipe patched — "
                                'INHERIT += "create-spdx-3.0" adds that.'
                                % os.path.basename(archive)))
                        else:
                            sse("log", json.dumps(
                                "▶ %s is an SPDX 2.x document and the archive holding its packages "
                                "(%s) is not beside it, so expect an almost empty result. Keep the "
                                'two together, or rebuild with INHERIT += "create-spdx-3.0".'
                                % (os.path.basename(doc), os.path.basename(archive))))
                    sse("log", json.dumps("▶ Image SBOM: %s" % os.path.relpath(doc, yocto_dir)))
                    mode = "ANALYZE"
                    env["MODE"] = "ANALYZE"
                    env["ANALYZE_SBOM"] = doc
                    # The SBOM this scan writes is the one checked for
                    # conformance, not the build's document (entrypoint.sh).
                    env["YOCTO_FROM_BUILD"] = "true"
                    # ANALYZE needs license + vulnerability data for the risk report.
                    env["GENERATE_NOTICE"] = "true"
                    env["GENERATE_SECURITY"] = "true"
                    # Record what this turned out to be, so the result page names a
                    # Yocto build rather than a directory scan. `target` keeps the
                    # folder the user picked, which is what "re-scan" replays — the
                    # detection then runs again on the same folder.
                    scan_config["source"] = "yocto-build-dir"
                    scan_config["sourceLabel"] = shown
                    write_scanmeta(run_out, scan_config)
                    # Same opt-in as an uploaded SBOM: the base UI image has no
                    # grype, so deep CVE matching runs in the deep-cve image as a
                    # sibling. Only for a document — the manifest path has no
                    # single file for the deep-cve image and runs without it.
                    if g("deep_cve") == "true" and not deep_cve_capable():
                        if docker_cli_present() and docker_capable():
                            sibling = {"image": DEEP_CVE_IMAGE, "upload_file": doc}
                        else:
                            fail("Deep CVE matching requires Docker (to run the deep-cve "
                                 "image) or relaunching the UI from the deep-cve image."); return

                # Components declared by recipe (bomlens:yocto-recipe): the CLI
                # takes the file with --components, the web UI reads the file of
                # the default name at the root of the picked build directory.
                if no_components:
                    declared_src = declared_source_path(yocto_dir)
                    if declared_src and os.path.lexists(declared_src):
                        sse("log", json.dumps(
                            "▶ sbom-declared.cdx.json at the root of the scanned folder "
                            "is not read (turned off for this scan)."))
                else:
                    staged, why = stage_yocto_declaration(yocto_dir, run_out)
                    if why:
                        fail("sbom-declared.cdx.json at the root of the scanned folder %s, "
                             "so it was not read. Put the file itself there, or turn off "
                             "reading it and scan again." % why)
                        return
                    if staged:
                        sse("log", json.dumps(
                            "▶ Declared components: sbom-declared.cdx.json at the root of "
                            "the scanned folder"))
                        env["DECLARED_COMPONENTS_FILES"] = staged
                        env["DECLARED_COMPONENTS_LABELS"] = DECLARED_YOCTO_LABEL

            elif source == "docker-image":
                if not target:
                    fail("Docker image name required"); return
                # Validate the image reference like every other source validates
                # its target (git URL / model id / rootfs path). TARGET_IMAGE
                # reaches `syft "$TARGET_IMAGE"` in the entrypoint; _REF_RE starts
                # with an alphanumeric, so a leading "-" cannot inject a syft flag.
                if not _valid_image_ref(target):
                    fail("Unsafe or unsupported image reference"); return
                if not docker_capable():
                    fail("Docker socket not mounted (-v /var/run/docker.sock:...)"); return
                mode = "IMAGE"
                env["MODE"] = "IMAGE"
                env["TARGET_IMAGE"] = target

            elif source == "current-dir":
                mode = "SOURCE"
                env["MODE"] = "SOURCE"
                env["SOURCE_ROOT"] = SRC_DIR
                if not hold_source_folder(SRC_DIR):
                    return
                # The launch folder is scanned as source on request, so this one
                # is not switched under the user — but a Yocto build directory
                # scanned as source reads the build tree rather than the image,
                # and saying so beats handing back an inventory of sysroots.
                if is_yocto_build_dir(SRC_DIR):
                    sse("log", json.dumps(
                        "▶ Note: this folder looks like a Yocto build directory. Scanned as "
                        "source it reports the build tree, not what the image ships. To read "
                        "the image SBOM the build published, pick this folder with the "
                        "Directory / rootfs input instead."))

            elif source == "rootfs-dir":
                # Scan an OS rootfs (or any subfolder) under /src — or under an
                # extra --mount scan target — as a directory. The path is
                # validated to stay inside an allowed mount so it can't reach
                # /host-output uploads or container system paths.
                scan_dir = safe_scan_dir(target)
                if not scan_dir:
                    fail("Invalid or out-of-bounds directory path (must be a "
                         "folder inside the current folder or a mounted scan "
                         "target)"); return
                hidden = scan_target_not_visible(scan_dir)
                if hidden:
                    fail(hidden, code="SCAN_TARGET_NOT_VISIBLE"); return
                mode = "ROOTFS"
                env["MODE"] = "ROOTFS"
                env["TARGET_DIR"] = scan_dir
                if rootfs_rerouted:
                    sse("log", json.dumps(
                        "▶ Note: this folder is a root filesystem, so it is scanned as a root "
                        "filesystem scan. 'Resolve transitive dependencies' does not apply to it."))
                    if dropped_source_options:
                        sse("log", json.dumps(
                            "▶ Excludes, the build tool, reachability and deep license do not "
                            "apply to a root filesystem scan and were not used."))
                # A root filesystem with no apk, dpkg or rpm database has no
                # package list to read: the firmware image identifies its
                # binaries by signature instead when it is here (route_rootfs_without_db
                # in bomlens.sh), else the scan goes on as ROOTFS with a warning.
                if not has_package_db(scan_dir) and _is_rootfs_dir(scan_dir):
                    fw_ready = firmware_capable()
                    if not fw_ready and firmware_image_present():
                        fw_ready = True
                        sibling = {"image": FIRMWARE_IMAGE, "upload_file": scan_dir}
                    if fw_ready:
                        sse("log", json.dumps(
                            "▶ This root filesystem has no package database (apk/dpkg/rpm); "
                            "identifying its binaries by signature with the firmware image."))
                        mode = "FIRMWARE"
                        env["MODE"] = "FIRMWARE"
                        env.pop("TARGET_DIR", None)
                        env["TARGET_FILE"] = scan_dir
                        if g("deep_cve") == "true":
                            sse("log", json.dumps(
                                "▶ Deep CVE matching does not apply to a firmware scan, so it "
                                "was not used."))
                    else:
                        sse("log", json.dumps(
                            "[WARN] This root filesystem has no package database (apk/dpkg/rpm), "
                            "so there is no installed-package list to read. To identify its "
                            "binaries by signature, get the firmware image: docker pull %s "
                            "and scan again." % FIRMWARE_IMAGE))

            elif source == "scan-target-src":
                # Deep source scan of a picked folder (desktop "Add folder…"): the
                # transitive-resolution path — same cdxgen build as current-dir —
                # for a read-only scan-target mount. The folder is validated to a
                # picked scan root, then cloned into a writable tree under
                # OUTPUT_DIR so build-prep can install/write; SOURCE_ROOT_HOST is
                # filled below (the copy is under a mount we own), which is the
                # signal the entrypoint needs to run cdxgen instead of shallow syft.
                scan_dir = safe_scan_dir(target)
                if not scan_dir:
                    fail("Invalid or out-of-bounds directory path (must be a "
                         "picked scan-target folder)"); return
                # Only the folder the user chose is copied: picking a sub-folder
                # of an added folder must not pull in its siblings. The copy
                # source is looked up inside the registered root by listing it
                # (find_scan_entry), so it comes from the filesystem and not from
                # the request, and copy_scan_target_tree checks containment again
                # at the sink.
                found = deep_copy_source(scan_dir)
                if found is None:
                    fail("Deep source scan is only available for an added folder "
                         "or a sub-folder of the current folder (the current folder "
                         "itself already scans deep)."); return
                copy_src, rel_dir = found
                hidden = scan_target_not_visible(scan_dir)
                if hidden:
                    fail(hidden, code="SCAN_TARGET_NOT_VISIBLE"); return
                # The user's own folder is locked before it is copied, so the copy
                # never takes in another scan's working files.
                if not hold_source_folder(scan_dir):
                    return
                cleanup_dir = new_source_copy_dir()
                sse("log", json.dumps("▶ Preparing a writable copy of %s ..."
                                      % os.path.basename(copy_src.rstrip("/"))))
                try:
                    copy_scan_target_tree(copy_src, cleanup_dir)
                except (OSError, shutil.Error) as exc:
                    fail("could not prepare the folder for a deep scan: %s" % exc)
                    return
                mode = "SOURCE"
                env["MODE"] = "SOURCE"
                # A wrapping directory is only unwrapped for the whole added
                # folder; a sub-folder the user chose is the project root as is.
                if rel_dir == ".":
                    env["SOURCE_ROOT"] = scan_root_of(cleanup_dir)
                else:
                    env["SOURCE_ROOT"] = cleanup_dir
                hint = nested_rootfs_hint(copy_src)
                if hint:
                    env["NESTED_ROOTFS_HINT"] = hint

            elif source == "git-url":
                if not target:
                    fail("Git URL required"); return
                if not re.match(r"^(https?://|git@|ssh://git@|file://)[A-Za-z0-9._~:@/+-]+$", target) \
                        or ".." in target or " " in target:
                    fail("Unsafe or unsupported git URL"); return
                if not shutil.which("git"):
                    fail("git not available in this image"); return
                # Optional private-repo token (single-use, via POST /git-cred).
                # Injected into the clone URL only; the log shows the bare URL.
                clone_url = target
                cred = g("cred").strip()
                if cred:
                    tok = _GIT_CREDS.pop(cred, None)
                    if tok and target.startswith("https://"):
                        clone_url = "https://x-access-token:%s@%s" % (tok, target[len("https://"):])
                cleanup_dir = os.path.join(UPLOAD_DIR, "git-" + secrets.token_hex(8))
                os.makedirs(cleanup_dir, exist_ok=True)
                # This dir's name shape (git-<16 hex>) is exactly what the
                # stale-upload sweep also targets under UPLOAD_DIR; without
                # this it has no exemption, so a clone that runs longer than
                # SBOM_UPLOAD_TTL_HOURS gets its whole source tree deleted by
                # a /scans poll while the scan is still reading it.
                with _scan_lock:
                    _active_upload_tokens.add(os.path.basename(cleanup_dir))
                clone_dest = os.path.join(cleanup_dir, "repo")
                sse("log", json.dumps("▶ Cloning %s%s ..." % (target, " (ref: %s)" % git_ref if git_ref else "")))
                # A file:// repository is given to the clone's container read-only.
                if not prepare_input("clone", cleanup_dir, clone_dest, clone_url=clone_url, git_ref=git_ref,
                                     repo_dir=(target[len("file://"):].rstrip("/") or "/")
                                     if target.startswith("file://") else None):
                    return
                # The scan root is never a link. A clone whose only entry is a link
                # out of it is refused, as such a link in an archive is (below);
                # other links out of it stay in the tree and are named once.
                _bad_link = unsafe_top_level_link(clone_dest)
                if os.path.islink(clone_dest) or _bad_link is not None:
                    fail("unsafe link in repository: %s" % (_bad_link or "repo")); return
                _out_links = unsafe_top_level_links(clone_dest)
                if _out_links:
                    sse("log", json.dumps("[WARN] The repository holds links that lead out of it "
                                          "(not used as the scan folder): %s" % ", ".join(repr(n) for n in _out_links[:20])))
                mode = "SOURCE"
                env["MODE"] = "SOURCE"
                env["SOURCE_ROOT"] = scan_root_of(clone_dest)

            elif source == "zip-upload":
                up = resolve_upload(token)
                if not up:
                    fail("uploaded archive not found (re-upload)"); return
                cleanup_dir = os.path.join(os.path.dirname(up), "extracted")
                os.makedirs(cleanup_dir, exist_ok=True)
                sse("log", json.dumps("▶ Extracting %s ..." % os.path.basename(up)))
                if not prepare_input("extract", cleanup_dir, cleanup_dir, archive=up):
                    return
                mode = "SOURCE"
                env["MODE"] = "SOURCE"
                env["SOURCE_ROOT"] = scan_root_of(cleanup_dir)

            elif source == "package-upload":
                # A build artifact rather than source: the case where a supplier
                # ships a jar or a package instead of the tree it was built from.
                up = resolve_upload(token)
                if not up:
                    fail("uploaded package not found (re-upload)"); return
                if up.lower().endswith(".whl"):
                    # A wheel carries no manifest syft can read from the file
                    # itself; unpacked, its dist-info is an ordinary directory
                    # scan. It is a zip, so the existing traversal-guarded
                    # extractor applies unchanged.
                    cleanup_dir = os.path.join(os.path.dirname(up), "extracted")
                    os.makedirs(cleanup_dir, exist_ok=True)
                    sse("log", json.dumps("▶ Extracting %s ..." % os.path.basename(up)))
                    if not prepare_input("extract-zip", cleanup_dir, cleanup_dir, archive=up):
                        return
                    mode = "ROOTFS"
                    env["MODE"] = "ROOTFS"
                    env["TARGET_DIR"] = cleanup_dir
                elif up.lower().endswith((".exe", ".msi", ".dmg")):
                    # An installer read as a single file yields almost nothing:
                    # what it carries is inside. Unpacking is the firmware path,
                    # so route it there — in this image when the tools are built
                    # in, otherwise as a sibling container. When neither is
                    # available, fall back to reading the file and say so, rather
                    # than returning a near-empty result as if it were the answer.
                    if firmware_usable():
                        mode = "FIRMWARE"
                        env["MODE"] = "FIRMWARE"
                        env["TARGET_FILE"] = up
                    else:
                        mode = "BINARY"
                        env["MODE"] = "BINARY"
                        env["TARGET_FILE"] = up
                        sse("log", json.dumps(
                            "▶ %s is a packaged installer. It was read as a single file "
                            "without unpacking, so only components with a version string in "
                            "the outer file can be found. Unpacking needs Docker and the "
                            "firmware image." % os.path.basename(up)))
                else:
                    mode = "BINARY"
                    env["MODE"] = "BINARY"
                    env["TARGET_FILE"] = up

            elif source == "sbom-upload":
                up = resolve_upload(token)
                if not up:
                    fail("uploaded SBOM not found (re-upload)"); return
                mode = "ANALYZE"
                env["MODE"] = "ANALYZE"
                env["ANALYZE_SBOM"] = up
                # ANALYZE needs license + vulnerability data for the risk report.
                env["GENERATE_NOTICE"] = "true"
                env["GENERATE_SECURITY"] = "true"
                # Opt-in deep CVE matching: the base UI image has no grype, so run
                # the analysis in the deep-cve image (in-process only if this image
                # already has grype). DEEP_CVE is forwarded via env (set above).
                if g("deep_cve") == "true":
                    if deep_cve_capable():
                        pass  # in-process (UI launched from the deep-cve image)
                    elif docker_cli_present() and docker_capable():
                        sibling = {"image": DEEP_CVE_IMAGE, "upload_file": up}
                    else:
                        fail("Deep CVE matching requires Docker (to run the deep-cve "
                             "image) or relaunching the UI from the deep-cve image."); return

            elif source == "firmware-upload":
                up = resolve_upload(token)
                if not up:
                    fail("uploaded firmware not found (re-upload)"); return
                mode = "FIRMWARE"
                env["MODE"] = "FIRMWARE"
                env["TARGET_FILE"] = up
                # An older frontend may still send includeOsv; it is accepted
                # and ignored (the firmware CVE check no longer has an online
                # source to turn on).
                if firmware_capable():
                    # Tools are in THIS image (UI launched from the firmware image):
                    # run in-process exactly as before.
                    pass
                elif docker_cli_present() and docker_capable():
                    # Permissive-only base UI image: hand the GPL-isolated firmware
                    # image the job as a sibling container. It reads the upload in place
                    # via --volumes-from (up is a container path under UPLOAD_DIR), so no
                    # host path is needed.
                    sibling = {"image": FIRMWARE_IMAGE, "upload_file": up}
                else:
                    fail("Firmware analysis requires Docker (to run the firmware image) "
                         "or relaunching the UI from the firmware image."); return

            elif source == "model-upload":
                # An AI model file the user uploaded. Read from its own header by
                # a stdlib script in THIS image: no HuggingFace account, no
                # network, and no sibling container — which is why, unlike
                # ai-model below, there is no capability gate here.
                up = resolve_upload(token)
                if not up:
                    fail("uploaded model file not found (re-upload)"); return
                mode = "MODELFILE"
                env["MODE"] = "MODELFILE"
                env["TARGET_FILE"] = up

            elif source == "ai-declare":
                # A model described from its publisher's declaration alone. The
                # declaration is checked against the SBOM it will produce (built
                # offline, ids only) before the scan starts, so a refusal is
                # answered here with its reasons rather than as a draft later.
                # Runs in THIS image: stdlib scripts and public hub reads only.
                if not ai_declare_usable():
                    fail("Describing a model from its declaration is not available in this image."); return
                up = resolve_upload(token)
                if not up:
                    fail("uploaded declaration not found (re-upload)"); return
                reasons = _declaration_refusal(up, project, version)
                if reasons:
                    fail("The AI declaration was refused: " + "; ".join(reasons[:5])); return
                mode = "AIDECLARE"
                env["MODE"] = "AIDECLARE"
                env["AI_DECLARATION_FILE"] = up

            elif source == "ai-model":
                # One field takes both AI inputs a person is handed a link to: a
                # HuggingFace model id, or a published research dataset on
                # Figshare. Which path runs is decided by the reference, the same
                # rule bomlens.sh applies, so the CLI and the UI never disagree
                # about what a given string means.
                if not target:
                    fail("HuggingFace model id (owner/name) or Figshare item required"); return
                is_dataset, ds_ref = hf_dataset_ref(target)
                if is_dataset:
                    # A HuggingFace dataset is read by one stdlib script in THIS
                    # image, like a Figshare item: no Docker, no generator image.
                    if not ds_ref:
                        fail("Unsupported HuggingFace dataset reference (give datasets/<owner>/<name> "
                             "or https://huggingface.co/datasets/<owner>/<name>)"); return
                    mode = "DATASET"
                    env["MODE"] = "DATASET"
                    env["DATASET_REF"] = ds_ref
                elif "figshare" in target.lower():
                    # A Figshare item is read by one stdlib script in THIS image
                    # against a public endpoint, so unlike the model path it needs
                    # neither Docker nor the generator image. The charset is wider
                    # than a model id (it is a URL or a DOI) and still bounded: no
                    # whitespace, no shell bytes, no leading dash.
                    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._:/~-]{0,300}$", target):
                        fail("Unsupported Figshare reference (give the item URL, its DOI, "
                             "or the item number)"); return
                    mode = "DATASET"
                    env["MODE"] = "DATASET"
                    env["DATASET_REF"] = target
                else:
                    # owner/name (optional owner), HuggingFace charset only; no traversal.
                    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)?$", target):
                        fail("Unsupported model id (expected owner/name)"); return
                    mode = "AIBOM"
                    env["MODE"] = "AIBOM"
                    env["MODEL_ID"] = target
                    if aibom_capable():
                        pass  # in-process (UI launched from the aibom image)
                    elif docker_cli_present() and docker_capable():
                        # Heavy aibom image runs as a sibling; needs only outbound net.
                        sibling = {"image": AIBOM_IMAGE, "model_id": target}
                    else:
                        fail("AI-model SBOM generation requires Docker (to run the AIBOM image) "
                             "or relaunching the UI from the AIBOM image."); return

            else:
                fail("unknown input type: %s" % source[:40]); return

            # Leave the excluded paths out. A clone, an extracted archive and a
            # picked-folder copy belong to this scan, so the paths are deleted from
            # them. The launch folder is the user's own: it is copied without them.
            if scan_exclude and env.get("MODE") == "SOURCE" and env.get("SOURCE_ROOT"):
                if source == "current-dir":
                    cleanup_dir = new_source_copy_dir()
                    sse("log", json.dumps("▶ Copying the folder without %d excluded path(s) ..." % len(scan_exclude)))
                    try:
                        gone = copy_tree_without(env["SOURCE_ROOT"], cleanup_dir, scan_exclude)
                    except (OSError, shutil.Error) as exc:
                        fail("could not prepare the folder for --exclude: %s" % exc)
                        return
                    env["SOURCE_ROOT"] = cleanup_dir
                else:
                    gone = prune_scan_tree(env["SOURCE_ROOT"], scan_exclude)
                for e in gone:
                    sse("log", json.dumps("▶ Exclude path not found, ignored: %s" % e))
                sse("log", json.dumps("▶ Excluded %d path(s) from the scan" % (len(scan_exclude) - len(gone))))

            # For a source scan, hand the entrypoint the HOST path of the scanned
            # tree so it can run a cdxgen language image as a sibling container
            # (transitive resolution). Empty -> entrypoint falls back to syft.
            if env.get("MODE") == "SOURCE" and env.get("SOURCE_ROOT"):
                host_root = host_path_of(env["SOURCE_ROOT"])
                if host_root:
                    env["SOURCE_ROOT_HOST"] = host_root

            # An Android (Gradle) source needs the Android SDK image to resolve its
            # transitive dependencies; without it the scan would fall back to a
            # read that finds no components. Note the condition differs from the
            # pipeline's own check: this runs whenever the server can reach Docker
            # (docker_capable), while entrypoint.sh skips its Android check and
            # falls back to syft when SOURCE_ROOT_HOST is empty. When the host
            # path is unknown the pipeline would not have stopped, so stopping
            # here is the stricter answer; it never contradicts a later result,
            # because no scan has run yet. Stop here with a structured answer the
            # UI can act on (build the image after the user accepts the terms)
            # instead of starting a scan that cannot do its job. The pipeline raises
            # the same code from its own check for runs that do not come through here.
            # With the build broker (SOURCE_BROKER_ENV) this server does not
            # read the tree: the scan container's own check stops the scan
            # with the same code, and the answer below is made from its log
            # (android_missing_answer). When the broker cannot be used the
            # reason is logged here and the scan runs as before.
            broker_plan = False
            if env.get("MODE") == "SOURCE" and source_broker_wanted():
                _bwhy = source_broker_problem(
                    env, own_image=not (env.get("DEEP_CVE") == "true" and not deep_cve_capable()))
                if _bwhy is None:
                    broker_plan = True
                else:
                    sse("log", json.dumps("[INFO] The build broker is not used for this scan (%s); "
                                          "it runs as before." % _bwhy))
            if (env.get("MODE") == "SOURCE" and env.get("SOURCE_ROOT") and docker_capable()
                    and not engine_open_to_containers() and not broker_plan):
                _api = detect_android_source(env["SOURCE_ROOT"])
                _img = android_image_ref(_api) if _api is not None else None
                _answer = android_missing_answer(_api) if _img else None
                if _answer and not _sibling_image_present(_img):
                    _msg = _answer["detail"]
                    sse("error", json.dumps(_answer))
                    record_outcome(False, _msg, error_code=ANDROID_ERROR_CODE)
                    sse("done", json.dumps({"ok": False, "id": run_id, "results": list_results(run_id),
                                            "sbom": None, "security": None, "conformance": None,
                                            "code": ANDROID_ERROR_CODE}))
                    return

            # The model lookup belongs to the source scan only: any other mode
            # neither passes the flag nor records the setting as on.
            if env.get("MODE") != "SOURCE":
                env["MODEL_RESOLVE"] = "false"
                scan_config["resolveModels"] = False

            # Opt-in deep CVE matching on the base-image scan modes (SOURCE, IMAGE,
            # ROOTFS, BINARY). FIRMWARE and AIBOM already routed (or refused) their
            # own DEEP_CVE request above, in their own branch, alongside their own
            # tool-isolation sibling decision — they never reach here still unset.
            # ANALYZE (sbom-upload / a Yocto manifest) makes the same choice inline
            # in its own branch, before `sibling` may already carry that image.
            if sibling is None and mode == "SOURCE":
                route = _deep_cve_route("SOURCE", {"source_root": env.get("SOURCE_ROOT")})
                if route == "stop":
                    return
                if route:
                    sibling = route
                    sibling["broker"] = broker_plan
            elif sibling is None and mode == "IMAGE":
                route = _deep_cve_route("IMAGE", {"target_image": env.get("TARGET_IMAGE")})
                if route == "stop":
                    return
                if route:
                    sibling = route
            elif sibling is None and mode == "ROOTFS":
                route = _deep_cve_route("ROOTFS", {"target_dir": env.get("TARGET_DIR")})
                if route == "stop":
                    return
                if route:
                    sibling = route
            elif sibling is None and mode == "BINARY":
                route = _deep_cve_route("BINARY", {"upload_file": env.get("TARGET_FILE")})
                if route == "stop":
                    return
                if route:
                    sibling = route

            # No scan container is started while the engine is reached over
            # plain TCP (engine_open_to_containers): it could reach the engine
            # too. Checked before any docker command of this scan, so this is
            # the reason given even when the engine cannot be reached. A scan
            # that needs its own container stops. A source scan reads the
            # manifests and lock files without the build container, as it does
            # without the socket: the entrypoint starts none (nor the leftover
            # cleanup one) when SOURCE_ROOT_HOST is empty. An image scan stays
            # here (below).
            pre_warnings = []
            if engine_open_to_containers():
                if sibling is not None or (mode in _ISOLATED_MODES and engine_socket_held()):
                    fail(_OPEN_ENGINE_REFUSAL % mode.lower())
                    return
                if mode == "SOURCE" and env.pop("SOURCE_ROOT_HOST", None) and docker_capable():
                    pre_warnings.append(_OPEN_ENGINE_SOURCE_WARNING)
                    sse("log", json.dumps(_OPEN_ENGINE_SOURCE_WARNING))
            # A scan that reads a handed-in file or folder does not run in this
            # container while it holds the engine socket: it runs in a sibling
            # without it (isolated_scan_sibling), from this container's own image
            # unless the mode already chose one above. Without the socket it runs
            # here as before.
            # A source scan with the build broker runs in a sibling from this
            # container's own image with no socket (run_sibling_scan's broker).
            if sibling is None and mode == "SOURCE" and broker_plan:
                sibling, why = isolated_scan_sibling("SOURCE", env)
                if sibling is None:
                    sse("log", json.dumps("[INFO] The build broker is not used for this scan (%s); "
                                          "it runs as before." % why))
            if sibling is None and mode in _ISOLATED_MODES and engine_socket_held():
                if not docker_cli_present():
                    fail("This web UI can reach the Docker engine but has no docker command to "
                         "start the separate container this %s scan runs in, so it is not "
                         "started. Use a BomLens image (it has the docker command), or start "
                         "the web UI without the Docker socket and DOCKER_HOST." % mode.lower())
                    return
                sibling, why = isolated_scan_sibling(mode, env)
                if sibling is None:
                    fail(why); return
            # An image scan runs in the same kind of sibling, from this
            # container's own image: a target the scanner tools read without
            # the engine (a saved image, or registry:<name>, _sibling_needs_engine)
            # as it is, and a plain name or docker: from a copy this server
            # saves from the engine when the scan starts (save_engine_image,
            # below). Other schemes (podman:, containerd:, ...) stay here, and
            # so does any image scan while the engine is reached over plain
            # TCP (engine_open_to_containers), as before.
            _img_target = env.get("TARGET_IMAGE")
            if (sibling is None and mode == "IMAGE" and engine_socket_held()
                    and (not _sibling_needs_engine("IMAGE", _img_target)
                         or image_saved_from_engine(_img_target))
                    and not engine_open_to_containers()):
                if not docker_cli_present():
                    fail("This web UI can reach the Docker engine but has no docker command to "
                         "start the separate container this image scan runs in, so it is not "
                         "started. Use a BomLens image (it has the docker command).")
                    return
                sibling, why = isolated_scan_sibling("IMAGE", env)
                if sibling is None:
                    fail(why); return
                if _sibling_needs_engine("IMAGE", _img_target):
                    sibling["save_image"] = True
            # A scan that stays in this container and does not use the engine
            # (anything but SOURCE and IMAGE) is not told where the engine is.
            if sibling is None and mode not in ("SOURCE", "IMAGE"):
                for _engine_name in _ENGINE_ENV_NAMES:
                    env.pop(_engine_name, None)

            # --no-components: the entrypoint leaves the source tree's own
            # sbom-declared.cdx.json unread. A source scan only; a Yocto build
            # directory was handled where it was detected.
            if no_components and mode == "SOURCE":
                env["DECLARED_COMPONENTS_SKIP"] = "1"

            # Conformance profile the scan actually runs with: the user's explicit
            # choice if they made one, otherwise skt-submission for a document
            # under review (ANALYZE) and default for everything that generates one.
            env["CONFORMANCE_PROFILE"] = conformance_profile or (
                "skt-submission" if mode == "ANALYZE" else "default")
            scan_config["conformanceProfile"] = env["CONFORMANCE_PROFILE"]
            write_scanmeta(run_out, scan_config)

            # A refused SBOM left by an earlier run of this folder would read as
            # this run's refusal if this one failed before the entrypoint's own
            # sweep (a sibling that never started, say). Only this run's counts.
            for _stale in glob.glob(os.path.join(run_out, "*_bom.refused.json")):
                try:
                    os.remove(_stale)
                except OSError:
                    pass

            sse("log", json.dumps("▶ Starting %s scan: %s %s" % (mode.lower(), project, version)))
            ok = False
            # scan-nvd-cpe.py's deep-cve NVD verification marker (see
            # _emit_or_log) becomes a `deepcve` progress event in any mode. A
            # sibling image pull reports `pull` progress, the same shape as the
            # pre-pull endpoint.
            on_pull_progress = lambda snap: sse("progress", json.dumps(snap))
            on_deepcve_progress = lambda p: sse("progress", json.dumps({"phase": "deepcve", "percent": p}))
            # Warnings the scan emitted, kept for the result screen. The log
            # itself is streamed and never stored, so a scan re-opened later had
            # no way to say that it had warned about anything — and these are
            # exactly the lines that decide how far to trust the numbers
            # ("no package manifest detected", "0 components", a sparse-result
            # notice for C/C++ or Swift). Deduplicated and capped: a repeated
            # line says nothing more the second time.
            scan_warnings = list(pre_warnings)
            # Tracks this run's [ERROR] block(s), for errorMessage on the done
            # event below when the run fails with no other classification
            # (error_sent stays False): see _ScanErrorTracker.
            error_tracker = _ScanErrorTracker()
            error_sent = False
            error_detail = None
            # The reasons the declaration step gave for refusing a declaration
            # file, for the failed-scan card (see declarationRefused below).
            declared_reasons = []

            # The Android SDK image the scan's own check found missing.
            android_missing = [None]

            def note_log(ln):
                if isinstance(ln, str) and android_missing[0] is None:
                    _am = _ANDROID_MISSING_LINE_RE.search(ln)
                    if _am:
                        android_missing[0] = _am.group(1)
                reason = declared_refusal_reason(ln)
                if (reason and reason not in declared_reasons
                        and len(declared_reasons) < MAX_DECLARED_REASONS):
                    declared_reasons.append(reason)
                if isinstance(ln, str) and ln.lstrip().startswith("[WARN]"):
                    text = _mask_credentials(ln.strip())
                    if _SAME_FOLDER_SCAN_RE.search(text):
                        # A code the screen can show in the reader's language.
                        text = "SAME_FOLDER_SCAN_RUNNING: " + text
                    if text not in scan_warnings and len(scan_warnings) < MAX_SCAN_WARNINGS:
                        scan_warnings.append(text)
                error_tracker.feed(ln)
                # Credential-shaped text is masked before it reaches the browser
                # (and so the copy-log button); digests and checksums are kept.
                sse("log", json.dumps(_mask_credentials(ln) if isinstance(ln, str) else ln))
                # The scan waits for another scan of the same folder, or that
                # wait has ended: the running view says so, after the line.
                waiting = same_folder_wait_event(ln)
                if waiting is not None:
                    sse("waiting", json.dumps(waiting))
            # Every SOURCE scan that can start a build container holds its
            # folder's lock from here (a picked folder's was taken before it
            # was copied), and what an earlier, interrupted scan of the folder
            # left is dealt with before the scan starts (prepare_guard_state).
            if env.get("MODE") == "SOURCE" and env.get("SOURCE_ROOT") and env.get("SOURCE_ROOT_HOST"):
                if not source_lock_ref[0] and not hold_source_folder(host_path=env["SOURCE_ROOT_HOST"]):
                    return
                if source_lock_ref[0] and not prepare_guard_state(env, note_log, lambda: disconnected[0]):
                    stop_cancelled()
                    return
                if cleanup_dir and (os.path.realpath(env["SOURCE_ROOT"]) + os.sep).startswith(
                        os.path.realpath(cleanup_dir) + os.sep):
                    # A tree made for this scan and removed after it: the scan
                    # writes no record (GUARD_NO_RECORD), so none is left behind.
                    env[GUARD_PREPARED_ENV] = GUARD_NO_RECORD
            if (sibling is not None and env.get("MODE") == "SOURCE" and sibling.get("source_root")
                    and not sibling.get("own_image")
                    and env.get("DEEP_LICENSE") == "true" and deep_license_capable()):
                # Deep license with deep CVE on a source tree: the sibling runs
                # on the deep-cve image, which has grype but not scancode, so
                # the licence scan runs here first (this image has scancode)
                # and the sibling records it from the exit code, as the CLI does.
                # A sibling from this image (the build broker) has scancode
                # and runs it itself, as the scan here would.
                run_deep_license_first(sibling["source_root"], run_out, project, version,
                                       env, note_log, cancel=lambda: disconnected[0],
                                       heartbeat=sse_ping)
            # Vendored identification without an address or a key: the installed match database in an
            # engine of its own. The process that identifies joins its network (this container, or the
            # sibling through --network).
            if mode == "SOURCE" and env.get("IDENTIFY_VENDORED") == "true":
                _engine_setting = match_engine_setting()
                if _engine_setting is None:
                    fail("BOMLENS_MATCH_ENGINE=%s is not a valid value. Leave it unset to use an installed match "
                         "database, or set it to off to never start the local engine."
                         % os.environ.get("BOMLENS_MATCH_ENGINE", ""))
                    return
                _engine_scope = match_engine_scope()
                if (_engine_setting == "" and _engine_scope != "none" and not _env_set("SCANOSS_API_URL")
                        and not _env_set("SCANOSS_API_KEY") and not tok):
                    def start_match_engine():
                        if _engine_scope == "run" and not _self_container_id():
                            # This container's id is unknown, so it cannot own an engine: the database decides.
                            _engine_doc = match_engine_lookup()
                            if _engine_doc["state"] == "local":
                                _engine_doc = {"state": "unavailable", "why": "this container's id could not be read"}
                            if _engine_doc["state"] == "unavailable":
                                _engine_doc["messages"] = [
                                    "[vendored] WARN: the local match engine is not available (%s); vendored "
                                    "identification will not be done in this scan." % _engine_doc["why"]]
                        elif _engine_scope == "tcp":
                            # No engine container is started over plain TCP. Without an installed
                            # database nothing changes; with one, the scan does not go to the public service.
                            _engine_doc = match_engine_lookup()
                            if _engine_doc["state"] == "unavailable":
                                _engine_doc["messages"] = [
                                    "[vendored] WARN: the local match engine is not available (%s); vendored "
                                    "identification will not be done in this scan." % _engine_doc["why"]]
                        else:
                            match_hold[0] = MatchEngineHold(
                                _own_image_ref() or SCANNER_IMAGE, None if sibling is not None else _self_container_id(),
                                env.get("SCANOSS_SNIPPETS") == "true")
                            _engine_doc = match_hold[0].wait_ready(lambda: disconnected[0])
                        _engine_lines, _engine_record = match_engine_apply(env, _engine_doc, sibling is not None)
                        for _engine_line in _engine_lines:
                            note_log(_engine_line)
                        if _engine_doc.get("state") in ("local", "unavailable", "none", "unsupported"):
                            scan_config["matchSource"] = _engine_record
                            write_scanmeta(run_out, scan_config)
                    engine_env = {k: env.get(k) for k in MATCH_ENGINE_ENV}
                    start_match_engine()
            saved_image = None
            if sibling is not None and sibling.get("save_image") and not disconnected[0]:
                # A plain name or docker: reference: saved from the engine for
                # the sibling, which has no socket. The folder is removed when
                # the run ends (the finally below), a failed save leaves none.
                saved_image, why = save_engine_image(
                    env["TARGET_IMAGE"], run_id, note_log, on_progress=on_pull_progress,
                    cancel=lambda: disconnected[0])
                if saved_image is not None:
                    image_save_dir[0] = saved_image["dir"]
                elif why and not disconnected[0]:
                    error_sent = True
                    error_detail = why
                    note_log("[ERROR] " + why)
                    sse("error", json.dumps({"detail": why, "key": None}))
            if sibling is not None and (disconnected[0] or (sibling.get("save_image") and saved_image is None)):
                # Cancelled during the licence scan or the image save, or the
                # image could not be saved: the sibling is not started.
                ok = False
            elif sibling is not None:
                # A dedicated image (firmware, AI, deep CVE), or this container's
                # own image for a scan kept off the engine socket
                # (isolated_scan_sibling), as a sibling container. It does
                # the full pipeline and writes artifacts into our run_out folder
                # (shared via --volumes-from) — so the summary below reads them
                # just like an in-process scan.
                rc = run_sibling_scan(
                    sibling["image"], env["MODE"], run_out,
                    note_log,
                    upload_file=sibling.get("upload_file"),
                    model_id=sibling.get("model_id"),
                    source_root=sibling.get("source_root"),
                    target_image=sibling.get("target_image"),
                    target_dir=sibling.get("target_dir"),
                    yocto_build_dir=sibling.get("yocto_build_dir"),
                    own_image=sibling.get("own_image", False),
                    dataset_ref=sibling.get("dataset_ref"),
                    image_archive=saved_image["archive"] if saved_image else None,
                    image_repo_digests=saved_image["repo_digests"] if saved_image else (),
                    image_repo_tags=saved_image["repo_tags"] if saved_image else (),
                    scan_id=scan_id,
                    broker=bool(sibling.get("broker")),
                    broker_required=bool(sibling.get("broker_required")),
                    extra_env=env,
                    on_progress=on_pull_progress,
                    on_deepcve_progress=on_deepcve_progress,
                    # Cancel: if the client closes the stream, stop this sibling.
                    cancel=lambda: disconnected[0],
                    container_name=sibling_container_name(run_id),
                    run_label=run_id,
                )
                ok = rc == 0
                if rc == SIBLING_BROKER_UNAVAILABLE and disconnected[0]:
                    # Cancelled while the broker was being set up: nothing
                    # was started and nothing is; the run ends as cancelled.
                    ok = False
                elif rc == SIBLING_BROKER_UNAVAILABLE:
                    # The build broker could not be set up: nothing was
                    # started, and the scan runs below as before.
                    sibling = None
                    if match_hold[0] is not None:
                        # The engine is on a network for the sibling. This container
                        # needs one of its own, and the settings as they were.
                        match_hold[0].stop()
                        match_hold[0] = None
                        for _k, _v in engine_env.items():
                            env.pop(_k, None) if _v is None else env.update({_k: _v})
                        start_match_engine()
                elif rc == -1:
                    error_sent = True
                    error_detail = "Failed to launch the %s sibling container." % mode.lower()
                    sse("error", json.dumps({"detail": error_detail, "key": None}))
            if sibling is None:
                try:
                    proc = subprocess.Popen(
                        [RUN_SCAN], env=env, cwd=cwd,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, bufsize=1,
                    )

                    _stop_guard = threading.Lock()
                    _stop_started = [False]

                    def _stop_run_scan():
                        # The scan script stops its own sibling on SIGTERM
                        # (entrypoint.sh), which includes build-prep.sh
                        # restoring the source folder. Only past
                        # CANCEL_FORCE_SECONDS (beyond BOMLENS_CANCEL_GRACE)
                        # are the containers carrying this run's label removed
                        # here, so the restore is never cut short.
                        with _stop_guard:
                            if _stop_started[0]:
                                return
                            _stop_started[0] = True
                        proc.terminate()
                        try:
                            proc.wait(timeout=CANCEL_FORCE_SECONDS)
                        except subprocess.TimeoutExpired:
                            remove_labeled_containers(run_id)
                            try:
                                proc.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                proc.kill()

                    _run_watch = _cancel_watch(proc, lambda: disconnected[0], _stop_run_scan)
                    for raw in proc.stdout:
                        for piece in raw.rstrip("\n").split("\r"):
                            if piece:
                                _emit_or_log(
                                    piece,
                                    note_log,
                                    on_deepcve_progress,
                                )
                        # Client cancelled (the SSE write broke): stop the scan
                        # instead of running it to completion on a dead stream.
                        # entrypoint.sh's own trap stops its cdxgen sibling on
                        # this SIGTERM; escalate to a hard kill if run-scan is
                        # still around once that has had CANCEL_GRACE_SECONDS
                        # to happen, rather than waiting on it indefinitely.
                        if disconnected[0]:
                            _stop_run_scan()
                            break
                    proc.wait()
                    _run_watch.set()
                    ok = proc.returncode == 0
                except Exception as exc:  # noqa: BLE001
                    error_sent = True
                    error_detail = "Failed to launch scan: %s" % exc
                    sse("error", json.dumps({"detail": error_detail, "key": None}))

            # The scan is over: the engine goes before the results are read.
            if match_hold[0] is not None:
                match_hold[0].stop()
                match_hold[0] = None

            # The scan stopped for a missing Android SDK image (its own check,
            # which is the only one when this server did not read the tree):
            # the same answer as the check before the scan, so the screen
            # offers to build the image.
            if (not ok and not error_sent and android_missing[0] and mode == "SOURCE"
                    and not disconnected[0]):
                _answer = android_missing_answer(image=android_missing[0])
                if _answer:
                    error_sent = True
                    error_detail = _answer["detail"]
                    sse("error", json.dumps(_answer))

            # A Yocto build directory's declaration file reaches the scan as an
            # environment variable an older scanner image ignores: a deep CVE
            # sibling on another version (SBOM_DEEP_CVE_IMAGE, or :latest when
            # SBOM_SCANNER_IMAGE is unset) would then finish without it. A
            # declaration that lists components and left none in the SBOM fails
            # the scan rather than passing as one that applied it.
            staged_decl = env.get("DECLARED_COMPONENTS_FILES")
            if (ok and staged_decl and _declaration_component_count(staged_decl) > 0
                    and not declaration_applied(run_id)):
                ok = False
                error_sent = True
                error_detail = (
                    "The declaration file was not applied: the SBOM carries none of its "
                    "components. The scanner image that ran (%s) may be older than this "
                    "web UI. Use a matching image, or scan without deep CVE matching."
                    % (sibling["image"] if sibling is not None else "this image"))
                sse("error", json.dumps({"detail": error_detail, "key": None}))

            # Artifacts landed in run_out (the run folder named run_id); the
            # summary helpers glob it by suffix. The done event carries id=run_id
            # so the frontend's later /file, /download-all and /scan requests
            # address this scan's folder.
            decide_cancel(ok)
            # The mode this run scanned in, recorded for the SBOM it wrote
            # before anything reads that SBOM's marks.
            _this_bom = run_file(run_id, "_bom.json")
            if _this_bom and os.path.isfile(_this_bom) and _sbom_digest(_this_bom) != prior_bom_digest:
                record_file_mode(_this_bom, mode)
            done = {
                "ok": ok,
                "mode": mode,
                "id": run_id,
                "results": list_results(run_id),
                "sbom": sbom_summary(run_id),
                "security": security_summary(run_id) if env["GENERATE_SECURITY"] == "true" else None,
                "conformance": conformance_summary(run_id),
                "completeness": completeness_summary(run_id),
                # Yocto build-time VEX counts (Yocto SPDX input only); None otherwise.
                "yoctoVex": yocto_vex_summary(run_id),
                # AI compliance profile card (AI SBOMs only); None otherwise.
                # Paired with scan_detail() so a re-opened scan carries it too.
                "aiProfile": ai_profile_summary(run_id),
                "spdx3": spdx3_summary(run_id),
                "scanoss": scanoss_status(run_id),
                # The inputs + toggles this scan ran with (no secrets); also saved
                # as the run-folder sidecar so a re-opened scan carries it too.
                "scanConfig": scan_config,
                "scanWarnings": scan_warnings,
                # Paired with scan_detail(): recorded above for the SBOM this
                # run wrote.
                "modeRecorded": _mode_recorded(run_id),
                # Only when this run's own failure was never already classified
                # via a dedicated `error` event above (error_sent); see
                # _ScanErrorTracker. None when the run succeeded or nothing
                # matched the [ERROR] convention.
                "errorMessage": None if (ok or error_sent) else error_tracker.result(),
                # Machine-readable form of that failure when the scanner gave one
                # (KNOWN_ERROR_CODES), so an app can show its own guidance.
                "code": None if ok else error_tracker.code,
                # A declaration file was refused: the scan stopped and kept the
                # SBOM written so far as _bom.refused.json. Names that file and
                # the reasons the declaration step logged, so the failed-scan
                # card can say why and offer the file. None otherwise.
                "declarationRefused": None if ok else declaration_refused(run_id, declared_reasons),
                # Stopped on request or with no tab left following it, so a tab
                # still following it says so rather than showing a failure.
                "cancelled": cancel_state["cancelled"],
            }
            # Outcome for the diagnostics summary (GET /diagnostics), which must
            # work for a failed run too: the tracker's scrubbed [ERROR] text, or
            # the launch failure the client was already told about.
            outcome_error = None if ok else (done["errorMessage"] or error_detail)
            if scan_warnings:
                # Also echoed to the browser, as it was before the summary existed.
                scan_config["warnings"] = scan_warnings
            record_outcome(ok, outcome_error, scan_warnings, done["declarationRefused"], done["code"])
            sse("done", json.dumps(done))
        except Exception as exc:  # noqa: BLE001
            # The summary helpers are defended against malformed artifacts, so a
            # reaching this is unexpected — but the client is blocked waiting for a
            # terminal event, so never let an exception leave the SSE stream open.
            # Emit an error + a fail-shaped done so the UI stops waiting instead of
            # hanging on "scan in progress" forever.
            sse("error", json.dumps({
                "detail": "Scan finished but the summary could not be built: %s" % exc,
                "key": None,
            }))
            try:
                record_outcome(False, "Scan finished but the summary could not be built: %s" % exc)
            except Exception:  # noqa: BLE001 - the stream must still get its done event
                pass
            sse("done", json.dumps({"ok": False, "id": run_id,
                                    "results": list_results(run_id),
                                    "sbom": None, "security": None,
                                    "conformance": None}))
        finally:
            # Free the run folder for the next scan of this project. Every exit
            # passes here: a finished scan, a failure, and a client that closed
            # the stream mid-scan.
            decide_cancel(False)
            release_source_lock(source_lock_ref[0])
            if match_hold[0] is not None:
                match_hold[0].stop()
            # A container this run started and nobody removed (a cancel that
            # arrived during an image pull, say) goes now, by its label. A
            # finished scan has none, so the docker call is only for a run
            # that failed or was cancelled.
            if cancel_state["cancelled"] or not cancel_state["ok"]:
                remove_labeled_containers(run_id)
            # A cancelled run keeps nothing: the cancel dialog says what was
            # found so far is not kept. Entries that are new or changed since
            # the run began go (a scan of the same name that ran before had
            # its files cleared by this run's start already); the rest stay.
            if cancel_state["cancelled"]:
                write_cancelled_record(
                    run_id, locals().get("scan_config") or {"project": project, "version": version})
                discard_cancelled_run(run_out, pre_existing)
            broadcast.finish(run_id)
            # Remove uploaded/cloned/extracted trees; keep generated artifacts
            # (entrypoint wrote them into the run folder run_out).
            token_dir = upload_token_dir(token)
            if token_dir:
                shutil.rmtree(token_dir, ignore_errors=True)
            # The image saved from the engine for this run's scan container.
            if image_save_dir[0]:
                shutil.rmtree(image_save_dir[0], ignore_errors=True)
            # The copy of a Yocto build directory's declaration file.
            try:
                os.remove(os.path.join(run_out, DECLARED_COPY_NAME))
            except OSError:
                pass
            if cleanup_dir and (source in ("git-url", "scan-target-src") or (source == "current-dir" and scan_exclude)):
                shutil.rmtree(cleanup_dir, ignore_errors=True)
                if source == "git-url":
                    with _scan_lock:
                        _active_upload_tokens.discard(os.path.basename(cleanup_dir))
            # Marked inactive only once its own directory is actually gone
            # (or never existed), not before -- a stale-upload sweep racing
            # this exact moment must never see the token as free to delete
            # while this rmtree above might still be the one doing it.
            with _scan_lock:
                _active_upload_tokens.discard(token)
            # A record for a temporary tree that is gone, such as one a
            # scanner from before GUARD_NO_RECORD wrote for the tree just
            # removed.
            if env.get("MODE") == "SOURCE":
                try:
                    sweep_orphan_guard_records()
                except Exception:  # noqa: BLE001 - tidying must not break the stream's end
                    pass
            # Last, so nothing above waits on it: a container the engine was
            # still creating when the cancel stopped its docker run client.
            # The run id stays claimed until this ends, so no new scan of the
            # same name starts meanwhile; the scan id keeps the removal to
            # this scan's containers either way.
            try:
                if cancel_state["cancelled"]:
                    remove_run_containers_after_cancel(run_id, scan_id)
            finally:
                with _scan_lock:
                    _scan_active.discard(scan_claimed)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    # The input container prepare_input_in_sibling starts runs this file for
    # one extraction or clone, not the server.
    if len(sys.argv) > 1 and sys.argv[1] == "--prepare-input":
        sys.exit(prepare_input_main(sys.argv[2:]))
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    # The run-records folder exists before any scan container is started, so
    # the one that is given the guard-state folder gets it read-only over it.
    run_record_dir(create=True)
    # Results from before the run records keep how they opened: adopted once,
    # in the background, so the server answers at once; reading a run's mode
    # waits until it is done (_adoption_done).
    def _adopt():
        try:
            _adopted = adopt_existing_runs()
            if _adopted is not None:
                print("[ui] recorded the scan mode of %d earlier result(s)" % _adopted, flush=True)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write("[ui] could not record the scan mode of earlier results: %s\n" % exc)
        finally:
            _adoption_done.set()
    _adrd = run_record_dir(create=True)
    if _adrd is not None and not os.path.exists(adoption_marker(_adrd)):
        _adoption_done.clear()
        try:
            threading.Thread(target=_adopt, name="adopt-runs", daemon=True).start()
        except RuntimeError as exc:
            sys.stderr.write("[ui] could not record the scan mode of earlier results: %s\n" % exc)
            _adoption_done.set()
    for _sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(_sig, _on_terminate)
    # Containers an earlier run of this UI left behind (a cancel the server did
    # not outlive), removed by label, and image copies saved for them.
    remove_labeled_containers()
    sweep_orphaned_image_saves()
    sweep_image_saves()
    # Before the first scan can start: a restarted container keeps its id, so the engines an earlier
    # run of it left are its own and nothing else is using them yet. Bounded, so a stuck Docker does
    # not keep the page from opening.
    sweep_match_engines()
    sweep_orphan_guard_records()
    print("[ui] BomLens Web UI listening on 0.0.0.0:%d" % PORT, flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
