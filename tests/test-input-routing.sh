#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-input-routing.sh — No-Docker unit tests for how bomlens.sh decides what
# an archive actually holds.
#
# The defect these guard: an archive was routed by extension alone, so a root
# filesystem shipped as a .zip and a `docker save` .tar were both extracted and
# scanned as source. Neither has a manifest to read, so both reported nothing
# while a binary scanner found dozens of components in the same bytes.
#
# The helpers are lifted out of bomlens.sh rather than re-implemented, so this
# tests the shipping code. Extraction is by function name, from the `name() {`
# line to the first line that is exactly `}`.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT_DIR/scripts/bomlens.sh"
PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }

extract_fn() {
    awk -v fn="$1" '
        $0 ~ "^" fn "\\(\\) \\{" { inside = 1 }
        inside { print }
        inside && $0 == "}" { exit }
    ' "$SCRIPT"
}

for fn in _is_rootfs_dir find_rootfs_dir nested_rootfs_hint has_package_db is_container_archive is_archive \
          is_firmware compressed_filesystem has_source_manifest release_folder_candidates release_folder_firmware_file \
          release_folder_app_entry release_folder_vetoed release_folder_large_files; do
    body="$(extract_fn "$fn")"
    if [ -z "$body" ]; then
        echo "[ERROR] could not lift $fn out of bomlens.sh (was it renamed?)"; exit 1
    fi
    eval "$body"
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== a root filesystem is recognized wherever it sits in the tree =="

mkdir -p "$WORK/flat"/{etc,bin,sbin,usr,lib}
if find_rootfs_dir "$WORK/flat" >/dev/null; then
    pass "rootfs packed at the archive root"
else
    fail "rootfs at the archive root was not recognized"
fi

# Deliveries are usually wrapped: nat-rootfs-20260719/rootfs/{etc,bin,...}
mkdir -p "$WORK/wrapped/release/rootfs"/{etc,bin,usr}
if [ "$(find_rootfs_dir "$WORK/wrapped")" = "$WORK/wrapped/release/rootfs" ]; then
    pass "rootfs two levels down is found, and its own path is returned"
else
    fail "wrapped rootfs was not found at depth 2" "got: $(find_rootfs_dir "$WORK/wrapped" || echo none)"
fi

echo "== a source tree is not mistaken for a root filesystem =="

# `etc/` plus one system-looking directory is ordinary in source repositories;
# routing those to ROOTFS would silently stop scanning their manifests.
mkdir -p "$WORK/src"/{etc,lib,src}
printf '{}\n' > "$WORK/src/package.json"
if find_rootfs_dir "$WORK/src" >/dev/null; then
    fail "a source tree with etc/ and lib/ was routed to ROOTFS"
else
    pass "etc/ plus a single system directory stays source"
fi

mkdir -p "$WORK/nodeps/src"
if find_rootfs_dir "$WORK/nodeps" >/dev/null; then
    fail "a plain source tree was routed to ROOTFS"
else
    pass "a tree without etc/ stays source"
fi

echo "== nested_rootfs_hint: naming a nested rootfs without changing routing =="

# A directory --target that is itself a rootfs already routes to ROOTFS on its
# own (_is_rootfs_dir), so the hint -- meant only for the SOURCE branch's
# 0-components diagnostic -- has nothing to add there.
if nested_rootfs_hint "$WORK/flat" >/dev/null; then
    fail "nested_rootfs_hint returned something for a directory that is itself a rootfs"
else
    pass "a directory that is itself a rootfs gets no hint (nothing to add)"
fi

# The common wrapped-delivery shape, relative to the folder the user pointed
# --target at -- what a re-run's --target would need appended.
mkdir -p "$WORK/delivery/release-20260919/rootfs"/{etc,bin,usr}
if [ "$(nested_rootfs_hint "$WORK/delivery")" = "release-20260919/rootfs" ]; then
    pass "a rootfs one release-folder down is named, relative to --target"
else
    fail "nested_rootfs_hint did not find the wrapped rootfs" \
        "got: $(nested_rootfs_hint "$WORK/delivery" || echo none)"
fi

mkdir -p "$WORK/onelevel/rootfs"/{etc,bin,var}
if [ "$(nested_rootfs_hint "$WORK/onelevel")" = "rootfs" ]; then
    pass "a rootfs one level down is named"
else
    fail "nested_rootfs_hint did not find a one-level-down rootfs" \
        "got: $(nested_rootfs_hint "$WORK/onelevel" || echo none)"
fi

# No nested rootfs anywhere -- no hint, same as an ordinary source tree.
if nested_rootfs_hint "$WORK/nodeps" >/dev/null; then
    fail "nested_rootfs_hint invented a candidate where none exists"
else
    pass "an ordinary source tree with nothing nested gets no hint"
fi

echo "== release folders: only a folder with no source of its own is rerouted =="

# release_folder_candidates looks at direct children only, skips symlinks, and
# names each candidate by kind.
mkdir -p "$WORK/rel/images/rootfs"/{etc,bin,usr} "$WORK/rel/images/install"
printf 'blob\n' > "$WORK/rel/images/dev.ubi"
ln -s / "$WORK/rel/images/hostroot" 2>/dev/null || true
cands="$(release_folder_candidates "$WORK/rel/images")"
if [ "$(printf '%s\n' "$cands" | grep -c .)" = 2 ] \
   && printf '%s\n' "$cands" | grep -qx "rootfs	$WORK/rel/images/rootfs" \
   && printf '%s\n' "$cands" | grep -qx "firmware	$WORK/rel/images/dev.ubi"; then
    pass "a rootfs folder and a firmware file are both named, a symlink to / is not"
else
    fail "release_folder_candidates" "got: $cands"
fi
if has_source_manifest "$WORK/rel/images"; then
    fail "a folder of build artifacts was taken for a source tree"
else
    pass "a folder of build artifacts has no source manifest"
fi
missed=""
for m in package.json pom.xml go.mod Cargo.toml requirements.txt CMakeLists.txt Makefile meson.build App.csproj; do
    mkdir -p "$WORK/srcm-$m"; : > "$WORK/srcm-$m/$m"
    has_source_manifest "$WORK/srcm-$m" || missed="$missed $m"
done
if [ -z "$missed" ]; then
    pass "a top-level manifest or build file marks a folder as source"
else
    fail "these at the top level were not read as source:$missed"
fi
mkdir -p "$WORK/gitrepo/.git"
has_source_manifest "$WORK/gitrepo" && pass "a git checkout counts as source" \
    || fail "a git checkout was not read as source"

# A .bix image is a firmware container `file` reports only as "data".
printf 'opaque\n' > "$WORK/dev-1.0.bix"
is_firmware "$WORK/dev-1.0.bix" && pass ".bix is recognized as a firmware image" \
    || fail ".bix was not recognized as a firmware image"

# A compressed root filesystem image (OpenWrt ships *.img.gz). By name when the
# name under the compression suffix is a firmware name, by content when the
# compressed stream starts with a filesystem image; a source tarball is neither.
printf 'blob\n' | gzip -c > "$WORK/openwrt-x86-64-rootfs.img.gz"
is_firmware "$WORK/openwrt-x86-64-rootfs.img.gz" && pass ".img.gz is recognized as a firmware image" \
    || fail ".img.gz was not recognized as a firmware image"
if command -v file >/dev/null 2>&1; then
    # Enough of a squashfs 4.0 superblock for `file` to name it.
    { printf 'hsqs\005\000\000\000\000\000\000\000\000\000\002\000\000\000\000\000\001\000\000\000\000\000\000\000\004\000'
      head -c 4000 /dev/zero; } > "$WORK/sq.raw"
    gzip -c "$WORK/sq.raw" > "$WORK/rootfs-part.gz"
    is_firmware "$WORK/rootfs-part.gz" && pass "a gzip stream holding a squashfs is recognized by content" \
        || fail "a gzip stream holding a squashfs was not recognized" "file -z: $(file -b -z "$WORK/rootfs-part.gz")"
    mkdir -p "$WORK/gzrel"; cp "$WORK/rootfs-part.gz" "$WORK/gzrel/rootfs-part.gz"
    release_folder_firmware_file "$WORK/gzrel/rootfs-part.gz" \
        && pass "a compressed squashfs counts as a firmware file in a release folder" \
        || fail "a compressed squashfs in a release folder was not counted"
    mkdir -p "$WORK/tarsrc"; : > "$WORK/tarsrc/main.c"
    tar -czf "$WORK/src-1.0.tar.gz" -C "$WORK" tarsrc
    is_firmware "$WORK/src-1.0.tar.gz" && fail "a source .tar.gz was taken for firmware" \
        || pass "a source .tar.gz is not taken for firmware"
    printf 'just text\n' | gzip -c > "$WORK/notes.txt.gz"
    is_firmware "$WORK/notes.txt.gz" && fail "a gzip of plain text was taken for firmware" \
        || pass "a gzip of plain text is not taken for firmware"
fi

# The folder from a lab delivery: rootfs/, install/, a kernel and a .bix image.
# The kernel is not a candidate, so the two left are listed.
mkdir -p "$WORK/lab/rootfs"/{etc,bin,usr,lib} "$WORK/lab/install"
printf 'kernel\n' > "$WORK/lab/vmlinuz"; printf 'opaque\n' > "$WORK/lab/dev-1.0.bix"
cands="$(release_folder_candidates "$WORK/lab")"
if [ "$(printf '%s\n' "$cands" | grep -c .)" = 2 ] \
   && printf '%s\n' "$cands" | grep -qx "rootfs	$WORK/lab/rootfs" \
   && printf '%s\n' "$cands" | grep -qx "firmware	$WORK/lab/dev-1.0.bix"; then
    pass "rootfs/, install/, a kernel and a .bix make two candidates"
else
    fail "lab release folder candidates" "got: $cands"
fi

# .bin and .img count by their content only, not by name.
mkdir -p "$WORK/byname"; printf 'blob\n' > "$WORK/byname/dev.bin"; printf 'blob\n' > "$WORK/byname/disk.img"
[ -z "$(release_folder_candidates "$WORK/byname")" ] \
    && pass ".bin and .img with no firmware signature are not candidates" \
    || fail ".bin/.img were taken by name alone" "got: $(release_folder_candidates "$WORK/byname")"
if command -v file >/dev/null 2>&1; then
    mkdir -p "$WORK/bymagic"
    { printf 'hsqs'; head -c 200 /dev/zero; } > "$WORK/bymagic/rootfs.img"
    { printf 'PK\003\004'; head -c 200 /dev/zero; } > "$WORK/bymagic/weights.bin"
    cands="$(release_folder_candidates "$WORK/bymagic")"
    [ "$cands" = "firmware	$WORK/bymagic/rootfs.img" ] \
        && pass "an .img with a squashfs signature is a candidate, a zip named .bin is not" \
        || fail "signature check on .img/.bin" "got: $cands"
fi

# Folders that are not releases, even with a .bin or a firmware-like file in them.
mkdir -p "$WORK/electron/resources/app" "$WORK/electron/locales"
for f in app.exe ffmpeg.dll libGLESv2.dll snapshot_blob.bin v8_context_snapshot.bin resources.pak icudtl.dat; do
    printf 'x\n' > "$WORK/electron/$f"
done
: > "$WORK/electron/resources/app.asar"
[ -z "$(release_folder_candidates "$WORK/electron")" ] && pass "an Electron app folder has no candidates" \
    || fail "an Electron app folder was taken for a release folder" "got: $(release_folder_candidates "$WORK/electron")"
mkdir -p "$WORK/electron-linux"; printf 'x\n' > "$WORK/electron-linux/libffmpeg.so"
printf 'x\n' > "$WORK/electron-linux/snapshot_blob.bin"; printf 'x\n' > "$WORK/electron-linux/update.fw"
[ -z "$(release_folder_candidates "$WORK/electron-linux")" ] && pass "a folder with a top-level .so has no candidates" \
    || fail "a folder with a top-level .so was taken for a release folder"
mkdir -p "$WORK/hfsnap"
printf '{}\n' > "$WORK/hfsnap/config.json"; printf '{}\n' > "$WORK/hfsnap/tokenizer.json"
{ printf 'PK\003\004'; head -c 200 /dev/zero; } > "$WORK/hfsnap/pytorch_model.bin"
printf 'x\n' > "$WORK/hfsnap/model.rom"
[ -z "$(release_folder_candidates "$WORK/hfsnap")" ] && pass "a model snapshot folder has no candidates" \
    || fail "a model snapshot folder was taken for a release folder" "got: $(release_folder_candidates "$WORK/hfsnap")"
mkdir -p "$WORK/staging/usr/lib" "$WORK/staging/bin" "$WORK/staging/lib"
printf 'x\n' > "$WORK/staging/usr/lib/libfoo.so.1"; printf 'x\n' > "$WORK/staging/bin/app"
printf 'x\n' > "$WORK/staging/app.bin"; printf 'x\n' > "$WORK/staging/boot.img"
[ -z "$(release_folder_candidates "$WORK/staging")" ] && pass "a build output staging folder has no candidates" \
    || fail "a staging folder was taken for a release folder" "got: $(release_folder_candidates "$WORK/staging")"
mkdir -p "$WORK/many"; printf 'x\n' > "$WORK/many/dev.trx"
for i in $(seq 1 21); do printf 'x\n' > "$WORK/many/file$i.txt"; done
[ -z "$(release_folder_candidates "$WORK/many")" ] && pass "a folder with more than 20 top-level files has no candidates" \
    || fail "a folder with many files was taken for a release folder"

# Large files beside a rootfs with no package database are offered as firmware
# commands: over 1 MiB only, no symlinks, at most five then a count.
mkdir -p "$WORK/big"
for i in 1 2 3 4 5 6 7; do head -c 1048577 /dev/zero > "$WORK/big/blob$i.pak"; done
head -c 1048576 /dev/zero > "$WORK/big/exactly-1mib.pak"; printf 'x' > "$WORK/big/small.txt"
ln -s "$WORK/big/blob1.pak" "$WORK/big/link.pak" 2>/dev/null || true
head -c 1048577 /dev/zero > "$WORK/big/weights.safetensors"
large="$(release_folder_large_files "$WORK/big")"
if [ "$(printf '%s\n' "$large" | grep -c -- '--firmware')" = 5 ] \
   && printf '%s\n' "$large" | grep -qF -- "--target \"$WORK/big/blob1.pak\" --firmware" \
   && printf '%s\n' "$large" | grep -qF "(and 2 more)" \
   && ! printf '%s\n' "$large" | grep -qE 'small|exactly|link|safetensors'; then
    pass "files over 1 MiB are listed as firmware commands, five at most, model files left out"
else
    fail "release_folder_large_files" "got: $large"
fi
[ -z "$(release_folder_large_files "$WORK/nodeps")" ] && pass "a folder with no large file lists nothing" \
    || fail "release_folder_large_files listed something for a folder without large files"

# This repository's own example projects and test fixtures must keep scanning
# as source: none of them is a folder without source that holds a rootfs or a
# firmware image directly.
hits=""
while IFS= read -r d; do
    _is_rootfs_dir "$d" && continue
    has_source_manifest "$d" && continue
    [ -n "$(release_folder_candidates "$d")" ] && hits="$hits ${d#"$ROOT_DIR"/}"
done < <(find "$ROOT_DIR/examples" "$ROOT_DIR/tests/fixtures" -type d -not -path '*/node_modules/*')
if [ -z "$hits" ]; then
    pass "examples/ and tests/fixtures/ stay source (no release folder among them)"
else
    fail "folders in this repository would be rerouted away from a source scan" "$hits"
fi

echo "== the package database decides which scanner can say anything =="

mkdir -p "$WORK/apk"/{etc,bin,usr,lib/apk/db}
: > "$WORK/apk/lib/apk/db/installed"
if has_package_db "$WORK/apk"; then
    pass "apk database detected"
else
    fail "apk database not detected"
fi

mkdir -p "$WORK/deb"/{etc,bin,var/lib/dpkg}
: > "$WORK/deb/var/lib/dpkg/status"
if has_package_db "$WORK/deb"; then
    pass "dpkg database detected"
else
    fail "dpkg database not detected"
fi

if has_package_db "$WORK/flat"; then
    fail "a rootfs with no package manager was reported as having one"
else
    pass "hand-built rootfs correctly reports no package database"
fi

echo "== a container image archive is not unpacked as source =="

# OCI layout, which is what current `docker save` writes.
mkdir -p "$WORK/oci/blobs/sha256"
: > "$WORK/oci/blobs/sha256/deadbeef"
printf '[]\n' > "$WORK/oci/manifest.json"
printf '{}\n' > "$WORK/oci/oci-layout"
( cd "$WORK/oci" && tar -cf "$WORK/image-oci.tar" . )
if is_container_archive "$WORK/image-oci.tar"; then
    pass "OCI-layout docker save tar recognized"
else
    fail "OCI-layout docker save tar not recognized"
fi

# Legacy layout, still produced by older daemons and by `docker save` on some
# registries: per-layer tarballs beside the manifest.
mkdir -p "$WORK/legacy/abc123"
: > "$WORK/legacy/abc123/layer.tar"
printf '[]\n' > "$WORK/legacy/manifest.json"
( cd "$WORK/legacy" && tar -cf "$WORK/image-legacy.tar" . )
if is_container_archive "$WORK/image-legacy.tar"; then
    pass "legacy layer.tar docker save tar recognized"
else
    fail "legacy docker save tar not recognized"
fi

# A source tarball that happens to contain a manifest.json must not be taken for
# an image, or its manifests stop being scanned.
mkdir -p "$WORK/websrc/app"
printf '{}\n' > "$WORK/websrc/app/manifest.json"
printf '{}\n' > "$WORK/websrc/app/package.json"
( cd "$WORK/websrc" && tar -cf "$WORK/websrc.tar" . )
if is_container_archive "$WORK/websrc.tar"; then
    fail "a web app tarball with a manifest.json was taken for a container image"
else
    pass "manifest.json alone does not make an archive a container image"
fi

echo "== an installer is recognized as needing to be unpacked =="

# A file target that is not firmware goes to BINARY mode, which reads the file
# itself and never unpacks it. For an installer that is almost nothing: the
# components are inside. Measured on a desktop media player's own downloads —
# the Windows installer yields 1 component read as a file and 39 unpacked, the
# macOS disk image 0 and 25.
#
# The reverse case is why the list is closed and each entry measured: an RPM
# yields 1 component read as a file and 0 unpacked, because syft reads the
# package header directly and unpacking throws that header away.
eval "$(extract_fn needs_unpacking)"

# `file` reports a Windows installer as a PE executable. A bare MZ stub is not
# enough — it reads as a plain DOS executable — so the fixture carries the pointer
# at 0x3C and the PE header it points at, which is what makes a real installer
# report PE32.
python3 - "$WORK/setup.exe" <<'MKEXE'
import struct, sys
d = bytearray(b"MZ" + b"\x00" * 0x3a)
d[0x3c:0x40] = struct.pack("<I", 0x40)
d += b"PE\x00\x00"
d += struct.pack("<HHIIIHH", 0x014c, 1, 0, 0, 0, 0xe0, 0x0102)   # COFF header
d += struct.pack("<HBB", 0x010b, 14, 0)                          # PE32 optional header
d += b"\x00" * 200
open(sys.argv[1], "wb").write(bytes(d))
MKEXE
if needs_unpacking "$WORK/setup.exe"; then
    pass "a Windows installer is routed to the unpacking path"
else
    fail "a Windows installer was left to be read as a single file" \
         "file says: $(file -b "$WORK/setup.exe" 2>/dev/null)"
fi

# A macOS disk image: `file` names the compression, not the container, so the
# magic check has to accept that rather than look for "Apple Disk Image" only.
printf 'hello disk image payload, compressed below\n' > "$WORK/payload"
bzip2 -c "$WORK/payload" > "$WORK/App.dmg"
if needs_unpacking "$WORK/App.dmg"; then
    pass "a macOS disk image is routed to the unpacking path"
else
    fail "a macOS disk image was left to be read as a single file" \
         "file says: $(file -b "$WORK/App.dmg" 2>/dev/null)"
fi

# The extension alone must not decide it. An uploader controls the name, and a
# text file called .exe is not an installer.
printf 'just text, not an executable\n' > "$WORK/notreally.exe"
if needs_unpacking "$WORK/notreally.exe"; then
    fail "the extension alone routed a text file to the unpacking path"
else
    pass "content decides, not the extension"
fi

# An app package holds its components inside, the same as an installer, and a
# supplier submitting one gives the file and nothing else. Read as a single file
# it yields nothing at all: 0 components against 54 once unpacked.
if command -v zip >/dev/null 2>&1; then
    mkdir -p "$WORK/apkroot/META-INF"
    printf '1.8.0\n' > "$WORK/apkroot/META-INF/androidx.activity_activity.version"
    (cd "$WORK/apkroot" && zip -q -r "$WORK/app.apk" .)
    cp "$WORK/app.apk" "$WORK/app.ipa"
    if needs_unpacking "$WORK/app.apk"; then
        pass "an Android app package is routed to the unpacking path"
    else
        fail "an app package was read as a single file" \
             "file says: $(file -b "$WORK/app.apk" 2>/dev/null)"
    fi
    if needs_unpacking "$WORK/app.ipa"; then
        pass "an iOS app package is routed to the unpacking path"
    else
        fail "an iOS app package was read as a single file"
    fi
    # The extension is what says this zip is an app, so an ordinary zip must not
    # be dragged along with it — a source archive has its own path.
    cp "$WORK/app.apk" "$WORK/plain.zip"
    if needs_unpacking "$WORK/plain.zip"; then
        fail "an ordinary zip was routed to the unpacking path"
    else
        pass "an ordinary zip keeps the path it had"
    fi
else
    echo "  SKIP: zip not available for the app package checks"
fi

# Formats that are better read as a file stay that way. An RPM measured worse
# through the unpacking path, so it must not be caught by this rule.
printf '\355\253\356\333\003\000\000\000' > "$WORK/pkg.rpm"
head -c 512 /dev/zero >> "$WORK/pkg.rpm"
if needs_unpacking "$WORK/pkg.rpm"; then
    fail "an RPM was routed to the unpacking path, where it yields less"
else
    pass "an RPM is still read as a file, which is where it yields more"
fi

# Firmware still wins: is_firmware runs first in the dispatcher, and a .bin must
# not depend on this rule to reach the firmware path.
eval "$(extract_fn is_firmware)"
printf 'hsqs' > "$WORK/fw.bin"
head -c 512 /dev/zero >> "$WORK/fw.bin"
if is_firmware "$WORK/fw.bin"; then
    pass "firmware recognition is unchanged and still decides first"
else
    fail "a squashfs .bin is no longer recognized as firmware"
fi

# The dispatcher must consult the rule, and must not send an installer to the
# unpacking path when the image that does the unpacking is absent.
if grep -q 'elif needs_unpacking "$TARGET"' "$SCRIPT"; then
    pass "the dispatcher consults the rule"
else
    fail "the dispatcher does not consult needs_unpacking" \
         "the tested rule is not the one that runs"
fi
if awk '/elif needs_unpacking/,/^        else$/' "$SCRIPT" | grep -q 'docker image inspect "\$FIRMWARE_IMAGE"'; then
    pass "the unpacking path is taken only when the image that unpacks is present"
else
    fail "an installer is routed to the unpacking path without checking for the image" \
         "the scan would fail instead of reading the file as before"
fi
if awk '/elif needs_unpacking/,/^        else$/' "$SCRIPT" | grep -q 'docker pull'; then
    pass "the fallback says how to get the image that unpacks"
else
    fail "the fallback does not say how to unpack" \
         "a near-empty result would read as the answer"
fi

echo
echo "== language detection: what counts as a Python project =="
# The defect: detection looked for requirements.txt and pyproject.toml only, so a
# project shipping setup.py -- still how a lot of scientific Python is packaged --
# came out "unknown". That did two things at once: it sent the tree to the
# all-in-one image instead of the Python one, and it told the user no manifest was
# found while the scan went on to resolve dependencies anyway. On Cellpose the
# wrong image found 46 components; the Python one finds 113, with the
# vulnerabilities the sparse run reported as none.
# shellcheck source=../docker/lib/source-detect.sh
. "$ROOT_DIR/docker/lib/source-detect.sh"
LANGDIR="$(mktemp -d)"
trap 'rm -rf "$LANGDIR"' EXIT

for manifest in requirements.txt pyproject.toml setup.py setup.cfg Pipfile; do
    rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj"
    : > "$LANGDIR/proj/$manifest"
    got="$(detect_lang "$LANGDIR/proj")"
    if [ "$got" = "python" ]; then
        pass "$manifest detects as python"
    else
        fail "$manifest detects as '$got'" "a Python project would be scanned with the wrong image"
    fi
done

# A tree with no manifest at all still has to read as unknown: that is what the
# all-in-one image and the vendored-code suggestion are for.
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj"
: > "$LANGDIR/proj/main.c"
got="$(detect_lang "$LANGDIR/proj")"
[ "$got" = "unknown" ] && pass "a tree with no manifest stays unknown" \
    || fail "a manifest-less tree detects as '$got'"

echo "== the no-manifest warning: manifests only in subfolders =="
# A combined scan of a folder holding app-node/ (package.json and a lock file)
# and app-python/ (requirements.txt) reads as unknown, since detect_lang looks
# at the root only, and the all-in-one image found every component; the
# warning that no manifest was found was still printed. The warning blocks of
# bomlens.sh and the entrypoint's SOURCE branch are run as they ship, from the
# `if` on the unknown language to its `fi`.
nm_block() {
    awk -v cond="$2" 'index($0, cond) && /^        if / {on=1; next} on && /^        fi$/ {exit} on' "$1"
}
NM_CLI="$(nm_block "$SCRIPT" 'if [ "$LANG_DET" = "unknown" ]; then')"
NM_EP="$(nm_block "$ROOT_DIR/docker/entrypoint.sh" 'if [ "$_src_lang" = "unknown" ]; then')"
if [ -z "$NM_CLI" ] || [ -z "$NM_EP" ]; then
    fail "could not lift the no-manifest warning blocks out of bomlens.sh and entrypoint.sh"
fi
nm_run() {
    # $1 the block, $2 the scanned folder; prints what the block prints.
    bash -c '. "$1"; log_warn() { echo "[WARN] $*"; }; IDENTIFY_VENDORED=false SOURCE_ROOT_HOST=""
             SCAN_INPUT_DIR="$2"; SRC_ROOT="$2"; eval "$3"' _ \
        "$ROOT_DIR/docker/lib/source-detect.sh" "$2" "$1" 2>&1
}
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/app-node" "$LANGDIR/proj/app-python"
printf '{"name":"app-node","dependencies":{"express":"^4"}}\n' > "$LANGDIR/proj/app-node/package.json"
printf '{"lockfileVersion":3}\n' > "$LANGDIR/proj/app-node/package-lock.json"
printf 'requests==2.32.3\n' > "$LANGDIR/proj/app-python/requirements.txt"
[ "$(detect_lang "$LANGDIR/proj")" = unknown ] \
    || fail "the subfolder tree no longer reads as unknown; this test needs a new fixture"
for nm_where in CLI EP; do
    if [ "$nm_where" = CLI ]; then nm_b="$NM_CLI"; nm_name=bomlens.sh; else nm_b="$NM_EP"; nm_name=entrypoint.sh; fi
    nm_out="$(nm_run "$nm_b" "$LANGDIR/proj")"
    if printf '%s\n' "$nm_out" | grep -q 'No package manifest detected' \
       || ! printf '%s\n' "$nm_out" | grep -qE '\[INFO\] Package manifests are in subfolders \(first found: app-(node/package\.json|python/requirements\.txt)\)'; then
        fail "$nm_name warns that no manifest was found for a tree with manifests in subfolders" "$nm_out"
    else
        pass "$nm_name does not warn for app-node/ and app-python/ manifests in subfolders"
    fi
done

# A tree with no manifest anywhere still gets the warning, including one whose
# only manifests are in folders the scan does not read (installed packages,
# test suites, an installed Python environment).
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/src" "$LANGDIR/proj/node_modules/left-pad" \
    "$LANGDIR/proj/tests/e2e" "$LANGDIR/proj/env/lib"
: > "$LANGDIR/proj/src/main.c"
printf '{"name":"left-pad"}\n' > "$LANGDIR/proj/node_modules/left-pad/package.json"
printf '{"name":"e2e"}\n' > "$LANGDIR/proj/tests/e2e/package.json"
: > "$LANGDIR/proj/env/pyvenv.cfg"; : > "$LANGDIR/proj/env/lib/setup.py"
for nm_where in CLI EP; do
    if [ "$nm_where" = CLI ]; then nm_b="$NM_CLI"; nm_name=bomlens.sh; else nm_b="$NM_EP"; nm_name=entrypoint.sh; fi
    nm_out="$(nm_run "$nm_b" "$LANGDIR/proj")"
    if printf '%s\n' "$nm_out" | grep -q '\[WARN\] No package manifest detected' \
       && printf '%s\n' "$nm_out" | grep -q -- '--identify-vendored' \
       && ! printf '%s\n' "$nm_out" | grep -q 'in subfolders'; then
        pass "$nm_name still warns for a tree with no manifest the scan reads"
    else
        fail "$nm_name does not warn for a tree with no manifest" "$nm_out"
    fi
done

# nm_expect <what> <warn|info> <hint|no-hint>: runs both blocks on $LANGDIR/proj
# and checks for the warning or the subfolder note, and for the
# --identify-vendored note.
nm_expect() {
    local what="$1" want="$2" hint="$3" where b name out ok
    for where in CLI EP; do
        if [ "$where" = CLI ]; then b="$NM_CLI"; name=bomlens.sh; else b="$NM_EP"; name=entrypoint.sh; fi
        out="$(nm_run "$b" "$LANGDIR/proj")"; ok=true
        if [ "$want" = warn ]; then
            printf '%s\n' "$out" | grep -q '\[WARN\] No package manifest detected' || ok=false
            printf '%s\n' "$out" | grep -q 'in subfolders' && ok=false
        else
            printf '%s\n' "$out" | grep -q 'No package manifest detected' && ok=false
            printf '%s\n' "$out" | grep -q '\[INFO\] Package manifests are in subfolders' || ok=false
        fi
        if [ "$hint" = hint ]; then
            printf '%s\n' "$out" | grep -q -- '--identify-vendored' || ok=false
        else
            printf '%s\n' "$out" | grep -q -- '--identify-vendored' && ok=false
        fi
        if [ "$ok" = true ]; then pass "$name: $what"; else fail "$name: $what" "$out"; fi
    done
}

# A C/C++ tree with a .sln deep in a vendored library is not a project with a
# manifest: the warning and the --identify-vendored note both stay.
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/src" "$LANGDIR/proj/third_party/zlib/contrib/vstudio/vc14"
: > "$LANGDIR/proj/src/main.c"
: > "$LANGDIR/proj/third_party/zlib/contrib/vstudio/vc14/zlibvc.sln"
nm_expect "a vendored zlib's .sln keeps the warning and the --identify-vendored note for a C/C++ tree" warn hint

# The skip list itself: a .sln within two levels, but in third_party/, and a
# package.json under docs/ do not count either. Names match in any letter case
# and in the usual spellings (ThirdParty/, third-party/, extern/).
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/src" "$LANGDIR/proj/third_party/zlib"
: > "$LANGDIR/proj/src/main.c"
: > "$LANGDIR/proj/third_party/zlib/zlibvc.sln"
nm_expect "a .sln in third_party/zlib/ keeps the warning and the --identify-vendored note" warn hint
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/docs"
printf '{"name":"site"}\n' > "$LANGDIR/proj/docs/package.json"
nm_expect "a package.json under docs/ alone keeps the warning" warn hint
for nm_skip in ThirdParty third-party extern; do
    rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/src" "$LANGDIR/proj/$nm_skip/zlib"
    : > "$LANGDIR/proj/src/main.c"
    : > "$LANGDIR/proj/$nm_skip/zlib/zlibvc.sln"
    nm_expect "a .sln in $nm_skip/zlib/ keeps the warning" warn hint
done

# Only one or two folders down count: a manifest three folders down under a
# plain folder keeps the warning.
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/lib/a/b"
printf '{"name":"deep"}\n' > "$LANGDIR/proj/lib/a/b/package.json"
nm_expect "a manifest three folders down keeps the warning" warn hint

# Manifests in subfolders beside C/C++ sources: no warning, but the
# --identify-vendored note stays.
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/app-node" "$LANGDIR/proj/native"
printf '{"name":"app-node"}\n' > "$LANGDIR/proj/app-node/package.json"
: > "$LANGDIR/proj/native/codec.c"
nm_expect "subfolder manifests beside C/C++ sources keep the --identify-vendored note" info hint

# Without C/C++ sources the subfolder case prints no --identify-vendored note.
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/app-python"
printf 'requests==2.32.3\n' > "$LANGDIR/proj/app-python/requirements.txt"
nm_expect "subfolder manifests without C/C++ sources print no --identify-vendored note" info no-hint

# A header an npm package ships is not the project's C/C++ source.
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/app-node/node_modules/nan" "$LANGDIR/proj/.git/hooks"
printf '{"name":"app-node"}\n' > "$LANGDIR/proj/app-node/package.json"
: > "$LANGDIR/proj/app-node/node_modules/nan/nan.h"
: > "$LANGDIR/proj/.git/hooks/sample.c"
nm_expect "C headers only in node_modules/ and .git/ print no --identify-vendored note" info no-hint

# The CLI and the web UI say the same thing about subfolder manifests.
nm_info_cli="$(printf '%s\n' "$NM_CLI" | grep -o '\[INFO\] Package manifests[^"]*')"
nm_info_ep="$(printf '%s\n' "$NM_EP" | grep -o '\[INFO\] Package manifests[^"]*')"
[ -n "$nm_info_cli" ] && [ "$nm_info_cli" = "$nm_info_ep" ] \
    && pass "bomlens.sh and entrypoint.sh word the subfolder note the same" \
    || fail "the subfolder note differs between bomlens.sh and entrypoint.sh" "CLI: $nm_info_cli / entrypoint: $nm_info_ep"

# Detection stays per-language: a Python manifest beside another language's is
# "mixed", not python, so the all-in-one image is chosen as before.
rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj"
: > "$LANGDIR/proj/setup.py"
: > "$LANGDIR/proj/go.mod"
got="$(detect_lang "$LANGDIR/proj")"
[ "$got" = "mixed" ] && pass "setup.py beside another language reads as mixed" \
    || fail "a mixed tree detects as '$got'"

echo "== language detection: Android and .NET projects laid out below the root =="
# Android was recognized by the Groovy DSL, by the plugin id in a build script,
# or by a manifest at most three levels down, so a Kotlin DSL project, one that
# declares the plugin in a version catalog, and the standard
# app/src/main/AndroidManifest.xml all read as java. .NET looked at the root
# only, so a solution with its projects under src/ read as whatever the root held.
FX="$ROOT_DIR/tests/fixtures"
for fx in android-scope android-kotlin-dsl android-version-catalog; do
    got="$(detect_lang "$FX/$fx")"
    [ "$got" = "android" ] && pass "$fx detects as android" \
        || fail "$fx detects as '$got'" "an Android app would be scanned without the Android SDK image"
done

rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/app/src/main"
printf 'plugins {\n}\n' > "$LANGDIR/proj/build.gradle.kts"
: > "$LANGDIR/proj/app/src/main/AndroidManifest.xml"
got="$(detect_lang "$LANGDIR/proj")"
[ "$got" = "android" ] && pass "a Gradle project with app/src/main/AndroidManifest.xml detects as android" \
    || fail "app/src/main/AndroidManifest.xml under a Gradle root detects as '$got'"

got="$(detect_lang "$FX/dotnet-subfolder")"
[ "$got" = "dotnet" ] && pass "a .slnx solution with projects in src/ and an e2e-only package.json detects as dotnet" \
    || fail "dotnet-subfolder detects as '$got'" "neither the MAUI AndroidManifest.xml nor the e2e package.json may decide the language"

rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/src/App"
printf '{\n  "name": "web",\n  "dependencies": {\n    "express": "^4"\n  }\n}\n' > "$LANGDIR/proj/package.json"
: > "$LANGDIR/proj/src/App/App.csproj"
got="$(detect_lang "$LANGDIR/proj")"
[ "$got" = "mixed" ] && pass "a package.json with dependencies beside a .csproj in a subfolder reads as mixed" \
    || fail "a node app with a .csproj in a subfolder detects as '$got'"

rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj"
: > "$LANGDIR/proj/App.slnx"
got="$(detect_lang "$LANGDIR/proj")"
[ "$got" = "dotnet" ] && pass "a root .slnx detects as dotnet" \
    || fail "a root .slnx detects as '$got'"

echo "== a declared Java toolchain picks the cdxgen Java image =="
# A Gradle toolchain asks for that exact JDK, and each cdxgen Java image has one.
# The Java 21 image cannot resolve the dependencies of a build that declares
# Java 25, so the SBOM had none.
unset CDXGEN_JAVA_IMAGE CDXGEN_IMAGE_PREFIX BOMLENS_INCLUDE_NON_SHIPPED
# shellcheck source=../docker/lib/source-detect.sh
. "$ROOT_DIR/docker/lib/source-detect.sh"
J21="ghcr.io/cdxgen/cdxgen-temurin-java21:$CDXGEN_TAG"
J24="ghcr.io/cdxgen/cdxgen-temurin-java24:$CDXGEN_TAG"
J25="ghcr.io/cdxgen/cdxgen-temurin-java25:$CDXGEN_TAG"
java_case() {  # java_case <want> <description> [CDXGEN_JAVA_IMAGE]
    local got
    got="$(CDXGEN_JAVA_IMAGE="${3:-}" img_for_lang java "$LANGDIR/proj")"
    [ "$got" = "$1" ] && pass "$2" || fail "$2" "got '$got', want '$1'"
}
note_case() {  # note_case <description> <note function> <text>...: every text is in the note
    local desc="$1" fn="$2" got t
    shift 2
    got="$("$fn" "$LANGDIR/proj")"
    for t in "$@"; do
        case "$got" in *"$t"*) ;; *) fail "$desc" "no '$t' in: $got"; return 0 ;; esac
    done
    pass "$desc"
}
gradle_tree() {  # gradle_tree <path under proj> <content>
    rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj/$(dirname "$1")"
    printf 'rootProject.name = "demo"\n' > "$LANGDIR/proj/settings.gradle.kts"
    printf '%b' "$2" > "$LANGDIR/proj/$1"
}
gradle_tree build.gradle.kts 'plugins { java }\njava {\n    toolchain {\n        languageVersion = JavaLanguageVersion.of(25)\n    }\n}\n'
[ "$(detect_lang "$LANGDIR/proj")" = java ] && pass "the toolchain 25 fixture detects as java" || fail "toolchain fixture is not java"
java_case "$J25" "Kotlin DSL languageVersion = JavaLanguageVersion.of(25) picks the Java 25 image"
note_case "the INFO line names the Java 25 toolchain" java_image_note "[INFO] " "Java 25 toolchain"
[ "$(img_for_lang java)" = "$J21" ] && pass "without a scanned folder, java stays on the Java 21 image" \
    || fail "img_for_lang java with no folder: $(img_for_lang java)"
java_case "registry.example/java25:1" "CDXGEN_JAVA_IMAGE wins over the declared toolchain" "registry.example/java25:1"
java_case "$J25" "a CDXGEN_JAVA_IMAGE that is not an image reference is ignored" 'bad;rm -rf /'
case "$(CDXGEN_JAVA_IMAGE='bad;x' java_image_note "$LANGDIR/proj")" in
    *"[WARN] CDXGEN_JAVA_IMAGE is not an image reference"*) pass "an unusable CDXGEN_JAVA_IMAGE is reported" ;;
    *) fail "an unusable CDXGEN_JAVA_IMAGE is not reported" ;; esac
[ "$(CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ img_for_lang java "$LANGDIR/proj")" = "registry.example/mirror/cdxgen/cdxgen-temurin-java25:$CDXGEN_TAG" ] \
    && pass "the Java 25 image comes from CDXGEN_IMAGE_PREFIX too" || fail "the Java 25 image ignores CDXGEN_IMAGE_PREFIX"
[ "$(CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ CDXGEN_JAVA_IMAGE="$J24" img_for_lang java "$LANGDIR/proj")" = "registry.example/mirror/cdxgen/cdxgen-temurin-java24:$CDXGEN_TAG" ] \
    && pass "a ghcr.io/cdxgen/ CDXGEN_JAVA_IMAGE comes from CDXGEN_IMAGE_PREFIX" \
    || fail "CDXGEN_JAVA_IMAGE ignores CDXGEN_IMAGE_PREFIX: $(CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ CDXGEN_JAVA_IMAGE="$J24" img_for_lang java "$LANGDIR/proj")"

gradle_tree build.gradle.kts 'plugins { java }\njava { toolchain { languageVersion = JavaLanguageVersion.of(21) } }\n'
java_case "$J21" "a Java 21 toolchain stays on the Java 21 image"
[ -z "$(java_image_note "$LANGDIR/proj")" ] && pass "a Java 21 toolchain prints no note" || fail "a Java 21 toolchain prints a note"
gradle_tree build.gradle.kts 'plugins { java }\ndependencies { implementation("a:b:1") }\n'
java_case "$J21" "a build with no toolchain stays on the Java 21 image"
[ -z "$(java_image_note "$LANGDIR/proj")" ] && pass "no toolchain prints no note" || fail "no toolchain prints a note"
gradle_tree build.gradle.kts 'java { toolchain { languageVersion = JavaLanguageVersion.of(24) } }\n'
java_case "$J24" "a Java 24 toolchain picks the Java 24 image"
gradle_tree build.gradle 'java {\n  toolchain {\n    languageVersion.set(JavaLanguageVersion.of("25"))\n  }\n}\n'
java_case "$J25" "Groovy DSL languageVersion.set(JavaLanguageVersion.of(\"25\")) picks the Java 25 image"
gradle_tree build.gradle.kts 'kotlin {\n    jvmToolchain(25)\n}\n'
java_case "$J25" "Kotlin jvmToolchain(25) picks the Java 25 image"
gradle_tree buildSrc/src/main/kotlin/java-conventions.gradle.kts 'java { toolchain { languageVersion.set(JavaLanguageVersion.of(25)) } }\n'
java_case "$J25" "a buildSrc convention plugin's toolchain picks the Java 25 image"
gradle_tree build.gradle.kts 'java {\n    // languageVersion = JavaLanguageVersion.of(25)\n    toolchain { languageVersion = JavaLanguageVersion.of(21) }\n}\n'
java_case "$J21" "a commented-out toolchain line is not read"
gradle_tree build.gradle.kts 'java { toolchain { languageVersion = JavaLanguageVersion.of(21) } } // JavaLanguageVersion.of(25)\n'
java_case "$J21" "a comment at the end of a line is not read"
gradle_tree build.gradle.kts 'java {\n    /* old:\n       languageVersion = JavaLanguageVersion.of(25)\n    */ toolchain { languageVersion = JavaLanguageVersion.of(21) }\n    /* jvmToolchain(24) */\n}\n'
java_case "$J21" "a /* */ block comment, one line or several, is not read"
gradle_tree build.gradle.kts '/* not closed in this file\n'
printf 'kotlin { jvmToolchain(25) }\n' > "$LANGDIR/proj/settings.gradle.kts"
java_case "$J25" "an unclosed block comment does not hide the next file"
python3 -c "import sys; open(sys.argv[1], 'w').write('/*' * 200000)" "$LANGDIR/proj/build.gradle.kts"
t0=$(date +%s); java_case "$J25" "a 400 KB line of comment openers is skipped, not read as a block"
[ $(( $(date +%s) - t0 )) -lt 5 ] && pass "that line is read in under 5 seconds" || fail "a 400 KB comment line took $(( $(date +%s) - t0 ))s"
gradle_tree examples/demo/build.gradle.kts 'kotlin { jvmToolchain(25) }\n'
java_case "$J21" "a toolchain under examples/ (not shipped) is not read"
[ "$(BOMLENS_INCLUDE_NON_SHIPPED=1 img_for_lang java "$LANGDIR/proj")" = "$J25" ] \
    && pass "BOMLENS_INCLUDE_NON_SHIPPED=1 reads the toolchain under examples/ too" \
    || fail "BOMLENS_INCLUDE_NON_SHIPPED=1 does not read examples/"
gradle_tree app/build.gradle.kts 'kotlin { jvmToolchain(21) }\n'
printf 'kotlin { jvmToolchain(25) }\n' > "$LANGDIR/proj/build.gradle.kts"
java_case "$J25" "the highest toolchain across modules decides"

# The older JDKs have images too; the Java 11 and 17 ones are not named temurin.
for v in 8:cdxgen-temurin-java8 11:cdxgen-java11 17:cdxgen-java17; do
    gradle_tree build.gradle.kts "kotlin { jvmToolchain(${v%%:*}) }\n"
    java_case "ghcr.io/cdxgen/${v#*:}:$CDXGEN_TAG" "a Java ${v%%:*} toolchain picks ${v#*:}"
done
[ "$(CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ img_for_lang java "$LANGDIR/proj")" = "registry.example/mirror/cdxgen/cdxgen-java17:$CDXGEN_TAG" ] \
    && pass "cdxgen-java17 comes from CDXGEN_IMAGE_PREFIX too" || fail "cdxgen-java17 ignores CDXGEN_IMAGE_PREFIX"
[ "$(CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ CDXGEN_JAVA_IMAGE="ghcr.io/cdxgen/cdxgen-java11:$CDXGEN_TAG" img_for_lang java "$LANGDIR/proj")" = "registry.example/mirror/cdxgen/cdxgen-java11:$CDXGEN_TAG" ] \
    && pass "a ghcr.io/cdxgen/cdxgen-java11 CDXGEN_JAVA_IMAGE comes from CDXGEN_IMAGE_PREFIX" \
    || fail "CDXGEN_JAVA_IMAGE=cdxgen-java11 ignores CDXGEN_IMAGE_PREFIX"

# No image has these JDKs: the Java 21 image, with a warning.
for v in 22 23 26; do
    gradle_tree build.gradle.kts "kotlin { jvmToolchain($v) }\n"
    java_case "$J21" "a Java $v toolchain (no image has it) stays on the Java 21 image"
    note_case "a Java $v toolchain warns and points at CDXGEN_JAVA_IMAGE" java_image_note \
        "[WARN] The Gradle build declares a Java $v toolchain, and the cdxgen Java image has Java 21" \
        "auto-provisioning" "CDXGEN_JAVA_IMAGE"
done
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(99999999999999999999) }\n'
java_case "$J21" "an overlong version number is ignored"
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(025) }\n'
java_case "$J25" "a leading zero still reads as the version"

echo "== a Java toolchain taken from a variable is read from its definition =="
# Builds that let CI override the Java version pass a variable with a default;
# the Java 21 image was used for them and Gradle failed without a Java 25 JDK.
J17="ghcr.io/cdxgen/cdxgen-java17:$CDXGEN_TAG"
gradle_tree build.gradle "plugins { id 'java' }\ndef javaVersionProp = project.hasProperty('javaVer') ? project.getProperty('javaVer') : '25'\njava {\n    toolchain {\n        languageVersion = JavaLanguageVersion.of(javaVersionProp.toInteger())\n    }\n}\n"
java_case "$J25" "Groovy: the ternary's default '25' picks the Java 25 image"
printf 'org.gradle.jvmargs=-Xmx2g\njavaVer=17\n' > "$LANGDIR/proj/gradle.properties"
java_case "$J17" "Groovy: javaVer=17 in gradle.properties wins over the default"
gradle_tree build.gradle "def jv = findProperty('jv') ?: '24'\njava.toolchain.languageVersion = JavaLanguageVersion.of(jv)\n"
java_case "$J24" "Groovy: findProperty('jv') ?: '24' picks the Java 24 image"
gradle_tree build.gradle "def jv = project.findProperty('jv') ?: 25\njava.toolchain.languageVersion = JavaLanguageVersion.of(jv as int)\n"
java_case "$J25" "Groovy: project.findProperty(...) ?: 25 with as int"
gradle_tree build.gradle.kts 'val javaVersion = findProperty("javaVersion")?.toString() ?: "25"\njava { toolchain { languageVersion.set(JavaLanguageVersion.of(javaVersion.toInt())) } }\n'
java_case "$J25" "Kotlin: findProperty(...)?.toString() ?: \"25\" picks the Java 25 image"
printf 'javaVersion = 17\n' > "$LANGDIR/proj/gradle.properties"
java_case "$J17" "Kotlin: javaVersion = 17 in gradle.properties wins over the default"
gradle_tree build.gradle.kts 'val jdk = providers.gradleProperty("jdk").get()\nkotlin { jvmToolchain(jdk.toInt()) }\n'
printf 'jdk=25\n' > "$LANGDIR/proj/gradle.properties"
java_case "$J25" "Kotlin: providers.gradleProperty(\"jdk\") reads jdk=25 from gradle.properties"
gradle_tree build.gradle.kts 'val jdk = providers.gradleProperty("jdk").getOrElse("24")\nkotlin { jvmToolchain(jdk.toInt()) }\n'
java_case "$J24" "Kotlin: getOrElse(\"24\") is the default"
gradle_tree build.gradle.kts 'val jdk: String by project\nkotlin { jvmToolchain(jdk.toInt()) }\n'
printf 'jdk=25\n' > "$LANGDIR/proj/gradle.properties"
java_case "$J25" "Kotlin: val jdk: String by project reads jdk=25 from gradle.properties"
gradle_tree app/build.gradle "def v = findProperty('v') ?: '11'\njava.toolchain.languageVersion = JavaLanguageVersion.of(v)\n"
printf 'v=25\n' > "$LANGDIR/proj/gradle.properties"
java_case "$J25" "a module's property is read from the root gradle.properties"
gradle_tree build.gradle.kts 'val jdk = 25\nkotlin { jvmToolchain(jdk) }\n'
java_case "$J25" "a variable set to a number is read"
gradle_tree build.gradle.kts 'val jdk = System.getenv("JDK") ?: "25"\nkotlin { jvmToolchain(jdk.toInt()) }\n'
java_case "$J25" "an environment variable's default is read"
gradle_tree build.gradle.kts 'val jdk = System.getenv("JDK")\nkotlin { jvmToolchain(jdk.toInt()) }\n'
java_case "$J21" "an environment variable with no default is not read"
gradle_tree build.gradle.kts 'val jdk = System.getProperty("jdk") ?: "x"\nkotlin { jvmToolchain(jdk.toInt()) }\n'
printf 'jdk=25\n' > "$LANGDIR/proj/gradle.properties"
java_case "$J21" "System.getProperty is not a Gradle property"
gradle_tree build.gradle.kts '// val jdk = 25\nkotlin { jvmToolchain(jdk) }\n'
java_case "$J21" "a commented-out definition is not read"
gradle_tree build.gradle.kts 'val jdk = 99999\nkotlin { jvmToolchain(jdk) }\n'
java_case "$J21" "an overlong default is ignored"
gradle_tree build.gradle.kts 'val jdk = libs.versions.java.get()\nkotlin { jvmToolchain(jdk.toInt()) }\n'
java_case "$J21" "a version catalog value is not read"
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(jdk.toInt()) }\n'
printf 'val jdk = 25\n' > "$LANGDIR/proj/other.gradle.kts"
java_case "$J21" "a variable of another file is not read"
gradle_tree build.gradle.kts 'val jdk = providers.gradleProperty("jdk").get()\nkotlin { jvmToolchain(jdk.toInt()) }\n'
python3 -c "import sys; open(sys.argv[1], 'w').write('jdk=' + '2' * 5000 + '\njdk=25\n')" "$LANGDIR/proj/gradle.properties"
java_case "$J25" "a gradle.properties line over 4096 characters is skipped"
printf 'jdk=17\njdk=25\n' > "$LANGDIR/proj/gradle.properties"
java_case "$J25" "the last value of a key in gradle.properties counts, as in Gradle"
# Only regular files are read: a committed symlink to /dev/zero or a FIFO
# named gradle.properties would otherwise hang the scan.
gradle_tree app/build.gradle "def v = findProperty('v') ?: '24'\njava.toolchain.languageVersion = JavaLanguageVersion.of(v)\n"
ln -s /dev/zero "$LANGDIR/proj/gradle.properties"
mkfifo "$LANGDIR/proj/app/gradle.properties" 2>/dev/null || true
t0=$(date +%s); java_case "$J24" "a gradle.properties that is a symlink to /dev/zero or a FIFO is not read"
[ $(( $(date +%s) - t0 )) -lt 5 ] && pass "that tree is read in under 5 seconds" || fail "a /dev/zero or FIFO gradle.properties took $(( $(date +%s) - t0 ))s"
gradle_tree build.gradle "java { def w = '11' }\ndef w = '24'\nkotlin { jvmToolchain(w) }\n"
java_case "$J24" "a definition outside any block wins over an earlier one inside a block"

echo "== the Gradle wrapper's version limits the cdxgen Java image =="
# A wrapper runs only on the JDKs its Gradle supports: a 6.9.4 wrapper fails
# on Java 21 ("Unsupported class file major version 65") and the SBOM had none.
J8="ghcr.io/cdxgen/cdxgen-temurin-java8:$CDXGEN_TAG"
J11="ghcr.io/cdxgen/cdxgen-java11:$CDXGEN_TAG"
J17="ghcr.io/cdxgen/cdxgen-java17:$CDXGEN_TAG"
wrapper_at() {  # wrapper_at <folder under proj, or .> <distribution file> [no-gradlew]
    mkdir -p "$LANGDIR/proj/$1/gradle/wrapper"
    printf 'distributionBase=GRADLE_USER_HOME\ndistributionUrl=https\\://services.gradle.org/distributions/%s\n' "$2" \
        > "$LANGDIR/proj/$1/gradle/wrapper/gradle-wrapper.properties"
    [ -n "${3:-}" ] || printf '#!/bin/sh\n' > "$LANGDIR/proj/$1/gradlew"
}
wrapper_case() {  # wrapper_case <distribution file> <want> <description>
    gradle_tree build.gradle "plugins { id 'java' }\n"
    wrapper_at . "$1"
    java_case "$2" "$3"
}
wrapper_case gradle-4.10.3-bin.zip "$J8" "a Gradle 4.10.3 wrapper picks the Java 8 image"
wrapper_case gradle-5.6.4-all.zip "$J11" "a Gradle 5.6.4 wrapper picks the Java 11 image"
wrapper_case gradle-6.9.4-bin.zip "$J11" "a Gradle 6.9.4 wrapper picks the Java 11 image"
note_case "a Gradle 6.9.4 wrapper says why" java_image_note "[INFO] The Gradle wrapper (Gradle 6.9.4) cannot run on Java 21; using the cdxgen Java 11 image."
wrapper_case gradle-7.2-bin.zip "$J11" "a Gradle 7.2 wrapper picks the Java 11 image"
wrapper_case gradle-7.3-bin.zip "$J17" "a Gradle 7.3 wrapper picks the Java 17 image"
wrapper_case gradle-7.5.1-bin.zip "$J17" "a Gradle 7.5.1 wrapper picks the Java 17 image"
wrapper_case gradle-8.4-bin.zip "$J17" "a Gradle 8.4 wrapper picks the Java 17 image"
wrapper_case gradle-8.5-bin.zip "$J21" "a Gradle 8.5 wrapper stays on the Java 21 image"
[ -z "$(java_image_note "$LANGDIR/proj")" ] && pass "a Gradle 8.5 wrapper prints no note" || fail "a Gradle 8.5 wrapper prints a note"
wrapper_case gradle-9.6.0-bin.zip "$J21" "a Gradle 9.6.0 wrapper stays on the Java 21 image"
wrapper_case gradle-8.0-milestone-1-bin.zip "$J17" "a milestone wrapper counts as its release"
wrapper_case gradle-9.0-rc-1-all.zip "$J21" "a release candidate wrapper counts as its release"
gradle_tree build.gradle "plugins { id 'java' }\n"
wrapper_at . gradle-6.9.4-bin.zip no-gradlew
java_case "$J21" "a wrapper with no gradlew beside it is not used (the image's Gradle runs)"

# Toolchain and wrapper together.
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(17) }\n'
wrapper_at . gradle-7.6.4-bin.zip
java_case "$J17" "a Java 17 toolchain with a Gradle 7.6.4 wrapper picks the Java 17 image"
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(25) }\n'
wrapper_at . gradle-9.1.0-bin.zip
java_case "$J25" "a Java 25 toolchain with a Gradle 9.1.0 wrapper picks the Java 25 image"
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(25) }\n'
wrapper_at . gradle-8.14.3-bin.zip
java_case "$J21" "a Java 25 toolchain with a Gradle 8.14.3 wrapper (no Java 25) stays on the Java 21 image"
note_case "that conflict warns with both versions and CDXGEN_JAVA_IMAGE" java_image_note \
    "[WARN] The Gradle build declares a Java 25 toolchain, but its wrapper (Gradle 8.14.3) cannot run on Java 25" \
    "auto-provisioning" "CDXGEN_JAVA_IMAGE"
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(21) }\n'
wrapper_at . gradle-6.9.4-bin.zip
java_case "$J11" "a Java 21 toolchain with a Gradle 6.9.4 wrapper picks the Java 11 image the wrapper runs on"
note_case "that conflict warns and says why the image is not Java 21" java_image_note \
    "[WARN] The Gradle build declares a Java 21 toolchain, but its wrapper (Gradle 6.9.4) cannot run on Java 21" \
    "[INFO] The Gradle wrapper (Gradle 6.9.4)"
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(8) }\n'
wrapper_at . gradle-9.6.0-bin.zip
java_case "$J21" "a Java 8 toolchain with a Gradle 9 wrapper (needs Java 17 or later) stays on the Java 21 image"

# How the wrapper version is read: the file name at the end of distributionUrl.
gradle_tree build.gradle "plugins { id 'java' }\n"
wrapper_at . gradle-6.9.4-bin.zip
printf 'distributionUrl=https\\://repo.example/gradle-8.5/dist/gradle-6.9.4-bin.zip\n' > "$LANGDIR/proj/gradle/wrapper/gradle-wrapper.properties"
java_case "$J11" "a gradle-8.5 folder in the URL does not hide the gradle-6.9.4-bin.zip file name"
printf 'distributionUrl https\\://services.gradle.org/distributions/gradle-6.9.4-bin.zip\n' > "$LANGDIR/proj/gradle/wrapper/gradle-wrapper.properties"
java_case "$J11" "a space between the key and the value is read like ="
printf 'distributionUrl=https\\://services.gradle.org/distributions-snapshots/gradle-8.6-20231215224233+0000-bin.zip\n' > "$LANGDIR/proj/gradle/wrapper/gradle-wrapper.properties"
java_case "$J21" "a snapshot distribution counts as its release"
printf 'distributionUrl=https\\://repo.example/tools/our-gradle-6.9.4.zip\n' > "$LANGDIR/proj/gradle/wrapper/gradle-wrapper.properties"
java_case "$J21" "a custom distribution file name is not read as a version"
note_case "an unreadable wrapper version is reported" java_image_note \
    "[INFO] The Gradle wrapper version could not be read from gradle/wrapper/gradle-wrapper.properties"

# Which wrappers run. With gradlew at the root only its wrapper runs, even when
# its version cannot be read; with a Gradle file at the root and no gradlew
# the image's Gradle runs there and no nested wrapper does.
gradle_tree build.gradle "plugins { id 'java' }\n"
wrapper_at . our-gradle.zip
gradle_tree_add() { mkdir -p "$LANGDIR/proj/$1"; printf "plugins { id 'java' }\n" > "$LANGDIR/proj/$1/build.gradle"; }
gradle_tree_add legacy; wrapper_at legacy gradle-4.10.3-bin.zip
java_case "$J21" "a root gradlew with an unreadable version does not fall through to a nested old wrapper"
note_case "and the unreadable root version is reported" java_image_note "[INFO] The Gradle wrapper version could not be read"
gradle_tree build.gradle "plugins { id 'java' }\n"
gradle_tree_add legacy; wrapper_at legacy gradle-4.10.3-bin.zip
java_case "$J21" "a root build file with no gradlew ignores a nested old wrapper"

# A root with no Gradle file: the builds below it, each with its own wrapper.
nested_root() { rm -rf "${LANGDIR:?}/proj" && mkdir -p "$LANGDIR/proj"; }
nested_root
gradle_tree_add a; wrapper_at a gradle-8.4-bin.zip
gradle_tree_add b; wrapper_at b gradle-6.9.4-bin.zip
java_case "$J11" "nested wrappers 8.4 and 6.9.4 share Java 11 and 8, and get Java 11"
nested_root
gradle_tree_add a; wrapper_at a gradle-9.6.0-bin.zip
gradle_tree_add b; wrapper_at b gradle-6.9.4-bin.zip
java_case "$J11" "nested wrappers with no common JDK are chosen for the lowest one"
note_case "and warn with both versions and CDXGEN_JAVA_IMAGE" java_image_note \
    "[WARN] No cdxgen Java image runs every Gradle wrapper in this tree (Gradle 9.6.0, 6.9.4)" "CDXGEN_JAVA_IMAGE"
nested_root
gradle_tree_add a; wrapper_at a gradle-8.14.3-bin.zip
mkdir -p "$LANGDIR/proj/b/gradle/wrapper"; wrapper_at b gradle-4.10.3-bin.zip
java_case "$J21" "a nested gradlew with no settings or build file beside it is not a build"
nested_root
for skip in buildSrc build-logic .hidden examples/demo; do
    gradle_tree_add "$skip"; wrapper_at "$skip" gradle-4.10.3-bin.zip
done
gradle_tree_add app; wrapper_at app gradle-8.14.3-bin.zip
java_case "$J21" "wrappers under buildSrc, build-logic, dot folders and examples/ are not read"
nested_root
gradle_tree_add app; wrapper_at app gradle-8.14.3-bin.zip
printf 'includeBuild("tools")\n' > "$LANGDIR/proj/app/settings.gradle"
gradle_tree_add app/tools; wrapper_at app/tools gradle-4.10.3-bin.zip
java_case "$J21" "a build named in another's includeBuild(...) is not read on its own"
nested_root
gradle_tree_add a/b/c/d/e; wrapper_at a/b/c/d/e gradle-6.9.4-bin.zip
java_case "$J11" "a build five folders down is read"
nested_root
gradle_tree_add a/b/c/d/e/f; wrapper_at a/b/c/d/e/f gradle-6.9.4-bin.zip
java_case "$J21" "a build six folders down is not read"

echo "== a Gradle toolchain failure in stage 1 picks the image to run again in =="
# build-prep.sh writes java-toolchain-missing=N when Gradle could not find a
# Java N toolchain; java_retry_image turns that into the image to rerun in.
RLOG="$LANGDIR/stage1.log"
retry_case() {  # retry_case <want image or ""> <description> <image used> [CDXGEN_JAVA_IMAGE]
    JAVA_RETRY_IMAGE="unset"
    CDXGEN_JAVA_IMAGE="${4:-}" java_retry_image "$LANGDIR/proj" "$RLOG" "$3"
    [ "$JAVA_RETRY_IMAGE" = "$1" ] && pass "$2" || fail "$2" "got '$JAVA_RETRY_IMAGE', want '$1'"
}
gradle_tree build.gradle "plugins { id 'java' }\n"
printf '[build-prep] gradle-dependencies: failed (rc=1)\n[build-prep]   > Cannot find a Java installation on your machine (Linux 6.10 aarch64) matching: {languageVersion=25, vendor=any vendor}.\n[build-prep] gradle-dependencies: Gradle asked for a Java 25 toolchain, which this image does not have (java-toolchain-missing=25)\n' > "$RLOG"
retry_case "$J25" "Java 25 asked for in the Java 21 image: rerun in the Java 25 image" "$J21"
[ "$JAVA_RETRY_JDK" = 25 ] && pass "JAVA_RETRY_JDK names the JDK" || fail "JAVA_RETRY_JDK is '$JAVA_RETRY_JDK'"
retry_case "" "no rerun in the image that already has that JDK" "$J25"
retry_case "" "no rerun when CDXGEN_JAVA_IMAGE names the image" "registry.example/j:1" "registry.example/j:1"
[ "$(CDXGEN_IMAGE_PREFIX=registry.example/mirror/cdxgen/ bash -c '. "$1"; java_retry_image "$2" "$3" x; echo "$JAVA_RETRY_IMAGE"' _ "$ROOT_DIR/docker/lib/source-detect.sh" "$LANGDIR/proj" "$RLOG")" \
    = "registry.example/mirror/cdxgen/cdxgen-temurin-java25:$CDXGEN_TAG" ] \
    && pass "the rerun image comes from CDXGEN_IMAGE_PREFIX" || fail "the rerun image ignores CDXGEN_IMAGE_PREFIX"
wrapper_at . gradle-8.14.3-bin.zip
retry_case "" "no rerun when the Gradle wrapper cannot run on that JDK" "$J21"
rm -rf "${LANGDIR:?}/proj/gradlew" "${LANGDIR:?}/proj/gradle"
printf '[build-prep] gradle-dependencies: Gradle asked for a Java 23 toolchain, which this image does not have (java-toolchain-missing=23)\n' > "$RLOG"
retry_case "" "no rerun for a JDK no image has" "$J21"
printf 'some task printed (java-toolchain-missing=25)\n' > "$RLOG"
retry_case "" "the marker counts only on a build-prep line" "$J21"
: > "$RLOG"
retry_case "" "no marker, no rerun" "$J21"
retry_case "" "no log, no rerun" "$J21"
rm -f "$RLOG"
# The marker itself: build-prep.sh reads Gradle's own messages, old and new.
gradle_marker() {  # gradle_marker <stderr text>: what prep_step prints for it
    local d; d=$(mktemp -d)
    printf '%b' "$1" > "$d/err"
    sed -n '/^prep_step() {$/,/^}$/p' "$ROOT_DIR/docker/lib/build-prep.sh" > "$d/fn.sh"
    sh -c '. "$1/fn.sh"; PREP_APPLIED=""; PREP_FAILED=""; run_supervised_timeout() { shift; cat "$2" >&2; return 1; }; prep_step gradle-dependencies 9 x "$1/err"' _ "$d" 2>&1 \
        | grep -o 'java-toolchain-missing=[0-9]*'
    rm -rf "$d"
}
[ "$(gradle_marker '* What went wrong:\nCannot find a Java installation on your machine (Linux 6.10 aarch64) matching: {languageVersion=25, vendor=any vendor, implementation=vendor-specific}.\n')" = java-toolchain-missing=25 ] \
    && pass "build-prep.sh marks Gradle 8/9's missing toolchain" || fail "no marker for Gradle 8/9's message"
[ "$(gradle_marker 'No matching toolchains found for requested specification: {languageVersion=17, vendor=any, implementation=vendor-specific}.\n')" = java-toolchain-missing=17 ] \
    && pass "build-prep.sh marks Gradle 7's missing toolchain" || fail "no marker for Gradle 7's message"
[ -z "$(gradle_marker 'Could not resolve com.example:a:1.\n')" ] \
    && pass "another Gradle failure gets no marker" || fail "another Gradle failure got a marker"

# A mixed tree runs in the all-in-one image; only a warning for the toolchain.
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(25) }\n'
: > "$LANGDIR/proj/requirements.txt"
[ "$(detect_lang "$LANGDIR/proj")" = mixed ] && pass "the Gradle and Python fixture detects as mixed" || fail "mixed fixture is not mixed"
note_case "a mixed tree with a Java 25 toolchain warns and points at CDXGEN_JAVA_IMAGE" java_mixed_note \
    "[WARN] The Gradle build declares a Java 25 toolchain" "all-in-one" "CDXGEN_JAVA_IMAGE"
gradle_tree build.gradle.kts 'kotlin { jvmToolchain(21) }\n'
[ -z "$(java_mixed_note "$LANGDIR/proj")" ] && pass "a mixed tree with a Java 21 toolchain prints no warning" \
    || fail "a mixed tree with a Java 21 toolchain warns"

echo "== the web UI's cdxgen sibling reruns once in the Java image Gradle asks for =="
# generate_sbom_cdxgen (entrypoint.sh) against a stub docker: the stage 1
# sibling, its name and cidfile, the SBOM it writes and the marker it prints.
EPD="$(mktemp -d)"; mkdir -p "$EPD/bin" "$EPD/out" "$EPD/src"
awk '/^self_container_id\(\) \{$/ { on = 1 } on { print } on && /^generate_sbom_cdxgen\(\) \{$/ { g = 1 } g && /^}$/ { exit }' \
    "$ROOT_DIR/docker/entrypoint.sh" | sed 's#/proc/self/mountinfo#"$EP_MOUNTINFO"#' > "$EPD/fn.sh"
cat > "$EPD/bin/docker" <<'STUB'
#!/bin/bash
d="$EP_DIR"; echo "docker $*" >> "$d/log"
case "$1" in
  run)
    name=""; cidf=""; img=""; prev=""
    for a in "$@"; do
      case "$prev" in --name) name="$a" ;; --cidfile) cidf="$a" ;; --entrypoint) img="next" ;; *) [ "$img" = next ] && img="$a" ;; esac
      prev="$a"
    done
    if grep -qxF -e "$name" "$d/names" 2>/dev/null; then echo "Conflict. The container name \"/$name\" is already in use" >&2; exit 125; fi
    echo "$name" >> "$d/names"
    if [ -z "${EP_NO_CID:-}" ]; then cid="cid$RANDOM"; echo "$cid" > "$cidf"; echo "$cid $name" >> "$d/cids"; fi
    # The files handed over beside the prep file, as the sibling sees them:
    # its /bomlens-state is the host folder bound there (its run folder).
    runroot=""; prev=""
    for a in "$@"; do
      [ "$prev" = --mount ] && case "$a" in
        type=bind,source=*,target=/bomlens-state) runroot="${a#type=bind,source=}"; runroot="${runroot%,target=/bomlens-state}" ;;
      esac
      prev="$a"
    done
    for a in "$@"; do
      v="${a#*=}"
      case "$v" in /bomlens-state/*) [ -n "$runroot" ] && v="$runroot${v#/bomlens-state}" ;; esac
      case "$a" in
        BOMLENS_CONDA_READER=*) cmp -s "$v" "$LIBDIR/identify-conda.py" && echo "conda $v" >> "$d/handed" ;;
        BOMLENS_PYTHON_VENV_READER=*) cmp -s "$v" "$LIBDIR/read-python-venv.py" && echo "venv $v" >> "$d/handed" ;;
      esac
    done
    bom="${*: -2:1}"
    case "$img" in *"${EP_MARKER_IMG:-cdxgen-temurin-java21}"*)
      echo "[build-prep] gradle-dependencies: Gradle asked for a Java 25 toolchain, which this image does not have (java-toolchain-missing=25)" ;; esac
    case "$img" in *"${EP_NOWRITE_IF:-x-none-x}"*) ;; *) echo "from=$img" > "$bom" ;; esac
    exit "${EP_RUN_RC:-0}" ;;
  rm)
    for a in "$@"; do
      n="$(awk -v c="$a" '$1 == c { print $2 }' "$d/cids" 2>/dev/null)"
      grep -vxF -e "${n:-$a}" "$d/names" > "$d/names.t" 2>/dev/null; mv -f "$d/names.t" "$d/names"
    done
    exit 0 ;;
  inspect)
    # The host folder bound at this container's /bomlens-state (here the
    # same folder as GUARD_STATE_DIR).
    # The bind mounts sibling_scan_mounts reads: EP_SCAN_MOUNTS, host
    # folder and container path per line.
    case "$*" in *'"/bomlens-state"'*) echo "$d/state" ;; *'.Type'*) printf '%b' "${EP_SCAN_MOUNTS:-}" ;; *) echo "${EP_OOM:-false}" ;; esac
    exit 0 ;;
  info) [ -z "${EP_MEM:-}" ] || echo "$EP_MEM"; exit 0 ;;
  image) [ -n "${EP_ABSENT:-}" ] && case "$*" in *"$EP_ABSENT"*) exit 1 ;; esac; exit 0 ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$EPD/bin/docker"
printf "plugins { id 'java' }\n" > "$EPD/src/build.gradle"
ep_run() {  # ep_run [VAR=value...]: run generate_sbom_cdxgen once, results in $EPD
    rm -f "$EPD/log" "$EPD/names" "$EPD/cids" "$EPD/out/b.json" "$EPD/src/b.json" "$EPD/res" "$EPD/handed"
    ( cd "${EP_CWD:-$EPD/out}" || exit 1
      set +u  # entrypoint.sh does not run under set -u
      export PROJECT_NAME=p PROJECT_VERSION=1 CDX_SPEC_VERSION=1.6 FETCH_LICENSE=false
      unset CDXGEN_JAVA_IMAGE CDXGEN_IMAGE_PREFIX SBOM_PULL SOURCE_ROOT_HOST
      for kv in "$@"; do export "${kv?}"; done
      export EP_DIR="$EPD" PATH="$EPD/bin:$PATH" LIBDIR="$ROOT_DIR/docker/lib"
      # shellcheck source=../docker/lib/source-detect.sh
      . "$ROOT_DIR/docker/lib/source-detect.sh"
      # shellcheck disable=SC1091
      . "$EPD/fn.sh"
      # shellcheck source=../docker/lib/build-broker.sh
      . "$ROOT_DIR/docker/lib/build-broker.sh"
      # With the build broker on, this side has no docker: the stub that
      # stands for one records any call.
      # shellcheck disable=SC2034  # read by build-broker.sh
      BROKER_SEQ_FILE="$EPD/seq"; rm -f "$EPD/seq"
      [ -z "${BOMLENS_BUILD_BROKER:-}" ] || export PATH="$EPD/nodocker:$PATH"
      self_container_id() { echo self; }
      # Stands for /src: the folder the web UI was started from.
      # shellcheck disable=SC2034  # read by sibling_scan_mounts (fn.sh)
      [ -z "${EP_BASES:-}" ] || SIBLING_SCAN_BASES="$EP_BASES"
      # The guard-state mount both launchers provide: build-prep.sh is handed
      # over as a file there. Without it the -c fallback passes the whole
      # script as one argument, over Linux's 128 KB limit for one.
      GUARD_STATE_DIR="$EPD/state"; mkdir -p "$GUARD_STATE_DIR"
      generate_sbom_cdxgen "${EP_SRC:-$EPD/src}" b.json; echo "rc=$? reason=$CDXGEN_FAIL_REASON" > "$EPD/res"
    ) > "$EPD/stdout" 2>&1
}
ep_runs() { grep -c '^docker run' "$EPD/log" 2>/dev/null; }
printf '1 1 0:1 / %s rw - fake fake rw\n' "$EPD/out" > "$EPD/mountinfo.shared"
: > "$EPD/mountinfo.none"
J21R="ghcr.io/cdxgen/cdxgen-temurin-java21:$CDXGEN_TAG"; J25R="ghcr.io/cdxgen/cdxgen-temurin-java25:$CDXGEN_TAG"

ep_run EP_MOUNTINFO="$EPD/mountinfo.shared"
{ grep -qx "rc=0 reason=" "$EPD/res" && [ "$(ep_runs)" -eq 2 ] && grep -qx "from=$J25R" "$EPD/out/b.json" \
    && grep -qF "[INFO] Gradle asked for Java 25; rerunning in $J25R" "$EPD/stdout" \
    && ! grep -q '^docker run.* -c ' "$EPD/log"; } \
    && pass "UI: a Java 25 toolchain failure reruns the sibling in the Java 25 image and keeps its SBOM" \
    || fail "UI: no rerun in the Java 25 image" "$(cat "$EPD/res" "$EPD/stdout")"
# The sibling does not share this container's /tmp, where the CLI and the
# execution plan mount identify-conda.py and read-python-venv.py: the web UI
# copies both beside the prep file in the sibling's run folder, names them to
# build-prep.sh by their path in the sibling, and removes them afterwards.
_handed_conda=$(awk '$1 == "conda" { print $2; exit }' "$EPD/handed" 2>/dev/null)
_handed_venv=$(awk '$1 == "venv" { print $2; exit }' "$EPD/handed" 2>/dev/null)
{ case "$_handed_conda" in "$EPD/state/run/"*/*-conda.py) true ;; *) false ;; esac \
    && case "$_handed_venv" in "$EPD/state/run/"*/*-venv.py) true ;; *) false ;; esac \
    && [ ! -e "$_handed_conda" ] && [ ! -e "$_handed_venv" ]; } \
    && pass "UI: identify-conda.py and read-python-venv.py are handed to the sibling beside the prep file and removed after" \
    || fail "UI: the conda or venv reader is not handed to the sibling" "$(cat "$EPD/handed" 2>&1; grep '^docker run' "$EPD/log")"
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_MARKER_IMG=cdxgen-temurin-java
[ "$(ep_runs)" -eq 2 ] && pass "UI: the rerun with the forced image does not rerun again" \
    || fail "UI: the rerun recursed" "runs: $(ep_runs)"
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_NOWRITE_IF=java25
{ grep -qx "rc=0 reason=" "$EPD/res" && grep -qx "from=$J21R" "$EPD/out/b.json" \
    && grep -qF "keeping the result from $J21R" "$EPD/stdout" && ! grep -qF "[WARN] cdxgen" "$EPD/stdout"; } \
    && pass "UI: a rerun with no SBOM keeps the first one, clears the failure reason and says it once" \
    || fail "UI: the first SBOM is not kept" "$(cat "$EPD/res" "$EPD/stdout")"
ep_run EP_MOUNTINFO="$EPD/mountinfo.none" EP_NOWRITE_IF=java25
{ grep -qx "rc=0 reason=" "$EPD/res" && grep -qx "from=$J21R" "$EPD/out/b.json" && [ ! -e "$EPD/src/b.json" ]; } \
    && pass "UI: with the SBOM written in the tree, the kept first SBOM still lands in the run folder" \
    || fail "UI: the kept first SBOM is not in the run folder" "$(cat "$EPD/res"; ls "$EPD/src" "$EPD/out")"
ep_run EP_MOUNTINFO="$EPD/mountinfo.none"
{ grep -qx "rc=0 reason=" "$EPD/res" && grep -qx "from=$J25R" "$EPD/out/b.json" && [ ! -e "$EPD/src/b.json" ]; } \
    && pass "UI: with the SBOM written in the tree, the rerun's SBOM is moved to the run folder" \
    || fail "UI: the rerun's SBOM is not in the run folder" "$(cat "$EPD/res"; ls "$EPD/src" "$EPD/out")"
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_NO_CID=1
{ grep -qx "rc=0 reason=" "$EPD/res" && [ "$(ep_runs)" -eq 2 ] && ! grep -q Conflict "$EPD/stdout" && grep -qx "from=$J25R" "$EPD/out/b.json"; } \
    && pass "UI: with no container id read, the first sibling is removed by name before the rerun" \
    || fail "UI: the rerun hit a container name conflict" "$(cat "$EPD/res" "$EPD/stdout")"
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" SBOM_PULL=never EP_ABSENT=cdxgen-temurin-java25
{ grep -qx "rc=0 reason=" "$EPD/res" && [ "$(ep_runs)" -eq 1 ] && ! grep -q '^docker pull' "$EPD/log" \
    && grep -qF "[WARN] $J25R is not here (SBOM_PULL=never)" "$EPD/stdout"; } \
    && pass "UI: SBOM_PULL=never with the image absent keeps the first result, no pull" \
    || fail "UI: SBOM_PULL=never pulled or reran" "$(cat "$EPD/res" "$EPD/stdout")"
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_ABSENT=cdxgen-temurin-java25
{ [ "$(ep_runs)" -eq 2 ] && grep -q "^docker pull $J25R\$" "$EPD/log" && grep -qF "[INFO] Pulling $J25R" "$EPD/stdout"; } \
    && pass "UI: an absent rerun image is pulled with progress" || fail "UI: the rerun image is not pulled" "$(cat "$EPD/log")"
echo "== the web UI's cdxgen sibling asks the build broker when it has one =="
# generate_sbom_cdxgen with BOMLENS_BUILD_BROKER, against server.py's own
# BuildBroker running the stub docker above. This side has no docker at all
# ($EPD/nodocker records a call), so every engine operation goes through the
# request files.
mkdir -p "$EPD/nodocker"
printf '#!/bin/sh\necho "docker $*" >> "%s/scan-side-docker"\nexit 99\n' "$EPD" > "$EPD/nodocker/docker"
chmod +x "$EPD/nodocker/docker"
bb_start() {  # bb_start [VAR=value...]: BuildBroker on $EPD/broker, with those settings
    rm -rf "${EPD:?}/broker" "${EPD:?}/tools" "$EPD/bb.stop" "$EPD/scan-side-docker"; mkdir -p "$EPD/broker" "$EPD/tools"
    EP_DIR="$EPD" PATH="$EPD/bin:$PATH" python3 -I - "$ROOT_DIR" "$EPD" "$@" > "$EPD/bb.log" 2>&1 <<'PY' &
import os, sys, threading, time
root, epd = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(root, "docker", "web"))
import server
env = dict(os.environ)
for kv in sys.argv[3:]:
    k, v = kv.split("=", 1)
    env[k] = v
ctx = server.BrokerContext(os.path.join(epd, "broker"), env, os.path.join(epd, "src"), os.path.join(epd, "out"),
                           tools_dir=os.path.join(epd, "tools"), tools_source=os.path.join(epd, "tools"))
b = server.BuildBroker(ctx, lambda line: print(line, flush=True))
stop = threading.Event()
def watch():
    while not os.path.exists(os.path.join(epd, "bb.stop")):
        time.sleep(0.05)
    stop.set()
threading.Thread(target=watch, daemon=True).start()
b.serve(stop, 0.05)
PY
    BB_PID=$!
}
bb_stop() { : > "$EPD/bb.stop"; wait "$BB_PID" 2>/dev/null; }
bb_clean() { [ -z "$(find "$EPD/broker" -mindepth 1 2>/dev/null)" ]; }

bb_start
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker"
bb_stop
{ grep -qx "rc=0 reason=" "$EPD/res" && [ "$(ep_runs)" -eq 2 ] && grep -qx "from=$J25R" "$EPD/out/b.json" \
    && grep -qF "[INFO] Gradle asked for Java 25; rerunning in $J25R" "$EPD/stdout" \
    && grep -qF "[build-prep] gradle-dependencies: Gradle asked for a Java 25 toolchain" "$EPD/stdout" \
    && [ ! -e "$EPD/scan-side-docker" ] && [ ! -e "$EPD/out/bomlens-build.cdx.json" ] && bb_clean \
    && grep '^docker run' "$EPD/log" | grep -q -- "--mount type=bind,\"source=$EPD/tools\",\"target=/bomlens-tools\",readonly" \
    && ! grep '^docker run' "$EPD/log" | grep -q -- "--volumes-from"; } \
    && pass "broker: a Java build and its rerun run through the broker, with the build's output shown and no docker on the scan side" \
    || fail "broker: Java build through the broker" "$(cat "$EPD/res" "$EPD/stdout" "$EPD/bb.log" "$EPD/scan-side-docker" 2>/dev/null)"

bb_start EP_ABSENT=cdxgen-temurin-java25
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker"
bb_stop
{ [ "$(ep_runs)" -eq 2 ] && grep -q "^docker pull $J25R\$" "$EPD/log" && grep -qF "[INFO] Pulling $J25R" "$EPD/stdout" \
    && grep -q "^docker image inspect --format {{.Id}} $J25R\$" "$EPD/log" && [ ! -e "$EPD/scan-side-docker" ]; } \
    && pass "broker: an absent rerun image is looked for and pulled through the broker" \
    || fail "broker: rerun image pull through the broker" "$(cat "$EPD/log" "$EPD/stdout" "$EPD/bb.log")"

bb_start SBOM_PULL=never EP_ABSENT=cdxgen-temurin-java25
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker" SBOM_PULL=never
bb_stop
{ grep -qx "rc=0 reason=" "$EPD/res" && [ "$(ep_runs)" -eq 1 ] && ! grep -q '^docker pull' "$EPD/log" \
    && grep -qF "[WARN] $J25R is not here (SBOM_PULL=never)" "$EPD/stdout"; } \
    && pass "broker: SBOM_PULL=never keeps the first result and asks for no pull" \
    || fail "broker: SBOM_PULL=never" "$(cat "$EPD/res" "$EPD/stdout" "$EPD/bb.log")"

bb_start EP_RUN_RC=137 EP_OOM=true
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker" EP_MARKER_IMG=x-none-x
bb_stop
{ grep -qx "rc=1 reason=oom" "$EPD/res" && grep -qF "[WARN] cdxgen was killed for running out of memory (rc=137)" "$EPD/stdout"; } \
    && pass "broker: the build's exit code and the engine's OOMKilled flag give the same failure as before" \
    || fail "broker: OOM through the broker" "$(cat "$EPD/res" "$EPD/stdout" "$EPD/bb.log")"

bb_start EP_MEM=2147483648
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker" EP_MARKER_IMG=x-none-x
bb_stop
{ grep -qF "[WARN] The Docker engine has about 2 GB of memory. A Java build needs about 4 GB" "$EPD/stdout" \
    && [ ! -e "$EPD/scan-side-docker" ]; } \
    && pass "broker: the engine's memory comes from engine-info for the low-memory warning" \
    || fail "broker: memory warning through the broker" "$(cat "$EPD/stdout" "$EPD/bb.log")"

# A refused build (--reachability the web UI did not turn on) stops the
# build step with the reason, as a build that could not start does.
mkdir -p "$EPD/gosrc"; printf 'module example.com/x\n\ngo 1.22\n' > "$EPD/gosrc/go.mod"
bb_start
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker" EP_SRC="$EPD/gosrc" REACHABILITY=true
bb_stop
{ grep -qx "rc=1 reason=cdxgen-unavailable" "$EPD/res" && ! grep -q '^docker run' "$EPD/log" 2>/dev/null \
    && grep -qF "[WARN] build broker: the web UI refused request 1 (--reachability is not on for this scan)." "$EPD/stdout" \
    && grep -qF "[WARN] cdxgen sibling: the web UI did not run the build, so the build step is skipped." "$EPD/stdout"; } \
    && pass "broker: a refused build stops the build step with the web UI's reason" \
    || fail "broker: refused build" "$(cat "$EPD/res" "$EPD/stdout" "$EPD/bb.log")"
bb_start REACHABILITY=true
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker" EP_SRC="$EPD/gosrc" REACHABILITY=true
bb_stop
{ grep -qx "rc=0 reason=" "$EPD/res" && [ "$(ep_runs)" -eq 1 ] \
    && { ! command -v govulncheck >/dev/null 2>&1 || grep '^docker run' "$EPD/log" | grep -q "BOMLENS_GOVULNCHECK=/bomlens-tools/govulncheck"; }; } \
    && pass "broker: with --reachability on for the scan, a Go build asks for it and gets it" \
    || fail "broker: reachability build" "$(cat "$EPD/res" "$EPD/stdout" "$EPD/bb.log")"

# What a request holds: the operation and its three checked fields, nothing
# else (the web UI decides the rest). A stand-in broker keeps the request.
( ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker" EP_SRC="$EPD/gosrc" ) &
_bb_scan=$!
rm -rf "${EPD:?}/broker"; mkdir -p "$EPD/broker"
for _i in $(seq 1 100); do [ -f "$EPD/broker/req-1.json" ] && break; sleep 0.1; done
cp "$EPD/broker/req-1.json" "$EPD/req-1.kept" 2>/dev/null; rm -f "$EPD/broker/req-1.json"
printf '{"ok":false,"error":"stand-in"}\n' > "$EPD/broker/resp-1.json"
wait "$_bb_scan"
GO_IMG="ghcr.io/cdxgen/cdxgen-debian-golang124:$CDXGEN_TAG"
{ [ "$(jq -cS . "$EPD/req-1.kept" 2>/dev/null)" = "{\"image\":\"$GO_IMG\",\"op\":\"build\",\"reachability\":false,\"spec\":\"1.6\"}" ] \
    && grep -qx "rc=1 reason=cdxgen-unavailable" "$EPD/res" && bb_clean; } \
    && pass "broker: a build request holds only the operation, the image, the CycloneDX version and --reachability" \
    || fail "broker: build request fields" "$(cat "$EPD/req-1.kept" "$EPD/res" 2>/dev/null)"

# No answer in time: a query gives up after BOMLENS_BROKER_QUERY_WAIT and the
# scan goes on as if the image were not there.
mkdir -p "$EPD/andsrc/app"; printf 'plugins { id "com.android.application" }\nandroid { compileSdk 34 }\n' > "$EPD/andsrc/app/build.gradle"
printf 'include ":app"\n' > "$EPD/andsrc/settings.gradle"
rm -rf "${EPD:?}/broker"; mkdir -p "$EPD/broker"
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker" EP_SRC="$EPD/andsrc" BOMLENS_BROKER_QUERY_WAIT=1 BOMLENS_VERSION=1.0.0
{ grep -qx "rc=1 reason=android-sdk-image" "$EPD/res" \
    && grep -qF "[WARN] build broker: the web UI did not answer request 1 within 1 seconds." "$EPD/stdout" \
    && [ ! -e "$EPD/scan-side-docker" ]; } \
    && pass "broker: a query with no answer in time gives up with a warning and the scan goes on" \
    || fail "broker: unanswered query" "$(cat "$EPD/res" "$EPD/stdout")"
# A build nobody takes (no web UI watching the folder) gives up after the
# same wait and the scan falls back, instead of waiting for ever.
rm -rf "${EPD:?}/broker"; mkdir -p "$EPD/broker"
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" BOMLENS_BUILD_BROKER="$EPD/broker" EP_SRC="$EPD/gosrc" BOMLENS_BROKER_QUERY_WAIT=1
{ grep -qx "rc=1 reason=cdxgen-unavailable" "$EPD/res" \
    && grep -qF "[WARN] build broker: the web UI did not answer request 1 within 1 seconds." "$EPD/stdout"; } \
    && pass "broker: a build no web UI takes gives up after the query wait and the scan falls back" \
    || fail "broker: untaken build" "$(cat "$EPD/res" "$EPD/stdout")"
rm -rf "${EPD:?}/broker" "${EPD:?}/tools" "${EPD:?}/gosrc" "${EPD:?}/andsrc"

# The whole script: a BOMLENS_BUILD_BROKER that is not a folder turns the
# broker off with a warning.
( cd "$EPD" && env PATH="$EPD/bin:$PATH" EP_DIR="$EPD" MODE=SOURCE PROJECT_NAME=p PROJECT_VERSION=1 SOURCE_ROOT="$EPD/src" BOMLENS_GUARD_PREPARE_ONLY=1 \
    BOMLENS_BUILD_BROKER="$EPD/no-such-folder" BOMLENS_LIBDIR="$ROOT_DIR/docker/lib" bash "$ROOT_DIR/docker/entrypoint.sh" ) > "$EPD/bb-ep.out" 2>&1
grep -qxF "[WARN] BOMLENS_BUILD_BROKER is not a folder ($EPD/no-such-folder); the build broker is off." "$EPD/bb-ep.out" \
    && pass "broker: a BOMLENS_BUILD_BROKER that is not a folder turns the broker off with a warning" \
    || fail "broker: not a folder" "$(cat "$EPD/bb-ep.out")"

echo "== the web UI's cdxgen sibling gets the scanned folder, not the start folder =="
# $EPD/start stands for /src (host folder /h/start), $EPD/out for the results
# folder (/h/out) the run folder is in. The sibling would get both whole
# through --volumes-from; both are covered and only the scanned folder and the
# run folder are bound back, at the paths the scan uses.
mkdir -p "$EPD/start/team/app" "$EPD/start/real/svc" "$EPD/start/other" "$EPD/start/proj,v2"
printf '{"name":"app","version":"1.0.0"}\n' > "$EPD/start/team/app/package.json"
printf '{"name":"svc","version":"1.0.0"}\n' > "$EPD/start/real/svc/package.json"
printf '{"name":"v2","version":"1.0.0"}\n' > "$EPD/start/proj,v2/package.json"
ln -s real/svc "$EPD/start/svc-link"
EP_MNT="bind\t/h/start\t$EPD/start\t\trprivate\ttrue\nbind\t/h/out\t$EPD/out\t\trprivate\ttrue\nbind\t/h/cache/m2\t/tmp/sbomhome/.m2\t\trprivate\ttrue\n"
ep_sib_run() { grep '^docker run' "$EPD/log" | head -n 1; }
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_BASES="$EPD/start $EPD/out" EP_SCAN_MOUNTS="$EP_MNT" EP_SRC="$EPD/start/team/app"
_sr="$(ep_sib_run)"
{ grep -qx "rc=0 reason=" "$EPD/res" \
    && case "$_sr " in *" --mount type=tmpfs,\"target=$EPD/start\" --mount type=bind,\"source=/h/start/team/app\",\"target=$EPD/start/team/app\" "*) true ;; *) false ;; esac \
    && case "$_sr " in *"target=$EPD/out\""*) false ;; *) true ;; esac \
    && case "$_sr " in *"source=/h/start\""*|*"target=/tmp/sbomhome"*) false ;; *) true ;; esac \
    && case "$_sr " in *" $EPD/start/team/app $EPD/out/b.json "*) true ;; *) false ;; esac; } \
    && pass "UI: a nested target is the only part of the start folder bound into the sibling" \
    || fail "UI: the sibling's source mount is not the nested target" "$(cat "$EPD/res"; echo "$_sr")"
# The sibling is told the device and inode of the scanned folder and the run
# folder as seen here, and checks them before the build (mount_check_prelude).
case "$_sr " in
    *" -e BOMLENS_MOUNT_CHECKS=2 -e BOMLENS_MOUNT_CHECK_1=$(stat -L -c %d:%i "$EPD/start/team/app"):strict:$EPD/start/team/app -e BOMLENS_MOUNT_CHECK_2=$(stat -L -c %d:%i "$EPD/out"):strict:$EPD/out "*)
        pass "UI: the sibling is given the scanned folder's and the run folder's device and inode to check" ;;
    *) fail "UI: no mount checks for the sibling" "$_sr" ;;
esac
# A comma in the scanned folder's name: each path is one quoted field.
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_BASES="$EPD/start $EPD/out" EP_SCAN_MOUNTS="$EP_MNT" EP_SRC="$EPD/start/proj,v2"
_sr="$(ep_sib_run)"
{ grep -qx "rc=0 reason=" "$EPD/res" \
    && case "$_sr " in *" --mount type=bind,\"source=/h/start/proj,v2\",\"target=$EPD/start/proj,v2\" "*) true ;; *) false ;; esac; } \
    && pass "UI: a scanned folder with a comma in its name is bound as one quoted field" \
    || fail "UI: comma in the scanned folder" "$(cat "$EPD/res"; echo "$_sr")"
# A scan path through a link is refused: the build step is skipped, never
# started with the folder the link leads to or the whole start folder.
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_BASES="$EPD/start $EPD/out" EP_SCAN_MOUNTS="$EP_MNT" EP_SRC="$EPD/start/svc-link"
{ grep -qx "rc=1 reason=cdxgen-unavailable" "$EPD/res" && [ "$(ep_runs)" -eq 0 ] \
    && grep -qF "could not limit the build container to the scanned folder" "$EPD/stdout"; } \
    && pass "UI: a scan path through a link skips the build step" \
    || fail "UI: a linked scan path started the sibling" "$(cat "$EPD/res" "$EPD/stdout")"
# The results folder is the start folder (the desktop app, bomlens-ui.bat):
# the run folder is bound, the rest of it covered.
mkdir -p "$EPD/start/run1"
printf '1 1 0:1 / %s rw - fake fake rw\n' "$EPD/start" > "$EPD/mountinfo.start"
EP_CWD="$EPD/start/run1" ep_run EP_MOUNTINFO="$EPD/mountinfo.start" EP_BASES="$EPD/start" EP_SCAN_MOUNTS="bind\t/h/start\t$EPD/start\t\trprivate\ttrue\n" EP_SRC="$EPD/start/team/app"
_sr="$(ep_sib_run)"
{ grep -qx "rc=0 reason=" "$EPD/res" \
    && case "$_sr " in *" --mount type=tmpfs,\"target=$EPD/start\" --mount type=bind,\"source=/h/start/team/app\",\"target=$EPD/start/team/app\" --mount type=bind,\"source=/h/start/run1\",\"target=$EPD/start/run1\" "*) true ;; *) false ;; esac; } \
    && pass "UI: with the results in the start folder, the sibling gets the target and the run folder only" \
    || fail "UI: the run folder in the start folder" "$(cat "$EPD/res"; echo "$_sr")"
rm -rf "$EPD/start/run1"
# The whole start folder scanned (current-dir): left as it is.
printf '{"name":"top","version":"1.0.0"}\n' > "$EPD/start/package.json"
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_BASES="$EPD/start $EPD/out" EP_SCAN_MOUNTS="$EP_MNT" EP_SRC="$EPD/start"
_sr="$(ep_sib_run)"
{ grep -qx "rc=0 reason=" "$EPD/res" && case "$_sr " in *"target=$EPD/start\""*|*"target=$EPD/start/"*) false ;; *) true ;; esac; } \
    && pass "UI: scanning the whole start folder keeps its mount as it is" \
    || fail "UI: the whole start folder was covered" "$(cat "$EPD/res"; echo "$_sr")"
# A host path that cannot be read as one field (a line break in it splits the
# mount list): the build step is skipped.
ep_run EP_MOUNTINFO="$EPD/mountinfo.shared" EP_BASES="$EPD/start $EPD/out" EP_SCAN_MOUNTS="bind\t/h/a\nb\t$EPD/start\t\trprivate\ttrue\n" EP_SRC="$EPD/start/team/app"
{ grep -qx "rc=1 reason=cdxgen-unavailable" "$EPD/res" && [ "$(ep_runs)" -eq 0 ]; } \
    && pass "UI: a line break in a host path skips the build step instead of mounting the folder whole" \
    || fail "UI: line break in a host path" "$(cat "$EPD/res" "$EPD/stdout")"
echo "== leftover cleanup: done before a web UI scan starts, not looked at again =="
# The web server deals with what an earlier, interrupted scan of the folder
# left before the scan starts (run-scan with BOMLENS_GUARD_PREPARE_ONLY=1,
# prepare_guard_only) and says how it ended in BOMLENS_GUARD_PREPARED:
# setup_guard_state then does not look again. done writes this run's record,
# left writes none; without it the scan looks itself, as before.
GL_HOST="/h/gl-src"
GL_KEY="$(printf '%s' "$GL_HOST" | sha256sum | awk '{print $1}')"
gl_record() {  # gl_record: a record an interrupted scan left, its container gone
    rm -rf "${EPD:?}/state/$GL_KEY"; mkdir -p "$EPD/state/$GL_KEY/snap"
    echo old-sib > "$EPD/state/$GL_KEY/owner"; echo "$GL_HOST" > "$EPD/state/$GL_KEY/path"
    echo img:old > "$EPD/state/$GL_KEY/image"
}
gl_run() {  # gl_run setup|prepare [VAR=value...]: results in $EPD/gl.out and $EPD/log
    local call="$1"; shift
    rm -f "$EPD/log" "$EPD/names" "$EPD/cids"
    ( cd "$EPD/out" || exit 1
      set +u
      export PROJECT_NAME=p PROJECT_VERSION=1 SOURCE_ROOT_HOST="$GL_HOST"
      unset BOMLENS_GUARD_PREPARED
      for kv in "$@"; do export "${kv?}"; done
      export EP_DIR="$EPD" PATH="$EPD/glbin:$EPD/bin:$PATH" LIBDIR="$ROOT_DIR/docker/lib" EP_MOUNTINFO="$EPD/mountinfo.shared"
      # shellcheck source=../docker/lib/source-detect.sh
      . "$ROOT_DIR/docker/lib/source-detect.sh"
      # shellcheck disable=SC1091
      . "$EPD/fn.sh"
      self_container_id() { echo self; }
      guard_state_source() { echo "$EPD/state"; }
      GUARD_STATE_DIR="$EPD/state"; mkdir -p "$GUARD_STATE_DIR"
      if [ "$call" = setup ]; then
          setup_guard_state self "prep" "$EPD/src" new-sib img:new "$EPD/state"
          echo "guard_id=$GUARD_ID"
      else
          prepare_guard_only "$EPD/src"
      fi
    ) > "$EPD/gl.out" 2>&1
}
# In front of the stub: what the record's owner file says when the cleanup
# container starts, and a container the record names that runs for
# $EPD/gl.busy more checks.
mkdir -p "$EPD/glbin"
cat > "$EPD/glbin/docker" <<'GLSTUB'
#!/bin/bash
if [ "$1" = run ]; then
    echo "owner-at-run=$(cat "$GL_OWNER_AT" 2>/dev/null)" >> "$EP_DIR/gl.seen"
    # With $EPD/gl.simulate the cleanup does what build-prep.sh's
    # restore-only run does with a snapshot: it puts the saved lock file back
    # and removes the snapshot.
    if [ -f "$EP_DIR/gl.simulate" ]; then
        for a in "$@"; do
            case "$a" in BOMLENS_GUARD_ID=*)
                k="${a#BOMLENS_GUARD_ID=}"
                cp "$EP_DIR/state/$k/snap/tree/package-lock.json" "$EP_DIR/src/package-lock.json"
                rm -rf "${EP_DIR:?}/state/$k/snap/"* ;;
            esac
        done
    fi
fi
if [ "$1 $2" = "ps -aq" ]; then
    echo "docker $*" >> "$EP_DIR/log"
    case "$*" in *"label=bomlens.guard="*"status=created"*) [ -f "$EP_DIR/gl.created" ] && echo 0abc12345678 ;; esac
    exit 0
fi
if [ "$1 $2" = "ps --filter" ]; then
    echo "docker $*" >> "$EP_DIR/log"
    n="$(cat "$EP_DIR/gl.busy" 2>/dev/null || echo 0)"
    if [ "$n" -gt 0 ]; then
        echo $((n - 1)) > "$EP_DIR/gl.busy"
        n="${3#name=^}"; echo "${n%\$}"
    fi
    exit 0
fi
exec "$EP_DIR/bin/docker" "$@"
GLSTUB
chmod +x "$EPD/glbin/docker"
export GL_OWNER_AT="$EPD/state/$GL_KEY/owner"
gl_restores() { cat "$EPD/log" 2>/dev/null | grep -c '^docker run .*BOMLENS_GUARD_RESTORE_ONLY=1'; }
gl_owner() { cat "$EPD/state/$GL_KEY/owner" 2>/dev/null; }

gl_record; gl_run setup
{ [ "$(gl_restores)" -eq 1 ] && [ "$(gl_owner)" = new-sib ] && grep -qx "guard_id=$GL_KEY" "$EPD/gl.out"; } \
    && pass "guard: without BOMLENS_GUARD_PREPARED the scan puts the leftovers back itself, then writes its record" \
    || fail "guard: the scan's own cleanup" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
gl_record; gl_run setup BOMLENS_GUARD_PREPARED=done
{ [ "$(gl_restores)" = 0 ] && [ "$(gl_owner)" = new-sib ] && grep -qx "guard_id=$GL_KEY" "$EPD/gl.out" \
    && ! grep -q "cleaning up" "$EPD/gl.out"; } \
    && pass "guard: BOMLENS_GUARD_PREPARED=done starts no cleanup container and writes the record" \
    || fail "guard: prepared done" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
gl_record; gl_run setup BOMLENS_GUARD_PREPARED=left
{ [ "$(gl_restores)" = 0 ] && [ "$(gl_owner)" = old-sib ] && grep -qx "guard_id=" "$EPD/gl.out"; } \
    && pass "guard: BOMLENS_GUARD_PREPARED=left starts no cleanup container and keeps the earlier record" \
    || fail "guard: prepared left" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
gl_record; gl_run setup BOMLENS_GUARD_PREPARED=bogus
{ [ "$(gl_restores)" -eq 1 ] && [ "$(gl_owner)" = new-sib ]; } \
    && pass "guard: any other BOMLENS_GUARD_PREPARED value is ignored (the scan looks itself)" \
    || fail "guard: prepared bogus" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"

gl_record; gl_run prepare
{ [ "$(gl_restores)" -eq 1 ] && [ ! -e "$EPD/state/$GL_KEY" ] \
    && grep -qx "\[INFO\] cleaning up build artifacts a previous, interrupted scan of this folder left behind..." "$EPD/gl.out" \
    && [ "$(tail -n 1 "$EPD/gl.out")" = "BOMLENS-GUARD-PREPARED done" ] \
    && grep -q "BOMLENS_GUARD_ID=$GL_KEY" "$EPD/log"; } \
    && pass "guard: prepare-only puts the leftovers back with the same cleanup container, removes the record, answers done" \
    || fail "guard: prepare-only restore" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
# The cleanup did not finish the snapshot (it is still there): the record
# stays, naming the cleanup container, so the next scan tries again; the
# answer is left, and a scan writes no record in its place.
gl_record; echo x > "$EPD/state/$GL_KEY/snap/files.before"; gl_run prepare
{ [ "$(gl_restores)" -eq 1 ] && case "$(gl_owner)" in bomlens-guard-*) true ;; *) false ;; esac \
    && grep -q "^\[WARN\] the cleanup of what a previous, interrupted scan of this folder left did not finish" "$EPD/gl.out" \
    && [ "$(tail -n 1 "$EPD/gl.out")" = "BOMLENS-GUARD-PREPARED left" ]; } \
    && pass "guard: prepare-only keeps a record whose snapshot is still there and answers left" \
    || fail "guard: prepare-only unfinished snapshot" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
# The cleanup container is named, and the record names it before it starts,
# so a scan started while it runs waits for it.
gl_record; rm -f "$EPD/gl.seen"; gl_run prepare
_gl_name="$(grep '^docker run .*BOMLENS_GUARD_RESTORE_ONLY=1' "$EPD/log" | sed -n 's/.* --name \(bomlens-guard-[0-9]*-[0-9]*\) .*/\1/p')"
{ [ -n "$_gl_name" ] && grep -qx "owner-at-run=$_gl_name" "$EPD/gl.seen"; } \
    && pass "guard: the cleanup container is named and the record names it before it starts" \
    || fail "guard: cleanup container name in the record" "$(cat "$EPD/gl.seen" "$EPD/log" 2>/dev/null)"
gl_record; echo bomlens-guard-9-9 > "$EPD/state/$GL_KEY/owner"; echo 1 > "$EPD/gl.busy"; gl_run prepare
{ grep -q "^\[INFO\] Another scan container is still working in this folder (bomlens-guard-9-9)" "$EPD/gl.out" \
    && [ "$(cat "$EPD/log" | grep -c '^docker ps --filter name=^bomlens-guard-9-9\$')" -ge 2 ] \
    && [ "$(gl_restores)" -eq 1 ] && [ "$(tail -n 1 "$EPD/gl.out")" = "BOMLENS-GUARD-PREPARED done" ]; } \
    && pass "guard: a scan started while a cleanup container runs waits for it, then finishes the restore" \
    || fail "guard: waiting for a running cleanup container" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
rm -f "$EPD/gl.busy"
# The record key is the lock key (a trailing slash, backslashes and a drive
# letter's case do not change it); a record an older version keyed by the
# path as written is still read, and removed once put back.
GL_OLD="$(printf '%s' "$GL_HOST/" | sha256sum | awk '{print $1}')"
rm -rf "${EPD:?}/state/$GL_KEY"; mkdir -p "$EPD/state/$GL_OLD/snap"
echo old-sib > "$EPD/state/$GL_OLD/owner"; echo "$GL_HOST/" > "$EPD/state/$GL_OLD/path"; echo img:old > "$EPD/state/$GL_OLD/image"
gl_run setup SOURCE_ROOT_HOST="$GL_HOST/"
{ [ "$(gl_restores)" -eq 1 ] && grep -q "BOMLENS_GUARD_ID=$GL_OLD" "$EPD/log" && [ ! -e "$EPD/state/$GL_OLD" ] \
    && [ "$(gl_owner)" = new-sib ] && grep -qx "guard_id=$GL_KEY" "$EPD/gl.out"; } \
    && pass "guard: an older record keyed by the path as written is put back and replaced by one under the lock key" \
    || fail "guard: older record key" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null; ls "$EPD/state")"
# A record the other form of the path wrote is found and matched.
gl_record; gl_run prepare SOURCE_ROOT_HOST="$GL_HOST/"
{ [ "$(gl_restores)" -eq 1 ] && ! grep -q "does not match" "$EPD/gl.out" && [ ! -e "$EPD/state/$GL_KEY" ]; } \
    && pass "guard: a record written for another form of the same path is found and put back" \
    || fail "guard: another form of the path" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
# Records under both keys (an older command line wrote the old one next to
# the new one): the one with the newer snapshot is put back first, whichever
# key it has, so the tree ends as it was before both scans. The first scan
# saved L0 and left L1; the second saved L1 and left L2.
cp "$EPD/src/package-lock.json" "$EPD/gl-keep.json" 2>/dev/null || true
gl_two() {  # gl_two <key of the older record> <key of the newer record>
    local k
    rm -rf "${EPD:?}/state/$GL_KEY" "${EPD:?}/state/$GL_OLD"
    for k in "$1" "$2"; do
        mkdir -p "$EPD/state/$k/snap/tree"
        echo "gone-$k" > "$EPD/state/$k/owner"; echo "$GL_HOST/" > "$EPD/state/$k/path"; echo img:old > "$EPD/state/$k/image"
        printf './package-lock.json\n' > "$EPD/state/$k/snap/files.before"
    done
    echo L0 > "$EPD/state/$1/snap/tree/package-lock.json"; touch -d '2026-12-01 10:00' "$EPD/state/$1/snap/files.before"
    echo L1 > "$EPD/state/$2/snap/tree/package-lock.json"; touch -d '2026-12-02 10:00' "$EPD/state/$2/snap/files.before"
    echo L2 > "$EPD/src/package-lock.json"
}
: > "$EPD/gl.simulate"
for _gl_order in "$GL_OLD $GL_KEY" "$GL_KEY $GL_OLD"; do
    # shellcheck disable=SC2086  # two keys
    gl_two $_gl_order
    gl_run prepare SOURCE_ROOT_HOST="$GL_HOST/"
    _gl_ids="$(grep '^docker run .*BOMLENS_GUARD_RESTORE_ONLY=1' "$EPD/log" | sed -n 's/.*BOMLENS_GUARD_ID=\([0-9a-f]*\).*/\1/p' | tr '\n' ' ')"
    _gl_newer="${_gl_order#* }"; _gl_older="${_gl_order% *}"
    { [ "$_gl_ids" = "$_gl_newer $_gl_older " ] && [ "$(cat "$EPD/src/package-lock.json")" = L0 ] \
        && [ ! -e "$EPD/state/$GL_KEY" ] && [ ! -e "$EPD/state/$GL_OLD" ] \
        && [ "$(tail -n 1 "$EPD/gl.out")" = "BOMLENS-GUARD-PREPARED done" ]; } \
        && pass "guard: two records are put back newest snapshot first ($([ "$_gl_newer" = "$GL_KEY" ] && echo new || echo old) key newer), the tree ends as before both" \
        || fail "guard: two records in snapshot order" "ids=$_gl_ids lock=$(cat "$EPD/src/package-lock.json") $(cat "$EPD/gl.out"; ls "$EPD/state")"
done
# The scan path does the same, removes the old record and writes its own.
gl_two "$GL_OLD" "$GL_KEY"
gl_run setup SOURCE_ROOT_HOST="$GL_HOST/"
_gl_ids="$(grep '^docker run .*BOMLENS_GUARD_RESTORE_ONLY=1' "$EPD/log" | sed -n 's/.*BOMLENS_GUARD_ID=\([0-9a-f]*\).*/\1/p' | tr '\n' ' ')"
{ [ "$_gl_ids" = "$GL_KEY $GL_OLD " ] && [ "$(cat "$EPD/src/package-lock.json")" = L0 ] && [ ! -e "$EPD/state/$GL_OLD" ] \
    && [ "$(gl_owner)" = new-sib ]; } \
    && pass "guard: the scan puts both records back newest first, removes the old one and writes its own under the new key" \
    || fail "guard: scan with records under both keys" "ids=$_gl_ids $(cat "$EPD/gl.out"; ls "$EPD/state")"
rm -f "$EPD/gl.simulate"
if [ -f "$EPD/gl-keep.json" ]; then mv -f "$EPD/gl-keep.json" "$EPD/src/package-lock.json"; else rm -f "$EPD/src/package-lock.json"; fi
rm -rf "${EPD:?}/state/$GL_KEY" "${EPD:?}/state/$GL_OLD"
# A cleanup container created and never started is removed (by its label)
# before the next cleanup starts; the cleanup container carries that label.
gl_record; : > "$EPD/gl.created"; gl_run prepare
_gl_rm="$(grep -n '^docker rm -f 0abc12345678$' "$EPD/log" | cut -d: -f1)"
_gl_run="$(grep -n '^docker run .*BOMLENS_GUARD_RESTORE_ONLY=1' "$EPD/log" | cut -d: -f1)"
{ [ -n "$_gl_rm" ] && [ -n "$_gl_run" ] && [ "$_gl_rm" -lt "$_gl_run" ] \
    && grep -q "^docker ps -aq --filter label=bomlens.guard=$GL_KEY --filter status=created" "$EPD/log" \
    && grep '^docker run .*BOMLENS_GUARD_RESTORE_ONLY=1' "$EPD/log" | grep -q -- "--label bomlens.guard=$GL_KEY " \
    && ! grep '^docker run .*BOMLENS_GUARD_RESTORE_ONLY=1' "$EPD/log" | grep -q "bomlens.owner\|bomlens.run"; } \
    && pass "guard: a cleanup container left Created is removed first; the cleanup carries a label no cancel sweep matches" \
    || fail "guard: Created cleanup container" "$(cat "$EPD/log")"
rm -f "$EPD/gl.created"
rm -rf "${EPD:?}/state/$GL_KEY"; gl_run prepare
{ [ "$(gl_restores)" = 0 ] && [ "$(cat "$EPD/gl.out")" = "BOMLENS-GUARD-PREPARED done" ]; } \
    && pass "guard: prepare-only with no record answers done and starts nothing" \
    || fail "guard: prepare-only no record" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
mkdir -p "$EPD/elsewhere"; ln -s "$EPD/elsewhere" "$EPD/state/$GL_KEY"; gl_run prepare
{ [ "$(gl_restores)" = 0 ] && grep -q "^\[WARN\] found a leftover-cleanup record for this folder that this tool did not write" "$EPD/gl.out" \
    && [ "$(tail -n 1 "$EPD/gl.out")" = "BOMLENS-GUARD-PREPARED left" ]; } \
    && pass "guard: prepare-only leaves a record it did not write, says why, answers left" \
    || fail "guard: prepare-only linked record" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"
rm -f "$EPD/state/$GL_KEY"
gl_record; gl_run prepare SOURCE_ROOT_HOST=
{ [ "$(gl_restores)" = 0 ] && [ ! -s "$EPD/gl.out" ]; } \
    && pass "guard: prepare-only with no host path prints no answer (the scan looks itself)" \
    || fail "guard: prepare-only no host path" "$(cat "$EPD/gl.out" "$EPD/log" 2>/dev/null)"

# The whole script in that mode touches neither the results folder nor the
# run's manifest, and stops before the scan.
mkdir -p "$EPD/hout" "$EPD/gl-cwd"
echo keep > "$EPD/hout/p_1_bom.json"; echo keep > "$EPD/hout/bomlens-result.json"
( cd "$EPD/gl-cwd" && env PATH="$EPD/bin:$PATH" EP_DIR="$EPD" MODE=SOURCE PROJECT_NAME=p PROJECT_VERSION=1 \
    SOURCE_ROOT="$EPD/src" SOURCE_ROOT_HOST="$GL_HOST" BOMLENS_GUARD_PREPARE_ONLY=1 \
    HOST_OUTPUT_DIR="$EPD/hout" BOMLENS_ARTIFACT_CLEANUP=1 BOMLENS_EVENTS=file \
    BOMLENS_LIBDIR="$ROOT_DIR/docker/lib" bash "$ROOT_DIR/docker/entrypoint.sh" ) > "$EPD/gl-ep.out" 2>&1
_gl_rc=$?
{ [ "$_gl_rc" = 0 ] && [ "$(cat "$EPD/hout/p_1_bom.json")" = keep ] && [ "$(cat "$EPD/hout/bomlens-result.json")" = keep ] \
    && [ -z "$(ls -A "$EPD/gl-cwd")" ] && [ ! -e "$EPD/hout/bomlens-events.jsonl" ] \
    && [ ! -s "$EPD/gl-ep.out" ]; } \
    && pass "guard: the prepare-only run prints nothing of the scan and leaves the results folder and manifest alone" \
    || fail "guard: prepare-only run side effects" "rc=$_gl_rc $(cat "$EPD/gl-ep.out"; ls -A "$EPD/gl-cwd" "$EPD/hout")"
rm -rf "$EPD"

echo "== --model routes a Figshare item to the dataset path =="
# One option takes both AI inputs a person is handed a link to, so the reference
# itself decides which path runs. The server applies the same rule on the string
# it receives, which is what keeps the CLI and the UI from disagreeing about
# what a given input means.
route_rule=$(awk '/^    case "\$hf_rc:\$MODEL" in$/,/^    esac$/' "$SCRIPT")
if printf '%s' "$route_rule" | grep -q '\*figshare\*) MODE="DATASET"'; then
    pass "a reference carrying figshare selects DATASET"
else
    fail "the model reference is not routed by its content" "rule: ${route_rule:-not found}"
fi
if printf '%s' "$route_rule" | grep -q '\*)          MODE="AIBOM"'; then
    pass "every other reference stays on the model path"
else
    fail "the default model route changed"
fi
echo "== --model routes a HuggingFace dataset to the dataset path =="
# A dataset id looks like a model id (owner/name), so only its address or a
# "datasets/" prefix tells it apart. The rule above is run as written, on each
# form a person would paste.
hf_func=$(awk '/^hf_dataset_ref\(\) \{$/,/^}$/' "$SCRIPT")
route() {  # $1 = --model value; prints "MODE MODEL" or "error"
    # shellcheck disable=SC2034  # hf_rc is read by the eval'd case block
    ( eval "$hf_func"; MODEL="$1"; hf_rc=0; hf_dataset_ref "$MODEL" || hf_rc=$?
      eval "$route_rule" >/dev/null 2>&1; printf '%s %s' "$MODE" "$MODEL" ) || printf 'error'
}
for pair in \
    "datasets/allenai/tulu-3-sft-mixture|DATASET hf:allenai/tulu-3-sft-mixture" \
    "https://huggingface.co/datasets/allenai/tulu-3-sft-mixture|DATASET hf:allenai/tulu-3-sft-mixture" \
    "https://huggingface.co/datasets/allenai/tulu-3-sft-mixture/tree/main/data|DATASET hf:allenai/tulu-3-sft-mixture" \
    "huggingface.co/datasets/org/ds|DATASET hf:org/ds" \
    "hf:org/ds|DATASET hf:org/ds" \
    "datasets/squad|DATASET hf:squad" \
    "allenai/tulu-3-sft-mixture|AIBOM allenai/tulu-3-sft-mixture" \
    "https://figshare.com/articles/dataset/x/1|DATASET https://figshare.com/articles/dataset/x/1" \
    "datasets/../etc|error" \
    "datasets/-x/y|error" \
    "HF:org/ds|DATASET hf:org/ds" \
    "Datasets/Org/DS|DATASET hf:Org/DS" \
    "https://HuggingFace.co/datasets/org/ds|DATASET hf:org/ds" \
    "https://huggingface.co/datasets/org/figshare-abstracts|DATASET hf:org/figshare-abstracts" \
    "$(printf 'datasets/a/b\n$(id)')|error"; do
    ref="${pair%%|*}"; want="${pair##*|}"
    got="$(route "$ref")"
    [ "$got" = "$want" ] && pass "--model $ref -> $want" || fail "--model $ref -> '$got', expected '$want'"
done
if grep -q 'case "$MODEL" in hf:\*) \[ -n "$HF_TOKEN" \] && ENVV="$ENVV -e HF_TOKEN"' "$SCRIPT"; then
    pass "a HuggingFace dataset carries HF_TOKEN by name, for a gated dataset"
else
    fail "HF_TOKEN is not passed to the dataset path"
fi
# The server's rule, run on the same inputs: a value the CLI routes one way
# must not be routed another way in the browser.
parity_fail=""
while IFS= read -r ref; do
    cli="$(route "$ref")"
    srv="$(python3 -I - "$ROOT_DIR/docker/web/server.py" "$ref" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
ns = {"re": re}
start = src.index("_HF_DATASET_PREFIX = ")
end = src.index("def output_prefix(")
exec(src[start:end], ns)
ok, ref = ns["hf_dataset_ref"](sys.argv[2])
t = sys.argv[2]
print("error" if ok and not ref else f"DATASET {ref}" if ok else
      f"DATASET {t}" if "figshare" in t.lower() else f"AIBOM {t}")
PY
)"
    [ "$cli" = "$srv" ] || parity_fail="$parity_fail [$ref: cli='$cli' server='$srv']"
done <<'REFS'
datasets/allenai/tulu-3-sft-mixture
https://huggingface.co/datasets/allenai/tulu-3-sft-mixture/tree/main
huggingface.co/datasets/org/ds
www.huggingface.co/datasets/org/ds
hf:org/ds
HF:org/ds
Datasets/Org/DS
https://HuggingFace.co/datasets/org/ds
datasets/squad
datasets/../etc
datasets/-x/y
datasets/
hf://datasets/org/ds
https://huggingface.co/datasets/org/figshare-abstracts
allenai/tulu-3-sft-mixture
https://figshare.com/articles/dataset/x/1
10.6084/m9.figshare.33413521.v1
REFS
[ -z "$parity_fail" ] && pass "the CLI and the web server route every reference form the same way" \
    || fail "CLI and server disagree:$parity_fail"

if grep -q 'DATASET) VOL=.*ENVV="-e DATASET_REF' "$SCRIPT"; then
    pass "the dataset path passes the reference and needs no opt-in image"
else
    fail "DATASET does not hand the reference to the container"
fi
# The server has to read the same string the same way, or a reference that works
# in the CLI would be refused in the browser.
if grep -q '"figshare" in target.lower()' "$ROOT_DIR/docker/web/server.py"; then
    pass "the web server applies the same rule to the same field"
else
    fail "the server does not route a Figshare reference"
fi

echo
echo "== opt-in images follow SBOM_SCANNER_IMAGE =="
# The defect: with only SBOM_SCANNER_IMAGE set, --deep-license ran on the
# scanner image itself, which has no scancode, and the other opt-in images
# stayed on :latest whatever version the scanner image was pinned to.
for fn in _version_tag_before_1132 _scanner_image_parts optin_image_ref optin_image_note; do
    body="$(extract_fn "$fn")"
    if [ -z "$body" ]; then
        echo "[ERROR] could not lift $fn out of bomlens.sh (was it renamed?)"; exit 1
    fi
    eval "$body"
done
# ref_is <scanner image> <suffix> <expected>
ref_is() {
    local got
    got="$(SBOM_SCANNER_IMAGE="$1" optin_image_ref "$2")"
    if [ "$got" = "$3" ]; then
        pass "${1:-(unset)} -> $2: $3"
    else
        fail "${1:-(unset)} -> $2" "got $got, expected $3"
    fi
}
ref_is "" deep-license ghcr.io/sktelecom/bomlens-deep-license:latest
ref_is "" firmware ghcr.io/sktelecom/bomlens-firmware:latest
ref_is ghcr.io/sktelecom/bomlens:1.13.2 deep-license ghcr.io/sktelecom/bomlens-deep-license:1.13.2
ref_is ghcr.io/sktelecom/bomlens:1.13.2 firmware ghcr.io/sktelecom/bomlens-firmware:1.13.2
ref_is ghcr.io/sktelecom/bomlens:1.13.2 aibom ghcr.io/sktelecom/bomlens-aibom:1.13.2
ref_is ghcr.io/sktelecom/bomlens:1.13.2 deep-cve ghcr.io/sktelecom/bomlens-deep-cve:1.13.2
ref_is ghcr.io/sktelecom/sbom-scanner:1.13.3 deep-license ghcr.io/sktelecom/bomlens-deep-license:1.13.3
ref_is ghcr.io/sktelecom/sbom-generator:v1.13.10 firmware ghcr.io/sktelecom/bomlens-firmware:v1.13.10
ref_is ghcr.io/sktelecom/bomlens deep-cve ghcr.io/sktelecom/bomlens-deep-cve:latest
ref_is ghcr.io/sktelecom/bomlens:main aibom ghcr.io/sktelecom/bomlens-aibom:main
ref_is ghcr.io/sktelecom/bomlens:2.0.0 aibom ghcr.io/sktelecom/bomlens-aibom:2.0.0
ref_is registry.example:5000/mirror/sktelecom/bomlens:1.13.2 deep-license registry.example:5000/mirror/sktelecom/bomlens-deep-license:1.13.2
# A name with no / is resolved on Docker Hub, so it is a local build, not a
# BomLens image: the earlier defaults stay (docker/README.md's sbom-scanner:local).
ref_is bomlens:dev aibom ghcr.io/sktelecom/bomlens-aibom:latest
ref_is sbom-scanner:local firmware ghcr.io/sktelecom/bomlens-firmware:latest
ref_is sbom-scanner:local deep-license sbom-scanner:local
# A version before 1.13.2 keeps the earlier defaults too; its scanner image had scancode.
ref_is ghcr.io/sktelecom/bomlens:1.13.1 deep-license ghcr.io/sktelecom/bomlens:1.13.1
ref_is ghcr.io/sktelecom/bomlens:1.13.1 firmware ghcr.io/sktelecom/bomlens-firmware:latest
ref_is ghcr.io/sktelecom/sbom-scanner:1.9.0 deep-cve ghcr.io/sktelecom/bomlens-deep-cve:latest
ref_is ghcr.io/sktelecom/bomlens:1.13.2-rc1 deep-license ghcr.io/sktelecom/bomlens:1.13.2-rc1
ref_is ghcr.io/sktelecom/bomlens:v1.13.2 deep-license ghcr.io/sktelecom/bomlens-deep-license:v1.13.2
ref_is "ghcr.io/sktelecom/bomlens:1.13.2@sha256:$(printf '%064d' 0)" deep-license ghcr.io/sktelecom/bomlens-deep-license:1.13.2
ref_is "ghcr.io/sktelecom/bomlens@sha256:$(printf '%064d' 0)" deep-license ghcr.io/sktelecom/bomlens-deep-license:latest
# An opt-in image run as the scanner image (the web UI started on it) counts too.
ref_is ghcr.io/sktelecom/bomlens-aibom:1.13.2 deep-license ghcr.io/sktelecom/bomlens-deep-license:1.13.2
ref_is ghcr.io/sktelecom/bomlens-deep-license:1.13.2 deep-license ghcr.io/sktelecom/bomlens-deep-license:1.13.2
ref_is registry.example/team/scanner:2.0 firmware ghcr.io/sktelecom/bomlens-firmware:latest
ref_is registry.example/team/scanner:2.0 deep-license registry.example/team/scanner:2.0

# note_is <scanner image> <suffix> <pattern or empty> [VAR=value]
note_is() {
    local img="$1" suffix="$2" want="$3" got
    shift 3
    got="$(env "$@" SBOM_SCANNER_IMAGE="$img" bash -c "$(declare -f _version_tag_before_1132 _scanner_image_parts optin_image_ref optin_image_note); optin_image_note $suffix")"
    if [ -z "$want" ]; then
        [ -z "$got" ] && pass "no note: ${img:-(unset)} -> $suffix${1:+ with $1}" \
            || fail "unexpected note: ${img:-(unset)} -> $suffix" "$got"
    else
        printf '%s' "$got" | grep -q -- "$want" && pass "note: ${img:-(unset)} -> $suffix ($want)" \
            || fail "no note matching '$want': ${img:-(unset)} -> $suffix" "got: $got"
    fi
}
note_is "" deep-license ""
note_is ghcr.io/sktelecom/bomlens:1.13.2 deep-license ""
note_is "ghcr.io/sktelecom/bomlens:1.13.2@sha256:$(printf '%064d' 0)" firmware ""
note_is "ghcr.io/sktelecom/bomlens@sha256:$(printf '%064d' 0)" deep-cve "pinned by digest with no tag.*SBOM_DEEP_CVE_IMAGE"
note_is registry.example/team/scanner:2.0 aibom "not a BomLens image name.*bomlens-aibom:latest.*SBOM_AIBOM_IMAGE"
note_is registry.example/team/scanner:2.0 aibom "" SBOM_AIBOM_IMAGE=registry.example/team/aibom:2.0
note_is sbom-scanner:local firmware "has no registry path.*bomlens-firmware:latest.*SBOM_FIRMWARE_IMAGE"
note_is ghcr.io/sktelecom/bomlens:1.13.1 deep-license "version before 1.13.2.*bomlens:1.13.1.*SBOM_DEEP_LICENSE_IMAGE"

# _version_tag_before_1132: semver compared number by number, a pre-release
# before its release, any other tag not a version.
for t in 1.13.1 1.9.0 1.13.2-rc1 v1.13.1 0.1.0 1.12.99; do
    _version_tag_before_1132 "$t" && pass "version before 1.13.2: $t" || fail "not read as before 1.13.2: $t"
done
for t in 1.13.2 v1.13.2 1.13.10 2.0.0 latest main sha-abc123 1.13 1.13.2- 1.2.3.4; do
    _version_tag_before_1132 "$t" && fail "read as before 1.13.2: $t" || pass "not before 1.13.2: $t"
done

# The four image variables must take their defaults from the tested function,
# each behind its own override.
for pair in FIRMWARE:firmware AIBOM:aibom DEEP_CVE:deep-cve DEEP_LICENSE:deep-license; do
    v="${pair%%:*}"; s="${pair#*:}"
    if grep -q "^${v}_IMAGE=\"\${SBOM_${v}_IMAGE:-\$(optin_image_ref $s)}\"" "$SCRIPT"; then
        pass "${v}_IMAGE: SBOM_${v}_IMAGE, else optin_image_ref $s"
    else
        fail "${v}_IMAGE does not default to optin_image_ref $s"
    fi
done
# The web UI launched by --ui gets the same resolved references.
for v in SCANNER FIRMWARE AIBOM DEEP_CVE; do
    if grep -q -- "-e SBOM_${v}_IMAGE=" "$SCRIPT"; then
        pass "--ui passes SBOM_${v}_IMAGE to the web UI container"
    else
        fail "--ui does not pass SBOM_${v}_IMAGE"
    fi
done

echo
echo "== --exclude leaves the named paths out of the scanned copy =="

for fn in add_scan_exclude copy_without_excluded; do
    body="$(extract_fn "$fn")"
    [ -n "$body" ] || { echo "[ERROR] could not lift $fn out of bomlens.sh"; exit 1; }
    eval "$body"
done

mkdir -p "$WORK/ex/vendor/a" "$WORK/ex/vendor/keep" "$WORK/ex/src" "$WORK/ex/.hid/x" "$WORK/ex/out"
echo 1 > "$WORK/ex/vendor/a/f"; echo 2 > "$WORK/ex/vendor/keep/g"; echo 3 > "$WORK/ex/src/m"
echo 4 > "$WORK/ex/.hid/x/h"; echo 5 > "$WORK/ex/top"
# shellcheck disable=SC2034  # read by the functions lifted above
SCAN_EXCLUDE=""
add_scan_exclude "./vendor/a/"
add_scan_exclude ".hid"
# shellcheck disable=SC2034
SCAN_EXCLUDE_SKIP="$WORK/ex/out $WORK/ex/.scan-view"
copy_without_excluded "$WORK/ex" "$WORK/ex/.scan-view" ""
view="$WORK/ex/.scan-view"
[ ! -e "$view/vendor/a" ] && pass "an excluded nested directory is not copied" || fail "vendor/a was copied"
[ ! -e "$view/.hid" ] && pass "an excluded dot directory is not copied" || fail ".hid was copied"
[ -f "$view/vendor/keep/g" ] && [ -f "$view/src/m" ] && [ -f "$view/top" ] \
    && pass "siblings of an excluded path are copied" || fail "a sibling of an excluded path is missing"
[ ! -e "$view/out" ] && [ ! -e "$view/.scan-view" ] \
    && pass "the output folder and the copy itself are never copied" || fail "output folder or the copy was copied into itself"

for bad in "/abs" "../x" "a/../b" "." "a*" 'a\b'; do
    if (add_scan_exclude "$bad") >/dev/null 2>&1; then
        fail "--exclude accepted $bad"
    else
        pass "--exclude rejects $bad"
    fi
done

echo
echo "== git on a scanned tree runs without its fsmonitor and hooks =="
# A scanned tree's own .git/config could name an fsmonitor command or a hooks
# folder; every git call the scanner makes on such a tree turns both off.
if python3 - "$ROOT_DIR" <<'PY'
import glob, os, re, sys
root = sys.argv[1]
files = [os.path.join(root, "docker", "entrypoint.sh")] + sorted(glob.glob(os.path.join(root, "docker", "lib", "*.sh")))
bad, seen = [], 0
for f in files:
    text = open(f, encoding="utf-8").read().replace("\\\n", " ")
    for m in re.finditer(r"\bgit -c safe\.directory=\S+(?:\s+-c \S+)*", text):
        seen += 1
        call = m.group(0)
        if "core.fsmonitor=false" not in call or "core.hooksPath=/dev/null" not in call:
            bad.append("%s: %s" % (os.path.relpath(f, root), " ".join(call.split())))
assert seen >= 4, seen
assert not bad, "\n".join(bad)
PY
then
    pass "every git call on a scanned tree sets core.fsmonitor=false and core.hooksPath=/dev/null"
else
    fail "a git call on a scanned tree leaves fsmonitor or hooks on"
fi

echo "== bomlens.sh: leftover-cleanup records whose folder is gone =="
# sweep_orphan_guard_records: the rules of the web UI's function of the same
# name, on this shell's own paths.
OGC="$WORK/og-cli"; mkdir -p "$OGC/state" "$OGC/home/p-live" "$OGC/bin"
cat > "$OGC/bin/docker" <<'OGCDOCKER'
#!/bin/sh
echo "$*" >> "$OGC_DIR/docker.log"
case "$*" in *fail-*) exit 1 ;; *run-live*) echo bomlens-scan-run-live ;; esac
exit 0
OGCDOCKER
chmod +x "$OGC/bin/docker"
ogc_rec() {  # <key char> <path> <owner or "">
    local d
    d="$OGC/state/$(printf "%064d" 0 | tr 0 "$1")"
    mkdir -p "$d/snap"; : > "$d/snap/files.before"; printf '%s\n' "$2" > "$d/path"
    [ -z "$3" ] || printf '%s\n' "$3" > "$d/owner"
}
ogc_rec 1 "$OGC/home/p-gone" bomlens-scan-dead
ogc_rec 2 "$OGC/home/.srccopy/srccopy-gone" ""
ogc_rec 3 "$OGC/home/p-live" bomlens-scan-dead
ogc_rec 4 "$OGC/home/p-run" bomlens-scan-run-live
ogc_rec 5 "$OGC/home/p-x" bomlens-scan-fail-x
ogc_rec 6 "$OGC/home/p-lock" bomlens-scan-dead
mkdir "$OGC/state/$(printf "%064d" 0 | tr 0 6).lock"
ogc_rec 7 "relative/p" bomlens-scan-dead
ogc_rec 8 "C:/Users/dev/p" bomlens-scan-dead
ogc_rec 9 "/no-such-top-$$/p" bomlens-scan-dead
ogc_rec a "$OGC/home/p-odd" 'bad;name'
ln -s "$OGC/state/$(printf "%064d" 0 | tr 0 1)" "$OGC/state/$(printf "%064d" 0 | tr 0 b)"
sweep_body="$(extract_fn sweep_orphan_guard_records)"
if [ -n "$sweep_body" ]; then
    # shellcheck disable=SC2034  # DOCKER_ENV and GUARD_STATE_DIR are read by the lifted function
    ( eval "$sweep_body"; GUARD_STATE_DIR="$OGC/state"; DOCKER_ENV=(); export OGC_DIR="$OGC"
      PATH="$OGC/bin:$PATH" sweep_orphan_guard_records )
    ogc_left=""
    for _ogc in "$OGC/state"/*; do
        case "$_ogc" in *.lock) ;; *) ogc_left="$ogc_left$(basename "$_ogc" | cut -c1)" ;; esac
    done
    [ "$ogc_left" = "3456789ab" ] \
        && pass "bomlens.sh: a record whose folder is gone, under a folder that is there, and whose container does not run is removed; the rest stay" \
        || fail "bomlens.sh: the sweep of records whose folder is gone" "left: $ogc_left"
else
    fail "could not lift sweep_orphan_guard_records out of bomlens.sh"
fi

echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" -eq 0 ]
