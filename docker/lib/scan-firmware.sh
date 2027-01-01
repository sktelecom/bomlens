#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# scan-firmware.sh — unpack a firmware image and build a CycloneDX SBOM.
#
# Usage: scan-firmware.sh <firmware_file|folder> <output_sbom.json> <version> [out_prefix]
#   A folder is a tree already unpacked, such as a root filesystem from the
#   build: it is copied in place of step ① and every later step runs unchanged.
#   produces <output_sbom.json> (CycloneDX, components from package DB + binaries)
#   and, when out_prefix is given, <out_prefix>_files.json / _source.json.
#   The CPE -> CVE match runs later, from entrypoint.sh (match-cpe-index.sh).
#
# Pipeline:
#   ① unpack   : unblob (preferred) -> unsquashfs / 7z / binwalk (fallback)
#   ② packages : syft dir:<rootfs>            -> package-manager components
#   ③ binaries : cve-bin-tool                 -> stripped static binaries (Phase 2),
#                identified by signature and given a CPE. Trivy never reads a
#                CPE, so their CVEs come from match-cpe-index.sh.
#   ④ merge    : jq, dedupe by purl (fallback name@version)
#
# Tools live ONLY in the opt-in `bomlens-firmware` image. Everything here is
# best-effort: a missing/failed stage degrades gracefully rather than aborting,
# so the common post-processing pipeline always receives a valid SBOM.
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=docker/lib/cdx-version.sh
. "$SCRIPT_DIR/cdx-version.sh"
# shellcheck source=docker/lib/pipeline-step.sh
. "$SCRIPT_DIR/pipeline-step.sh"
# shellcheck source=docker/lib/container-stores.sh
. "$SCRIPT_DIR/container-stores.sh"

FW="$1"
OUTPUT="$2"
VERSION="${3:-unknown}"
OUT_PREFIX="${4:-}"

if [ -z "$FW" ] || { [ ! -f "$FW" ] && [ ! -d "$FW" ]; }; then
    echo "[firmware] firmware file or folder not found: $FW" >&2
    exit 1
fi
if [ -z "$OUTPUT" ]; then
    echo "[firmware] output path is required (usage: scan-firmware.sh <firmware> <out.json> <version>)" >&2
    exit 1
fi

if ! command -v syft >/dev/null 2>&1; then
    echo "[firmware] ERROR: syft not installed in this image." >&2
    echo "[firmware]   Rebuild the firmware image: docker build --build-arg SBOM_FIRMWARE=true -t bomlens-firmware ./docker" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
EXTRACT="$WORK/extract"
mkdir -p "$EXTRACT"

GEN_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
FILE_INFO="firmware image"
if [ -d "$FW" ]; then
    FILE_INFO="unpacked firmware folder"
elif command -v file >/dev/null 2>&1; then
    FILE_INFO=$(file -b "$FW" 2>/dev/null || echo "firmware image")
fi

# --------------------------------------------------------
# ① Unpack — unblob preferred; format-specific extractors as fallback.
# Each step is gated on whether real files actually landed (exit codes are
# unreliable: unblob returns 0 even when an extractor dependency is missing).
# --------------------------------------------------------
UNBLOB_REPORT="$WORK/unblob-report.json"
has_extracted() { [ -n "$(find "$EXTRACT" -type f -size +0c 2>/dev/null | head -1)" ]; }

# fw_tree_paths <dir> <find tests...>: the paths find gives under <dir>, one
# per line. find writes them NUL-separated, and a path that holds a control
# character (a line break, a tab), a line separator or text that is not valid
# UTF-8 (_container_store_unclean) is dropped with a warning: the lists built
# from these are one path per line, and a name with a line break in it would
# otherwise be read as two paths, the second anywhere on the host. A path
# that is not inside <dir> is dropped too.
fw_tree_paths() {
    local dir="$1" p dropped=0
    shift
    while IFS= read -r -d '' p; do
        case "$p" in "$dir"/?*) ;; *) continue ;; esac
        if _container_store_unclean "${p#"$dir"/}"; then
            dropped=$((dropped + 1))
            continue
        fi
        printf '%s\n' "$p"
    done < <(find "$dir" "$@" -print0 2>/dev/null)
    [ "$dropped" -eq 0 ] || echo "[firmware] WARN: ${dropped} path(s) in the unpacked image hold a control character, a line separator or text that is not valid UTF-8; they are not read as an image, a root filesystem or a package store." >&2
}
unpacked=0
# Which unpackers were actually available and run. The failure message used to
# name the whole chain whether or not a given tool was installed, which sent
# people looking for a format problem when the tool simply was not there.
tried=""
note_tried() { tried="${tried:+$tried, }$1"; }

# Firmware input is attacker-supplied, and unpackers have no built-in bound: a
# decompression bomb or a malformed/deeply-nested image can spin an extractor
# indefinitely. Wrap each in `timeout` so a hang cannot stall the scan (the
# `|| true` then moves to the next fallback). Overridable; falls back to no
# wrapper if `timeout` is somehow absent from the image.
FW_UNPACK_TIMEOUT="${FW_UNPACK_TIMEOUT:-900}"
_tmo() { if command -v timeout >/dev/null 2>&1; then timeout "$FW_UNPACK_TIMEOUT" "$@"; else "$@"; fi; }

# A folder is copied rather than read in place: the carve pass below writes an
# opened image beside the one it found, and the user's tree must stay as it was.
#
# Symbolic links are copied as links, and inside this container an absolute one
# (/bin/sh -> /bin/busybox) would resolve to the scanner's own files. A tool that
# follows it would then report this image's busybox as the firmware's. So each
# link is pointed back into the copy: an absolute target is read from the tree
# root, as it would be on the device, and written as a relative target, so the
# link still works when the rootfs is moved (FW_KEEP_ROOTFS) and package_lists.py
# resolves it inside the root. A relative target that climbs past the root
# stops there, as at / on the device, and is rewritten the same way. A link that
# still leads outside the tree, through other links, is removed. The original
# target of each link rewritten is kept in FW_LINK_ORIG (by
# the link's path inside the extraction), for the container store search (②.2,
# container_store_link_target), and in FW_LINK_TARGETS, for the file snapshot.
#
# contain_symlinks <tree> [<what>]: <tree> is the folder copy, or a filesystem
# the unpack opened (the unsquashfs fallback, each image the carve pass opens),
# and each such tree is its own root: an absolute link in a carved filesystem
# is read from that filesystem, never from the extraction around it. The work is
# contain-links.py's, one run per tree.
declare -A FW_LINK_ORIG=()
FW_LINK_TREE="$(realpath -s "$EXTRACT")"
FW_LINK_TARGETS="$WORK/link-targets.jsonl"
FW_LINKS_FAILED=""
contain_symlinks() {
    local tree="$1" what="${2:-the folder}" key target
    case "$tree" in "$FW_LINK_TREE"|"$FW_LINK_TREE"/?*) ;; *) return 0 ;; esac
    [ -d "$tree" ] && [ ! -L "$tree" ] || return 0
    # Without the helper, or when it fails, no link is left that could lead out.
    # Either, and a link the helper could not change (exit 3), is recorded in
    # the SBOM as the step firmware-links.
    local rc=0
    if command -v python3 >/dev/null 2>&1; then
        python3 "$SCRIPT_DIR/contain-links.py" "$tree" "$FW_LINK_TREE" "$what" "$FW_LINK_TARGETS" \
            > "$WORK/link-keys" || rc=$?
    else
        rc=127
    fi
    case "$rc" in
        0) ;;
        3) FW_LINKS_FAILED=1 ;;
        *)
            echo "[firmware] WARN: the symbolic links in ${what} could not be pointed inside it, so they are removed." >&2
            FW_LINKS_FAILED=1
            find "$tree" -type l -delete 2>/dev/null || true
            rm -f "$WORK/link-keys"
            return 0 ;;
    esac
    while IFS= read -r -d '' key && IFS= read -r -d '' target; do
        FW_LINK_ORIG["$key"]="$target"
    done < "$WORK/link-keys"
    rm -f "$WORK/link-keys"
    return 0
}
if [ -d "$FW" ]; then
    echo "[firmware] reading an unpacked folder; copying it for identification..."
    note_tried copy
    if ! cp -a "$FW/." "$EXTRACT/" 2>"$WORK/copy.err"; then
        echo "[firmware] WARN: some files could not be copied, so they are not identified:" >&2
        head -n 5 "$WORK/copy.err" | sed 's/^/[firmware]   /' >&2
    fi
    contain_symlinks "$(realpath -s "$EXTRACT")"
    has_extracted && unpacked=1
elif command -v unblob >/dev/null 2>&1; then
    echo "[firmware] unpacking with unblob..."
    note_tried unblob
    _tmo unblob --extract-dir "$EXTRACT" --report "$UNBLOB_REPORT" "$FW" >/dev/null 2>&1 || true
    has_extracted && unpacked=1
fi
# -no-xattrs, on both call sites below: unsquashfs restores extended attributes
# by default, and writing security.selinux is not permitted inside the container.
# It treats that as fatal and aborts mid-extraction, so a perfectly standard
# squashfs came out empty. The attributes are of no use to us — we read the files,
# we do not boot them.
#
# squashfs is the most common firmware filesystem; unsquashfs (squashfs-tools)
# handles standard images even when unblob's sasquatch handler is absent.
if [ "$unpacked" = 0 ] && [ -f "$FW" ] && command -v unsquashfs >/dev/null 2>&1 && printf '%s' "$FILE_INFO" | grep -qi squashfs; then
    echo "[firmware] falling back to unsquashfs..."
    note_tried unsquashfs
    _tmo unsquashfs -no-xattrs -f -d "$EXTRACT/squashfs-root" "$FW" >/dev/null 2>&1 || true
    contain_symlinks "$FW_LINK_TREE/squashfs-root" "the filesystem squashfs-root"
    has_extracted && unpacked=1
fi
# 7z reads the container formats Windows deliveries arrive in — NSIS and Inno
# Setup installers, self-extracting cabinets, MSI — none of which unblob unpacks.
# A supplier's product installer is a common input, and until this fallback ran
# it produced an empty extraction and therefore an empty SBOM. 7z is already in
# the image (unblob shells out to it), so this costs nothing. Last in the chain
# because it will also happily carve fragments out of files it does not really
# understand; anything the earlier, format-aware unpackers claim wins.
if [ "$unpacked" = 0 ] && [ -f "$FW" ] && command -v 7z >/dev/null 2>&1; then
    echo "[firmware] falling back to 7z extraction..."
    note_tried 7z
    _tmo 7z x -y -bso0 -bsp0 -o"$EXTRACT/7z-out" -- "$FW" >/dev/null 2>&1 || true
    has_extracted && unpacked=1
fi
if [ "$unpacked" = 0 ] && [ -f "$FW" ] && command -v binwalk >/dev/null 2>&1; then
    echo "[firmware] falling back to binwalk extraction..."
    note_tried binwalk
    _tmo binwalk --run-as=root --extract --directory "$EXTRACT" "$FW" >/dev/null 2>&1 \
        || _tmo binwalk --extract --directory "$EXTRACT" "$FW" >/dev/null 2>&1 || true
    has_extracted && unpacked=1
fi

if [ "$unpacked" = 0 ]; then
    echo "[firmware] WARN: no unpacker produced files (tried: ${tried:-none available})." >&2
    echo "[firmware]       Firmware may be encrypted/signed or in an unsupported format; emitting best-effort SBOM." >&2
fi

# --------------------------------------------------------
# ①.5 Extract filesystem images that were carved out but not opened.
#
# unblob recognizes a filesystem inside a firmware blob and carves it into its own
# file, but does not always extract it: its squashfs handler shells out to
# `sasquatch`, which this image does not bundle. The carve still counts as "unblob
# produced files", so the fallback chain above is skipped and the pipeline goes on
# to catalog one opaque multi-megabyte blob. Partial success is worse than failure
# here, because failure at least reaches the next unpacker.
#
# The carve is recoverable: plain unsquashfs opens a standard image perfectly well
# (given -no-xattrs, see above). So make a second pass over the extraction tree and
# unpack any filesystem image still sitting there as a single file. Measured on an
# OpenWrt rootfs image: 1 component before, 199 after.
#
# Only files of at least 256 KiB are probed with `file`, to keep this from running
# a subprocess per entry on a tree with thousands of small files.
# --------------------------------------------------------
# Each entry is one line: "<path inside the firmware><TAB><why the extractor refused>".
# Keeping the reason is the point. Guessing at the cause once cost a release note
# that told readers to go find sasquatch when the extractor was in fact refusing
# to write an SELinux attribute — a one-flag problem. Report what the tool said.

# Is this file a squashfs image? Decided on the first four bytes, not on what
# `file` says.
#
# `file` reports a vendor image whose magic is byte-swapped as plain "data", and a
# Zyxel switch firmware ships exactly that: its whole system lives in an `sqfs.img`
# starting `71 73 68 73`, which is the big-endian magic `sqsh` with each 16-bit
# word swapped. Trusting `file` meant walking past a 3.9 MB root filesystem and
# cataloguing the boot initramfs instead — 1 component out of the 17 the vendor
# declares in its own notice.
#
# The four accepted arrangements are the two endiannesses and their word-swapped
# forms. Anything else is not a squashfs.
is_squashfs_image() {
    case "$(od -A n -t x1 -N 4 "$1" 2>/dev/null | tr -d ' \n')" in
        68737173|73717368) return 0 ;;  # hsqs / sqsh
        73687371|71736873) return 0 ;;  # the same two, 16-bit words swapped
        *) return 1 ;;
    esac
}

# Each entry is one line: "<path inside the firmware><TAB><why the extractor refused>".
# Keeping the reason is the point. Guessing at the cause once cost a release note
# that told readers to go find sasquatch when the extractor was in fact refusing
# to write an SELinux attribute — a one-flag problem. Report what the tool said.
CARVED_UNOPENED=""
extract_carved_filesystems() {
    local img out err reason found=0
    # Returns non-zero when nothing was opened, which is also the right answer when
    # neither extractor is present: the caller's loop reads success as "progress".
    command -v unsquashfs >/dev/null 2>&1 || command -v sasquatch >/dev/null 2>&1 || return 1
    err="$WORK/unsquashfs.err"
    while IFS= read -r img; do
        [ -f "$img" ] || continue
        is_squashfs_image "$img" || continue
        out="$img.extracted"
        [ -e "$out" ] && continue
        # Standard tool first; sasquatch (a patched unsquashfs) second, because it
        # is the one that reads the vendor variants — byte-swapped magic, and the
        # LZMA flavours that predate the mainline format. Nothing is lost by
        # trying the standard tool first, and its error is the more useful one to
        # report when both fail.
        if opened_squashfs "$img" "$out" "$err"; then
            echo "[firmware] opened a carved squashfs image: ${img#"$EXTRACT"/}"
            contain_symlinks "$(realpath -s "$out")" "the filesystem ${out#"$EXTRACT"/}"
            found=1
        else
            rm -rf "$out"
            reason=$(grep -m1 -iE 'fatal|error|unsupported|cannot|refus' "$err" 2>/dev/null \
                     | tr -d '\r' | cut -c1-160)
            [ -n "$reason" ] || reason="no output produced and the extractor gave no reason"
            CARVED_UNOPENED="${CARVED_UNOPENED}${img#"$EXTRACT"/}	${reason}
"
        fi
    done < <(fw_tree_paths "$EXTRACT" -type f -size +256k)
    rm -f "$err"
    return $((1 - found))
}

# Try each extractor in turn; succeed only if files actually landed.
opened_squashfs() {
    local img="$1" out="$2" err="$3" tool
    for tool in unsquashfs sasquatch; do
        command -v "$tool" >/dev/null 2>&1 || continue
        rm -rf "$out"
        if _tmo "$tool" -no-xattrs -f -d "$out" "$img" >/dev/null 2>"$err" \
           && [ -n "$(find "$out" -type f -print -quit 2>/dev/null)" ]; then
            [ "$tool" = sasquatch ] && echo "[firmware] (standard unsquashfs refused it; sasquatch read it)"
            return 0
        fi
    done
    return 1
}

# An image can nest (firmware -> partition -> squashfs), and each pass can expose
# a new carve, so repeat while progress is being made. Bounded so a crafted image
# cannot loop forever.
carve_round=0
while [ "$carve_round" -lt 3 ] && extract_carved_filesystems; do
    carve_round=$((carve_round + 1))
    unpacked=1
done

# --------------------------------------------------------
# ② Locate a rootfs candidate (parent of the shallowest 'etc' dir; else extract root).
# --------------------------------------------------------

# pick_shallowest — reads candidate paths on stdin, writes the one nearest the
# top of the tree. Ties go to the lower path.
#
# Kept separate from the search because the choice, not the search, is where the
# defect was: the rule used to be "take the first line", which meant taking
# whatever order the filesystem's readdir gave — neither depth order nor stable
# across filesystems. MikroTik RouterOS carries four bundled sub-packages under
# bndl/<name>/nova, and each one looks exactly like a rootfs: bin, etc and lib,
# the same entries the real root has. One of those came first on the scanner's
# filesystem, so the scan read two ELF files instead of the image's 423 and
# reported no components at all, while the same extraction picked the real root
# on another filesystem. The result depended on where the scan ran.
#
# Sibling directories cannot tell the two apart — the bundles carry bin, etc and
# lib just as the root does. Depth can. Taking input as a list rather than
# running the search itself is what lets a test hand it the deep candidate first
# and see that the shallow one still wins.
pick_shallowest() {
    awk -F/ '{print NF "\t" $0}' | sort -k1,1n -k2,2 | head -1 | cut -f2-
}

# shallowest_etc <tree> — the 'etc' directory nearest the top of <tree>, empty if
# there is none.
shallowest_etc() {
    fw_tree_paths "$1" -type d -name etc | pick_shallowest
}

ROOTFS="$EXTRACT"
etc_dir=$(shallowest_etc "$EXTRACT")
# fw_tree_paths gives only paths inside the extraction; checked again, since
# the rootfs is moved away at the end (FW_KEEP_ROOTFS).
case "$etc_dir" in "$EXTRACT"/?*) ;; *) etc_dir="" ;; esac
if [ -n "$etc_dir" ]; then
    ROOTFS=$(dirname "$etc_dir")
    echo "[firmware] rootfs candidate: ${ROOTFS#"$EXTRACT"/} (relative to extract root)"
else
    echo "[firmware] no rootfs marker found; scanning whole extraction tree"
fi

# --------------------------------------------------------
# ②.5 Filesystems the image carries beside the one picked as rootfs.
#
# One image can hold several filesystems side by side, and the rule above reads
# exactly one of them. A network switch image shows what that costs. SONiC ships
# its root filesystem, a whole Docker data directory and a per-platform driver
# archive as three siblings inside one `fs.zip`; the root filesystem is the one
# with the shallowest `etc`, so the Docker data directory — 67 layer trees, and
# every routing, telemetry and ASIC daemon the switch runs — was never read.
#
# Measured against the vendor's own CycloneDX declaration for that image: reading
# the root filesystem alone accounts for 5,846 of the 7,472 libraries it declares,
# and reading the Docker data directory as well accounts for 1,325 more (78.2% to
# 96.0%).
#
# So the catalog step takes a set of roots rather than one. The extra roots are
# found here.
# --------------------------------------------------------

# docker_data_dirs — every Docker data directory under the extraction tree, one
# per line as "<path><TAB><storage driver>".
#
# Recognised by the image index Docker keeps of what it holds,
# `image/<driver>/repositories.json`, and not by the name of the archive the
# directory arrived in: a rule keyed on `dockerfs.tar.gz` would work on one
# vendor's images and no others. The index is also what makes the result
# checkable — on the SONiC image it names 28 images, and all 28 appear in the
# vendor's declaration.
docker_data_dirs() {
    local index driver root
    while IFS= read -r index; do
        [ -f "$index" ] || continue
        driver=$(basename "$(dirname "$index")")
        root=$(dirname "$(dirname "$(dirname "$index")")")
        # The driver directory holding the layer trees is a sibling of `image/`
        # and carries the same name. No directory, no layers to read.
        [ -d "$root/$driver" ] || continue
        printf '%s\t%s\n' "$root" "$driver"
    done < <(fw_tree_paths "$EXTRACT" -type f -name repositories.json -path '*/image/*')
}

# package_db_roots — filesystem roots beside the rootfs that carry an OS package
# database, one per line.
#
# Keyed on the database file rather than on a directory name, for the same reason
# the container store is keyed on its index: what an archive is called says
# nothing about what it holds. The list is closed — these are the databases syft
# reads to enumerate an installed system — so a tree is only opened when it holds
# a record of what is installed in it.
package_db_roots() {
    local db root
    while IFS= read -r db; do
        # Longest path first: /x/usr/lib/opkg/status must yield /x, not /x/usr.
        case "$db" in
            */var/lib/dpkg/status)      root="${db%/var/lib/dpkg/status}" ;;
            */lib/apk/db/installed)     root="${db%/lib/apk/db/installed}" ;;
            */var/lib/rpm/Packages)     root="${db%/var/lib/rpm/Packages}" ;;
            */var/lib/rpm/rpmdb.sqlite) root="${db%/var/lib/rpm/rpmdb.sqlite}" ;;
            */var/lib/opkg/status)      root="${db%/var/lib/opkg/status}" ;;
            */usr/lib/opkg/status)      root="${db%/usr/lib/opkg/status}" ;;
            */lib/opkg/status)          root="${db%/lib/opkg/status}" ;;
            *) continue ;;
        esac
        [ -n "$root" ] || continue
        printf '%s\t%s\n' "$root" "package-db"
    done < <(fw_tree_paths "$EXTRACT" -type f \
        \( -path '*/var/lib/dpkg/status' -o -path '*/lib/apk/db/installed' \
           -o -path '*/var/lib/rpm/Packages' -o -path '*/var/lib/rpm/rpmdb.sqlite' \
           -o -path '*/var/lib/opkg/status' -o -path '*/usr/lib/opkg/status' \
           -o -path '*/lib/opkg/status' \))
}

# language_package_roots — trees beside the rootfs whose installed packages are
# recorded in per-package metadata directories instead of a system database.
#
# Measured on one switch OS: 53 Python packages sat in a `site-packages` that is a
# sibling of the root filesystem, six of them named in the vendor's own
# declaration. The interpreter's own directory name is required, so this opens an
# installed library set and not any directory that happens to hold metadata.
language_package_roots() {
    local info parent
    while IFS= read -r info; do
        parent="$(dirname "$info")"
        case "$(basename "$parent")" in
            site-packages|dist-packages) printf '%s\t%s\n' "$parent" "language-packages" ;;
        esac
    done < <(fw_tree_paths "$EXTRACT" -type d \
        \( -name '*.dist-info' -o -name '*.egg-info' \))
}

# fw_root_name <path>: a root's path inside the extraction, "." for the
# extraction itself.
fw_root_name() {
    case "$1" in
        "$EXTRACT") printf '.' ;;
        "$EXTRACT"/*) printf '%s' "${1#"$EXTRACT"/}" ;;
        *) printf '%s' "$1" ;;
    esac
}

# rootfs_twin: unblob's own unpacking of the image the carve pass opened as the
# rootfs (<image>.extracted): <image>_extract/, or the chunk unblob carved at
# offset 0 (<image>_extract/0-<end>.<handler>_extract/). Printed only when it
# can hold nothing the rootfs lacks: unblob unpacked no archive inside it (no
# `*_extract` directory) and it has no more entries than the rootfs. It was
# read again as a filesystem beside the rootfs, the same files twice. When
# unblob did unpack an archive in it (OpenWrt 25.12 keeps its apk scripts in a
# scripts.tar.gz), it is still read, for what that archive holds.
rootfs_twin() {
    local img d n_root n real_extract real_d
    case "$ROOTFS" in *.extracted) img="${ROOTFS%.extracted}" ;; *) return 0 ;; esac
    real_extract="$(realpath -e "$EXTRACT" 2>/dev/null)" || return 0
    n_root=$(find "$ROOTFS" -printf . 2>/dev/null | wc -c)
    for d in "$img"_extract/0-*_extract "$img"_extract; do
        [ -e "$d" ] || [ -L "$d" ] || continue
        # Only a folder of this extraction, reached without a link on the way,
        # is a candidate: a link, or a path that leads elsewhere, would have the
        # passes after this one read what it points at.
        if [ -L "$d" ]; then
            echo "[firmware] WARN: $(fw_root_name "$d") is a symbolic link, so it is not read as a copy of the rootfs." >&2
            continue
        fi
        real_d="$(realpath -e "$d" 2>/dev/null)" || continue
        case "$d" in "$EXTRACT"/?*) ;; *) real_d="" ;; esac
        if [ -z "$real_d" ] || [ "$real_d" != "$real_extract/${d#"$EXTRACT"/}" ]; then
            echo "[firmware] WARN: $(fw_root_name "$d") lies outside the unpacked image or is reached through a symbolic link, so it is not read as a copy of the rootfs." >&2
            continue
        fi
        [ -d "$d" ] || continue
        [ -z "$(find "$d" -mindepth 1 -type d -name '*_extract' -print -quit 2>/dev/null)" ] || continue
        n=$(find "$d" -printf . 2>/dev/null | wc -c)
        [ "$n" -le "$n_root" ] || continue
        printf '%s' "$d"
        return 0
    done
}

ROOTFS_TWIN="$(rootfs_twin)"

# --------------------------------------------------------
# ②.2 Container stores inside a root filesystem (container-stores.sh).
#
# A device image can carry the storage of a container engine in its root
# filesystem: /var/lib/docker with images preloaded at the factory, a
# containerd or Podman store, LXC guests. Each holds its own package
# databases, and syft read them as part of the root, under the root's distro.
# They are left out the way a ROOTFS scan leaves them out, anchored at each
# root filesystem in the extraction: the rootfs, unblob's own unpacking of it
# (ROOTFS_TWIN), and each filesystem beside it that carries its own package
# database (③.1), whether or not FW_EXTRA_ROOTS and FW_MAX_EXTRA_ROOTS let
# syft catalog it, since the binary knowledge base and the Java fingerprint
# walk read the whole extraction. BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1
# reads them as before.
#
# A Docker data directory among them, one that holds the image index Docker
# keeps (image/<driver>/repositories.json) and the layer folder of that
# driver, is read on its own after the move, as a Docker data directory
# beside the rootfs is (③.1, kind container-store): its packages are
# attributed to the images that carry them (bomlens:container:image) and a
# deb gets the distro of its image's own layers, not the root's. It is not
# recorded as left out then, unless FW_MAX_EXTRA_ROOTS stops the read.
# FW_EXTRA_ROOTS=false leaves it out like the others. The binary knowledge
# base (③.72) and the Java fingerprint walk read it too, each file named by
# the place the store had in the extraction, as they read a store beside the
# rootfs. A store whose image index and layer folders are those of one
# already read (the same store in unblob's own unpacking of the rootfs, or
# in a copy of it that is not recognised as the twin and is read as a
# filesystem beside the rootfs) is moved out and neither read again nor
# recorded.
#
# The extraction is this script's own copy, so each store is moved out of it,
# to $WORK, rather than handed to every pass as an exclusion: syft,
# cve-bin-tool, the ELF and version-string passes, the binary knowledge base,
# the kernel search, the file tree, the snapshot, the Java fingerprint walk
# and the root kept for the declared components then all read the same tree.
# Run after rootfs_twin, which compares entry counts with the rootfs as
# unpacked, and before the first pass that reads the extraction (the file
# tree below). FW_STORES_LEFT_OUT collects the paths for
# bomlens:excluded-container-stores (relative to the rootfs, or to the
# extraction for another root: "./" for the extraction itself).
# --------------------------------------------------------
FW_STORES_LEFT_OUT=""
# The Docker data directories moved out to be read on their own: one
# "<held path> TAB <name>" per line, the name as FW_STORES_LEFT_OUT gives it;
# FW_STORE_ORIGIN maps each held path to its place in the extraction
# (relative to it) and FW_STORES_READ_SIGS holds the content signature of
# each (fw_docker_store_signature), to find copies.
FW_STORES_TO_READ=""
FW_STORES_READ_SIGS=""
declare -A FW_STORE_ORIGIN=()
FW_STORES_HELD="$WORK/container-stores-left-out"
FW_EXTRACT_REAL="$(realpath -e "$EXTRACT")"
FW_WORK_REAL="$(realpath -e "$WORK")"
# container_store_link_target <path>: the target a link in a copied folder had
# before contain_symlinks pointed it into the copy. An absolute one is then
# read from the root filesystem being searched, as on the device, whichever
# folder of the copy that root is. Fails for any other link.
container_store_link_target() {
    local p
    [ -n "$FW_LINK_TREE" ] || return 1
    p="$(realpath -m -s "$1" 2>/dev/null)" || return 1
    case "$p" in "$FW_LINK_TREE"/?*) p="${p#"$FW_LINK_TREE"/}" ;; *) return 1 ;; esac
    [ -n "${FW_LINK_ORIG[$p]+x}" ] || return 1
    printf '%s' "${FW_LINK_ORIG[$p]}"
}
# fw_docker_image_store <dir>: true when <dir> is a Docker data directory
# that container-membership.py can read: an image index
# image/<driver>/repositories.json and the layer folder <driver> beside
# image/, neither a link (the same test as docker_data_dirs).
fw_docker_image_store() {
    local index driver
    for index in "$1"/image/*/repositories.json; do
        [ -f "$index" ] && [ ! -L "$index" ] || continue
        driver="$(basename "$(dirname "$index")")"
        [ ! -L "$(dirname "$index")" ] && [ -d "$1/$driver" ] && [ ! -L "$1/$driver" ] && return 0
    done
    return 1
}

# fw_docker_store_signature <dir>: a digest of what a Docker data directory
# holds: each image index (driver and content) and every entry under the
# layer folder of its driver, by path and type, with the size of each regular
# file. Two copies of one store (the rootfs and unblob's own unpacking of it)
# give the same digest; a copy in which one layer changed (a container's
# writable layer on the other A/B partition) does not. Only metadata is read,
# one find over the layer folder, so a large store costs a directory walk and
# a sort, not reading its files. Folder sizes and link targets are left out:
# they depend on the filesystem and on how the links of each copy were
# pointed into it.
fw_docker_store_signature() {
    local index driver
    for index in "$1"/image/*/repositories.json; do
        [ -f "$index" ] && [ ! -L "$index" ] || continue
        driver="$(basename "$(dirname "$index")")"
        printf 'index %s %s\n' "$driver" "$(sha256sum < "$index" | cut -d' ' -f1)"
        if [ -d "$1/$driver" ]; then
            find "$1/$driver" -mindepth 1 \( -type f -printf 'f %s %P\n' \) -o -printf '%y %P\n' 2>/dev/null \
                | LC_ALL=C sort
        fi
    done | sha256sum | cut -d' ' -f1
}

# leave_out_container_stores <root> <prefix> [<where>]: the stores under
# <root> moved out of the extraction, each recorded as <prefix><path>, or,
# for a Docker data directory (fw_docker_image_store), listed in
# FW_STORES_TO_READ to be read on its own. One whose signature
# (fw_docker_store_signature) is that of a store already listed is a copy:
# it is moved out and neither recorded nor read again. A
# store that is, holds or lies in another root filesystem read here (the
# rootfs or its twin, when <root> is not that one) is not moved: a root
# around the rootfs would otherwise take the rootfs's own folders with it.
leave_out_container_stores() {
    local root="$1" prefix="$2" where="${3:-}" stores rel shown="" rroot real n p bad held dest
    local read_list="" kept="" origin sig copies=""
    local -a guarded=() reals=() rels=() fates=() sigs=()
    stores="$(container_stores_present "$root")"
    [ -n "$stores" ] || return 0
    rroot="$(realpath -e "$root" 2>/dev/null)" || return 0
    # Only a root inside this script's own copy of the image is touched.
    case "$rroot" in
        "$FW_EXTRACT_REAL"|"$FW_EXTRACT_REAL"/*) ;;
        *) echo "[WARN] container stores under $(fw_root_name "$root") are not left out: it is not inside the unpacked image." >&2
           return 0 ;;
    esac
    for p in "$ROOTFS" "${ROOTFS_TWIN:-}"; do
        [ -n "$p" ] || continue
        p="$(realpath -e "$p" 2>/dev/null)" || continue
        [ "$p" = "$rroot" ] || guarded+=("$p")
    done
    # Checked before the warning, so it names only the stores left out.
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        # container_stores_present gives the real path inside the root; it is
        # checked again here, since this one is moved.
        real="$(realpath -e "$root/$rel" 2>/dev/null)" || real=""
        case "$real" in "$rroot"/?*) ;; *) real="" ;; esac
        case "$real" in "$FW_EXTRACT_REAL"/?*) ;; *) real="" ;; esac
        if [ -z "$real" ] || [ -L "$root/$rel" ] || [ ! -d "$real" ]; then
            echo "[WARN] container store $prefix$rel is not left out: it is not a folder inside the root filesystem, so it is read with it." >&2
            continue
        fi
        bad=""
        for p in "${guarded[@]}"; do
            case "$real/" in "$p"/*) bad="$p" ;; esac
            case "$p/" in "$real"/*) bad="$p" ;; esac
        done
        if [ -n "$bad" ]; then
            echo "[WARN] container store $prefix$rel is not left out: it is, holds or lies in the root filesystem $(fw_root_name "$bad"), which is read on its own." >&2
            continue
        fi
        reals+=("$real") rels+=("$rel")
        shown="${shown:+$shown
}$prefix$rel"
        # What becomes of it once moved: read on its own, a copy of one
        # already read so, or left out.
        sig=""
        if container_stores_included || [ "${FW_EXTRA_ROOTS:-true}" = false ] || ! fw_docker_image_store "$real"; then
            fates+=(out)
            kept="${kept:+$kept
}$prefix$rel"
        else
            sig="$(fw_docker_store_signature "$real")"
            if printf '%s\n' "$FW_STORES_READ_SIGS" "${sigs[@]}" | grep -Fxq -- "$sig"; then
                fates+=(copy)
                copies="${copies:+$copies, }$prefix$rel/"
            else
                fates+=(read)
                read_list="${read_list:+$read_list, }$prefix$rel/"
            fi
        fi
        sigs+=("$sig")
    done <<< "$stores"
    [ -n "$shown" ] || return 0
    if container_stores_included; then
        container_stores_warn "$shown" "$where"
        return 0
    fi
    container_stores_warn "$kept" "$where"
    [ -z "$read_list" ] \
        || echo "[firmware] Docker image stores ${where:-in the firmware image}: $read_list. Read on their own, not as part of the root filesystem: each package is listed with the image that carries it (bomlens:container:image) and with that image's distro."
    [ -z "$copies" ] \
        || echo "[firmware] Docker image stores ${where:-in the firmware image} that copy one already read: $copies. Not read again."
    mkdir -p "$FW_STORES_HELD"
    held="$(realpath -e "$FW_STORES_HELD" 2>/dev/null)" || held=""
    for n in "${!reals[@]}"; do
        real="${reals[$n]}" rel="${rels[$n]}" dest="$held/$n.$RANDOM"
        # Moved only from inside the unpacked image to the held folder, both
        # in this script's work folder (removed on exit), checked once more
        # right before the move.
        case "$real" in "$FW_EXTRACT_REAL"/?*) ;; *) dest="" ;; esac
        case "$held" in "$FW_WORK_REAL"/?*) ;; *) dest="" ;; esac
        if [ -z "$dest" ] || [ -e "$dest" ] || [ "$(realpath -e "$real" 2>/dev/null)" != "$real" ]; then
            echo "[WARN] container store $prefix$rel is not left out: it or the folder it would be moved to is not inside the unpacked image's work folder." >&2
            continue
        fi
        # Moving a folder to another parent needs write access to it and to
        # its parent; an unpacked image can have both read-only.
        chmod u+w "$real" "$(dirname "$real")" 2>/dev/null || true
        if mv "$real" "$dest" 2>/dev/null; then
            case "${fates[$n]}" in
                read)
                    FW_STORES_TO_READ="${FW_STORES_TO_READ:+$FW_STORES_TO_READ
}$dest	$prefix$rel"
                    origin="$(fw_root_name "$root")"
                    case "$origin" in .) origin="$rel" ;; *) origin="$origin/$rel" ;; esac
                    FW_STORE_ORIGIN["$dest"]="$origin"
                    FW_STORES_READ_SIGS="${FW_STORES_READ_SIGS:+$FW_STORES_READ_SIGS
}${sigs[$n]}" ;;
                copy) ;;
                *)
                    FW_STORES_LEFT_OUT="${FW_STORES_LEFT_OUT:+$FW_STORES_LEFT_OUT
}$prefix$rel" ;;
            esac
        else
            echo "[WARN] container store $prefix$rel could not be moved out of the unpacked image, so it is read with the root filesystem." >&2
        fi
    done
}

# extra_scan_roots — trees to catalog besides ROOTFS, one "<path><TAB><kind>" per
# line. The kind decides what is done with the result, so it travels with the path.
extra_scan_roots() {
    {
        docker_data_dirs | while IFS="$(printf '\t')" read -r root _driver; do
            [ -n "$root" ] && printf '%s\t%s\n' "$root" "container-store"
        done
        # The Docker data directories moved out of a root filesystem to be
        # read on their own (②.2). They are in this script's work folder, so
        # the checks below against the rootfs do not concern them. Their
        # paths sort before the extraction's, so they take the first
        # FW_MAX_EXTRA_ROOTS slots; that is intended: they are stores of the
        # device's own root filesystems, which the cap should reach first.
        printf '%s\n' "${FW_STORES_TO_READ:-}" | while IFS="$(printf '\t')" read -r root _name; do
            if [ -n "$root" ] && [ -d "$root" ]; then
                printf '%s\t%s\n' "$root" "container-store"
            fi
        done
        package_db_roots
        language_package_roots
    } | while IFS="$(printf '\t')" read -r root kind; do
        local rreal r
        [ -n "$root" ] || continue
        # Data that lives *inside* the rootfs is the rootfs scan's: syft's
        # package catalogers match their evidence files at any depth. A
        # container store in it (/var/lib/docker) was moved out in ②.2 (a
        # Docker data directory to be read on its own, above), or, with
        # BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1, is read with the rootfs.
        # Only a filesystem sitting beside it is missed, so only that one is
        # offered here.
        case "$root/" in "$ROOTFS"/*) continue ;; esac
        if [ -n "${ROOTFS_TWIN:-}" ]; then
            case "$root/" in "$ROOTFS_TWIN"/*) continue ;; esac
        fi
        # The same by real path, so a link into the rootfs does not get through.
        # A root that holds the rootfs is kept: what it has outside the rootfs
        # is read, and the rootfs subtree is left out of that read (see
        # extra_root_excludes).
        rreal="$(realpath -e "$root" 2>/dev/null)" || rreal=""
        if [ -n "$rreal" ]; then
            for r in "$ROOTFS" "${ROOTFS_TWIN:-}"; do
                [ -n "$r" ] || continue
                r="$(realpath -e "$r" 2>/dev/null)" || continue
                case "$rreal/" in "$r"/*) continue 2 ;; esac
            done
        fi
        printf '%s\t%s\n' "$root" "$kind"
    done \
      | sort -u \
      | awk -F'\t' '
          # Sorted output puts a parent before anything under it, so a tree
          # already offered swallows the trees inside it. Without this a container
          # store would be read once as a store and again once per layer, since
          # every Debian layer carries its own package database.
          { for (i = 1; i <= n; i++) if (index($1 "/", kept[i] "/") == 1) next
            kept[++n] = $1; print }'
}

# extra_root_excludes <root> — the root filesystems that lie inside <root>, as
# paths relative to it, one per line. An extra root that holds the rootfs (the
# unpacked folder itself, say) would catalog its files a second time.
extra_root_excludes() {
    local root r rr
    root="$(realpath -e "$1" 2>/dev/null)" || return 0
    for r in "$ROOTFS" "${ROOTFS_TWIN:-}"; do
        [ -n "$r" ] || continue
        rr="$(realpath -e "$r" 2>/dev/null)" || continue
        case "$rr" in "$root"/?*) printf '%s\n' "${rr#"$root"/}" ;; esac
    done
}

# ②.2 (continued): every root filesystem in the extraction, before any pass
# reads it. The list of other roots is read whole first, since the moves
# change the tree its search walks.
leave_out_container_stores "$ROOTFS" "" "in the firmware image"
if [ -n "${ROOTFS_TWIN:-}" ]; then
    leave_out_container_stores "$ROOTFS_TWIN" "$(fw_root_name "$ROOTFS_TWIN")/" \
        "in the filesystem $(fw_root_name "$ROOTFS_TWIN") of the firmware image"
fi
FW_PACKAGE_DB_ROOTS="$(extra_scan_roots | awk -F'\t' '$2 == "package-db" { print $1 }')"
while IFS= read -r _fw_root; do
    [ -n "$_fw_root" ] || continue
    leave_out_container_stores "$_fw_root" "$(fw_root_name "$_fw_root")/" \
        "in the filesystem $(fw_root_name "$_fw_root") of the firmware image"
done <<< "$FW_PACKAGE_DB_ROOTS"

# File tree + content snapshot for the web UI. The extracted rootfs is in this
# script's temp dir and is removed on EXIT, so both are emitted here while it
# exists. They land in the caller's working dir (where the entrypoint collects
# artifacts): ${OUT_PREFIX}_files.json is the structure, ${OUT_PREFIX}_source.json
# the readable content behind it — configs, init scripts and licence texts, under
# the snapshot's own size caps so a multi-GB rootfs cannot bloat the output.
# Best-effort; never aborts the scan.
if [ -n "$OUT_PREFIX" ]; then
    LIB="$(cd "$(dirname "$0")" && pwd)"
    if [ -f "$LIB/source-file-tree.sh" ]; then
        bash "$LIB/source-file-tree.sh" "$ROOTFS" "${OUT_PREFIX}_files.json" || true
    fi
    if [ -f "$LIB/source-snapshot.py" ] && [ -f "${OUT_PREFIX}_files.json" ]; then
        BOMLENS_LINK_TARGETS="$FW_LINK_TARGETS" python3 "$LIB/source-snapshot.py" \
            "$ROOTFS" "${OUT_PREFIX}_files.json" "${OUT_PREFIX}_source.json" || true
    fi
fi

# --------------------------------------------------------
# ③ Package components (syft) + binary components (cve-bin-tool).
# --------------------------------------------------------
# syft over one tree, writing its CycloneDX JSON to $2. stderr goes to a temp
# file, not /dev/null, so a failure leaves its cause in the scan log. A failure
# writes an empty component list, so the scan goes on with the binary passes,
# and queues $3 in SYFT_FAILED for the SBOM signal written with the SBOM below.
# A failed pass is tried once more, unless it ran out of time (124) or was
# killed, the way the kernel ends a process out of memory (137): the same run
# would only end the same way. When the container is the amd64 image under
# emulation on an ARM host, syft crashes in its garbage collector or hangs there
# (measured with syft 1.52 on the busybox rootfs: every plain run crashed, every
# run with GOGC=off completed), so it runs with the collector off, a memory
# limit that turns it back on before the container runs out, and a time limit.
# There, once a pass has failed for good, the passes after it (the extra roots)
# run once each, so a bad host costs one time limit per tree, not two. A pass
# that still fails says how to run the native image instead.
SYFT_FAILED=""
SYFT_SINGLE_TRY=""

# The memory syft may use with the collector off: 75% of the container's limit
# (cgroup v2 memory.max, or v1 memory.limit_in_bytes) when that is a number
# below the machine's memory, otherwise 75% of MemTotal. Printed for GOMEMLIMIT
# in KiB, empty when neither can be read. BOMLENS_CGROUP_ROOT and
# BOMLENS_MEMINFO_FILE stand in for /sys/fs/cgroup and /proc/meminfo in tests.
syft_memory_limit() {
    local cg="${BOMLENS_CGROUP_ROOT:-/sys/fs/cgroup}" f v limit_kib="" total_kib=""
    total_kib="$(awk '$1 == "MemTotal:" { print $2; exit }' "${BOMLENS_MEMINFO_FILE:-/proc/meminfo}" 2>/dev/null)"
    case "$total_kib" in ''|*[!0-9]*) total_kib="" ;; esac
    for f in "$cg/memory.max" "$cg/memory/memory.limit_in_bytes"; do
        [ -r "$f" ] || continue
        v="$(head -1 "$f" 2>/dev/null | tr -d '[:space:]')"
        # "max" is no limit; v1 writes a number near 2^63 for the same.
        case "$v" in ''|*[!0-9]*) continue ;; esac
        [ "${#v}" -le 18 ] || continue
        limit_kib=$((v / 1024))
        break
    done
    if [ -n "$limit_kib" ] && { [ -z "$total_kib" ] || [ "$limit_kib" -lt "$total_kib" ]; }; then
        :
    else
        limit_kib="$total_kib"
    fi
    [ -n "$limit_kib" ] && [ "$limit_kib" -gt 0 ] || return 0
    echo "$((limit_kib * 3 / 4))KiB"
}

# The tag of the firmware image matching this one: its release version, or
# latest for a build from main or a local build.
firmware_image_tag() {
    local v="${BOMLENS_VERSION:-}"
    v="${v#v}"
    case "$v" in
        [0-9]*.[0-9]*.[0-9]*) case "$v" in *[!0-9A-Za-z._-]*) echo latest ;; *) echo "$v" ;; esac ;;
        *) echo latest ;;
    esac
}

# syft_exclude_args <subtree>... — syft --exclude arguments, one per line, for
# paths relative to the scanned folder. syft reads them as globs, so a name
# holding * ? [ ] { } is escaped to mean only itself.
syft_exclude_args() {
    local sub esc
    for sub in "$@"; do
        esc="$(container_store_glob_escape "$sub")"
        printf '%s\n' --exclude "./${esc}" --exclude "./${esc}/**"
    done
}

# catalog_packages <dir> <out> <label> [<subtree>...] — each <subtree> is a path
# relative to <dir>, left out of the scan (it is read on its own).
catalog_packages() {
    local dir="$1" out="$2" label="$3" err attempt tries=2 rc=0 emulated="" memlimit="" sub
    local -a run=(env) skip=()
    shift 3
    while IFS= read -r sub; do
        [ -n "$sub" ] && skip+=("$sub")
    done < <(syft_exclude_args "$@")
    if declare -F emulated_host_arch >/dev/null; then
        emulated="$(emulated_host_arch 2>/dev/null)" || emulated=""
    fi
    if [ -n "$emulated" ]; then
        memlimit="$(syft_memory_limit)"
        run=(env GOGC=off)
        [ -z "$memlimit" ] || run+=("GOMEMLIMIT=$memlimit")
        if command -v timeout >/dev/null 2>&1; then
            run=(timeout -k 10 1800 "${run[@]}")
            echo "[firmware] this amd64 image runs under emulation on an $emulated host; syft runs with GOGC=off${memlimit:+, GOMEMLIMIT=$memlimit} and a 30-minute limit." >&2
        else
            echo "[firmware] this amd64 image runs under emulation on an $emulated host; syft runs with GOGC=off${memlimit:+, GOMEMLIMIT=$memlimit} (no time limit: timeout is not installed)." >&2
        fi
        [ -z "$SYFT_SINGLE_TRY" ] || tries=1
    fi
    err=$(mktemp)
    attempt=1
    while :; do
        rc=0
        # The syft-json copy beside it keeps each package's file list, which the
        # CycloneDX output drops; owned_files reads it (see ③.9).
        rm -f "$out.syft.json"
        "${run[@]}" syft "dir:$dir" ${skip[@]+"${skip[@]}"} -o "cyclonedx-json@$CDX_SPEC_VERSION" \
            -o "syft-json=$out.syft.json" > "$out" 2>"$err" || rc=$?
        if [ "$rc" -eq 0 ]; then
            rm -f "$err"
            [ "$attempt" = 1 ] || echo "[firmware] syft: the second try succeeded." >&2
            return 0
        fi
        if [ -s "$err" ]; then
            echo "[firmware] syft said (last 20 lines):" >&2
            tail -20 "$err" | sed 's/^/[firmware]   /' >&2
        fi
        case "$rc" in
            124) echo "[firmware] syft ran out of its time limit; not trying again." >&2; break ;;
            137) echo "[firmware] syft was killed (exit 137, often out of memory); not trying again." >&2; break ;;
        esac
        [ "$attempt" -lt "$tries" ] || break
        echo "[firmware] syft failed (exit $rc); trying once more." >&2
        attempt=$((attempt + 1))
    done
    rm -f "$err"
    echo '{"components":[]}' > "$out"
    if [ -n "$emulated" ]; then
        SYFT_SINGLE_TRY=1
        echo "[firmware] WARN: this container is the amd64 image running under emulation on an $emulated host, where syft can crash or hang." >&2
        if [ "$emulated" = arm64 ]; then
            echo "[firmware]       Use the linux/arm64 image instead (for example docker pull --platform linux/arm64 ghcr.io/sktelecom/bomlens-firmware:$(firmware_image_tag)), and do not force linux/amd64 for the scan." >&2
        fi
    fi
    case " $SYFT_FAILED " in
        *" $label "*) ;;
        *) SYFT_FAILED="${SYFT_FAILED:+$SYFT_FAILED }$label" ;;
    esac
    return 1
}

PKG_SBOM="$WORK/pkg.cdx.json"
echo "[firmware] syft: cataloging packages under rootfs..."
if ! catalog_packages "$ROOTFS" "$PKG_SBOM" firmware-packages; then
    echo "[firmware] WARN: syft directory scan failed; continuing without package components." >&2
fi

# ③.1 The same cataloger over the filesystems found beside the rootfs.
#
# Only the package cataloger runs here, not the binary passes below (the one
# exception is the opt-in binary knowledge base, ③.72). Two reasons,
# both measured on the SONiC image. The layer trees are Debian package
# installations, so the package databases already carry every version the
# signature and structural passes would go looking for. And the package pass over
# the whole Docker data directory costs 37 seconds against the hour the rest of
# this scan takes, whereas cve-bin-tool's signature walk is the expensive stage
# and would be re-run over 67 more trees. FW_EXTRA_ROOTS=false turns the extra
# roots off altogether.
#
# One `syft dir:` over the data directory rather than one per layer tree: it
# finds the same packages in less than half the time (1,993 distinct name and
# version pairs in 37s, against 1,983 in 100s), and each component keeps the
# layer it was read from in its `syft:location:*:path` property, so nothing about
# where a finding came from is lost. Merging the layers into one tree first would
# be closer to what Docker does at runtime, but it needs the layers materialized;
# on this image it would change nothing, because not one of the 67 layers deletes
# a file from a layer below it (no `.wh.*` entries at all).
EXTRA_COMPS="$WORK/extra-comps.json"
echo '[]' > "$EXTRA_COMPS"
# Firmware input is attacker-supplied and `repositories.json` is a file anyone can
# write, so nothing in the image bounds how many of these there are. Cap the
# count, and say so when the cap is what stopped us rather than reading a subset
# in silence.
FW_MAX_EXTRA_ROOTS="${FW_MAX_EXTRA_ROOTS:-16}"
extra_scanned=0
FW_STORES_READ=""
extra_skipped=0
if [ "${FW_EXTRA_ROOTS:-true}" != "false" ]; then
    mkdir -p "$WORK/extra"
    while IFS="$(printf '\t')" read -r extra_root extra_kind; do
        [ -n "$extra_root" ] || continue
        if [ "$extra_scanned" -ge "$FW_MAX_EXTRA_ROOTS" ]; then
            extra_skipped=$((extra_skipped + 1))
            continue
        fi
        extra_scanned=$((extra_scanned + 1))
        case "$extra_kind" in
            container-store)   extra_what="a container image store" ;;
            package-db)        extra_what="a filesystem with its own package database" ;;
            language-packages) extra_what="an installed set of language packages" ;;
            *)                 extra_what="a tree" ;;
        esac
        # A store moved out of a root filesystem (②.2) is named, and its
        # components placed, by where it was in the extraction; .dir keeps
        # the folder it is read from.
        if [ -n "${FW_STORE_ORIGIN[$extra_root]+x}" ]; then
            echo "[firmware] syft: cataloging a container image store inside a root filesystem:" \
                 "${FW_STORE_ORIGIN[$extra_root]}"
            printf '%s' "${FW_STORE_ORIGIN[$extra_root]}" > "$WORK/extra/$extra_scanned.root"
            printf '%s' "$extra_root" > "$WORK/extra/$extra_scanned.dir"
            FW_STORES_READ="${FW_STORES_READ:+$FW_STORES_READ
}$extra_root"
        else
            echo "[firmware] syft: cataloging $extra_what beside the rootfs:" \
                 "$(fw_root_name "$extra_root")"
            printf '%s' "${extra_root#"$EXTRACT"/}" > "$WORK/extra/$extra_scanned.root"
        fi
        extra_skip=()
        while IFS= read -r _sub; do
            [ -n "$_sub" ] && extra_skip+=("$_sub")
        done < <(extra_root_excludes "$extra_root")
        if ! catalog_packages "$extra_root" "$WORK/extra/$extra_scanned.cdx.json" firmware-extra-roots ${extra_skip[@]+"${extra_skip[@]}"}; then
            echo "[firmware] WARN: syft failed on $(fw_root_name "$extra_root");" \
                 "its contents are not in the SBOM." >&2
        fi
        # Say which container each of those components belongs to, and list the
        # images themselves. On a switch OS that membership is most of what a
        # reader needs — a library present in the routing daemon's container is a
        # different fact from one present somewhere in the image — and the vendor's
        # own declaration records exactly that, one scope per component.
        #
        # Best-effort, and deliberately so: a store whose layout differs from the
        # one the script reads yields fewer memberships and no error, because the
        # components still belong in the SBOM without them.
        #
        # Only a container store has containers to attribute to. The other kinds of
        # tree have no layer database, so asking would warn about a layout that was
        # never there.
        if [ "$extra_kind" = "container-store" ] \
           && [ "${FW_CONTAINER_MEMBERSHIP:-true}" != "false" ] \
           && command -v python3 >/dev/null 2>&1 \
           && [ -f "$(dirname "$0")/container-membership.py" ]; then
            if python3 "$(dirname "$0")/container-membership.py" \
                    "$extra_root" "$WORK/extra/$extra_scanned.cdx.json" \
                    > "$WORK/extra/$extra_scanned.attributed.json" \
               && [ -s "$WORK/extra/$extra_scanned.attributed.json" ] \
               && jq -e 'has("components")' \
                    "$WORK/extra/$extra_scanned.attributed.json" >/dev/null 2>&1; then
                mv "$WORK/extra/$extra_scanned.attributed.json" \
                   "$WORK/extra/$extra_scanned.cdx.json"
            else
                echo "[firmware] WARN: could not attribute the store's components to" \
                     "container images; they are in the SBOM without that attribution." >&2
                rm -f "$WORK/extra/$extra_scanned.attributed.json"
            fi
        fi
    done < <(extra_scan_roots)
    if [ "$extra_skipped" -gt 0 ]; then
        echo "[firmware] WARN: ${extra_skipped} more tree(s) beside the rootfs were found and NOT read." >&2
        echo "[firmware]       FW_MAX_EXTRA_ROOTS is ${FW_MAX_EXTRA_ROOTS}; raise it to include them." >&2
    fi
fi
# A store moved out of a root filesystem to be read on its own and not read
# (past FW_MAX_EXTRA_ROOTS) is recorded as left out.
while IFS="$(printf '\t')" read -r _held _name; do
    [ -n "$_held" ] || continue
    printf '%s\n' "${FW_STORES_READ:-}" | grep -Fxq -- "$_held" && continue
    echo "[WARN] container store $_name is left out: it was not read (FW_MAX_EXTRA_ROOTS)." >&2
    FW_STORES_LEFT_OUT="${FW_STORES_LEFT_OUT:+$FW_STORES_LEFT_OUT
}$_name"
done <<< "$FW_STORES_TO_READ"
# The stores read, as "<folder> <place in the extraction>" pairs for the
# passes that read the whole extraction (the binary knowledge base, ③.72,
# and the Java fingerprint walk).
FW_STORE_TREES=()
while IFS= read -r _held; do
    [ -n "$_held" ] || continue
    FW_STORE_TREES+=("$_held" "${FW_STORE_ORIGIN[$_held]}")
done <<< "$FW_STORES_READ"

BIN_SBOM="$WORK/bin.cdx.json"
echo '{"components":[]}' > "$BIN_SBOM"
# What cve-bin-tool-checkers.py recorded: the file each finding was read from.
CBT_RECORD="$WORK/cve-bin-tool-record.json"
# Whether the binary identification ran to the end; cve-bin-tool is listed as a
# tool of the SBOM only then.
CBT_FINISHED=false
# Whether its findings were settled against the installed packages. When the
# record is not complete or the settle step fails, they are kept as cve-bin-tool
# reported them and the step is recorded as failed.
CBT_SETTLED=false

# Plan 2 — CVE matching. cve-bin-tool is used ONLY to IDENTIFY binaries (its
# signature checkers), emitting a CycloneDX SBOM whose components carry a CPE. It
# does NOT match CVEs: match-cpe-index.sh does that later, from entrypoint.sh,
# against the bundled NVD CPE index (cpe_match.sqlite, distilled at image-build
# time by build-cpe-index.py from the NVD data feeds). CVE_BIN_TOOL_MODE=
# components-only turns that match off; identification runs either way.
# cve-bin-tool 3.x hard-codes its DB cache to $HOME/.cache/cve-bin-tool/cve.db and
# refuses to run on an empty cache (EmptyCache). The image bundles a tiny STUB DB
# there purely to satisfy that check; identification never reads CVE data from it.
CVE_BIN_TOOL_HOME="${CVE_BIN_TOOL_HOME:-/opt/cve-bin-tool-home}"
BUNDLED_DB="$CVE_BIN_TOOL_HOME/.cache/cve-bin-tool/cve.db"
# The sqlite checker's version map, baked at image build (see the Dockerfile).
# Without it cve-bin-tool downloads the map from sqlite.org at start-up and, with
# no network or behind a proxy it does not trust, stops before scanning anything.
BUNDLED_VERSION_MAP="$CVE_BIN_TOOL_HOME/.cache/cve-bin-tool/version_map.db"
# GAD/OSV are cve-bin-tool data sources; disabling them keeps identification from
# reaching out. Override with CVE_BIN_TOOL_DISABLE_SOURCES.
CVE_BIN_TOOL_DISABLE_SOURCES="${CVE_BIN_TOOL_DISABLE_SOURCES:-GAD,OSV}"
disable_args=()
if [ -n "$CVE_BIN_TOOL_DISABLE_SOURCES" ]; then disable_args=(-d "$CVE_BIN_TOOL_DISABLE_SOURCES"); fi

# scanned_locations_only <cdx> <root>: keep only the evidence locations that lie
# in <root>, written as the path inside the firmware. cve-bin-tool's location
# is not the file it read: its find_product_location() looks the product name up
# on the machine running it (its own Python path, /usr/lib, /usr/local/lib and
# the like) and gives "NotFound" when nothing is there. So zstandard 1.3.6, read
# out of an OpenWrt image's /usr/sbin/grub-bios-setup, was listed at this
# image's own /usr/local/lib/python3.12/site-packages/zstandard. In place; the
# file is left as it was if jq fails.
scanned_locations_only() {
    local cdx="$1" root="$2"
    [ -s "$cdx" ] || return 0
    jq --arg root "$root" --arg real "$(cd "$root" 2>/dev/null && pwd -P)" '
        [$root, $real | select(. != "")] as $roots
        | def inside: . as $l | any($roots[]; . as $r | $l | startswith($r + "/"));
          def strip: . as $l | first($roots[] | . as $r | select($l | startswith($r + "/")) | $l | ltrimstr($r));
        if (.components | type) != "array" then . else
        .components |= map(
            if (.evidence.occurrences | type) != "array" then .
            else .evidence.occurrences |= map(select((.location | type) == "string" and (.location | inside))
                                              | .location |= strip)
                 | if (.evidence.occurrences | length) == 0 then del(.evidence.occurrences) else . end
                 | if .evidence == {} then del(.evidence) else . end
            end)
        end' "$cdx" > "$cdx.tmp" 2>/dev/null && mv "$cdx.tmp" "$cdx" || rm -f "$cdx.tmp"
}

# cbt_failure_cause <log>: one line from a cve-bin-tool run's log (stdout and
# stderr together) that names why it stopped: the last ERROR or CRITICAL log
# line, else the last non-empty line (the exception a traceback ends with).
# Rich's box-drawing characters, its [hh:mm:ss] time and its trailing file:line
# are removed and blanks collapsed; at most 300 characters.
cbt_failure_cause() {
    [ -s "$1" ] || return 0
    awk '{
        gsub(/│|┃|║|╭|╮|╰|╯|─|━|═|┏|┓|┗|┛|╷|╵|❱/, " ")
        sub(/^[[:space:]]*\[[0-9:]+\]/, "")
        sub(/[[:space:]]+[A-Za-z0-9_.-]+\.py:[0-9]+[[:space:]]*$/, "")
        gsub(/[[:space:]]+/, " "); sub(/^ /, ""); sub(/ $/, "")
        if ($0 == "") next
        last = $0
        if ($0 ~ /^(ERROR|CRITICAL) /) err = $0
    } END { line = (err != "" ? err : last); print substr(line, 1, 300) }' "$1" 2>/dev/null || true
}

if command -v cve-bin-tool >/dev/null 2>&1; then
    echo "[firmware] cve-bin-tool: identifying binary components (signature checkers)..."
    # Required NVD attribution (the bundled index is derived from NVD data).
    echo "[firmware] This product uses NVD data but is not endorsed or certified by the NVD."

    # cve-bin-tool needs a non-empty cache to run at all; give it a writable HOME
    # with the bundled stub DB symlinked in (read-only; --update=never never writes).
    CVE_HOME="$WORK/cve-home"
    mkdir -p "$CVE_HOME/.cache/cve-bin-tool"
    if [ -f "$BUNDLED_DB" ]; then
        ln -sf "$BUNDLED_DB" "$CVE_HOME/.cache/cve-bin-tool/cve.db"
    fi
    # Copied, not linked: cve-bin-tool opens this one read-write on every start.
    if [ -f "$BUNDLED_VERSION_MAP" ]; then
        cp "$BUNDLED_VERSION_MAP" "$CVE_HOME/.cache/cve-bin-tool/version_map.db"
    else
        echo "[firmware] WARN: no bundled sqlite version map ($BUNDLED_VERSION_MAP); cve-bin-tool will download it from sqlite.org and stops without network." >&2
    fi

    # Identification only: emit the component SBOM; no CVE report, no network
    # (--disable-version-check: no PyPI lookup for a newer cve-bin-tool).
    # NOTE: no --quiet. cve-bin-tool suppresses the --sbom-output file under --quiet
    # when it finds 0 CVEs, and against the stub DB it always finds 0; the verbose
    # table goes to a log in $WORK, and the SBOM is still written.
    # Removed first, so a run that ends before writing it is reported below.
    # cve-bin-tool logs ERROR lines to stdout and a traceback to stderr, so both
    # go to the log. COLUMNS keeps Rich from wrapping a log line over several.
    #
    # cve-bin-tool-checkers.py runs it with the signature checkers only (no
    # language parser reads a file of the firmware), skips a file a checker
    # fails on, and records the file each finding was read from.
    rm -f "$BIN_SBOM" "$CBT_RECORD"
    CVE_BIN_TOOL_LOG="$WORK/cve-bin-tool.log"
    cbt_rc=0
    env HOME="$CVE_HOME" COLUMNS=1000 python3 "$SCRIPT_DIR/cve-bin-tool-checkers.py" \
        --root "$ROOTFS" --record "$CBT_RECORD" -- \
        --update=never --disable-version-check "${disable_args[@]}" \
        --sbom-output "$BIN_SBOM" --sbom-type cyclonedx --sbom-format json \
        "$ROOTFS" >"$CVE_BIN_TOOL_LOG" 2>&1 || cbt_rc=$?

    # The record is checked as a whole: what each finding was read from, no
    # file being read when the run ended, and no language parser called.
    cbt_record_ok=false
    if [ -s "$CBT_RECORD" ] && jq -e '
            type == "object"
            and (.findings | type) == "array"
            and all(.findings[]; type == "object"
                    and (.product | type) == "string" and (.version | type) == "string"
                    and (.file | type) == "string" and (.member == null or (.member | type) == "string"))
            and (.skipped | type) == "array"' "$CBT_RECORD" >/dev/null 2>&1; then
        cbt_record_ok=true
    fi
    cbt_stopped_at=""
    if [ "$cbt_record_ok" = true ]; then
        cbt_stopped_at="$(jq -r '.parser_called // .last_file // empty' "$CBT_RECORD" 2>/dev/null || true)"
    fi
    # cve-bin-tool 3.4 ends a finished scan with 0 (no product with a CVE) or
    # 1 (some); every other code is an error, whatever the files say.
    if [ -n "$cbt_stopped_at" ] || { [ "$cbt_rc" -ne 0 ] && [ "$cbt_rc" -ne 1 ]; } \
       || [ ! -s "$BIN_SBOM" ] || ! jq empty "$BIN_SBOM" >/dev/null 2>&1; then
        cbt_cause="$(cbt_failure_cause "$CVE_BIN_TOOL_LOG")"
        echo "[firmware] WARN: binary identification (cve-bin-tool) did not finish (exit code $cbt_rc); continuing without binary components.${cbt_stopped_at:+ It stopped while reading $cbt_stopped_at.}${cbt_cause:+ Last message: $cbt_cause}" >&2
        echo '{"components":[]}' > "$BIN_SBOM"
        CBT_FINISHED=false
    else
        CBT_FINISHED=true
    fi
    if [ "$CBT_FINISHED" = true ] && [ "$cbt_record_ok" != true ]; then
        echo "[firmware] WARN: the record of the files binary findings were read from is missing or not complete; the findings are listed as cve-bin-tool reported them." >&2
    fi
    # A file a checker failed on is skipped and the rest are read.
    if [ "$cbt_record_ok" = true ]; then
        jq -r '(.skipped // [])[:10][] | "[firmware] WARN: binary identification skipped \(.file): \(.error)"' \
            "$CBT_RECORD" >&2 2>/dev/null || true
        cbt_skipped="$(jq '(.skipped // []) | length' "$CBT_RECORD" 2>/dev/null || echo 0)"
        if [ "${cbt_skipped:-0}" -gt 10 ]; then
            echo "[firmware] WARN: binary identification skipped $((cbt_skipped - 10)) more file(s)." >&2
        fi
        cbt_markfail="$(jq '(.mark_read_failed // 0) | if type == "number" then floor else 0 end' "$CBT_RECORD" 2>/dev/null || echo 0)"
        if [ "${cbt_markfail:-0}" -gt 0 ]; then
            echo "[firmware] WARN: the compiler marks or kernel banners could not be read for $cbt_markfail read(s) in binary identification; gcc findings there are kept unmarked and binutils linker marks there are not accounted for." >&2
        fi
    fi
    scanned_locations_only "$BIN_SBOM" "$ROOTFS"
else
    echo "[firmware] cve-bin-tool not installed; skipping binary identification (Phase 2)."
fi

# --------------------------------------------------------
# ③.6 Components the ELF structure proves are present, with no version.
# --------------------------------------------------------
# Signature identification only reports what it can read a version out of, so a
# component whose version string did not survive the build is missing from the
# SBOM entirely. For a licence obligation the version is not the question: a
# Zyxel switch ships libnetsnmp.so.30.0.1 and ten binaries that list it as
# NEEDED, and net-snmp is in there whether or not anything says which release.
#
# identify-elf-presence.py reads SONAME and NEEDED out of the dynamic section —
# structure, not strings, because "readline" in busybox's help text is not
# evidence that readline is linked in. Everything it emits is versionless and
# marked `bomlens:evidenceGrade = presence-only`.
ELF_COMPS="$WORK/elf-comps.json"
echo '[]' > "$ELF_COMPS"
if [ "${FW_ELF_PRESENCE:-true}" != "false" ] && command -v readelf >/dev/null 2>&1 \
   && command -v python3 >/dev/null 2>&1; then
    echo "[firmware] reading ELF structure for components with no version string..."
    python3 "$(dirname "$0")/identify-elf-presence.py" "$ROOTFS" > "$WORK/elf-out.json" \
        || echo '[]' > "$WORK/elf-out.json"
    if [ -s "$WORK/elf-out.json" ] && jq -e 'type == "array"' "$WORK/elf-out.json" >/dev/null 2>&1; then
        cp "$WORK/elf-out.json" "$ELF_COMPS"
    fi
fi

# --------------------------------------------------------
# ③.65 The libraries an app package declares about itself.
# --------------------------------------------------------
# An app carries no package database, and the passes above read nothing out of one:
# an Android app written in Kotlin or Java alone has no native library at all, and
# an iOS app's binaries are Mach-O, which the ELF reader does not open. Each
# platform keeps its own record of what it ships — Gradle writes one file per
# library under META-INF, and an iOS package holds one bundle per framework with
# its version in its own Info.plist — and that is a record of what was built in
# rather than a string found in a binary.
APP_COMPS="$WORK/app-comps.json"
echo '[]' > "$APP_COMPS"
if command -v python3 >/dev/null 2>&1; then
    : > "$WORK/app-parts.json"
    if [ "${FW_ANDROID_LIBS:-true}" != "false" ]; then
        python3 "$(dirname "$0")/identify-android-libraries.py" "$ROOTFS" \
            >> "$WORK/app-parts.json" || true
    fi
    if [ "${FW_IOS_FRAMEWORKS:-true}" != "false" ]; then
        python3 "$(dirname "$0")/identify-ios-frameworks.py" "$ROOTFS" \
            >> "$WORK/app-parts.json" || true
    fi
    # Each pass prints one array; a run that failed printed nothing, and that is
    # what `add // []` here has to survive.
    if [ -s "$WORK/app-parts.json" ] \
       && jq -s 'map(select(type == "array")) | add // []' "$WORK/app-parts.json" \
            > "$WORK/app-out.json" 2>/dev/null \
       && jq -e 'type == "array"' "$WORK/app-out.json" >/dev/null 2>&1; then
        cp "$WORK/app-out.json" "$APP_COMPS"
    fi
fi

# --------------------------------------------------------
# ③.7 Versions spelled in a way cve-bin-tool's checkers do not match.
# --------------------------------------------------------
# Its checkers want a fixed string and regex per component: a three-digit
# requirement drops `FFmpeg version 4.1`, a CLI-only marker drops a library build.
# identify-version-strings.py adds those forms from a closed table and nothing
# else — an open `<name> <version>` pattern over a rootfs returns XMP namespaces,
# `HTTP/1.1`, netmasks and cross-toolchain paths, measured before the table was
# written. The merge keeps whichever judgement already exists, so this only fills
# gaps.
VERSTR_COMPS="$WORK/verstr-comps.json"
echo '[]' > "$VERSTR_COMPS"
if [ "${FW_VERSION_STRINGS:-true}" != "false" ] && command -v python3 >/dev/null 2>&1; then
    echo "[firmware] reading version strings cve-bin-tool's checkers do not match..."
    python3 "$(dirname "$0")/identify-version-strings.py" "$ROOTFS" > "$WORK/verstr-out.json" \
        || echo '[]' > "$WORK/verstr-out.json"
    if [ -s "$WORK/verstr-out.json" ] && jq -e 'type == "array"' "$WORK/verstr-out.json" >/dev/null 2>&1; then
        cp "$WORK/verstr-out.json" "$VERSTR_COMPS"
    fi
fi

# --------------------------------------------------------
# ③.72 Components a binary knowledge base recognises, opt-in.
# --------------------------------------------------------
# A knowledge base built from the release sources of each component (binarykb.py)
# finds what left no version string and no package record: a library linked into
# a program, a daemon whose banner was compiled out. Nothing is read unless
# --binary-kb names a knowledge base; the base is a SQLite file, opened read-only.
# It fills gaps and never overrides: a record that already carries a version wins
# in the merge below.
#
# It reads the rootfs first and then the rest of the extraction: a program built
# from a component can sit in a second system tree or in a container layer beside
# the rootfs, where no package record names what was linked into it. Then the
# Docker stores read on their own out of a root filesystem (FW_STORE_TREES),
# each named by its place in the extraction. FW_EXTRA_ROOTS=false keeps it to
# the rootfs.
BINKB_COMPS="$WORK/binkb-comps.json"
echo '[]' > "$BINKB_COMPS"
if [ -n "${FW_BINARY_KB:-}" ] && command -v python3 >/dev/null 2>&1; then
    echo "[firmware] identifying components with the binary knowledge base..."
    binkb_more="$EXTRACT"
    [ "${FW_EXTRA_ROOTS:-true}" != "false" ] || binkb_more=""
    python3 "$(dirname "$0")/identify-binary-kb.py" "$ROOTFS" "$FW_BINARY_KB" "$binkb_more" \
            ${FW_STORE_TREES[@]+"${FW_STORE_TREES[@]}"} > "$WORK/binkb-out.json" \
        || echo '[]' > "$WORK/binkb-out.json"
    if [ -s "$WORK/binkb-out.json" ] && jq -e 'type == "array"' "$WORK/binkb-out.json" >/dev/null 2>&1; then
        cp "$WORK/binkb-out.json" "$BINKB_COMPS"
    fi
fi

# --------------------------------------------------------
# ③.75 The kernel is read from wherever in the image it sits, not from $ROOTFS.
# --------------------------------------------------------
# Every pass above — cve-bin-tool's own checkers, identify-elf-presence.py,
# identify-version-strings.py — reads only inside $ROOTFS (the parent of the
# shallowest `etc`), and that is the right choice for the filesystem the device
# boots into. The kernel is not part of that filesystem, though: an install
# ISO keeps its boot catalog and its install payload as siblings, not parent
# and child, and some images carry the kernel as an intermediate decompression
# stage on the way down to the rootfs rather than inside it. Either shape
# leaves a rootfs-scoped search unable to read the one file every image ships
# exactly once.
#
# identify-kernel-version.py reads the whole extraction for this reason, but
# only for the kernel's own two signatures (a loadable module's vermagic, the
# kernel's own boot banner) — widening a search's directory scope is safe
# here in a way it would not be for identify-version-strings.py's open table:
# there is one kernel question to ask, not an open set of product names.
KERNEL_COMPS="$WORK/kernel-out.json"
echo '[]' > "$KERNEL_COMPS"
if [ "${FW_KERNEL_VERSION:-true}" != "false" ] && command -v python3 >/dev/null 2>&1; then
    echo "[firmware] reading the kernel version signature across the whole extraction..."
    python3 "$(dirname "$0")/identify-kernel-version.py" "$EXTRACT" "$ROOTFS" > "$WORK/kernel-raw.json" \
        || echo '[]' > "$WORK/kernel-raw.json"
    if [ -s "$WORK/kernel-raw.json" ] && jq -e 'type == "array"' "$WORK/kernel-raw.json" >/dev/null 2>&1; then
        cp "$WORK/kernel-raw.json" "$KERNEL_COMPS"
    fi
    if [ "$(jq 'length' "$KERNEL_COMPS" 2>/dev/null || echo 0)" != "0" ]; then
        jq -s 'add // []' "$VERSTR_COMPS" "$KERNEL_COMPS" > "$WORK/verstr-merged.json" \
            && mv "$WORK/verstr-merged.json" "$VERSTR_COMPS"
    fi
fi

# --------------------------------------------------------
# ④ Merge package + binary components, dedupe by name@version.
# --------------------------------------------------------
# Keep only components with a real name (drops syft's empty "os:unknown" noise).
# A large rootfs (e.g. an OpenWRT ext4 image) yields huge component arrays.
# Pass them to jq through files (--slurpfile), not --argjson, or the merge blows
# the command-line length limit ("Argument list too long").
#
# Names are also stripped back to the path inside the firmware. cve-bin-tool
# names a file it could not attribute to a package by its full path on disk,
# which at this point is the throwaway unpack directory:
#
#   /tmp/tmp.lf7KK2AeBn/extract/fw.img.xz_extract/xz.uncompressed_extract/
#   8388608-545257472.fat_extract/initramfs8_extract/…/usr/bin/findmnt
#
# Shipping that verbatim puts the scanning machine's temp path into a document
# meant to be handed to other people, and buries the one useful part. unblob
# names every nesting level `<something>_extract/`, and the second pass above adds
# `<image>.extracted/`, so the text after the last of either marker is the path as
# it exists inside the firmware — keep exactly that.
#
# syft names a file relative to the directory it scanned, with a leading slash
# (`/usr/lib/os.py`), so only a path under this scan's work directory is a temp
# path to reduce to its file name. A tree scanned beside the rootfs gets its own
# directory put back in front, so that its /usr/lib/x stays apart from the
# rootfs's.
#
# Both markers have to be handled, not just unblob's. When only `_extract/` was
# stripped, the same file appeared twice — once as `bin/openssl` and once as
# `sqfs.img.extracted/bin/openssl` — because the dedupe key differed.
#
# cve-bin-tool also writes one placeholder component named after the directory it
# was pointed at (`CVEBINTOOL-extract`), whether or not it identified anything.
# Shipping it means a scan that found nothing still reports one component, which
# reads as a result rather than as the empty answer it is. It carries no version,
# no purl and no CPE, so nothing downstream can use it either. Drop it.
comps_of() {
    jq -c --arg work "$WORK" --arg real "$(cd "$WORK" 2>/dev/null && pwd -P)" --arg root "${2:-}" '
        def tail_of: [splits("_extract/|[.]extracted/")] | last;
        def under($d): $d != "" and startswith($d + "/");
        ($root | if . == "" then "" else (. + "/" | tail_of) end) as $prefix
        | [.components[]? | select((.name // "") != "")
           | select((.name // "") | startswith("CVEBINTOOL-") | not)
           | .name |= (tail_of as $tail
                       | if $tail != . then $tail
                         elif under($work) or under($real) then (split("/") | last)
                         elif startswith("/") then $prefix + ltrimstr("/")
                         else . end)
           | select(.name != "")]' "$1" 2>/dev/null || echo '[]'
}

# --------------------------------------------------------
# ③.9 Files a package database already accounts for.
# --------------------------------------------------------
# The kernel modules and presence-only libraries whose files an installed
# package owns are dropped; package-owned.sh says why and how.
# shellcheck source=docker/lib/package-owned.sh
. "$SCRIPT_DIR/package-owned.sh"

: > "$WORK/owners-rootfs.tsv"
# Who owns each file, also with FW_DROP_OWNED=false: the compiler rule of
# settle-binary-findings.py keeps a finding in a file of gcc's or binutils'
# own package, and never leaves a finding out for its owner.
owner_names "$PKG_SBOM.syft.json" "$ROOTFS" "$PKG_SBOM" > "$WORK/owner-names.tsv"
if [ "${FW_DROP_OWNED:-true}" != "false" ]; then
    cp "$WORK/owner-names.tsv" "$WORK/owners-rootfs.tsv"
    owned_set_of "$WORK/owners-rootfs.tsv" "$WORK/owned-rootfs.json"
    n_before=$(kernel_module_count "$PKG_SBOM")
    e_before=$(jq 'length' "$ELF_COMPS" 2>/dev/null || echo 0)
    v_before=$(jq 'length' "$VERSTR_COMPS" 2>/dev/null || echo 0)
    settle_kernel_modules "$PKG_SBOM" "$WORK/owned-rootfs.json"
    drop_owned_presence "$ELF_COMPS" "$WORK/owned-rootfs.json"
    drop_known_versioned "$VERSTR_COMPS" "$PKG_SBOM"
    n_after=$(kernel_module_count "$PKG_SBOM")
    e_after=$(jq 'length' "$ELF_COMPS" 2>/dev/null || echo 0)
    v_after=$(jq 'length' "$VERSTR_COMPS" 2>/dev/null || echo 0)
    if [ "$n_before" != "$n_after" ] || [ "$e_before" != "$e_after" ]; then
        echo "[firmware] left out $((n_before - n_after)) kernel module(s) and $((e_before - e_after)) presence-only library record(s) whose files an installed package owns; the package is listed instead."
    fi
    if [ "$v_before" != "$v_after" ]; then
        echo "[firmware] left out $((v_before - v_after)) version string record(s) that repeat an installed package of the same release; the package is listed instead."
    fi
    for extra_out in "$WORK/extra"/*.cdx.json; do
        [ -f "$extra_out" ] || continue
        extra_dir="$(cat "${extra_out%.cdx.json}.dir" 2>/dev/null)" \
            || extra_dir="$EXTRACT/$(cat "${extra_out%.cdx.json}.root" 2>/dev/null)"
        owned_set "$extra_out.syft.json" "$extra_dir" "$extra_out.owned.json" "$extra_out"
        settle_kernel_modules "$extra_out" "$extra_out.owned.json"
    done
fi

# The binary findings: each gets the files it was read from, and the ones an
# installed package of the same project accounts for, or that a manual, a Rust
# crate's path or another release string explains, are left out.
# settle-binary-findings.py says which and why. Without a package database (or
# with FW_DROP_OWNED=false) the owners file is empty and no finding is left out
# for being owned; owner-names.tsv is passed only to tell gcc's and binutils'
# own files.
# The step writes the SBOM only when it succeeds; if it fails, or is killed, the
# findings stay as cve-bin-tool reported them and the step is recorded as failed.
if [ "$CBT_FINISHED" = true ] && [ "${cbt_record_ok:-false}" = true ]; then
    if python3 "$SCRIPT_DIR/settle-binary-findings.py" "$BIN_SBOM" "$CBT_RECORD" \
            "$WORK/owners-rootfs.tsv" "$PKG_SBOM" "$ROOTFS" "$WORK/owner-names.tsv"; then
        CBT_SETTLED=true
    else
        rm -f "$BIN_SBOM.tmp"
        echo "[firmware] WARN: binary findings could not be checked against the installed packages; they are listed as cve-bin-tool reported them." >&2
    fi
fi

comps_of "$PKG_SBOM" > "$WORK/pkg-comps.json"
comps_of "$BIN_SBOM" > "$WORK/bin-comps.json"
if [ "$extra_scanned" -gt 0 ] \
   && [ -n "$(find "$WORK/extra" -name '*.cdx.json' -print -quit 2>/dev/null)" ]; then
    for extra_out in "$WORK/extra"/*.cdx.json; do
        [ -f "$extra_out" ] || continue
        comps_of "$extra_out" "$(cat "${extra_out%.cdx.json}.root" 2>/dev/null)"
    done | jq -s 'add // []' > "$EXTRA_COMPS"
fi

# Runtimes that state their release in a file, and the packages a wheel carries
# under _vendor. They join the version-string set for the merge.
if command -v python3 >/dev/null 2>&1; then
    if python3 "$SCRIPT_DIR/identify-embedded-runtimes.py" "$ROOTFS" \
            "$WORK/pkg-comps.json" "$WORK/bin-comps.json" > "$WORK/embedded.json" \
       && jq -s 'add // []' "$VERSTR_COMPS" "$WORK/embedded.json" > "$WORK/verstr-merged.json"; then
        mv "$WORK/verstr-merged.json" "$VERSTR_COMPS"
    fi
fi

# A product identified by the version of one of its tools takes the release its
# other files state, before the merge compares versions.
if command -v python3 >/dev/null 2>&1; then
    python3 "$SCRIPT_DIR/refine-firmware-identity.py" release "$ROOTFS" \
        "$WORK/pkg-comps.json" "$WORK/bin-comps.json" || true
fi

# The two passes find the same component and describe it differently, so the
# dedupe key cannot be the purl. syft's binary classifier reports
# `openssl 1.0.2h` as type `application` with `pkg:generic/openssl@1.0.2h`;
# cve-bin-tool reports the same version as type `library` with a CPE and no purl.
# Keyed on `.purl // name@version` those land in different groups and both ship —
# one component counted twice, on every vendor firmware tried (busybox, curl and
# openssl duplicated on all four that yield components).
#
# So key on name@version instead, and keep the two records' fields together: the
# purl from syft, the CPE from whichever carries one, and both file locations,
# which usually differ (`/usr/bin/openssl` against `/usr/local/sbin/openssl`).
#
# Two guards on that:
#
#   Only `library` and `application` are merged. `operating-system` is syft's
#   distro record — enrich-os-context.py looks for exactly that type to give Trivy
#   its OS context — and `file` entries are the file listing, not components.
#   Folding either into a component would lose something downstream reads. Those
#   are still deduped among themselves, though: the two extraction passes hold the
#   same rootfs twice, so one file arrives as two identical `file` entries.
#
#   A group holding two different purls is left alone. Two packages can share a
#   name and version and still be different things (the same name from two
#   ecosystems, say), and nothing here can tell them apart, so they stay separate.
#   A purl written by container-membership.py does not count towards that: it is
#   this pipeline's reading of which distribution a container runs, not a second
#   ecosystem's claim, and it is deliberately shorter than the one syft writes for
#   the same package in the rootfs (the architecture is not in the SBOM to copy).
#   Counting it would split every package installed in both the rootfs and a
#   container into one component per container.
#
# The record carrying a purl is the base, because the purl is what the CVE step
# matches on; the other record only fills in what the base lacks.
jq -n --slurpfile a "$WORK/pkg-comps.json" --slurpfile b "$WORK/bin-comps.json" \
      --slurpfile c "$ELF_COMPS" --slurpfile d "$VERSTR_COMPS" \
      --slurpfile e "$EXTRA_COMPS" --slurpfile f "$APP_COMPS" \
      --slurpfile g "$BINKB_COMPS" '
    # A binary knowledge base record only fills in what the others lack. It is
    # never the base (the bom-ref, type and name stay those of the package or
    # ELF record), and its purl is kept only when no other record has one; the
    # purlSource it carries goes with its purl, so a distribution record does
    # not come out of the merge marked as holding a purl BomLens wrote.
    def from_binary_kb:
      any(.properties[]?; .name == "bomlens:identifiedBy" and .value == "binary-kb");

    def merge_group:
      . as $g
      | ([$g[] | select(from_binary_kb | not)] | if length > 0 then . else $g end) as $first
      | (([$first[] | select(.purl)] + $first) | .[0]) as $base
      | ([$g[] | select(from_binary_kb | not) | .purl // empty] | length > 0) as $other_purl
      | ($g | map(.hashes // []) | add | unique) as $hashes
      # A gcc finding marked compiler-mark (settle-binary-findings.py) rests on
      # the compiler mark alone; another record of it says more than that.
      | (all($g[]; any(.properties[]?; .name == "bomlens:evidenceGrade" and .value == "compiler-mark"))) as $all_mark
      | ($g | map(.properties // []) | add | unique
         | if $other_purl then map(select((.name == "bomlens:purlSource" and .value == "binary-kb") | not)) else . end
         | if $all_mark then . else map(select((.name == "bomlens:evidenceGrade" and .value == "compiler-mark") | not)) end) as $props
      | ($g | map(.licenses // []) | add | unique) as $lics
      | ($g | map(.evidence.occurrences // []) | add | unique) as $occ
      | $base
        + ([($first + $g)[] | .purl // empty] | if length > 0 then {purl: .[0]} else {} end)
        + ([$g[] | .cpe // empty]      | if length > 0 then {cpe: .[0]}      else {} end)
        + ([$g[] | .supplier // empty] | if length > 0 then {supplier: .[0]} else {} end)
        + (if ($hashes | length) > 0 then {hashes: $hashes} else {} end)
        + (if ($props  | length) > 0 then {properties: $props} else {} end)
        + (if ($lics   | length) > 0 then {licenses: $lics} else {} end)
        + (if ($occ    | length) > 0
           then {evidence: (($base.evidence // {}) + {occurrences: $occ})} else {} end)
      # A kernel release that is not the running one keeps no CPE, whichever
      # pass offered one.
      | if any($props[]; .name == "bomlens:kernelMatch") then del(.cpe) else . end
      # The base keeps its own properties when the merged list is empty.
      | if $all_mark or (.properties == null) then .
        else .properties |= map(select((.name == "bomlens:evidenceGrade" and .value == "compiler-mark") | not))
             | if (.properties | length) == 0 then del(.properties) else . end end;

    def mergeable: (.type // "library") as $t | $t == "library" or $t == "application";

    def synthesized_purl: any(.properties[]?; .name == "bomlens:purlSource");

    def presence_only:
      any(.properties[]?; .name == "bomlens:evidenceGrade" and .value == "presence-only");

    # The names two passes give one component differ by more than case. A library
    # is read from its SONAME, so the structural pass calls it what the file is
    # called, while a signature checker calls it what the project is called: the
    # same expat arrives as `expat` from one and `libexpat` from the other, and
    # zstd as `zstd` and `zstandard`. Comparing the names as written leaves the
    # versionless judgement standing beside the versioned one, which is the very
    # thing the rule below exists to prevent.
    #
    # So compare on a form that ignores the difference: lowercase, drop a leading
    # `lib`, and drop punctuation. Only for deciding whether the same component is
    # already known with a version — the component keeps the name its producer
    # gave it.
    # Where the two names are not forms of each other but different names for the
    # same project, only a written-down pair settles it. Kept closed and short:
    # a loose rule (say, prefix matching) would join libz and libzip. Each pair
    # below is one this repository already treats as one component somewhere else.
    #   zstd/zstandard  cpe-name-map.json maps both `zstd` and `libzstd` onto the
    #                   product `zstandard`. Seen on Extreme EXOS 33.6, where the
    #                   ELF pass read `zstd` from libzstd.so and the signature
    #                   checker reported `zstandard 1.5.2`.
    #   dropbear/dropbear_ssh  cpe-name-map.json maps `dropbear` onto the product
    #                   `dropbear_ssh`, the name the signature checker reports.
    def name_alias:
      { "zstandard": "zstd", "dropbear_ssh": "dropbear" } as $alias | $alias[.] // .;

    def name_form:
      ((. // "") | ascii_downcase | name_alias | gsub("[^a-z0-9]"; ""))
      | if startswith("lib") and (length > 3) then .[3:] else . end;

    # The extra roots come last so that a record from the rootfs stays the base of
    # a merged group: the rootfs is the filesystem the device actually boots, and
    # its judgement is the one to keep when two roots describe one component.
    ($a[0] + $b[0] + $c[0] + $d[0] + $f[0] + $e[0] + $g[0]) as $with_presence
    # A presence-only judgement next to a versioned one for the same component
    # says nothing the versioned one does not. Reporting both lists the component
    # twice, once without a version, which reads as two findings.
    # The exception is a record that lists the releases it can be, none of which is
    # a version found elsewhere: that is a second copy of the component, not a repeat.
    | ([$with_presence[] | select(presence_only | not) | select((.version // "") != "")
        | {f: ((.name // "") | name_form), v: .version}]
       | group_by(.f) | map({key: .[0].f, value: map(.v)}) | from_entries) as $known
    # A knowledge-base record without a version is compared with what the other
    # passes read, never with the base itself: its results without a version are
    # copies found in other files than those of its versioned results.
    | ([$with_presence[] | select((presence_only or from_binary_kb) | not) | select((.version // "") != "")
        | {f: ((.name // "") | name_form), v: .version}]
       | group_by(.f) | map({key: .[0].f, value: map(.v)}) | from_entries) as $known_elsewhere
    | ([$with_presence[] | select(presence_only | not) | (.name // "") | name_form]
       | unique) as $versioned
    | def other_release:
        ([.properties[]? | select(.name == "bomlens:versionCandidates") | .value | split(",")[]]) as $c
        | ((if from_binary_kb then $known_elsewhere else $known end)[((.name // "") | name_form)] // []) as $k
        | ($c | length) > 0 and all($c[]; . as $x | ($k | index($x)) == null);
      [$with_presence[]
       | select((presence_only and (((.name // "") | name_form) | IN($versioned[])) and (other_release | not)) | not)]
      as $all
    | ([$all[] | select(mergeable | not)]
       | group_by([((.name // "") | ascii_downcase), (.version // ""),
                   (.type // ""), (.purl // "")])
       | map(.[0])) as $keep
    # The knowledge base can report one name twice without a version, with lists
    # of releases that differ: two copies. Merged, one record would carry both
    # lists and both sets of evidence, so such names are grouped by their list.
    | def kb_list:
        if (.version // "") == "" and from_binary_kb
        then ([.properties[]? | select(.name == "bomlens:versionCandidates") | .value] | first // "")
        else "" end;
      ([$all[] | select(mergeable) | select(kb_list != "")
        | {n: ((.name // "") | ascii_downcase), c: kb_list}]
       | group_by(.n)
       | map({key: .[0].n, value: (map(.c) | unique)} | select((.value | length) > 1))
       | from_entries) as $two_copies
    # Any other record of such a name without a version joins the first list.
    | def copy_key:
        $two_copies[(.name // "") | ascii_downcase] as $lists
        | if $lists == null or (.version // "") != "" then ""
          else (kb_list | if . == "" then $lists[0] else . end) end;
      ([$all[] | select(mergeable)]
       | group_by([((.name // "") | ascii_downcase), (.version // ""), copy_key])
       | map(if length == 1
                or (([.[] | select(synthesized_purl | not) | .purl // empty]
                     | unique | length) > 1)
             then . else [merge_group] end)
       | add // []) as $merged
    | ($keep + $merged)
    | sort_by(.purl // ((.name // "") + "@" + (.version // "")))
' > "$WORK/merged.json"

# A component one `name/version` string alone stands for, with no file of the
# product in the rootfs, is marked low confidence and keeps no CPE.
if command -v python3 >/dev/null 2>&1; then
    python3 "$SCRIPT_DIR/refine-firmware-identity.py" confidence "$ROOTFS" "$WORK/merged.json" || true
fi

# --------------------------------------------------------
# ④.6 CPE -> CVE matching is not done here. entrypoint.sh runs
# match-cpe-index.sh over the final SBOM after enrich-cpe.sh and the other CPE
# enrichment steps, so a CPE added from cpe-name-map.json is matched as well as
# one a signature checker attached.

NPKG=$(jq 'length' "$WORK/pkg-comps.json")
NBIN=$(jq 'length' "$WORK/bin-comps.json")
NEXTRA=$(jq 'length' "$EXTRA_COMPS")
NTOTAL=$(jq 'length' "$WORK/merged.json")
# Counted separately in the summary line. These carry no version, so they cannot
# be matched against an advisory; a reader who takes them for ordinary findings
# would read "no vulnerabilities" as covering them.
NPRESENCE=$(jq '[.[] | select(any(.properties[]?;
    .name == "bomlens:evidenceGrade" and .value == "presence-only"))] | length' "$WORK/merged.json")

# What each package depends on is read out of the package database by syft and
# written beside the components. The merge takes component arrays only, so the
# graph was being dropped and the conformance report read the result as a limit
# of reading an unpacked image. Carried across here, with every reference followed
# to the record that survived the merge.
DEPS_JSON="$WORK/dependencies.json"
echo '[]' > "$DEPS_JSON"
if command -v python3 >/dev/null 2>&1 \
   && [ -f "$(dirname "$0")/carry-dependencies.py" ]; then
    # shellcheck disable=SC2046
    if python3 "$(dirname "$0")/carry-dependencies.py" "$WORK/merged.json" \
            "$PKG_SBOM" $(find "$WORK/extra" -name '*.cdx.json' 2>/dev/null | sort) \
            > "$WORK/deps-out.json" 2>/dev/null \
       && jq -e 'type == "array"' "$WORK/deps-out.json" >/dev/null 2>&1; then
        cp "$WORK/deps-out.json" "$DEPS_JSON"
    fi
fi

# --------------------------------------------------------
# ⑤ Analysis coverage: what unblob could and could not open.
#
# `unblob --report` lists every region it recognized, every region it could not
# identify, and every extractor that failed or was missing. A scan that opens
# only part of an image reads the same as a clean one unless this is said, so
# the totals go on the root component and into the risk report. The wording is
# a statement of scope, not a failure. The report itself is large (about 1.4 KB
# per file, 1.5 MB for a 16 MB image), so only the totals are kept. jq needs
# roughly ten times the report's size in memory, so a report past
# FW_REPORT_SUMMARY_MAX_BYTES (32 MiB) is not read at all.
# --------------------------------------------------------
FW_REPORT_SUMMARY_MAX_BYTES="${FW_REPORT_SUMMARY_MAX_BYTES:-33554432}"
if [ -s "$UNBLOB_REPORT" ]; then
    _rsize=$(wc -c < "$UNBLOB_REPORT" | tr -d ' ')
    if [ "$_rsize" -le "$FW_REPORT_SUMMARY_MAX_BYTES" ] \
       && jq -f "$SCRIPT_DIR/summarize-unblob-report.jq" "$UNBLOB_REPORT" > "$WORK/unblob-summary.json" 2>/dev/null; then
        :
    else
        echo '{}' > "$WORK/unblob-summary.json"
        echo "[firmware] unblob report was too large or unreadable; coverage summary skipped."
    fi
else
    echo '{}' > "$WORK/unblob-summary.json"
fi

jq -n \
    --slurpfile comps "$WORK/merged.json" \
    --slurpfile deps "$DEPS_JSON" \
    --slurpfile scope "$WORK/unblob-summary.json" \
    --arg name "$(basename "$FW")" \
    --arg version "$VERSION" \
    --arg desc "$FILE_INFO" \
    --arg ts "$GEN_AT" \
    --arg unblobv "${BOMLENS_UNBLOB_VERSION:-unknown}" \
    --arg syftv "${BOMLENS_SYFT_VERSION:-unknown}" \
    --arg cvebtv "${BOMLENS_CVE_BIN_TOOL_VERSION:-unknown}" \
    --argjson cbtran "$([ "$CBT_FINISHED" = true ] && echo true || echo false)" \
    --arg spec "$CDX_SPEC_VERSION" '
{
  bomFormat: "CycloneDX",
  specVersion: $spec,
  version: 1,
  metadata: {
    timestamp: $ts,
    tools: { components: ([
      { type: "application", name: "unblob", version: $unblobv },
      { type: "application", name: "syft", version: $syftv }
    ] + (if $cbtran then [{ type: "application", name: "cve-bin-tool", version: $cvebtv }] else [] end)) },
    component: ({ type: "firmware", name: $name, version: $version, description: $desc }
      + (($scope[0] // {}) as $c
         | if ($c | length) == 0 then {} else {properties: [
             {name: "bomlens:firmware:input-bytes", value: ($c.input_bytes | tostring)},
             {name: "bomlens:firmware:recognized-regions", value: ($c.recognized_chunks | tostring)},
             {name: "bomlens:firmware:unknown-regions", value: ($c.unknown_chunks | tostring)},
             {name: "bomlens:firmware:unknown-bytes", value: ($c.unknown_bytes | tostring)},
             {name: "bomlens:firmware:nested-unknown-regions", value: ($c.nested_unknown_chunks | tostring)},
             {name: "bomlens:firmware:unknown-top-level-percent", value: ($c.unknown_top_percent | tostring)},
             {name: "bomlens:firmware:encrypted-regions", value: ($c.encrypted_chunks | tostring)},
             {name: "bomlens:firmware:extraction-failed", value: ($c.extract_failed | tostring)},
             {name: "bomlens:firmware:extraction-failed-formats", value: ($c.extract_failed_formats | join(","))},
             {name: "bomlens:firmware:missing-extractors", value: ($c.missing_extractors | join(","))}
           ]} end))
  },
  components: $comps[0]
}
+ (if ($deps[0] | length) > 0 then {dependencies: $deps[0]} else {} end)' > "$OUTPUT"

# Java libraries found by class fingerprints (opt-in, needs a fingerprint
# database). Added to the finished SBOM, so what the passes above named from
# pom.properties or manifests is left out.
if [ -n "${BOMLENS_JAVA_FINGERPRINT_DB:-}" ] && command -v python3 >/dev/null 2>&1; then
    javafp_trees=()
    for ((_i = 0; _i + 1 < ${#FW_STORE_TREES[@]}; _i += 2)); do
        javafp_trees+=(--extra-tree "${FW_STORE_TREES[$_i]}" "${FW_STORE_TREES[$((_i + 1))]}")
    done
    python3 "$SCRIPT_DIR/javafp.py" apply --unpacked-tree ${javafp_trees[@]+"${javafp_trees[@]}"} "$OUTPUT" "$EXTRACT" \
        || mark_pipeline_warning "$OUTPUT" java-fingerprint
fi

# The container stores left out of the root filesystems (②.2).
if [ -n "$FW_STORES_LEFT_OUT" ]; then
    BOMLENS_CONTAINER_STORES_EXCLUDED="$FW_STORES_LEFT_OUT" mark_container_stores_excluded "$OUTPUT"
fi

# Record each syft pass that failed, now that the SBOM exists, and the binary
# identification when it ran and did not finish or its findings were not
# settled.
for _failed in $SYFT_FAILED; do
    mark_pipeline_warning "$OUTPUT" "$_failed"
done
if [ "$CBT_SETTLED" != true ] && command -v cve-bin-tool >/dev/null 2>&1; then
    mark_pipeline_warning "$OUTPUT" firmware-binaries
fi
# And when symbolic links of the unpacked image had to be removed wholesale or
# could not be changed (contain_symlinks).
if [ -n "$FW_LINKS_FAILED" ]; then
    mark_pipeline_warning "$OUTPUT" firmware-links
fi

echo "[firmware] SBOM written: $OUTPUT (components=${NTOTAL}: packages=${NPKG}, binaries=${NBIN})"
# Reported separately from `packages`, and before dedupe, because the two numbers
# answer different questions: how much the container store contributed, and how
# much of it was already known from the rootfs. On the SONiC image the store
# yields 8,357 records that reduce to 1,513 components the rootfs did not have.
if [ "$extra_scanned" -gt 0 ]; then
    echo "[firmware] ${extra_scanned} tree(s) beside the rootfs were read" \
         "and contributed ${NEXTRA} record(s) before dedupe."
fi
if [ "${NPRESENCE:-0}" -gt 0 ]; then
    echo "[firmware] ${NPRESENCE} of those are present with no version recovered." \
         "They cannot be matched against a vulnerability database — a clean" \
         "vulnerability result does not cover them."
fi

# --------------------------------------------------------
# ④.5 Say why an empty result is empty.
#
# Zero components has several causes, and they call for different responses:
# encrypted firmware is nothing the reader can do anything about, a squashfs
# variant we cannot open is a gap in this image, and a tree we walked but could
# not attribute is a limit of the identifiers. Reporting all three as a bare
# "components=0" leaves the reader unable to tell a clean scan from a failed one.
#
# Measured on seven vendor firmware images: three returned zero, for three
# different reasons.
# --------------------------------------------------------
if [ "${NTOTAL:-0}" -eq 0 ]; then
    NFILES=$(find "$EXTRACT" -type f 2>/dev/null | wc -l | tr -d ' ')
    echo "[firmware] WARN: no components identified." >&2
    if [ -n "$CARVED_UNOPENED" ]; then
        echo "[firmware]       A filesystem image was found but could not be opened:" >&2
        printf '%s' "$CARVED_UNOPENED" | while IFS="$(printf '\t')" read -r path reason; do
            [ -n "$path" ] || continue
            echo "[firmware]         $path" >&2
            echo "[firmware]           $reason" >&2
        done
    elif [ "$unpacked" = 0 ]; then
        echo "[firmware]       Nothing could be unpacked at all; see the warning above." >&2
    elif [ "${NFILES:-0}" -le 8 ]; then
        echo "[firmware]       Only ${NFILES} file(s) came out of the image and no filesystem was" >&2
        echo "[firmware]       found inside it. A payload that yields no known format and does" >&2
        echo "[firmware]       not compress is normally encrypted or signed." >&2
    else
        echo "[firmware]       ${NFILES} file(s) were unpacked, but they carry no package database" >&2
        echo "[firmware]       and no binary matched a known version signature." >&2
    fi
fi

# --------------------------------------------------------
# The root filesystem for the declaration step. entrypoint.sh reads the
# supplier's declared programs (--components) from the files this scan picked
# as the rootfs, and needs them after this script has ended, when its work
# directory is gone. FW_KEEP_ROOTFS names a directory that does not exist yet:
# the rootfs is moved there (same file system, so no copy), with syft's package
# records beside it as <dir>.syft.json. entrypoint.sh removes both.
# --------------------------------------------------------
if [ -n "${FW_KEEP_ROOTFS:-}" ] && [ ! -e "$FW_KEEP_ROOTFS" ] && [ -d "$ROOTFS" ]; then
    if mv "$ROOTFS" "$FW_KEEP_ROOTFS" 2>/dev/null; then
        [ -s "$PKG_SBOM.syft.json" ] && cp "$PKG_SBOM.syft.json" "$FW_KEEP_ROOTFS.syft.json" 2>/dev/null
        echo "[firmware] kept the root filesystem for the declared components"
    else
        echo "[firmware] WARN: could not keep the root filesystem for the declared components." >&2
    fi
fi
