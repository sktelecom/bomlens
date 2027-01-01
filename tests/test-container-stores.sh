#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# test-container-stores.sh: a root filesystem scan leaves out the container
# stores in it (docker/lib/container-stores.sh).
#
#   1. No Docker: the helper lists only the stores that exist and hold
#      something (a missing, empty or dangling store is not listed, nor a
#      Docker, containerd, Podman, LXD, Incus, buildkit or MicroK8s store with
#      no image, container, instance or snapshot), expands a rootless home store
#      and a configured Docker data-root, resolves links inside the root
#      (a relative link that climbs past the root stays at it; refusing a
#      loop, and a store that is a top-level folder or holds the package
#      database), quotes glob characters in the syft and
#      Trivy arguments, leaves a path with a comma out of Trivy's, and keeps
#      the stores out of the Java fingerprint walk.
#   2. No Docker (syft and Trivy stubbed): entrypoint.sh in ROOTFS mode passes
#      the stores to syft and Trivy, warns, records
#      bomlens:excluded-container-stores, grades the result partial with
#      container-stores-excluded, marks compositions incomplete, and keeps the
#      stores out of the file tree, the source snapshot and the components
#      template. With
#      BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1 nothing is left out; a target
#      inside a store (an image layer), an empty store, a Docker install with
#      no image and a root with none get no warning and no property.
#   3. No Docker (syft stubbed to read the tree): entrypoint.sh in FIRMWARE
#      mode leaves the stores out of each root filesystem in the unpacked
#      image (the rootfs and a filesystem with its own package database
#      beside it), keeps a Docker data directory beside them, reads a Docker
#      data directory inside a root on its own (each package with its image
#      and the image's distro, not recorded as left out; left out with
#      FW_EXTRA_ROOTS=false or past FW_MAX_EXTRA_ROOTS; once for the rootfs
#      and its twin or a copy not taken as the twin; read by the Java walk,
#      named by its place in the extraction), finds stores behind links that
#      climb past the root at
#      their real paths, warns per root,
#      records the property and the reason, keeps the input folder as it was,
#      finds a store behind an absolute link in a folder input after its links
#      are pointed into the copy, leaves out the stores of a filesystem past
#      FW_MAX_EXTRA_ROOTS, and reads the stores with
#      BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES set.
#   4. With BOMLENS_TEST_IMAGE set (a scanner image): the same tree read by the
#      real syft, counting the packages per store, and a root whose stores are
#      reached through links.
set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="$ROOT_DIR/docker/lib"
ENTRY="$ROOT_DIR/docker/entrypoint.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL + 1)); return 0; }
check() {  # <label> <got> <want>
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "got [$2], expected [$3]"; fi
}
command -v jq >/dev/null 2>&1 || { echo "[ERROR] jq is required"; exit 1; }

dpkg_status() {  # dpkg_status <file> <name>...
    local f="$1" n; shift
    mkdir -p "$(dirname "$f")"
    for n in "$@"; do
        printf 'Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\nDescription: test\n\n' "$n"
    done > "$f"
}

# A host root with one store of each kind the fixture covers.
make_root() {
    local r="$1"
    mkdir -p "$r/etc" "$r/usr/bin"
    printf 'ID=debian\nVERSION_ID="12"\n' > "$r/etc/os-release"
    dpkg_status "$r/var/lib/dpkg/status" host-alpha host-beta
    dpkg_status "$r/var/lib/docker/overlay2/abc/diff/var/lib/dpkg/status" docker-one docker-two docker-three
    mkdir -p "$r/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/17/fs/lib/apk/db"
    printf 'P:ctrd-musl\nV:1.2.5-r0\nA:x86_64\n\nP:ctrd-busybox\nV:1.36.1-r0\nA:x86_64\n\n' \
        > "$r/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/17/fs/lib/apk/db/installed"
    dpkg_status "$r/var/lib/containers/storage/overlay/fed/diff/var/lib/dpkg/status" podman-x podman-y
    dpkg_status "$r/home/alice/.local/share/containers/storage/overlay/a1/diff/var/lib/dpkg/status" rootless-one
    dpkg_status "$r/var/lib/lxc/web1/rootfs/var/lib/dpkg/status" lxc-one
    mkdir -p "$r/var/lib/kubelet/pods/p0/volumes/kubernetes.io~empty-dir/cache"
    printf '{"name":"kube-cache","version":"1.0.0"}\n' > "$r/var/lib/kubelet/pods/p0/volumes/kubernetes.io~empty-dir/cache/package.json"
}

echo "== the helper =="
# shellcheck source=docker/lib/container-stores.sh
. "$LIB/container-stores.sh"
R="$WORK/root"; make_root "$R"
# An empty store and a store that is a link are not listed.
mkdir -p "$R/var/lib/incus"
ln -s /nonexistent "$R/var/lib/machines"
# Docker's data-root moved elsewhere in the root, with a glob character in it.
mkdir -p "$R/etc/docker" "$R/srv/dock[1]/overlay2/x"
printf '{"data-root": "/srv/dock[1]"}\n' > "$R/etc/docker/daemon.json"
: > "$R/srv/dock[1]/overlay2/x/f"
got="$(container_stores_present "$R" | paste -sd' ' -)"
check "the stores that hold something are listed, sorted" "$got" \
    "home/alice/.local/share/containers srv/dock[1] var/lib/containerd var/lib/containers var/lib/docker var/lib/kubelet/pods var/lib/lxc"
check "a root with no store lists none" "$(container_stores_present "$R/var/lib/dpkg")" ""
check "a missing root lists none" "$(container_stores_present "$WORK/nothing")" ""
# Engines installed with no image: the folders they create hold no content.
docker_skeleton() {  # docker_skeleton <root>: what a fresh Docker leaves
    local r="$1"
    mkdir -p "$r/var/lib/docker/overlay2/l" "$r/var/lib/docker/image/overlay2/layerdb/sha256" \
        "$r/var/lib/docker/image/overlay2/imagedb/content/sha256" "$r/var/lib/docker/containers" \
        "$r/var/lib/docker/volumes" "$r/var/lib/docker/network/files" "$r/var/lib/docker/buildkit" \
        "$r/var/lib/docker/plugins" "$r/var/lib/docker/runtimes" "$r/var/lib/docker/swarm" \
        "$r/var/lib/docker/tmp"
    printf '{"Repositories":{}}' > "$r/var/lib/docker/image/overlay2/repositories.json"
    : > "$r/var/lib/docker/volumes/metadata.db"
    : > "$r/var/lib/docker/network/files/local-kv.db"
    : > "$r/var/lib/docker/engine-id"
}
R5="$WORK/skeletons"; docker_skeleton "$R5"
mkdir -p "$R5/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots" \
    "$R5/var/lib/containerd/io.containerd.content.v1.content/ingest" \
    "$R5/var/lib/containerd/io.containerd.metadata.v1.bolt" \
    "$R5/var/lib/containers/storage/overlay/l" "$R5/var/lib/containers/storage/overlay-images" \
    "$R5/var/lib/containers/storage/libpod"
: > "$R5/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db"
: > "$R5/var/lib/containers/storage/overlay-images/images.lock"
check "engines with no image or container are not listed" "$(container_stores_present "$R5")" ""
mkdir -p "$R5/var/lib/docker/image/overlay2/layerdb/sha256/0a1b"
check "a Docker layer in layerdb lists the store" "$(container_stores_present "$R5")" "var/lib/docker"
rmdir "$R5/var/lib/docker/image/overlay2/layerdb/sha256/0a1b"
mkdir -p "$R5/var/lib/docker/containers/c0ffee"
check "a Docker container lists the store" "$(container_stores_present "$R5")" "var/lib/docker"
rmdir "$R5/var/lib/docker/containers/c0ffee"
mkdir -p "$R5/var/lib/containerd/io.containerd.content.v1.content/blobs/sha256"
: > "$R5/var/lib/containerd/io.containerd.content.v1.content/blobs/sha256/beef"
check "a containerd content blob lists the store" "$(container_stores_present "$R5")" "var/lib/containerd"
rm -rf "$R5/var/lib/containerd/io.containerd.content.v1.content/blobs"
mkdir -p "$R5/etc/containers" "$R5/srv/graph/overlay/abc"
printf '[storage]\ndriver = "overlay"\ngraphroot = "/srv/graph"\n' > "$R5/etc/containers/storage.conf"
check "a layer under a configured graphroot lists it" "$(container_stores_present "$R5")" "srv/graph"
# A data-root outside a plain absolute path is ignored.
R2="$WORK/root2"; mkdir -p "$R2/etc/docker" "$R2/x"; : > "$R2/x/f"
printf '{"data-root": "../x"}\n' > "$R2/etc/docker/daemon.json"
check "a relative or climbing data-root is not followed" "$(container_stores_present "$R2" 2>"$WORK/r2.err")" ""
grep -q '^\[WARN\] the data-root in /etc/docker/daemon.json (\.\./x) is not a plain absolute path' "$WORK/r2.err" \
    && pass "  ...with a warning" || fail "relative data-root warning: $(cat "$WORK/r2.err")"
printf '{"data-root": "/"}\n' > "$R2/etc/docker/daemon.json"
check "a data-root of / is not followed" "$(container_stores_present "$R2" 2>"$WORK/r2.err")" ""
grep -q '^\[WARN\] the data-root in /etc/docker/daemon.json (/) is not a plain absolute path' "$WORK/r2.err" \
    && pass "  ...with a warning" || fail "data-root / warning: $(cat "$WORK/r2.err")"
printf '{"data-root": "/srv/./x"}\n' > "$R2/etc/docker/daemon.json"
container_stores_present "$R2" 2>"$WORK/r2.err" >/dev/null
grep -q '(/srv/\./x) is not a plain absolute path' "$WORK/r2.err" && pass "a data-root with a . part is refused with a warning" \
    || fail "data-root . warning: $(cat "$WORK/r2.err")"
check "a root given with trailing slashes lists the same stores" \
    "$(container_stores_present "$R//" | paste -sd' ' -)" "$(container_stores_present "$R" | paste -sd' ' -)"
# The host itself, "/": the paths stay relative, none starts with "/".
if container_stores_present / 2>/dev/null | grep -q '^/'; then fail "the target / gives paths starting with /"
else pass "the target / gives paths relative to it"; fi

# Links: a store is listed at the real path syft reads it from, resolved
# inside the root (an absolute target taken under the root).
R7="$WORK/links"; mkdir -p "$R7/var/lib" "$R7/mnt/disk/docker/overlay2/abc" "$R7/srv/c/overlay/x" "$R7/var/lib/containers"
ln -s ../../mnt/disk/docker "$R7/var/lib/docker"
ln -s /srv/c "$R7/var/lib/containers/storage"
mkdir -p "$R7/mnt/big/docker/overlay2/l1" "$R7/etc/docker"; ln -s /mnt/big "$R7/data"
printf '{"data-root": "/data/docker"}\n' > "$R7/etc/docker/daemon.json"
check "a store behind a link and a data-root under a linked folder: their real paths" \
    "$(container_stores_present "$R7" 2>"$WORK/r7.err" | paste -sd' ' -)" "mnt/big/docker mnt/disk/docker"
grep -q '^\[WARN\] /srv/c/overlay is not left out: a link in container store /var/lib/containers leads there, outside the store' "$WORK/r7.err" \
    && pass "  ...and a link inside a store that leads elsewhere is not followed, with a warning" || fail "r7 warning: $(cat "$WORK/r7.err")"
# A relative link that climbs past the root stays at the root, as the kernel
# does at / (contain-links.py points a firmware copy's links the same way).
R8="$WORK/climb"; mkdir -p "$R8/var/lib" "$R8/mnt/disk/docker/overlay2/abc"
ln -s ../../../../../mnt/disk/docker "$R8/var/lib/docker"
got="$(container_stores_present "$R8" 2>"$WORK/climb.err")"
check "a store behind a link that climbs past the root is listed at its real path inside it" "$got" "mnt/disk/docker"
[ ! -s "$WORK/climb.err" ] && pass "  ...with no warning" || fail "climb warning: $(cat "$WORK/climb.err")"
rm "$R8/var/lib/docker"; ln -s ../../../../.. "$R8/var/lib/docker"; mkdir -p "$R8/overlay2/x"
container_stores_present "$R8" 2>"$WORK/climb.err" >/dev/null
grep -q '^\[WARN\] container store /var/lib/docker is not left out: /: it is the root itself' "$WORK/climb.err" \
    && pass "  ...and one that climbs to the root is the root itself, with a warning" || fail "climb to root: $(cat "$WORK/climb.err")"
# A link loop, a link to "/" and a chain of 41 links.
R11="$WORK/loops"; mkdir -p "$R11/var/lib" "$R11/overlay2/x"
ln -s containerd2 "$R11/var/lib/containerd"; ln -s containerd "$R11/var/lib/containerd2"
ln -s / "$R11/var/lib/docker"
# var/lib/containers -> /chain/l1 -> ... -> /chain/l40 -> /chain/end: 41 links
# on the way, one more than the system follows.
mkdir -p "$R11/chain/end/overlay/y"
ln -s /chain/end "$R11/chain/l40"
for i in $(seq 39 -1 1); do ln -s "l$((i + 1))" "$R11/chain/l$i"; done
ln -s /chain/l1 "$R11/var/lib/containers"
got="$(container_stores_present "$R11" 2>"$WORK/loops.err")"
check "a link loop, a link to / and a chain of 41 links list nothing" "$got" ""
grep -q '^\[WARN\] container store /var/lib/containerd is not left out: a link on its path loops' "$WORK/loops.err" \
    && grep -q '^\[WARN\] container store /var/lib/docker is not left out: /: it is the root itself' "$WORK/loops.err" \
    && grep -q '^\[WARN\] container store /var/lib/containers is not left out: a link on its path loops' "$WORK/loops.err" \
    && pass "  ...each with a warning" || fail "loop warnings: $(cat "$WORK/loops.err")"
rm "$R11/var/lib/containers"; ln -s /chain/l2 "$R11/var/lib/containers"
check "  ...while a chain of 40 links is followed" "$(container_stores_present "$R11" 2>/dev/null)" "chain/end"
# RKE2's containerd and a rootless Podman graphroot in the user's storage.conf.
R12="$WORK/rke2"; mkdir -p "$R12/var/lib/rancher/rke2/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1" \
    "$R12/home/bob/.config/containers" "$R12/home/bob/podman-store/overlay/z" "$R12/home/eve/.config/containers"
printf '[storage]\ndriver = "overlay"\n[storage.options]\nrootless_storage_path = "$HOME/podman-store"\n' \
    > "$R12/home/bob/.config/containers/storage.conf"
printf '[storage]\ngraphroot = "/var/lib"\n' > "$R12/home/eve/.config/containers/storage.conf"
mkdir -p "$R12/var/lib/dpkg" "$R12/var/lib/overlay/q"
got="$(container_stores_present "$R12" 2>"$WORK/rke2.err" | paste -sd' ' -)"
check "RKE2's containerd and a rootless graphroot from the user's storage.conf" "$got" \
    "home/bob/podman-store var/lib/rancher/rke2/agent/containerd"
grep -q "^\[WARN\] container store /var/lib is not left out: its real path /var/lib is not inside /home/eve" "$WORK/rke2.err" \
    && pass "  ...and a graphroot in a user's storage.conf outside that home is refused" || fail "rootless outside home: $(cat "$WORK/rke2.err")"
# A home folder whose name holds a line break is skipped, with a warning.
R14="$WORK/newline"; mkdir -p "$R14/home/$(printf 'a\nb')/.local/share/containers/storage/overlay/x"
check "a home folder with a line break in its name is skipped" "$(container_stores_present "$R14" 2>"$WORK/nl.err")" ""
[ "$(grep -c 'its name holds a control character, a line separator or text that is not valid UTF-8' "$WORK/nl.err")" = 1 ] && pass "  ...with one warning" || fail "newline warning: $(cat "$WORK/nl.err")"
# A home's owner cannot have a system folder left out: a graphroot of their
# own whose layers link to /usr/local/lib/python3/dist-packages, a rootless
# store whose overlay links to /opt/vendor, and a rootless store that is a link
# out of the home.
R15="$WORK/probes"; mkdir -p "$R15/usr/local/lib/python3/dist-packages/requests" "$R15/opt/vendor/app" \
    "$R15/home/mallory/.config/containers" "$R15/home/mallory/s" \
    "$R15/home/mallory/.local/share/containers/storage" "$R15/home/trent/.local/share" "$R15/srv/x/storage/overlay/q"
printf '[storage]\ngraphroot = "$HOME/s"\n' > "$R15/home/mallory/.config/containers/storage.conf"
ln -s /usr/local/lib/python3/dist-packages "$R15/home/mallory/s/overlay"
ln -s /opt/vendor "$R15/home/mallory/.local/share/containers/storage/overlay"
ln -s /srv/x "$R15/home/trent/.local/share/containers"
got="$(container_stores_present "$R15" 2>"$WORK/probes.err")"
check "links out of a home's stores leave no system folder out" "$got" ""
grep -q '^\[WARN\] /usr/local/lib/python3/dist-packages is not left out: a link in container store /home/mallory/s leads there' "$WORK/probes.err" \
    && grep -q '^\[WARN\] /opt/vendor is not left out: a link in container store /home/mallory/.local/share/containers leads there' "$WORK/probes.err" \
    && grep -q '^\[WARN\] container store /home/trent/.local/share/containers is not left out: its real path /srv/x is not inside /home/trent' "$WORK/probes.err" \
    && pass "  ...each named in a warning" || fail "probe warnings: $(cat "$WORK/probes.err")"
# A link inside a store into another listed store still counts.
R16="$WORK/cross"; mkdir -p "$R16/var/lib/docker/overlay2/a" "$R16/var/lib/docker/blobs/sha256" "$R16/var/lib/containerd/io.containerd.content.v1.content"
: > "$R16/var/lib/docker/blobs/sha256/beef"
ln -s /var/lib/docker/blobs "$R16/var/lib/containerd/io.containerd.content.v1.content/blobs"
check "a link inside a store into another listed store counts" "$(container_stores_present "$R16" 2>/dev/null | paste -sd' ' -)" \
    "var/lib/containerd var/lib/docker"
# Rootless paths: a home named with "&", $USER and $UID from etc/passwd in the
# system-wide rootless_storage_path, root's own storage.conf and a dot-named
# home.
R17="$WORK/rootless"; mkdir -p "$R17/etc/containers" "$R17/root/.config/containers" "$R17/srv/rootpod/overlay/r" \
    "$R17/home/a&b/.config/containers" "$R17/home/a&b/st/overlay/s" "$R17/home/bob" "$R17/home/nobody-known" \
    "$R17/var/lib/rootless/bob/1001/overlay/t" "$R17/home/.hidden/.local/share/containers/storage/overlay/u"
printf '[storage]\nrootless_storage_path = "/var/lib/rootless/$USER/${UID}"\n' > "$R17/etc/containers/storage.conf"
printf '[storage]\ngraphroot = "/srv/rootpod"\n' > "$R17/root/.config/containers/storage.conf"
printf '[storage]\nrootless_storage_path = "$HOME/st"\n' > "$R17/home/a&b/.config/containers/storage.conf"
printf 'root:x:0:0::/root:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n' > "$R17/etc/passwd"
got="$(container_stores_present "$R17" 2>"$WORK/rootless.err" | paste -sd' ' -)"
check "rootless paths: a home with &, \$USER and \$UID, root's storage.conf and a dot-named home" "$got" \
    "home/.hidden/.local/share/containers home/a&b/st srv/rootpod var/lib/rootless/bob/1001"
grep -q '^\[WARN\] the rootless storage path /var/lib/rootless/\$USER/\${UID} for /home/nobody-known names a user or uid' "$WORK/rootless.err" \
    && pass "  ...and a home with no passwd entry is warned about" || fail "rootless warnings: $(cat "$WORK/rootless.err")"
# Paths from the system configuration are held to the same rules: one under
# a home, or made with $HOME, must stay in that home, and one made with $USER
# or $UID must be read as written, with no link on the way.
probe() {  # probe <name> <storage.conf body> [daemon.json body]: a root with home/u and home/mal
    local r="$WORK/sys-$1"
    mkdir -p "$r/etc/containers" "$r/etc/docker" "$r/home/u" "$r/home/mal" "$r/opt/vendor/overlay/v" \
        "$r/usr/share/app/overlay/w" "$r/usr/lib/app/storage/overlay/x" "$r/srv/app/overlay2/y"
    printf '%s\n' "$2" > "$r/etc/containers/storage.conf"
    [ -z "${3:-}" ] || printf '%s\n' "$3" > "$r/etc/docker/daemon.json"
    printf 'u:x:1000:1000::/home/u:/bin/sh\nmal:x:1001:1001::/home/mal:/bin/sh\nbob:x:1002:1002::/home/bob:/bin/sh\n' > "$r/etc/passwd"
    printf '%s' "$r"
}
r="$(probe a1 '[storage]
rootless_storage_path = "$HOME/.local/share/x/storage"')"
mkdir -p "$r/home/u/.local/share/x"; ln -s /opt/vendor "$r/home/u/.local/share/x/storage"
check "A1: a system rootless path made with \$HOME that links out of the home" "$(container_stores_present "$r" 2>"$WORK/a1.err")" ""
grep -q '^\[WARN\] container store /home/u/.local/share/x/storage is not left out: its real path /opt/vendor is not inside /home/u' "$WORK/a1.err" \
    && pass "  ...with a warning" || fail "A1 warning: $(cat "$WORK/a1.err")"
r="$(probe a2 '[storage]
rootless_storage_path = "${HOME}/st/$USER"')"
mkdir -p "$r/home/u/st"; ln -s /usr/share/app "$r/home/u/st/u"
check "A2: a system rootless path made with \${HOME} and \$USER that links out" "$(container_stores_present "$r" 2>"$WORK/a2.err")" ""
grep -q '^\[WARN\] container store /home/u/st/u is not left out' "$WORK/a2.err" && pass "  ...with a warning" || fail "A2 warning: $(cat "$WORK/a2.err")"
r="$(probe a12 '[storage]
rootless_storage_path = "$HOME/.local/share/containers/storage"')"
mkdir -p "$r/home/u/.local/share"; ln -s /usr/lib/app "$r/home/u/.local/share/containers"
check "A12: the default rootless path through a linked ~/.local/share/containers" "$(container_stores_present "$r" 2>"$WORK/a12.err")" ""
[ "$(grep -c 'is not inside /home/u' "$WORK/a12.err")" = 2 ] && pass "  ...refused both as the built-in and as the configured store" \
    || fail "A12 warnings: $(cat "$WORK/a12.err")"
r="$(probe b1 '[storage]
graphroot = "/home/mal/podman"' '{"data-root": "/home/mal/docker"}')"
ln -s /opt/vendor "$r/home/mal/podman"; ln -s /srv/app "$r/home/mal/docker"
check "B1: a system graphroot and data-root under a home that link out of it" "$(container_stores_present "$r" 2>"$WORK/b1.err")" ""
grep -q '^\[WARN\] container store /home/mal/podman is not left out: its real path /opt/vendor is not inside /home/mal' "$WORK/b1.err" \
    && grep -q '^\[WARN\] container store /home/mal/docker is not left out: its real path /srv/app is not inside /home/mal' "$WORK/b1.err" \
    && pass "  ...each with a warning" || fail "B1 warnings: $(cat "$WORK/b1.err")"
r="$(probe b2 '[storage]
rootless_storage_path = "/var/lib/rootless/$USER"')"
mkdir -p "$r/var/lib/rootless" "$r/var/lib/rootless/mal/overlay/m"; ln -s /opt/vendor "$r/var/lib/rootless/u"
check "B2: a path made with \$USER is read as written; a link in it is refused" \
    "$(container_stores_present "$r" 2>"$WORK/b2.err")" "var/lib/rootless/mal"
grep -q '^\[WARN\] container store /var/lib/rootless/u is not left out: it is made from a user name or uid, and a link on its path leads to /opt/vendor' "$WORK/b2.err" \
    && pass "  ...with a warning" || fail "B2 warning: $(cat "$WORK/b2.err")"
# No path, name or link target with a control character, a line separator or text that is not valid UTF-8
# is used: the lists are one path per line and their records tab-separated.
ctl() {  # ctl <name>: a root with home/mal and a Docker store of its own
    local r="$WORK/ctl-$1"
    mkdir -p "$r/etc/containers" "$r/home/mal/.local/share" "$r/opt/vendor/bin" "$r/var/lib/docker/overlay2/z"
    printf 'mal:x:1001:1001::/home/mal:/bin/sh\n' > "$r/etc/passwd"
    printf '%s' "$r"
}
r="$(ctl n1)"; d=$'a\nopt'
mkdir -p "$r/home/mal/$d/vendor/overlay/e"; ln -s "/home/mal/$d/vendor" "$r/home/mal/.local/share/containers"
check "n1: a link target with a line break is not followed" "$(container_stores_present "$r" 2>"$WORK/n1.err")" "var/lib/docker"
grep -q '^\[WARN\] /home/mal/.local/share/containers is not followed for container stores: its link target holds a control character' "$WORK/n1.err" \
    && pass "  ...with a warning" || fail "n1 warning: $(cat "$WORK/n1.err")"
r="$(ctl n2)"; d=$'a\nS\tx\topt'
mkdir -p "$r/home/mal/$d/vendor/overlay/e"; ln -s "/home/mal/$d/vendor" "$r/home/mal/.local/share/containers"
check "n2: a link target with a line break and tabs adds no record" "$(container_stores_present "$r" 2>/dev/null)" "var/lib/docker"
r="$(ctl n3)"; t=$'\t'
mkdir -p "$r/home/mal/.config/containers" "$r/home/mal/.local/share/containers/storage/overlay/e"
p="/home/mal/p${t}opt/vendor${t}home/mal/.local/share/containers/zzz"
mkdir -p "$r$p"; ln -s /var/lib/docker/overlay2 "$r$p/overlay"
printf '[storage]\ngraphroot = "%s"\n' "$p" > "$r/home/mal/.config/containers/storage.conf"
check "n3: a graphroot with tabs in it adds no path" "$(container_stores_present "$r" 2>"$WORK/n3.err" | paste -sd' ' -)" \
    "home/mal/.local/share/containers var/lib/docker"
grep -q '^\[WARN\] the storage path in /home/mal/.config/containers/storage.conf holds a control character, a line separator or text that is not valid UTF-8' "$WORK/n3.err" \
    && pass "  ...with a warning" || fail "n3 warning: $(cat "$WORK/n3.err")"
r="$(ctl cr)"; mkdir -p "$r/etc/docker" "$r/srv/d"$'\r'"/overlay2/q"
printf '{"data-root": "/srv/d\\r"}\n' > "$r/etc/docker/daemon.json"
check "a data-root with a carriage return is refused" "$(container_stores_present "$r" 2>"$WORK/cr.err")" "var/lib/docker"
grep -q 'data-root in /etc/docker/daemon.json holds a control character, a line separator or text that is not valid UTF-8' "$WORK/cr.err" \
    && pass "  ...with a warning" || fail "cr warning: $(cat "$WORK/cr.err")"
r="$(ctl names)"; mkdir -p "$r/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"
mkdir -p "$r/var/lib/containerd/io.containerd.content.v1.content/blobs/sha"$'\t'"x"; : > "$r/var/lib/containerd/io.containerd.content.v1.content/blobs/sha"$'\t'"x/1"
check "a store folder named with a tab is not read as content" "$(container_stores_present "$r" 2>"$WORK/names.err")" "var/lib/docker"
grep -q 'is not looked at for container content: its name holds a control character' "$WORK/names.err" \
    && pass "  ...with a warning" || fail "names warning: $(cat "$WORK/names.err")"
# Every control character and the Unicode line separators are refused (the
# Python steps' splitlines() would break on them), a non-ASCII name is not.
for c in vt ff fs nel ls ps; do
    case "$c" in vt) ch=$'\v' ;; ff) ch=$'\f' ;; fs) ch=$'\x1c' ;; nel) ch=$'\xc2\x85' ;; ls) ch=$'\xe2\x80\xa8' ;; ps) ch=$'\xe2\x80\xa9' ;; esac
    r="$(ctl "sep-$c")"; mkdir -p "$r/home/mal/.config/containers" "$r/home/mal/p${ch}opt/vendor/overlay/e"
    printf '[storage]\ngraphroot = "/home/mal/p%sopt/vendor"\n' "$ch" > "$r/home/mal/.config/containers/storage.conf"
    got="$(container_stores_present "$r" 2>"$WORK/sep-$c.err")"
    [ "$got" = var/lib/docker ] && grep -q 'holds a control character, a line separator or text that is not valid UTF-8' "$WORK/sep-$c.err" \
        && pass "a graphroot with $c in it is refused, with a warning" || fail "graphroot with $c: [$got]" "$(cat "$WORK/sep-$c.err")"
done
r="$(ctl utf8)"; mkdir -p "$r/home/학성/.local/share/containers/storage/overlay/k"
check "a home with a non-ASCII name is read" "$(container_stores_present "$r" | paste -sd' ' -)" "home/학성/.local/share/containers var/lib/docker"
r="$(ctl nl-dataroot)"; mkdir -p "$r/etc/docker" "$r/srv/d/overlay2/q" "$r/usr/overlay2/q"
printf '{"data-root": "/srv/d\\nusr"}\n' > "$r/etc/docker/daemon.json"
check "a data-root with a line break is refused whole, not cut" "$(container_stores_present "$r" 2>"$WORK/nld.err")" "var/lib/docker"
grep -q 'data-root in /etc/docker/daemon.json holds a control character' "$WORK/nld.err" \
    && pass "  ...with a warning" || fail "data-root line break warning: $(cat "$WORK/nld.err")"
# Text that is not valid UTF-8, or that holds U+FFFD, is refused: syft and
# Trivy read an invalid byte as U+FFFD, so either would match other names.
r="$(ctl u9)"; fffd=$'kim\xef\xbf\xbd'; bad=$'kim\xff'
mkdir -p "$r/home/$fffd/.local/share/containers/storage/overlay/x" "$r/home/$bad/Documents"
check "u9: homes named with U+FFFD or an invalid byte are not read for stores" \
    "$(container_stores_present "$r" 2>"$WORK/u9.err")" "var/lib/docker"
[ "$(grep -c 'a folder in /home is not looked at for container stores: its name holds a control character' "$WORK/u9.err")" = 2 ] \
    && pass "  ...each with a warning" || fail "u9 warnings: $(cat "$WORK/u9.err")"
# Bytes above U+10FFFF, which glibc's iconv lets through and Go reads as
# U+FFFD: 0xf4 0x90.., a 0xf5 lead byte and the old 5-byte form.
for c in f490 f5 five; do
    case "$c" in f490) ch=$'\xf4\x90\x80\x80' ;; f5) ch=$'\xf5\x80\x80\x80' ;; five) ch=$'\xf8\x88\x80\x80\x80' ;; esac
    r="$(ctl "big-$c")"; mkdir -p "$r/home/kim$ch/.local/share/containers/storage/overlay/x"
    got="$(container_stores_present "$r" 2>"$WORK/big-$c.err")"
    [ "$got" = var/lib/docker ] && grep -q 'its name holds a control character, a line separator or text that is not valid UTF-8' "$WORK/big-$c.err" \
        && pass "a home named with $c bytes above U+10FFFF is refused, with a warning" || fail "home with $c: [$got]" "$(cat "$WORK/big-$c.err")"
done
r="$(ctl big-ok)"; mkdir -p "$r/home/kim"$'\xf4\x8f\xbf\xbf'"/.local/share/containers/storage/overlay/x"
check "  ...while U+10FFFF itself is read" "$(container_stores_present "$r" 2>/dev/null | paste -sd' ' -)" \
    "home/kim"$'\xf4\x8f\xbf\xbf'"/.local/share/containers var/lib/docker"
r="$(ctl u9b)"; mkdir -p "$r/etc/containers" "$r/srv/p"$'\xed\xa0\x80'"/overlay/s" "$r/srv/q"$'\xc0\xaf'"/overlay/s"
printf '[storage]\ngraphroot = "/srv/p\xed\xa0\x80"\n' > "$r/etc/containers/storage.conf"
check "a graphroot with a UTF-8 surrogate is refused" "$(container_stores_present "$r" 2>"$WORK/u9b.err")" "var/lib/docker"
grep -q 'graphroot in /etc/containers/storage.conf holds a control character, a line separator or text that is not valid UTF-8' "$WORK/u9b.err" \
    && pass "  ...with a warning" || fail "surrogate warning: $(cat "$WORK/u9b.err")"
# u12: a line after a stray UTF-8 lead byte is not joined to it, whatever the
# caller's locale.
r="$(ctl u12)"; mkdir -p "$r/home/a"$'\xc3'"/.local/share/containers/storage/overlay/x"
check "u12: a home name ending in a lead byte is refused, the Docker store kept" \
    "$(LC_ALL=C.UTF-8 container_stores_present "$r" 2>/dev/null)" "var/lib/docker"
check "u12: the syft arguments read the list as bytes under a UTF-8 locale" \
    "$(BOMLENS_CONTAINER_STORES_EXCLUDED=$'home/a\xc3\nvar/lib/docker' LC_ALL=C.UTF-8 container_store_syft_args | grep -c '^--exclude$')" "2"
# daemon.json: read whole, from exactly one JSON value, with no NUL.
dj() {  # dj <name> <daemon.json bytes>: the list, warnings in $WORK/dj-<name>.err
    local r; r="$(ctl "dj-$1")"; mkdir -p "$r/etc/docker" "$r/srv/d/overlay2/q" "$r/srv/e/overlay2/q"
    printf '%b' "$2" > "$r/etc/docker/daemon.json"
    container_stores_present "$r" 2>"$WORK/dj-$1.err" | paste -sd' ' -
}
check "daemon.json: a data-root with a line break at its end is refused" "$(dj trail '{"data-root": "/srv/d\\n"}')" "var/lib/docker"
grep -q 'holds a control character' "$WORK/dj-trail.err" && pass "  ...with a warning" || fail "trailing line break: $(cat "$WORK/dj-trail.err")"
check "daemon.json: two JSON values are not read" "$(dj two '{"data-root": "/srv/d"}\n{"data-root": "/srv/e"}')" "var/lib/docker"
grep -q 'daemon.json is not one JSON value' "$WORK/dj-two.err" && pass "  ...with a warning" || fail "two values: $(cat "$WORK/dj-two.err")"
check "daemon.json: a data-root with a NUL is refused" "$(dj nul '{"data-root": "/srv/d\\u0000/x"}')" "var/lib/docker"
grep -q 'or its data-root holds a NUL' "$WORK/dj-nul.err" && pass "  ...with a warning" || fail "NUL: $(cat "$WORK/dj-nul.err")"
check "daemon.json: one JSON object is read" "$(dj one '{"data-root": "/srv/d"}\n')" "srv/d var/lib/docker"
check "daemon.json: a value that is not an object names no data-root" "$(dj arr '["/srv/d"]')" "var/lib/docker"
# A graphroot inside a store already listed is not listed again.
R13="$WORK/nested"; mkdir -p "$R13/etc/containers" "$R13/var/lib/containers/storage/overlay/a"
printf '[storage]\ngraphroot = "/var/lib/containers/storage"\n' > "$R13/etc/containers/storage.conf"
check "a graphroot inside a listed store is listed once, as the outer store" "$(container_stores_present "$R13")" "var/lib/containers"
# A data-root or graphroot that is a top-level folder or holds the root's
# package database is refused.
R9="$WORK/unsafe"; mkdir -p "$R9/etc/docker" "$R9/etc/containers" "$R9/var/lib/dpkg" "$R9/var/lib/overlay2/x" "$R9/opt/overlay/y"
printf '{"data-root": "/var/lib"}\n' > "$R9/etc/docker/daemon.json"
printf '[storage]\ngraphroot = "/opt"\n' > "$R9/etc/containers/storage.conf"
got="$(container_stores_present "$R9" 2>"$WORK/unsafe.err")"
check "a data-root that holds the package database and a top-level graphroot are not listed" "$got" ""
grep -q "^\[WARN\] container store /var/lib is not left out: /var/lib: it holds the root's package database (var/lib/dpkg)" "$WORK/unsafe.err" \
    && grep -q '^\[WARN\] container store /opt is not left out: /opt: it is a top-level folder' "$WORK/unsafe.err" \
    && pass "  ...each with a warning" || fail "unsafe warnings: $(cat "$WORK/unsafe.err")"
# LXD, Incus and buildkit with nothing in them; MicroK8s' containerd.
R10="$WORK/guests"
for g in var/lib/lxd var/lib/incus var/snap/lxd/common/lxd; do
    mkdir -p "$R10/$g/database" "$R10/$g/storage-pools/default/containers" "$R10/$g/storage-pools/default/images" \
        "$R10/$g/containers" "$R10/$g/networks"
    : > "$R10/$g/database/local.db"
done
mkdir -p "$R10/var/lib/buildkit/runc-overlayfs/snapshots/snapshots" "$R10/var/lib/buildkit/runc-overlayfs/content/ingest"
: > "$R10/var/lib/buildkit/runc-overlayfs/snapshots/metadata_v2.db"; : > "$R10/var/lib/buildkit/cache.db"
mkdir -p "$R10/var/snap/microk8s/common/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots" \
    "$R10/var/lib/rancher/rke2/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots" \
    "$R10/var/lib/rancher/rke2/agent/containerd/io.containerd.content.v1.content/ingest"
check "LXD, Incus, buildkit, MicroK8s and RKE2 with no instance, snapshot or layer are not listed" "$(container_stores_present "$R10")" ""
mkdir -p "$R10/var/lib/lxd/storage-pools/default/containers/web1/rootfs" "$R10/var/lib/incus/virtual-machines/vm1" \
    "$R10/var/lib/buildkit/runc-overlayfs/snapshots/snapshots/7" \
    "$R10/var/snap/microk8s/common/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/3" \
    "$R10/var/lib/rancher/rke2/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/9"
ln -s ../storage-pools/default/containers/web1 "$R10/var/snap/lxd/common/lxd/containers/web1"
check "an instance, a snapshot or a layer lists them" "$(container_stores_present "$R10" | paste -sd' ' -)" \
    "var/lib/buildkit var/lib/incus var/lib/lxd var/lib/rancher/rke2/agent/containerd var/snap/lxd/common/lxd var/snap/microk8s/common/var/lib/containerd"
check "glob characters are quoted for syft" \
    "$(BOMLENS_CONTAINER_STORES_EXCLUDED=$'srv/dock[1]\nvar/lib/docker' container_store_syft_args | paste -sd' ' -)" \
    '--exclude ./srv/dock\[1\]/** --exclude ./var/lib/docker/**'
check "Trivy gets the stores under the target" \
    "$(BOMLENS_CONTAINER_STORES_EXCLUDED='var/lib/docker' container_store_trivy_args /t/ | paste -sd' ' -)" \
    '--skip-dirs /t/var/lib/docker'
check "no stores, no arguments" "$(BOMLENS_CONTAINER_STORES_EXCLUDED='' container_store_syft_args)" ""
check "a path with a comma or a quote is one quoted CSV field for Trivy" \
    "$(BOMLENS_CONTAINER_STORES_EXCLUDED=$'srv/a,b[1]\nsrv/q"x\nvar/lib/docker' container_store_trivy_args /t | paste -sd' ' -)" \
    '--skip-dirs "/t/srv/a,b\[1\]" --skip-dirs "/t/srv/q""x" --skip-dirs /t/var/lib/docker'
check "Trivy arguments for the target /" \
    "$(BOMLENS_CONTAINER_STORES_EXCLUDED='var/lib/docker' container_store_trivy_args / | paste -sd' ' -)" '--skip-dirs /var/lib/docker'
# The Java fingerprint walk leaves the stores out too.
J="$WORK/javaroot"; mkdir -p "$J/usr/share/java" "$J/var/lib/docker/overlay2/abc/diff/opt"
: > "$J/usr/share/java/host.jar"; : > "$J/var/lib/docker/overlay2/abc/diff/opt/image.jar"
jf() { BOMLENS_CONTAINER_STORES_EXCLUDED="$1" python3 -c 'import sys, importlib.util as u
s = u.spec_from_file_location("javafp", sys.argv[1]); m = u.module_from_spec(s); s.loader.exec_module(m)
print(" ".join(sorted(p[len(sys.argv[2]) + 1:] for p in m.find_archives(sys.argv[2]))))' "$LIB/javafp.py" "$J"; }
check "the Java fingerprint walk leaves the stores out" "$(jf var/lib/docker)" "usr/share/java/host.jar"
check "  ...and reads them with none left out" "$(jf '')" "usr/share/java/host.jar var/lib/docker/overlay2/abc/diff/opt/image.jar"
# The Python readers split the list on line breaks only.
check "the Java fingerprint walk splits the list on line breaks only" \
    "$(jf "var/lib/docker$(printf '\v')usr")" "usr/share/java/host.jar var/lib/docker/overlay2/abc/diff/opt/image.jar"
check "the components template splits the list on line breaks only" \
    "$(BOMLENS_CONTAINER_STORES_EXCLUDED="$(printf 'var/lib/docker\nsrv/a\vusr\nopt/b\xe2\x80\xa8usr')" python3 -c 'import sys, importlib.util as u
s = u.spec_from_file_location("df", sys.argv[1]); m = u.module_from_spec(s); s.loader.exec_module(m)
print(len(m.excluded_stores()), sorted(m.excluded_stores())[2])' "$LIB/delivered-files.py")" "3 var/lib/docker"
printf '{"bomFormat":"CycloneDX","metadata":{"properties":[{"name":"bomlens:excluded-container-stores","value":"old"}]}}\n' > "$WORK/m.json"
BOMLENS_CONTAINER_STORES_EXCLUDED=$'var/lib/docker\nvar/lib/lxc' mark_container_stores_excluded "$WORK/m.json"
check "the property lists the stores once" \
    "$(jq -c '[.metadata.properties[] | select(.name == "bomlens:excluded-container-stores") | .value]' "$WORK/m.json")" \
    '["var/lib/docker/, var/lib/lxc/"]'

echo "== a ROOTFS scan (syft and Trivy stubbed) =="
STUB="$WORK/bin"; mkdir -p "$STUB"
cat > "$STUB/syft" <<'SH'
#!/bin/bash
[ "${1:-}" = version ] && { echo "Version: 0.0.0-stub"; exit 0; }
printf '%s\n' "$@" > "$STUB_SYFT_ARGV"
prev=""
for a in "$@"; do
    case "$prev:$a" in -o:syft-json=*) printf '{"artifacts":[],"source":{"type":"directory"}}\n' > "${a#syft-json=}" ;; esac
    prev="$a"
done
cat <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"file","name":"/t"}},"components":[
 {"type":"library","name":"host-alpha","version":"1.0-1","purl":"pkg:deb/debian/host-alpha@1.0-1?arch=amd64&distro=debian-12","bom-ref":"a"}]}
JSON
SH
cat > "$STUB/trivy" <<'SH'
#!/bin/bash
[ "${1:-}" = version ] && { echo '{"Version":"0.0.0-stub"}'; exit 0; }
printf '%s\n' "$@" > "$STUB_TRIVY_ARGV"
out=""; prev=""; for a in "$@"; do [ "$prev" = "--output" ] && out="$a"; prev="$a"; done
[ -n "$out" ] && echo '{"components":[]}' > "$out"
exit 0
SH
printf '#!/bin/sh\nexit 1\n' > "$STUB/docker"
chmod +x "$STUB/syft" "$STUB/trivy" "$STUB/docker"

run_rootfs() {  # run_rootfs <out dir> <target> [VAR=value ...]
    local d="$1" t="$2"; shift 2
    mkdir -p "$d"
    ( cd "$d" && env PATH="$STUB:$PATH" MODE=ROOTFS TARGET_DIR="$t" STUB_SYFT_ARGV="$d/syft-argv" STUB_TRIVY_ARGV="$d/trivy-argv" \
        PROJECT_NAME=demo PROJECT_VERSION=1.0 HOST_OUTPUT_DIR="$d" BOMLENS_LIBDIR="$LIB" \
        UPLOAD_ENABLED=false GENERATE_SECURITY=false GENERATE_NOTICE=false SECURITY_ENRICH=false \
        ENRICH_EOL=false ENRICH_MALICIOUS=false "$@" bash "$ENTRY" ) > "$d.log" 2>&1
}
prop() { jq -r '[.metadata.properties[]? | select(.name == "bomlens:excluded-container-stores") | .value] | first // ""' "$1/demo_1.0_bom.json" 2>/dev/null; }
codes() { jq -r '[.reasons[].code] | join(",")' "$1/demo_1.0_completeness.json" 2>/dev/null; }
store_paths() {  # entries of the file tree and the snapshot under a store
    jq -r '.files[]?.path' "$1/demo_1.0_files.json" "$1/demo_1.0_source.json" 2>/dev/null \
        | grep -cE '^(var/lib/(docker|containerd|containers|kubelet/pods|lxc)|home/[^/]+/\.local/share/containers)(/|$)'
}
R="$WORK/scan-root"; make_root "$R"
# Programs no package owns, for the components template: one of the root's,
# one in an image layer (removed before the real syft reads the tree, which
# names a copy of true by its own strings).
cp /bin/true "$R/usr/bin/vendor-daemon"
mkdir -p "$R/var/lib/docker/overlay2/abc/diff/usr/bin"; cp /bin/true "$R/var/lib/docker/overlay2/abc/diff/usr/bin/image-daemon"
STORES="home/alice/.local/share/containers/, var/lib/containerd/, var/lib/containers/, var/lib/docker/, var/lib/kubelet/pods/, var/lib/lxc/"

D="$WORK/run-root"; run_rootfs "$D" "$R"
grep -qxF -- './var/lib/docker/**' "$D/syft-argv" && grep -qxF -- './home/alice/.local/share/containers/**' "$D/syft-argv" \
    && grep -qxF -- './proc/**' "$D/syft-argv" \
    && pass "syft leaves out the stores, by their paths under the target" \
    || fail "syft argv: $(tr '\n' ' ' < "$D/syft-argv" 2>&1)" "$(tail -5 "$D.log")"
grep -qxF -- "$R/var/lib/containerd" "$D/trivy-argv" && grep -qxF -- "$R/proc" "$D/trivy-argv" \
    && pass "Trivy leaves out the same stores" \
    || fail "trivy argv: $(tr '\n' ' ' < "$D/trivy-argv" 2>&1)"
check "the SBOM records the stores left out" "$(prop "$D")" "$STORES"
grep -q "^\[WARN\] container stores left out of this root filesystem scan: $STORES" "$D.log" \
    && grep -q -- "--merge" "$D.log" && grep -q "BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1" "$D.log" \
    && pass "the warning names the stores, image scans with --merge and the opt-out" \
    || fail "warning: $(grep 'container stores' "$D.log")"
check "the result is partial, with the reason" \
    "$(jq -r .grade "$D/demo_1.0_completeness.json" 2>/dev/null) $(codes "$D")" "partial container-stores-excluded"
check "the dependency graph is declared incomplete" \
    "$(jq -r '.compositions[0].aggregate' "$D/demo_1.0_bom.json")" "incomplete"
[ -s "$D/demo_1.0_files.json" ] && jq -e 'any(.files[]; .path == "var/lib/dpkg/status")' "$D/demo_1.0_files.json" >/dev/null \
    && [ "$(store_paths "$D")" = 0 ] \
    && pass "the file tree and the snapshot show the root's files and none from the stores" \
    || fail "file tree or snapshot: $(store_paths "$D") store entries"

tmpl() { jq -r '[.components[] | .properties[] | select(.name == "bomlens:artifact") | .value] | sort | join(" ")' "$1/demo_1.0_components.template.cdx.json" 2>/dev/null; }
check "the components template lists the root's programs and none from the stores" "$(tmpl "$D")" "usr/bin/vendor-daemon"

D="$WORK/run-include"; run_rootfs "$D" "$R" BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1
! grep -qE -- '^\./(var|home)/' "$D/syft-argv" && ! grep -qF -- "$R/var/lib/docker" "$D/trivy-argv" \
    && [ -z "$(prop "$D")" ] && ! codes "$D" | grep -q container-stores-excluded \
    && grep -q "^\[WARN\] container stores read as part of this root filesystem (BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1): $STORES" "$D.log" \
    && [ "$(store_paths "$D")" -gt 0 ] && tmpl "$D" | grep -q 'var/lib/docker/overlay2/abc/diff/usr/bin/image-daemon' \
    && pass "BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1 reads the stores, with a warning and no property" \
    || fail "opt-out: argv $(tr '\n' ' ' < "$D/syft-argv" 2>&1)" "$(grep 'container stores' "$D.log")"

D="$WORK/run-layer"; run_rootfs "$D" "$R/var/lib/docker/overlay2/abc/diff"
! grep -qE -- '^\./(var|home)/' "$D/syft-argv" && [ -z "$(prop "$D")" ] && ! grep -q 'container stores' "$D.log" \
    && jq -e 'any(.files[]; .path == "var/lib/dpkg/status")' "$D/demo_1.0_files.json" >/dev/null \
    && pass "a target inside a store (an image layer) is read as it is" \
    || fail "layer target: $(tr '\n' ' ' < "$D/syft-argv" 2>&1)" "$(grep 'container stores' "$D.log")"

R3="$WORK/empty-store"; mkdir -p "$R3/etc" "$R3/var/lib/docker" "$R3/var/lib/containerd"
dpkg_status "$R3/var/lib/dpkg/status" host-alpha
D="$WORK/run-empty"; run_rootfs "$D" "$R3"
! grep -qE -- '^\./(var|home)/' "$D/syft-argv" && [ -z "$(prop "$D")" ] && ! grep -q 'container stores' "$D.log" \
    && ! codes "$D" | grep -q container-stores-excluded \
    && pass "empty stores: no warning, no property" \
    || fail "empty stores: $(prop "$D")" "$(grep 'container stores' "$D.log")"
R6="$WORK/docker-host"; mkdir -p "$R6/etc"; dpkg_status "$R6/var/lib/dpkg/status" host-alpha
docker_skeleton "$R6"
D="$WORK/run-skeleton"; run_rootfs "$D" "$R6"
! grep -qE -- '^\./(var|home)/' "$D/syft-argv" && [ -z "$(prop "$D")" ] && ! grep -q 'container stores' "$D.log" \
    && ! codes "$D" | grep -q container-stores-excluded \
    && pass "a Docker install with no image: no warning, no property" \
    || fail "docker skeleton: $(prop "$D")" "$(grep 'container stores' "$D.log")"
mkdir -p "$R6/var/lib/docker/overlay2/3f9e/diff" "$R6/var/lib/docker/image/overlay2/layerdb/sha256/3f9e"
D="$WORK/run-skeleton-layer"; run_rootfs "$D" "$R6"
grep -qxF -- './var/lib/docker/**' "$D/syft-argv" && [ "$(prop "$D")" = "var/lib/docker/" ] \
    && grep -q '^\[WARN\] container stores left out of this root filesystem scan: var/lib/docker/' "$D.log" \
    && codes "$D" | grep -q container-stores-excluded \
    && pass "a Docker install with a layer: warning and property" \
    || fail "docker with a layer: $(prop "$D")" "$(grep 'container stores' "$D.log")"
R4="$WORK/no-store"; mkdir -p "$R4/etc"; dpkg_status "$R4/var/lib/dpkg/status" host-alpha
D="$WORK/run-none"; run_rootfs "$D" "$R4"
[ -s "$D/demo_1.0_bom.json" ] && [ -z "$(prop "$D")" ] && ! grep -q 'container stores' "$D.log" \
    && pass "no store: no warning, no property" \
    || fail "no store: $(prop "$D")" "$(tail -3 "$D.log")"

# The opt-out takes true and yes too, in any case.
D="$WORK/run-include-yes"; run_rootfs "$D" "$R" BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=Yes
[ -z "$(prop "$D")" ] && grep -q '^\[WARN\] container stores read as part of this root filesystem (BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=Yes)' "$D.log" \
    && pass "BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=Yes reads the stores" \
    || fail "opt-out yes: $(prop "$D")" "$(grep 'container stores' "$D.log")"
D="$WORK/run-include-no"; run_rootfs "$D" "$R" BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=0
[ "$(prop "$D")" = "$STORES" ] && pass "BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=0 leaves them out" \
    || fail "opt-out 0: $(prop "$D")"

# A root whose Docker store is behind a link: every reader leaves out the real
# path (syft, Trivy, the file tree and snapshot, the components template and
# the Java fingerprint walk).
make_zip() { python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1], "w").writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")' "$1"; }
FPDB="$WORK/fp.db"
python3 - "$LIB/javafp.py" "$FPDB" <<'PY'
import sqlite3, sys, importlib.util as u
s = u.spec_from_file_location("javafp", sys.argv[1]); m = u.module_from_spec(s); s.loader.exec_module(m)
db = sqlite3.connect(sys.argv[2])
db.executescript("""create table meta(key text primary key, value text);
  create table family(id integer primary key, name text);
  create table coord(id integer primary key, family integer, coord text unique, planned integer,
    succeeded integer, nojar integer, failed integer, full integer);
  create table version(family integer, ord integer, coord integer, version text, released text,
    ndist integer, primary key(family, ord));
  create table cls(rkey integer, family integer, flags integer, versions blob, primary key(rkey, family));
  create table famfile(family integer, path text, primary key(family, path));""")
db.executemany("insert into meta values(?,?)", [("fingerprint_spec", m.SPEC), ("schema", m.SCHEMA)])
db.commit()
PY
RLS="$WORK/linked-root"; mkdir -p "$RLS/etc" "$RLS/usr/bin" "$RLS/usr/share/java" "$RLS/var/lib"
printf 'ID=debian\nVERSION_ID="12"\n' > "$RLS/etc/os-release"
dpkg_status "$RLS/var/lib/dpkg/status" host-alpha
cp /bin/true "$RLS/usr/bin/vendor-daemon"; make_zip "$RLS/usr/share/java/host.jar"
L="$RLS/mnt/disk/docker/overlay2/abc/diff"
dpkg_status "$L/var/lib/dpkg/status" docker-one
mkdir -p "$L/usr/bin" "$L/opt"; cp /bin/true "$L/usr/bin/image-daemon"; make_zip "$L/opt/image.jar"
ln -s ../../mnt/disk/docker "$RLS/var/lib/docker"
D="$WORK/run-linked"; run_rootfs "$D" "$RLS" BOMLENS_JAVA_FINGERPRINT_DB="$FPDB"
check "a store behind a link: the SBOM records its real path" "$(prop "$D")" "mnt/disk/docker/"
grep -qxF -- './mnt/disk/docker/**' "$D/syft-argv" && grep -qxF -- "$RLS/mnt/disk/docker" "$D/trivy-argv" \
    && pass "  ...syft and Trivy leave out the real path" \
    || fail "linked argv: $(tr '\n' ' ' < "$D/syft-argv") | $(tr '\n' ' ' < "$D/trivy-argv" 2>&1)"
check "  ...the components template lists only the root's program" "$(tmpl "$D")" "usr/bin/vendor-daemon"
n="$(jq -r '.files[]?.path' "$D/demo_1.0_files.json" "$D/demo_1.0_source.json" 2>/dev/null | grep -c '^mnt/disk/docker')"
jq -e 'any(.files[]; .path == "usr/bin/vendor-daemon")' "$D/demo_1.0_files.json" >/dev/null && [ "$n" = 0 ] \
    && pass "  ...the file tree and the snapshot hold none of its files" || fail "linked file tree: $n store entries"
grep -q '^\[javafp\] 1 archive(s) read' "$D.log" && pass "  ...the Java fingerprint walk reads only the root's jar" \
    || fail "linked javafp: $(grep javafp "$D.log")"

# A caller cannot set the list: an image scan with BOMLENS_CONTAINER_STORES_EXCLUDED
# set leaves nothing out of the image's files (a saved image in OCI layout).
OCI="$WORK/oci"; mkdir -p "$OCI/blobs/sha256"
python3 - "$OCI" "$L" <<'PY'
import hashlib, io, json, os, sys, tarfile
oci, layer_src = sys.argv[1], sys.argv[2]
def blob(data):
    h = hashlib.sha256(data).hexdigest()
    open(os.path.join(oci, "blobs", "sha256", h), "wb").write(data)
    return {"digest": "sha256:" + h, "size": len(data)}
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as t:
    t.add(layer_src, arcname="var/lib/docker/overlay2/abc/diff")
    t.add(os.path.join(layer_src, "usr/bin/image-daemon"), arcname="usr/bin/app")
layer = blob(buf.getvalue())
config = blob(json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}}).encode())
manifest = blob(json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": dict(config, mediaType="application/vnd.oci.image.config.v1+json"),
    "layers": [dict(layer, mediaType="application/vnd.oci.image.layer.v1.tar")]}).encode())
json.dump({"schemaVersion": 2, "manifests": [dict(manifest, mediaType="application/vnd.oci.image.manifest.v1+json")]},
          open(os.path.join(oci, "index.json"), "w"))
open(os.path.join(oci, "oci-layout"), "w").write('{"imageLayoutVersion": "1.0.0"}')
PY
D="$WORK/run-image"; run_rootfs "$D" "" MODE=IMAGE TARGET_IMAGE="oci-dir:$OCI" BOMLENS_CONTAINER_STORES_EXCLUDED=var/lib/docker
[ -s "$D/demo_1.0_bom.json" ] && [ -z "$(prop "$D")" ] && ! grep -qE -- '^\./var/' "$D/syft-argv" \
    && tmpl "$D" | grep -q 'var/lib/docker/overlay2/abc/diff/usr/bin/image-daemon' \
    && pass "an image scan ignores a caller's BOMLENS_CONTAINER_STORES_EXCLUDED" \
    || fail "image scan: [$(prop "$D")] [$(tmpl "$D")]" "$(tail -5 "$D.log")"

echo "== a FIRMWARE scan (syft stubbed) =="
# This syft reads the tree it is given: one component per package in each
# dpkg status file under it, with the distro of the scan, as the real syft
# writes it, and the status file it was read from (syft:location). A store
# left out of the unpacked image adds nothing. With STUB_SYFT_REAL_DISTRO=1
# a deb gets a purl only when the tree has an os-release at its top, with
# that distro, as the real syft does.
FWSTUB="$WORK/fwbin"; mkdir -p "$FWSTUB"
cat > "$FWSTUB/syft" <<'SH'
#!/bin/bash
[ "${1:-}" = version ] && { echo "Version: 0.0.0-stub"; exit 0; }
dir="" prev=""
for a in "$@"; do
    case "$a" in dir:*) dir="${a#dir:}" ;; esac
    case "$prev:$a" in -o:syft-json=*) printf '{"artifacts":[],"source":{"type":"directory"}}\n' > "${a#syft-json=}" ;; esac
    prev="$a"
done
printf '%s\n' "$dir" >> "$STUB_SYFT_DIRS"
distro=debian-12
if [ "${STUB_SYFT_REAL_DISTRO:-}" = 1 ]; then
    distro=""
    [ -f "$dir/etc/os-release" ] && distro="$(. "$dir/etc/os-release"; printf '%s-%s' "$ID" "$VERSION_ID")"
fi
find "$dir" -type f -path '*/var/lib/dpkg/status' | while IFS= read -r f; do
    sed -n 's/^Package: //p' "$f" | while IFS= read -r n; do printf '%s\t%s\n' "$n" "${f#"$dir"}"; done
done | sort \
    | jq -R 'split("\t")' | jq -s --arg d "$distro" '{bomFormat: "CycloneDX", specVersion: "1.6", version: 1, metadata: {component: {type: "file", name: "/t"}},
        components: [.[] | {type: "library", name: .[0], version: "1.0-1", "bom-ref": (.[0] + .[1]),
            properties: [{name: "syft:package:type", value: "deb"}, {name: "syft:location:0:path", value: .[1]}]}
            + (if $d == "" then {} else {purl: ("pkg:deb/" + ($d | sub("-.*"; "")) + "/" + .[0] + "@1.0-1?arch=amd64&distro=" + $d)} end)]}'
SH
cp "$STUB/trivy" "$STUB/docker" "$FWSTUB/"
chmod +x "$FWSTUB/syft"
run_fw() {  # run_fw <out dir> <firmware folder> [VAR=value ...]
    local d="$1" t="$2"; shift 2
    mkdir -p "$d"; : > "$d/syft-dirs"
    ( cd "$d" && env PATH="$FWSTUB:$PATH" MODE=FIRMWARE TARGET_FILE="$t" STUB_SYFT_DIRS="$d/syft-dirs" STUB_TRIVY_ARGV="$d/trivy-argv" \
        PROJECT_NAME=demo PROJECT_VERSION=1.0 HOST_OUTPUT_DIR="$d" BOMLENS_LIBDIR="$LIB" \
        UPLOAD_ENABLED=false GENERATE_SECURITY=false GENERATE_NOTICE=false SECURITY_ENRICH=false \
        ENRICH_EOL=false ENRICH_MALICIOUS=false "$@" bash "$ENTRY" ) > "$d.log" 2>&1
}
pkgs() { jq -r '[.components[]? | select((.purl // "") | startswith("pkg:deb/")) | .name] | sort | join(" ")' "$1/demo_1.0_bom.json" 2>/dev/null; }
# A device image unpacked: a root filesystem with a preloaded Docker image and
# an LXC guest, a second filesystem with its own package database and a
# containerd store, and a Docker data directory beside them (which is read,
# as the images it holds are attributed to their containers). The Docker
# store in the rootfs holds Docker's image index, so it is read on its own as
# well; the LXC guest and the containerd store are left out.
FW="$WORK/fw-tree"
mkdir -p "$FW/rootfs/etc" "$FW/rootfs/usr/bin"
printf 'ID=debian\nVERSION_ID="12"\n' > "$FW/rootfs/etc/os-release"
dpkg_status "$FW/rootfs/var/lib/dpkg/status" device-alpha device-beta
docker_skeleton "$FW/rootfs"
dpkg_status "$FW/rootfs/var/lib/docker/overlay2/abc/diff/var/lib/dpkg/status" preloaded-one preloaded-two
dpkg_status "$FW/rootfs/var/lib/lxc/guest/rootfs/var/lib/dpkg/status" guest-one
dpkg_status "$FW/appfs/var/lib/dpkg/status" app-gamma
dpkg_status "$FW/appfs/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/var/lib/dpkg/status" app-preloaded
mkdir -p "$FW/dockerfs/image/overlay2"; printf '{"Repositories":{}}' > "$FW/dockerfs/image/overlay2/repositories.json"
dpkg_status "$FW/dockerfs/overlay2/l1/diff/var/lib/dpkg/status" store-daemon
FWSTORES="var/lib/lxc/, appfs/var/lib/containerd/"
D="$WORK/run-fw"; run_fw "$D" "$FW"
check "firmware: the packages of each root filesystem, of the store beside them and of the Docker store inside, none from the other stores inside" \
    "$(pkgs "$D")" "app-gamma device-alpha device-beta preloaded-one preloaded-two store-daemon"
check "firmware: the SBOM records the stores left out, under each root" "$(prop "$D")" "$FWSTORES"
grep -q '^\[firmware\] Docker image stores in the firmware image: var/lib/docker/\. Read on their own' "$D.log" \
    && grep -q '^\[firmware\] syft: cataloging a container image store inside a root filesystem: rootfs/var/lib/docker$' "$D.log" \
    && pass "firmware: the Docker store inside the rootfs is named as read on its own" \
    || fail "firmware Docker store inside: $(grep -E 'Docker image stores|cataloging' "$D.log")"
grep -q '^\[WARN\] container stores left out of this root filesystem scan (in the firmware image): var/lib/lxc/\.' "$D.log" \
    && grep -q '^\[WARN\] container stores left out of this root filesystem scan (in the filesystem appfs of the firmware image): appfs/var/lib/containerd/\.' "$D.log" \
    && grep 'container stores left out' "$D.log" | grep -q -- '--image.*--merge' \
    && grep 'container stores left out' "$D.log" | grep -q 'BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1' \
    && pass "firmware: a warning per root filesystem, naming --image, --merge and the opt-out" \
    || fail "firmware warning: $(grep 'container stores' "$D.log")" "$(tail -5 "$D.log")"
check "firmware: the result is partial, with the reason" \
    "$(jq -r .grade "$D/demo_1.0_completeness.json" 2>/dev/null) $(codes "$D")" "partial container-stores-excluded"
check "firmware: the dependency graph is declared incomplete" \
    "$(jq -r '.compositions[0].aggregate' "$D/demo_1.0_bom.json" 2>/dev/null)" "incomplete"
[ -s "$D/demo_1.0_files.json" ] && jq -e 'any(.files[]; .path == "var/lib/dpkg/status")' "$D/demo_1.0_files.json" >/dev/null \
    && [ "$(store_paths "$D")" = 0 ] \
    && pass "firmware: the file tree and the snapshot show the root's files and none from the stores" \
    || fail "firmware file tree: $(store_paths "$D") store entries"
[ -f "$FW/rootfs/var/lib/docker/overlay2/abc/diff/var/lib/dpkg/status" ] \
    && pass "firmware: the scanned folder itself is left as it was" || fail "firmware: the input folder was changed"

D="$WORK/run-fw-include"; run_fw "$D" "$FW" BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=true
check "firmware, opt-out: the stores are read" "$(pkgs "$D")" \
    "app-gamma app-preloaded device-alpha device-beta guest-one preloaded-one preloaded-two store-daemon"
[ -z "$(prop "$D")" ] && ! codes "$D" | grep -q container-stores-excluded \
    && grep -q '^\[WARN\] container stores read as part of this root filesystem (in the firmware image; BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=true): var/lib/docker/, var/lib/lxc/' "$D.log" \
    && pass "firmware, opt-out: a warning, no property, no reason" \
    || fail "firmware opt-out: [$(prop "$D")]" "$(grep 'container stores' "$D.log")"

FW2="$WORK/fw-plain"; mkdir -p "$FW2/rootfs/etc"; dpkg_status "$FW2/rootfs/var/lib/dpkg/status" device-alpha
docker_skeleton "$FW2/rootfs"
D="$WORK/run-fw-none"; run_fw "$D" "$FW2"
[ "$(pkgs "$D")" = device-alpha ] && [ -z "$(prop "$D")" ] && ! grep -q 'container stores' "$D.log" \
    && pass "firmware with an empty Docker install: no warning, no property" \
    || fail "firmware with no store: [$(pkgs "$D")] [$(prop "$D")]" "$(grep 'container stores' "$D.log")"

# A read-only unpacked tree (a squashfs keeps its modes): the store is still
# moved out of the copy.
FW3="$WORK/fw-readonly"; mkdir -p "$FW3/rootfs/etc"; dpkg_status "$FW3/rootfs/var/lib/dpkg/status" device-alpha
dpkg_status "$FW3/rootfs/var/lib/docker/overlay2/abc/diff/var/lib/dpkg/status" preloaded-one
chmod -R a-w "$FW3"
D="$WORK/run-fw-ro"; run_fw "$D" "$FW3"
chmod -R u+w "$FW3"
[ "$(pkgs "$D")" = device-alpha ] && [ "$(prop "$D")" = "var/lib/docker/" ] \
    && pass "firmware, read-only tree: the store is left out" \
    || fail "firmware read-only: [$(pkgs "$D")] [$(prop "$D")]" "$(grep -i 'container store' "$D.log")"

# A Docker store preloaded in the rootfs, in the layout Docker writes: the
# image index, the image config and layerdb joining the image's layer to its
# folder, and a base layer with its own os-release (Debian 11) and dpkg
# database, under a Debian 12 root. syft reads the store on its own, so the
# image's packages carry the image and its distro, and none is listed as the
# root's.
docker_store() {  # docker_store <store> <package> <distro id> <version id>
    local st="$1" img="$1/image/overlay2" id=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    mkdir -p "$img/imagedb/content/sha256" "$img/layerdb/sha256/chain1" "$st/overlay2/LBASE/diff/etc"
    printf '{"Repositories":{"app":{"app:1.0":"sha256:%s","app:latest":"sha256:%s"}}}\n' "$id" "$id" > "$img/repositories.json"
    echo '{"rootfs":{"diff_ids":["sha256:d1"]}}' > "$img/imagedb/content/sha256/$id"
    echo sha256:d1 > "$img/layerdb/sha256/chain1/diff"; echo LBASE > "$img/layerdb/sha256/chain1/cache-id"
    printf 'ID=%s\nVERSION_ID="%s"\n' "$3" "$4" > "$st/overlay2/LBASE/diff/etc/os-release"
    dpkg_status "$st/overlay2/LBASE/diff/var/lib/dpkg/status" "$2"
}
# comp <out dir> <name>: "<purl> <images>" of each component of that name.
comp() { jq -r --arg n "$2" '[.components[]? | select(.name == $n)
    | "\(.purl // "-") \([.properties[]? | select(.name == "bomlens:container:image") | .value] | join(","))"] | join(" | ")' "$1/demo_1.0_bom.json" 2>/dev/null; }
FW13="$WORK/fw-own-distro"; mkdir -p "$FW13/rootfs/etc"
printf 'ID=debian\nVERSION_ID="12"\n' > "$FW13/rootfs/etc/os-release"
dpkg_status "$FW13/rootfs/var/lib/dpkg/status" host-alpha
docker_store "$FW13/rootfs/var/lib/docker" img-pkg debian 11
D="$WORK/run-fw-own-distro"; run_fw "$D" "$FW13" STUB_SYFT_REAL_DISTRO=1
check "firmware, Docker store inside the rootfs: the image's package has the image and its distro" \
    "$(comp "$D" img-pkg)" "pkg:deb/debian/img-pkg@1.0-1?distro=debian-11 app@1.0"
check "  ...the root's package has the root's distro and no image" \
    "$(comp "$D" host-alpha)" "pkg:deb/debian/host-alpha@1.0-1?arch=amd64&distro=debian-12 "
check "  ...the image is listed as a container" \
    "$(jq -r '[.components[]? | select(.type == "container") | "\(.name)@\(.version)"] | join(" ")' "$D/demo_1.0_bom.json" 2>/dev/null)" "app@1.0"
[ -z "$(prop "$D")" ] && ! codes "$D" | grep -q container-stores-excluded && ! grep -q 'container stores left out' "$D.log" \
    && [ "$(store_paths "$D")" = 0 ] \
    && pass "  ...not recorded as left out, and kept out of the file tree" \
    || fail "firmware own distro: [$(prop "$D")] [$(codes "$D")] store paths $(store_paths "$D")" "$(grep -E 'container store|Docker image' "$D.log")"
D="$WORK/run-fw-own-distro-off"; run_fw "$D" "$FW13" STUB_SYFT_REAL_DISTRO=1 FW_EXTRA_ROOTS=false
[ -z "$(comp "$D" img-pkg)" ] && [ "$(prop "$D")" = "var/lib/docker/" ] \
    && grep -q '^\[WARN\] container stores left out of this root filesystem scan (in the firmware image): var/lib/docker/\.' "$D.log" \
    && pass "firmware, FW_EXTRA_ROOTS=false: the Docker store inside the rootfs is left out as before" \
    || fail "firmware own distro, extra roots off: [$(comp "$D" img-pkg)] [$(prop "$D")]" "$(grep -E 'container store|Docker image' "$D.log")"
D="$WORK/run-fw-own-distro-cap"; run_fw "$D" "$FW13" STUB_SYFT_REAL_DISTRO=1 FW_MAX_EXTRA_ROOTS=0
[ -z "$(comp "$D" img-pkg)" ] && [ "$(prop "$D")" = "var/lib/docker/" ] \
    && grep -q '^\[WARN\] container store var/lib/docker is left out: it was not read (FW_MAX_EXTRA_ROOTS)' "$D.log" \
    && pass "firmware, FW_MAX_EXTRA_ROOTS=0: the Docker store inside the rootfs is recorded as left out" \
    || fail "firmware own distro, cap: [$(comp "$D" img-pkg)] [$(prop "$D")]" "$(grep -E 'container store|Docker image|NOT read' "$D.log")"

# Stores reached through relative links that climb past the root: each stays
# at the root, as on the device, so the Docker store is read on its own and
# the LXC guests are left out, each at its real path, with no warning that a
# store is not left out.
FW14="$WORK/fw-climb"; mkdir -p "$FW14/rootfs/etc" "$FW14/rootfs/var/lib"
printf 'ID=debian\nVERSION_ID="12"\n' > "$FW14/rootfs/etc/os-release"
dpkg_status "$FW14/rootfs/var/lib/dpkg/status" device-alpha
docker_store "$FW14/rootfs/srv/docker" climbed-pkg debian 11
dpkg_status "$FW14/rootfs/srv/guests/g1/var/lib/dpkg/status" climbed-guest
ln -s ../../../../../../../srv/docker "$FW14/rootfs/var/lib/docker"
ln -s ../../../../../../../srv/guests "$FW14/rootfs/var/lib/lxc"
D="$WORK/run-fw-climb"; run_fw "$D" "$FW14"
[ "$(pkgs "$D")" = "climbed-pkg device-alpha" ] && [ "$(prop "$D")" = "srv/guests/" ] \
    && grep -q '^\[firmware\] Docker image stores in the firmware image: srv/docker/\.' "$D.log" \
    && ! grep -q 'is not left out' "$D.log" \
    && pass "firmware: stores behind links that climb past the root are found at their real paths" \
    || fail "firmware climbing links: [$(pkgs "$D")] [$(prop "$D")]" "$(grep -E 'container store|Docker image' "$D.log")"

# A store reached through an absolute link, in a folder input: the copy's
# links are pointed into the copy, and the store is still found at its real
# path, read from the root filesystem as on the device, whether the folder is
# the root itself or holds it in a subfolder.
for shape in root sub; do
    FW4="$WORK/fw-linked-$shape"; base="$FW4"; [ "$shape" = sub ] && base="$FW4/rootfs"
    mkdir -p "$base/etc" "$base/var/lib"
    printf 'ID=debian\nVERSION_ID="12"\n' > "$base/etc/os-release"
    dpkg_status "$base/var/lib/dpkg/status" device-alpha
    dpkg_status "$base/mnt/disk/docker/overlay2/abc/diff/var/lib/dpkg/status" preloaded-one
    ln -s /mnt/disk/docker "$base/var/lib/docker"
    D="$WORK/run-fw-linked-$shape"; run_fw "$D" "$FW4"
    [ "$(pkgs "$D")" = device-alpha ] && [ "$(prop "$D")" = "mnt/disk/docker/" ] \
        && grep -q '^\[WARN\] container stores left out of this root filesystem scan (in the firmware image): mnt/disk/docker/\.' "$D.log" \
        && [ "$(readlink "$base/var/lib/docker")" = /mnt/disk/docker ] \
        && pass "firmware, folder input ($shape): a store behind an absolute link is left out at its real path" \
        || fail "firmware linked store ($shape): [$(pkgs "$D")] [$(prop "$D")]" "$(grep -i 'container store' "$D.log")"
done
D="$WORK/run-fw-linked-include"; run_fw "$D" "$WORK/fw-linked-root" BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1
check "  ...and read with the opt-out" "$(pkgs "$D")" "device-alpha preloaded-one"

# A filesystem beside the rootfs past FW_MAX_EXTRA_ROOTS is not cataloged, but
# the binary knowledge base reads the rest of the extraction: its stores are
# moved out all the same.
FW5="$WORK/fw-cap"; mkdir -p "$FW5/rootfs/etc"; dpkg_status "$FW5/rootfs/var/lib/dpkg/status" device-alpha
dpkg_status "$FW5/zfs/var/lib/dpkg/status" other-fs
dpkg_status "$FW5/zfs/var/lib/docker/overlay2/abc/diff/var/lib/dpkg/status" preloaded-one
D="$WORK/run-fw-cap"; run_fw "$D" "$FW5" FW_MAX_EXTRA_ROOTS=0
[ "$(pkgs "$D")" = device-alpha ] && [ "$(prop "$D")" = "zfs/var/lib/docker/" ] \
    && grep -q 'NOT read' "$D.log" \
    && pass "firmware: a filesystem past FW_MAX_EXTRA_ROOTS still has its stores left out" \
    || fail "firmware cap: [$(pkgs "$D")] [$(prop "$D")]" "$(grep -i 'container store\|NOT read' "$D.log")"

# Every root filesystem in the extraction has its stores moved out before a
# pass reads it, so the Java fingerprint walk of the whole extraction reads
# only the roots' own jars: unblob's own unpacking of the rootfs (the twin),
# and a filesystem with its own package database when FW_EXTRA_ROOTS=false.
fw_root_with_jar() {  # fw_root_with_jar <root>
    mkdir -p "$1/etc" "$1/usr/share/java"; printf 'ID=debian\nVERSION_ID="12"\n' > "$1/etc/os-release"
    dpkg_status "$1/var/lib/dpkg/status" device-alpha; make_zip "$1/usr/share/java/host.jar"
    dpkg_status "$1/var/lib/docker/overlay2/abc/diff/var/lib/dpkg/status" preloaded-one
    mkdir -p "$1/var/lib/docker/overlay2/abc/diff/opt"; make_zip "$1/var/lib/docker/overlay2/abc/diff/opt/image.jar"
}
FW6="$WORK/fw-twin"; fw_root_with_jar "$FW6/img.extracted"; fw_root_with_jar "$FW6/img_extract/0-100.squashfs_v4_le_extract"
D="$WORK/run-fw-twin"; run_fw "$D" "$FW6" BOMLENS_JAVA_FINGERPRINT_DB="$FPDB"
[ "$(prop "$D")" = "var/lib/docker/, img_extract/0-100.squashfs_v4_le_extract/var/lib/docker/" ] \
    && grep -q '^\[javafp\] 2 archive(s) read' "$D.log" \
    && pass "firmware: the stores of the rootfs twin are left out, and the Java walk reads no store jar" \
    || fail "firmware twin: [$(prop "$D")]" "$(grep -E 'javafp|container store' "$D.log")"
# With Docker's image index in both copies, the rootfs's store is read on its
# own once; the twin's copy is moved out and neither read nor recorded.
FW6B="$WORK/fw-twin-docker"
for r in "$FW6B/img.extracted" "$FW6B/img_extract/0-100.squashfs_v4_le_extract"; do
    fw_root_with_jar "$r"; mkdir -p "$r/var/lib/docker/image/overlay2"
    printf '{"Repositories":{}}' > "$r/var/lib/docker/image/overlay2/repositories.json"
done
D="$WORK/run-fw-twin-docker"; run_fw "$D" "$FW6B" BOMLENS_JAVA_FINGERPRINT_DB="$FPDB"
[ -z "$(prop "$D")" ] && [ "$(pkgs "$D" | tr ' ' '\n' | grep -c '^preloaded-one$')" = 1 ] \
    && [ "$(grep -c 'cataloging a container image store inside a root filesystem' "$D.log")" = 1 ] \
    && grep -q '^\[javafp\] 3 archive(s) read' "$D.log" \
    && pass "firmware: the Docker store of the rootfs twin is not read a second time, nor recorded; the Java walk reads the store read once" \
    || fail "firmware twin Docker: [$(pkgs "$D")] [$(prop "$D")]" "$(grep -E 'container store|Docker image|cataloging' "$D.log")"
# A copy of the rootfs that is not recognised as the twin is read as a
# filesystem beside it with its own package database (unblob's
# rootfs.img_extract from a squashfs input, for one). Its Docker store holds
# the same image index and layers as the rootfs's, so it is not read again;
# a store with other layers is.
FW15="$WORK/fw-copy"
for r in "$FW15/a-rootfs" "$FW15/b-copy"; do
    fw_root_with_jar "$r"; mkdir -p "$r/var/lib/docker/image/overlay2"
    printf '{"Repositories":{}}' > "$r/var/lib/docker/image/overlay2/repositories.json"
done
D="$WORK/run-fw-copy"; run_fw "$D" "$FW15"
[ -z "$(prop "$D")" ] && [ "$(grep -c 'cataloging a container image store inside a root filesystem' "$D.log")" = 1 ] \
    && grep -q '^\[firmware\] Docker image stores in the filesystem b-copy of the firmware image that copy one already read: b-copy/var/lib/docker/\. Not read again\.' "$D.log" \
    && pass "firmware: a copy of the rootfs's Docker store in a filesystem beside it is not read again, nor recorded" \
    || fail "firmware copy store: [$(prop "$D")]" "$(grep -E 'container store|Docker image|cataloging' "$D.log")"
dpkg_status "$FW15/b-copy/var/lib/docker/overlay2/def/diff/var/lib/dpkg/status" other-layer
D="$WORK/run-fw-copy-other"; run_fw "$D" "$FW15"
[ -z "$(prop "$D")" ] && [ "$(grep -c 'cataloging a container image store inside a root filesystem' "$D.log")" = 2 ] \
    && pkgs "$D" | grep -qw other-layer \
    && pass "  ...while a store with other layers is read" \
    || fail "firmware other store: [$(prop "$D")] [$(pkgs "$D")]" "$(grep -E 'container store|Docker image|cataloging' "$D.log")"

# The same index and layer names, but one file of a layer with another size
# (a container's writable layer changed on the other A/B partition): both
# stores are read.
FW16="$WORK/fw-ab"
for r in "$FW16/a-rootfs" "$FW16/b-copy"; do
    fw_root_with_jar "$r"; mkdir -p "$r/var/lib/docker/image/overlay2"
    printf '{"Repositories":{}}' > "$r/var/lib/docker/image/overlay2/repositories.json"
done
dpkg_status "$FW16/b-copy/var/lib/docker/overlay2/abc/diff/var/lib/dpkg/status" preloaded-one runtime-added
D="$WORK/run-fw-ab"; run_fw "$D" "$FW16"
[ -z "$(prop "$D")" ] && [ "$(grep -c 'cataloging a container image store inside a root filesystem' "$D.log")" = 2 ] \
    && pkgs "$D" | grep -qw runtime-added && ! grep -q 'copy one already read' "$D.log" \
    && pass "  ...and so is a store whose layer holds a file of another size" \
    || fail "firmware A/B store: [$(prop "$D")] [$(pkgs "$D")]" "$(grep -E 'container store|Docker image|cataloging' "$D.log")"

# The Java walk names an archive of a store read on its own by the place the
# store had in the extraction.
JT="$WORK/javafp-trees"; mkdir -p "$JT/ex/rootfs/usr/share/java" "$JT/held/overlay2/abc/diff/opt"
make_zip "$JT/ex/rootfs/usr/share/java/host.jar"; make_zip "$JT/held/overlay2/abc/diff/opt/image.jar"
got="$(python3 - "$LIB" "$JT" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("javafp", sys.argv[1] + "/javafp.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
seen = []
m.scan_file = lambda db, path, cache, label: seen.append(label) or []
m.apply(None, {"components": []}, sys.argv[2] + "/ex", True, [(sys.argv[2] + "/held", "rootfs/var/lib/docker")])
print(" ".join(seen))
PY
)"
check "javafp: an archive of a store read on its own is named by its place in the extraction" "$got" \
    "rootfs/usr/share/java/host.jar rootfs/var/lib/docker/overlay2/abc/diff/opt/image.jar"

FW7="$WORK/fw-off"; fw_root_with_jar "$FW7/a-rootfs"; fw_root_with_jar "$FW7/b-appfs"
D="$WORK/run-fw-off"; run_fw "$D" "$FW7" BOMLENS_JAVA_FINGERPRINT_DB="$FPDB" FW_EXTRA_ROOTS=false
[ "$(prop "$D")" = "var/lib/docker/, b-appfs/var/lib/docker/" ] \
    && grep -q '^\[javafp\] 2 archive(s) read' "$D.log" \
    && pass "firmware, FW_EXTRA_ROOTS=false: a filesystem with its own package database still has its stores left out" \
    || fail "firmware extra roots off: [$(prop "$D")]" "$(grep -E 'javafp|container store' "$D.log")"

# A filesystem with a package database around the rootfs (here the
# extraction itself) does not take the rootfs's own folders as a store, and
# is named by its place in the image, not by a temporary path.
FW8="$WORK/fw-nest"; mkdir -p "$FW8/rootfs/etc" "$FW8/var/lib" "$FW8/rootfs/var/overlay2/x"
printf 'ID=debian\nVERSION_ID="12"\n' > "$FW8/rootfs/etc/os-release"
dpkg_status "$FW8/rootfs/var/lib/dpkg/status" device-alpha
dpkg_status "$FW8/var/lib/dpkg/status" outer-pkg
: > "$FW8/rootfs/var/overlay2/x/f"; ln -s /rootfs/var "$FW8/var/lib/docker"
D="$WORK/run-fw-nest"; run_fw "$D" "$FW8"
[ "$(pkgs "$D")" = "device-alpha outer-pkg" ] && [ -z "$(prop "$D")" ] \
    && jq -e 'any(.files[]; .path == "var/lib/dpkg/status")' "$D/demo_1.0_files.json" >/dev/null \
    && grep -q '^\[WARN\] container store \./rootfs/var is not left out: it is, holds or lies in the root filesystem rootfs' "$D.log" \
    && ! grep -E 'container store|cataloging' "$D.log" | grep -q '/extract' \
    && pass "firmware: a root around the rootfs leaves the rootfs's folders in place, with a warning" \
    || fail "firmware nested root: [$(pkgs "$D")] [$(prop "$D")]" "$(grep -E 'container store|cataloging' "$D.log")"

# A link target that ends in a line break is refused whole in a folder input,
# as in a ROOTFS scan: the copy's links are rewritten, but the byte rule reads
# the original target.
FW9="$WORK/fw-nl"; mkdir -p "$FW9/etc" "$FW9/var/lib"
printf 'ID=debian\nVERSION_ID="12"\n' > "$FW9/etc/os-release"
dpkg_status "$FW9/var/lib/dpkg/status" device-alpha
dpkg_status "$FW9/srv/guests/g1/var/lib/dpkg/status" device-app
ln -s $'/srv/guests\n' "$FW9/var/lib/lxc"
D="$WORK/run-fw-nl"; run_fw "$D" "$FW9"
[ "$(pkgs "$D")" = "device-alpha device-app" ] && [ -z "$(prop "$D")" ] \
    && grep -q '^\[WARN\] /var/lib/lxc is not followed for container stores: its link target holds a control character' "$D.log" \
    && pass "firmware, folder input: a link target ending in a line break is not followed" \
    || fail "firmware line break link: [$(pkgs "$D")] [$(prop "$D")]" "$(grep -iE 'container store|not followed' "$D.log")"

# A folder name with a line break in it must not be read as two paths, the
# second one anywhere on the host: "z<LF>/<victim>/var/lib/dpkg/status" made
# <victim> a filesystem root, cataloged and with its store moved into the
# scan's work folder, which is removed on exit. Nothing outside the
# extraction is cataloged, moved or named, with the extra roots on or off.
outside_dirs() {  # the syft targets outside the scan's extraction
    grep -vE '/extract(/|$)' "$1/syft-dirs" | grep -c .
}
for extra in true false; do
    V="$WORK/victim-$extra"; mkdir -p "$V/var/lib/docker/overlay2/abc/diff"
    : > "$V/var/lib/docker/overlay2/abc/diff/precious"
    FW10="$WORK/fw-lf-$extra"; mkdir -p "$FW10/rootfs/etc"
    printf 'ID=debian\nVERSION_ID="12"\n' > "$FW10/rootfs/etc/os-release"
    dpkg_status "$FW10/rootfs/var/lib/dpkg/status" device-alpha
    dpkg_status "$FW10/z"$'\n'"$V/var/lib/dpkg/status" crafted
    D="$WORK/run-fw-lf-$extra"; run_fw "$D" "$FW10" FW_EXTRA_ROOTS="$extra"
    [ -f "$V/var/lib/docker/overlay2/abc/diff/precious" ] && [ "$(pkgs "$D")" = device-alpha ] \
        && [ -z "$(prop "$D")" ] && ! grep -F -- "$V" "$D.log" | grep -qE 'container store|cataloging' \
        && [ "$(outside_dirs "$D")" = 0 ] \
        && grep -q 'path(s) in the unpacked image hold a control character' "$D.log" \
        && pass "firmware, FW_EXTRA_ROOTS=$extra: a folder name with a line break reaches nothing outside the extraction" \
        || fail "firmware line break name ($extra): [$(pkgs "$D")] [$(prop "$D")] outside=$(outside_dirs "$D")" \
                "$(find "$V" | head -3; grep -E 'container store|cataloging|control character' "$D.log")"
done
# The same with an etc folder: the rootfs is never picked outside the
# extraction (it is moved away at the end, for the declared components).
V="$WORK/victim-etc"; mkdir -p "$V/etc" "$V/var/lib/docker/overlay2/abc/diff"
: > "$V/var/lib/docker/overlay2/abc/diff/precious"; dpkg_status "$V/var/lib/dpkg/status" victim-pkg
FW11="$WORK/fw-lf-etc"; mkdir -p "$FW11/a/b/c/rootfs/etc" "$FW11/d/e/f/z"$'\n'"$V/etc"
dpkg_status "$FW11/a/b/c/rootfs/var/lib/dpkg/status" device-alpha
D="$WORK/run-fw-lf-etc"; run_fw "$D" "$FW11"
[ -f "$V/var/lib/docker/overlay2/abc/diff/precious" ] && [ -f "$V/var/lib/dpkg/status" ] \
    && ! pkgs "$D" | grep -q victim-pkg && [ "$(outside_dirs "$D")" = 0 ] && ! grep -F -- "$V" "$D.log" | grep -q 'rootfs candidate' \
    && pass "firmware: a folder name with a line break does not make a rootfs outside the extraction" \
    || fail "firmware line break etc: [$(pkgs "$D")] outside=$(outside_dirs "$D")" "$(grep -E 'rootfs candidate|container store' "$D.log")"

# A nested image can put inner.sqfs_extract -> <victim> beside inner.sqfs.
# The carve pass points that absolute link into the carved tree it sits in,
# and rootfs_twin does not take a link as the rootfs twin, so the victim's
# stores are never reached.
if command -v mksquashfs >/dev/null 2>&1 && command -v unsquashfs >/dev/null 2>&1; then
    V="$WORK/victim-twin"; mkdir -p "$V/var/lib/docker/overlay2/abc/diff"
    : > "$V/var/lib/docker/overlay2/abc/diff/precious"
    IN="$WORK/sq-inner"; mkdir -p "$IN/etc" "$IN/usr/share/blob"
    printf 'ID=debian\nVERSION_ID="12"\n' > "$IN/etc/os-release"
    dpkg_status "$IN/var/lib/dpkg/status" device-alpha
    head -c 400000 /dev/urandom > "$IN/usr/share/blob/data"
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do : > "$IN/usr/share/blob/f$i"; done
    OUT="$WORK/sq-outer"; mkdir -p "$OUT"
    mksquashfs "$IN" "$OUT/inner.sqfs" -quiet -noappend -all-root >/dev/null 2>&1
    ln -s "$V" "$OUT/inner.sqfs_extract"
    FW12="$WORK/fw-carved-link"; mkdir -p "$FW12"
    mksquashfs "$OUT" "$FW12/outer.sqfs" -quiet -noappend -all-root >/dev/null 2>&1
    D="$WORK/run-fw-carved-link"; run_fw "$D" "$FW12"
    [ -f "$V/var/lib/docker/overlay2/abc/diff/precious" ] && [ "$(pkgs "$D")" = device-alpha ] \
        && ! prop "$D" | grep -qF -- "$V" && [ -z "$(prop "$D")" ] \
        && grep -q 'inner.sqfs_extract is a symbolic link, so it is not read as a copy of the rootfs' "$D.log" \
        && pass "firmware: a rootfs twin that is a link is not read, and none of the victim's stores are moved" \
        || fail "firmware carved link twin: [$(pkgs "$D")] [$(prop "$D")]" \
                "$(find "$V" | head -3; grep -E 'rootfs candidate|carved|container store' "$D.log")"
else
    echo "  SKIP: a carved image with a linked twin (mksquashfs and unsquashfs are needed)"
fi

if [ -n "${BOMLENS_TEST_IMAGE:-}" ] && command -v docker >/dev/null 2>&1; then
    echo "== the real syft in $BOMLENS_TEST_IMAGE =="
    # A root whose stores are reached through links: a relative link to the
    # Docker store, an absolute one inside the Podman store, and a data-root
    # under a linked folder.
    RL="$WORK/real-links"; mkdir -p "$RL/etc/docker" "$RL/var/lib/containers"
    printf 'ID=debian\nVERSION_ID="12"\n' > "$RL/etc/os-release"
    dpkg_status "$RL/var/lib/dpkg/status" host-alpha
    dpkg_status "$RL/mnt/disk/docker/overlay2/abc/diff/var/lib/dpkg/status" linked-docker
    ln -s ../../mnt/disk/docker "$RL/var/lib/docker"
    dpkg_status "$RL/srv/c/overlay/x/diff/var/lib/dpkg/status" linked-podman
    ln -s /srv/c "$RL/var/lib/containers/storage"
    dpkg_status "$RL/mnt/big/docker/overlay2/y/diff/var/lib/dpkg/status" linked-dataroot
    ln -s /mnt/big "$RL/data"
    printf '{"data-root": "/data/docker"}\n' > "$RL/etc/docker/daemon.json"
    rm -f "$R/usr/bin/vendor-daemon" "$R/var/lib/docker/overlay2/abc/diff/usr/bin/image-daemon"
    chmod -R a+rX "$R" "$RL"
    real() {  # real <root> <target under it> [VAR=value ...]: package names
        local root="$1" t="$2"; shift 2
        docker run --rm --name "bomlens-test-stores-$$" --entrypoint bash -v "$root:/t:ro" -v "$LIB:/lib-test:ro" \
            "$@" "$BOMLENS_TEST_IMAGE" -c '
            . /lib-test/container-stores.sh
            BOMLENS_CONTAINER_STORES_EXCLUDED="$(container_stores_present "$0")"
            [ "${BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES:-}" = 1 ] && BOMLENS_CONTAINER_STORES_EXCLUDED=""
            mapfile -t a < <(container_store_syft_args)
            syft "dir:$0" -q -o json --exclude "./proc/**" "${a[@]}"' "/t$t" \
            | jq -r '[.artifacts[].name] | sort | join(" ")'
    }
    check "real syft, host root: only the root's packages" "$(real "$R" "")" "host-alpha host-beta"
    check "real syft, an image layer: its packages" "$(real "$R" /var/lib/docker/overlay2/abc/diff)" "docker-one docker-three docker-two"
    got="$(real "$R" "" -e BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1)"
    # Every store's packages, the npm package.json of the pod volume aside
    # (syft reads a package.json alone only in an image).
    check "real syft, opt-out: the stores are read" "$got" \
        "ctrd-busybox ctrd-musl docker-one docker-three docker-two host-alpha host-beta lxc-one podman-x podman-y rootless-one"
    # The Podman store's own link to /srv/c leads out of the store, so /srv/c is
# read with the root.
check "real syft, stores behind links: the root's packages and the one a link inside a store leads to" \
    "$(real "$RL" "" 2>/dev/null)" "host-alpha linked-podman"
    check "real syft, stores behind links, opt-out: the stores are read" \
        "$(real "$RL" "" -e BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1 2>/dev/null)" "host-alpha linked-dataroot linked-docker linked-podman"
    # The real Trivy takes a quoted --skip-dirs value with a comma and a glob
    # character in it as one path.
    RT="$WORK/real-trivy"; mkdir -p "$RT/usr/lib/node_modules/host-lib" "$RT/srv/a,b[1]/app/node_modules/comma-lib"
    printf '{"name":"host-lib","version":"1.0.0","license":"MIT"}\n' > "$RT/usr/lib/node_modules/host-lib/package.json"
    printf '{"name":"comma-lib","version":"1.0.0","license":"MIT"}\n' > "$RT/srv/a,b[1]/app/node_modules/comma-lib/package.json"
    chmod -R a+rX "$RT"
    got="$(docker run --rm --name "bomlens-test-stores-$$" --entrypoint bash -v "$RT:/t:ro" -v "$LIB:/lib-test:ro" \
        "$BOMLENS_TEST_IMAGE" -c '
        . /lib-test/container-stores.sh
        mapfile -t a < <(BOMLENS_CONTAINER_STORES_EXCLUDED="srv/a,b[1]" container_store_trivy_args /t)
        trivy rootfs --quiet --skip-version-check --skip-db-update --skip-java-db-update --scanners license \
            --pkg-types library --list-all-pkgs --format json --cache-dir /tmp/trivy-cache "${a[@]}" /t' \
        | jq -r '[.Results[]?.Packages[]?.Name] | sort | join(" ")')"
    check "real Trivy skips a store with a comma and a glob character in its path" "$got" "host-lib"
    # u9 with the real tools: a store under a home named with U+FFFD is not
    # left out, so syft and Trivy still read /home/kim<0xff>/Documents.
    RU="$WORK/real-u9"; fffd=$'kim\xef\xbf\xbd'; bad=$'kim\xff'
    printf 'ID=debian\nVERSION_ID="12"\n' | { mkdir -p "$RU/etc"; cat > "$RU/etc/os-release"; }
    dpkg_status "$RU/var/lib/dpkg/status" host-alpha
    dpkg_status "$RU/home/$bad/Documents/var/lib/dpkg/status" kim-doc
    dpkg_status "$RU/home/$fffd/.local/share/containers/storage/overlay/x/diff/var/lib/dpkg/status" kim-store
    mkdir -p "$RU/home/$bad/Documents/app/node_modules/kimdoc-lib"
    printf '{"name":"kimdoc-lib","version":"1.0.0","license":"MIT"}\n' > "$RU/home/$bad/Documents/app/node_modules/kimdoc-lib/package.json"
    chmod -R a+rX "$RU"
    # The same with 0xf4 0x90 0x80 0x80 against 0xff 0xff 0xff 0xff.
    big=$'kim\xf4\x90\x80\x80' bad4=$'kim\xff\xff\xff\xff'
    dpkg_status "$RU/home/$bad4/Documents/var/lib/dpkg/status" kim4-doc
    dpkg_status "$RU/home/$big/.local/share/containers/storage/overlay/x/diff/var/lib/dpkg/status" kim4-store
    mkdir -p "$RU/home/$bad4/Documents/app/node_modules/kim4doc-lib"
    printf '{"name":"kim4doc-lib","version":"1.0.0","license":"MIT"}\n' > "$RU/home/$bad4/Documents/app/node_modules/kim4doc-lib/package.json"
    chmod -R a+rX "$RU"
    check "real syft, u9: the files under a home with an invalid byte are read" "$(real "$RU" "" 2>/dev/null)" "host-alpha kim-doc kim-store kim4-doc kim4-store"
    got="$(docker run --rm --name "bomlens-test-stores-$$" --entrypoint bash -v "$RU:/t:ro" -v "$LIB:/lib-test:ro" \
        "$BOMLENS_TEST_IMAGE" -c '
        . /lib-test/container-stores.sh
        export BOMLENS_CONTAINER_STORES_EXCLUDED="$(container_stores_present /t 2>/dev/null)"
        mapfile -t a < <(container_store_trivy_args /t)
        trivy rootfs --quiet --skip-version-check --skip-db-update --skip-java-db-update --scanners license \
            --pkg-types library --list-all-pkgs --format json --cache-dir /tmp/trivy-cache "${a[@]}" /t' \
        | jq -r '[.Results[]?.Packages[]?.Name] | sort | join(" ")')"
    check "real Trivy, u9: the files under a home with an invalid byte are read" "$got" "kim4doc-lib kimdoc-lib"
else
    echo "  SKIP: the real syft check (set BOMLENS_TEST_IMAGE to a scanner image)"
fi

echo ""
echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
