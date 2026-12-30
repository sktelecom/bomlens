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
#      (refusing one that climbs out, and a store that is a top-level folder or
#      holds the package database), quotes glob characters in the syft and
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
#   3. With BOMLENS_TEST_IMAGE set (a scanner image): the same tree read by the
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
check "a relative or climbing data-root is not followed" "$(container_stores_present "$R2")" ""

# Links: a store is listed at the real path syft reads it from, resolved
# inside the root (an absolute target taken under the root).
R7="$WORK/links"; mkdir -p "$R7/var/lib" "$R7/mnt/disk/docker/overlay2/abc" "$R7/srv/c/overlay/x" "$R7/var/lib/containers"
ln -s ../../mnt/disk/docker "$R7/var/lib/docker"
ln -s /srv/c "$R7/var/lib/containers/storage"
mkdir -p "$R7/mnt/big/docker/overlay2/l1" "$R7/etc/docker"; ln -s /mnt/big "$R7/data"
printf '{"data-root": "/data/docker"}\n' > "$R7/etc/docker/daemon.json"
check "a store behind a link, a link inside a store and a data-root under a linked folder: their real paths" \
    "$(container_stores_present "$R7" 2>/dev/null | paste -sd' ' -)" "mnt/big/docker mnt/disk/docker srv/c/overlay var/lib/containers"
R8="$WORK/climb"; mkdir -p "$R8/var/lib"; ln -s ../../../../../x "$R8/var/lib/docker"
got="$(container_stores_present "$R8" 2>"$WORK/climb.err")"
check "a store whose link climbs out of the root is not listed" "$got" ""
grep -q '^\[WARN\] container store /var/lib/docker is not left out: a link on its path leads outside' "$WORK/climb.err" \
    && pass "  ...with a warning" || fail "climb warning: $(cat "$WORK/climb.err")"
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
mkdir -p "$R10/var/snap/microk8s/common/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"
check "LXD, Incus, buildkit and MicroK8s with no instance, snapshot or layer are not listed" "$(container_stores_present "$R10")" ""
mkdir -p "$R10/var/lib/lxd/storage-pools/default/containers/web1/rootfs" "$R10/var/lib/incus/virtual-machines/vm1" \
    "$R10/var/lib/buildkit/runc-overlayfs/snapshots/snapshots/7" \
    "$R10/var/snap/microk8s/common/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/3"
ln -s ../storage-pools/default/containers/web1 "$R10/var/snap/lxd/common/lxd/containers/web1"
check "an instance, a snapshot or a layer lists them" "$(container_stores_present "$R10" | paste -sd' ' -)" \
    "var/lib/buildkit var/lib/incus var/lib/lxd var/snap/lxd/common/lxd var/snap/microk8s/common/var/lib/containerd"
check "glob characters are quoted for syft" \
    "$(BOMLENS_CONTAINER_STORES_EXCLUDED=$'srv/dock[1]\nvar/lib/docker' container_store_syft_args | paste -sd' ' -)" \
    '--exclude ./srv/dock\[1\]/** --exclude ./var/lib/docker/**'
check "Trivy gets the stores under the target" \
    "$(BOMLENS_CONTAINER_STORES_EXCLUDED='var/lib/docker' container_store_trivy_args /t/ | paste -sd' ' -)" \
    '--skip-dirs /t/var/lib/docker'
check "no stores, no arguments" "$(BOMLENS_CONTAINER_STORES_EXCLUDED='' container_store_syft_args)" ""
got="$(BOMLENS_CONTAINER_STORES_EXCLUDED=$'srv/a,b\nvar/lib/docker' container_store_trivy_args /t 2>"$WORK/comma.err" | paste -sd' ' -)"
check "a store with a comma in its path is not given to Trivy" "$got" "--skip-dirs /t/var/lib/docker"
grep -q '^\[WARN\] Trivy reads container store /srv/a,b' "$WORK/comma.err" && pass "  ...with a warning" \
    || fail "comma warning: $(cat "$WORK/comma.err")"
# The Java fingerprint walk leaves the stores out too.
J="$WORK/javaroot"; mkdir -p "$J/usr/share/java" "$J/var/lib/docker/overlay2/abc/diff/opt"
: > "$J/usr/share/java/host.jar"; : > "$J/var/lib/docker/overlay2/abc/diff/opt/image.jar"
jf() { BOMLENS_CONTAINER_STORES_EXCLUDED="$1" python3 -c 'import sys, importlib.util as u
s = u.spec_from_file_location("javafp", sys.argv[1]); m = u.module_from_spec(s); s.loader.exec_module(m)
print(" ".join(sorted(p[len(sys.argv[2]) + 1:] for p in m.find_archives(sys.argv[2]))))' "$LIB/javafp.py" "$J"; }
check "the Java fingerprint walk leaves the stores out" "$(jf var/lib/docker)" "usr/share/java/host.jar"
check "  ...and reads them with none left out" "$(jf '')" "usr/share/java/host.jar var/lib/docker/overlay2/abc/diff/opt/image.jar"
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
    check "real syft, stores behind links: only the root's packages" "$(real "$RL" "")" "host-alpha"
    check "real syft, stores behind links, opt-out: the stores are read" \
        "$(real "$RL" "" -e BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1)" "host-alpha linked-dataroot linked-docker linked-podman"
else
    echo "  SKIP: the real syft check (set BOMLENS_TEST_IMAGE to a scanner image)"
fi

echo ""
echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
