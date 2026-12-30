#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# container-stores.sh - the container stores inside a scanned root filesystem.
#
# A root filesystem (a host mounted with `--ui --mount /`, or a device rootfs)
# can hold the storage of a container engine: the image layers and container
# filesystems of Docker, containerd, Podman and CRI-O, the pod volumes of the
# kubelet, and the guest systems of LXC, LXD, Incus and systemd-nspawn. Each
# one carries its own package databases. Read as part of the root, their
# packages were listed as the root's own, under the root's distro. A ROOTFS
# scan leaves them out (BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1 reads them),
# says so in a warning and records them in the SBOM as
# bomlens:excluded-container-stores.
#
# The paths are relative to the scan target, so a scan pointed at a store or
# at a folder inside one (an image layer) reads that folder as usual. A store
# reached through a symbolic link is listed at its real path inside the root;
# one that leads out of the root, or that is the root, a top-level folder or
# holds the root's package database, is not left out.
#
# Sourced by entrypoint.sh, which works the list out once and exports it in
# BOMLENS_CONTAINER_STORES_EXCLUDED (one relative path per line). The steps
# that read the tree (syft, Trivy in os-licenses.sh, source-file-tree.sh, which
# the source snapshot follows, javafp.py and the components template in
# delivered-files.py) leave those paths out.

# The stores, relative to the root, each with its layout. A store is listed
# only when it holds image, container or guest content, since an engine with
# nothing in it still leaves its folders: docker, containerd and containers
# (Podman and CRI-O) need a layer, a snapshot, a blob or a container; lxd
# (LXD and Incus) an instance; buildkit a snapshot; "any" any entry (each entry
# of var/lib/lxc, var/lib/machines and var/lib/kubelet/pods is a guest or a
# pod). A "*" stands for one folder name (a home folder, for rootless engines).
CONTAINER_STORE_PATHS="docker var/lib/docker
containerd var/lib/containerd
containers var/lib/containers
any var/lib/kubelet/pods
any var/lib/lxc
lxd var/lib/lxd
lxd var/lib/incus
any var/lib/machines
buildkit var/lib/buildkit
containerd var/lib/rancher/k3s/agent/containerd
containerd var/snap/microk8s/common/var/lib/containerd
lxd var/snap/lxd/common/lxd
docker var/snap/docker/common/var-lib-docker
containers home/*/.local/share/containers
docker home/*/.local/share/docker
containerd home/*/.local/share/containerd"

# The package databases of the root itself: a store that holds one of them is
# the root's own software and is never left out.
CONTAINER_STORE_PACKAGE_DBS="var/lib/dpkg
var/lib/rpm
lib/apk
usr/lib/sysimage/rpm"

# _container_store_rel <absolute path>: the path relative to the root, or
# nothing for a path that is not a plain absolute one.
_container_store_rel() {
    local p="$1"
    case "$p" in /*) ;; *) return 0 ;; esac
    case "/$p/" in */../*|*/./*) return 0 ;; esac
    p="$(printf '%s' "$p" | sed -e 's#//*#/#g' -e 's#^/##' -e 's#/$##')"
    [ -n "$p" ] || return 0
    printf '%s\n' "$p"
}

# _container_store_resolve <root> <relative path>: the real path of <path>
# inside <root>, relative to it, every symbolic link on the way followed as if
# <root> were /: an absolute link target is taken under <root>. Nothing (and
# status 1) when the path climbs out of <root> or a link loops. The folders
# need not exist. syft reads a store reached through a link at its real path,
# so that is the path to leave out.
_container_store_resolve() {
    local root="$1" rest="$2" cur="" part next target hops=0
    while [ -n "$rest" ]; do
        case "$rest" in
            */*) part="${rest%%/*}" rest="${rest#*/}" ;;
            *) part="$rest" rest="" ;;
        esac
        case "$part" in
            ''|.) continue ;;
            ..)
                [ -n "$cur" ] || return 1
                case "$cur" in */*) cur="${cur%/*}" ;; *) cur="" ;; esac
                continue ;;
        esac
        next="${cur:+$cur/}$part"
        if [ -L "$root/$next" ]; then
            hops=$((hops + 1))
            [ "$hops" -le 40 ] || return 1
            target="$(readlink "$root/$next" 2>/dev/null)" || return 1
            [ -n "$target" ] || return 1
            case "$target" in /*) cur="" ;; esac
            rest="$target${rest:+/$rest}"
        else
            cur="$next"
        fi
    done
    printf '%s\n' "$cur"
}

# _container_store_unsafe <real path>: why a store at that path (relative to
# the root) must not be left out, or nothing: the root itself, a top-level
# folder, or a folder that holds the root's package database.
_container_store_unsafe() {
    local real="$1" db
    case "$real" in
        '') echo "it is the root itself"; return 0 ;;
        */*) ;;
        *) echo "it is a top-level folder"; return 0 ;;
    esac
    while IFS= read -r db; do
        case "$db/" in "$real/"*) echo "it holds the root's package database ($db)"; return 0 ;; esac
    done <<< "$CONTAINER_STORE_PACKAGE_DBS"
}

# _container_store_configured <root>: the stores the root's own configuration
# moves elsewhere, as "<layout> <path> <file>": Docker's data-root
# (etc/docker/daemon.json) and the graphroot of Podman and CRI-O
# (etc/containers/storage.conf).
_container_store_configured() {
    local root="$1" v rel
    if [ -f "$root/etc/docker/daemon.json" ] && command -v jq >/dev/null 2>&1; then
        v="$(jq -r '."data-root" // empty | strings' "$root/etc/docker/daemon.json" 2>/dev/null | head -1)"
        rel="$(_container_store_rel "$v")"
        [ -z "$rel" ] || printf 'docker %s\n' "$rel"
    fi
    if [ -f "$root/etc/containers/storage.conf" ]; then
        v="$(sed -n 's/^[[:space:]]*graphroot[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
            "$root/etc/containers/storage.conf" 2>/dev/null | head -1)"
        rel="$(_container_store_rel "$v")"
        [ -z "$rel" ] || printf 'containers %s\n' "$rel"
    fi
}

# _container_store_expand <root> <pattern>: the real paths (relative to
# <root>, see _container_store_resolve) that <pattern> names, a "*" in a part
# standing for any folder name there. Each part is resolved inside <root>, so a
# link in the store, absolute or not, is followed the way syft reads it.
_container_store_expand() {
    local root="$1" pattern="$2" part cur name real
    local -a curs=("") next
    while [ -n "$pattern" ]; do
        case "$pattern" in
            */*) part="${pattern%%/*}" pattern="${pattern#*/}" ;;
            *) part="$pattern" pattern="" ;;
        esac
        [ -n "$part" ] || continue
        next=()
        for cur in "${curs[@]}"; do
            case "$part" in
                *'*'*)
                    for name in "$root/${cur:+$cur/}"$part; do
                        [ -e "$name" ] || [ -L "$name" ] || continue
                        real="$(_container_store_resolve "$root" "${cur:+$cur/}${name##*/}")" || continue
                        next+=("$real")
                    done ;;
                *)
                    real="$(_container_store_resolve "$root" "${cur:+$cur/}$part")" || continue
                    next+=("$real") ;;
            esac
        done
        [ "${#next[@]}" -gt 0 ] || return 0
        curs=("${next[@]}")
    done
    printf '%s\n' "${curs[@]}"
}

# The folders of the storage drivers that hold one entry per layer.
_CONTAINER_STORE_DRIVERS="overlay2 overlay fuse-overlayfs vfs/dir btrfs/subvolumes zfs/graph aufs/diff"

# _container_store_content <root> <store> <layout>: the folders that hold the
# store's image, container or guest content, as real paths relative to <root>,
# one per line; nothing when it holds none. <store> is a real path. For
# docker: the folders of the storage drivers, image/*/layerdb/sha256,
# containers and the containerd image store's snapshots; for containerd: the
# snapshots and the content blobs; for containers: the folders of the storage
# drivers, in storage/ or in the store itself (a graphroot); for lxd: the
# instances (containers, virtual-machines, or the same under storage-pools/*);
# for buildkit: the snapshots; for any: the store, when it holds an entry. A
# folder counts when it holds an entry other than "l" (the folder of short
# layer links an overlay driver keeps even with no layer). Each check reads a
# few folders one level deep.
_container_store_content() {
    local root="$1" store="$2" kind="$3" drv sub real
    local -a pats=()
    case "$kind" in
        docker)
            for drv in $_CONTAINER_STORE_DRIVERS; do pats+=("$drv"); done
            pats+=("image/*/layerdb/sha256" "containers" "containerd/daemon/io.containerd.snapshotter.v1.*/snapshots") ;;
        containerd)
            pats+=("io.containerd.snapshotter.v1.*/snapshots" "io.containerd.content.v1.content/blobs/*") ;;
        containers)
            for drv in $_CONTAINER_STORE_DRIVERS; do pats+=("storage/$drv" "$drv"); done ;;
        lxd)
            pats+=("containers" "virtual-machines")
            for sub in containers containers-snapshots virtual-machines virtual-machines-snapshots; do
                pats+=("storage-pools/*/$sub")
            done ;;
        buildkit)
            pats+=("*/snapshots/snapshots") ;;
        *)
            [ -z "$(find "$root/$store" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ] || printf '%s\n' "$store"
            return 0 ;;
    esac
    for sub in "${pats[@]}"; do
        while IFS= read -r real; do
            [ -n "$real" ] && [ -d "$root/$real" ] && [ ! -L "$root/$real" ] || continue
            [ -z "$(find "$root/$real" -mindepth 1 -maxdepth 1 ! -name l -print -quit 2>/dev/null)" ] || printf '%s\n' "$real"
        done < <(_container_store_expand "$root" "$store/$sub")
    done
}

# container_stores_present <root>: the stores under <root> that hold content
# (see _container_store_content), one real path relative to <root> per
# line, sorted. Each path is resolved inside <root> first
# (_container_store_resolve), so a store reached through a link is listed at
# the path syft reads it from. A path that climbs out of <root>, or one that
# is the root, a top-level folder or holds the root's package database
# (_container_store_unsafe), is not listed, with a warning on stderr.
container_stores_present() {
    local root="${1%/}" line kind pattern rel real why content path
    local -a paths
    [ -n "$root" ] && [ -d "$root" ] || return 0
    {
        while IFS= read -r line; do
            kind="${line%% *}" pattern="${line#* }"
            [ -n "$pattern" ] || continue
            case "$pattern" in
                *'*'*)
                    # One "*" folder: its entries are listed from the real
                    # folder before it, inside the tree.
                    local head="${pattern%%\**}" tail="${pattern#*\*}" headreal d
                    headreal="$(_container_store_resolve "$root" "${head%/}")" || continue
                    [ -n "$headreal" ] && [ -d "$root/$headreal" ] || continue
                    for d in "$root/$headreal"/*; do
                        [ -e "$d" ] || [ -L "$d" ] || continue
                        printf '%s %s\n' "$kind" "${head}${d##*/}$tail"
                    done
                    ;;
                *) printf '%s %s\n' "$kind" "$pattern" ;;
            esac
        done <<< "$CONTAINER_STORE_PATHS"
        _container_store_configured "$root"
    } | while IFS= read -r line; do
        kind="${line%% *}" rel="${line#* }"
        [ -n "$rel" ] || continue
        # Only a link fails here: one that climbs out of the root or loops.
        if ! real="$(_container_store_resolve "$root" "$rel")"; then
            echo "[WARN] container store /$rel is not left out: a link on its path leads outside the scanned root or loops." >&2
            continue
        fi
        [ -d "$root/$real" ] || continue
        content="$(_container_store_content "$root" "$real" "$kind")"
        [ -n "$content" ] || continue
        # The store, and the content folders a link inside it leads to
        # elsewhere in the root.
        paths=("$real")
        while IFS= read -r path; do
            case "$path/" in "$real/"*) ;; *) paths+=("$path") ;; esac
        done <<< "$content"
        for path in "${paths[@]}"; do
            why="$(_container_store_unsafe "$path")"
            if [ -n "$why" ]; then
                echo "[WARN] container store /$rel is not left out: /$path: $why." >&2
                continue
            fi
            printf '%s\n' "$path"
        done
    done | LC_ALL=C sort -u
}

# container_store_glob_escape <text>: <text> as a glob that matches only itself
# (syft's doublestar, Trivy's --skip-dirs and find -path: a backslash quotes
# the next character).
container_store_glob_escape() {
    printf '%s' "$1" | sed 's/[][\\*?{}]/\\&/g'
}

# container_store_syft_args: syft --exclude arguments for
# BOMLENS_CONTAINER_STORES_EXCLUDED, one per line.
container_store_syft_args() {
    local rel
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        printf '%s\n' --exclude "./$(container_store_glob_escape "$rel")/**"
    done <<< "${BOMLENS_CONTAINER_STORES_EXCLUDED:-}"
}

# container_store_trivy_args <target>: Trivy --skip-dirs arguments, given under
# the target as the proc/sys/dev/run ones are, one per line. Trivy reads a
# --skip-dirs value as comma-separated values with no escape for a comma, so a
# store whose path holds a comma is left to Trivy, with a warning; syft and the
# other steps still leave it out.
container_store_trivy_args() {
    local target="${1%/}" rel
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        case "$rel" in
            *,*)
                echo "[WARN] Trivy reads container store /$rel for package licenses: its path holds a comma, which Trivy's --skip-dirs cannot take." >&2
                continue ;;
        esac
        printf '%s\n' --skip-dirs "$(container_store_glob_escape "$target/$rel")"
    done <<< "${BOMLENS_CONTAINER_STORES_EXCLUDED:-}"
}

# container_stores_joined: BOMLENS_CONTAINER_STORES_EXCLUDED as "a/, b/".
container_stores_joined() {
    printf '%s\n' "${BOMLENS_CONTAINER_STORES_EXCLUDED:-}" | sed -e '/^$/d' -e 's#$#/#' | paste -sd, - | sed 's/,/, /g'
}

# mark_container_stores_excluded <sbom>: record the left-out stores in
# metadata.properties as bomlens:excluded-container-stores. Nothing when none.
mark_container_stores_excluded() {
    local file="$1" list tmp
    [ -f "$file" ] && [ -n "${BOMLENS_CONTAINER_STORES_EXCLUDED:-}" ] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    list="$(container_stores_joined)"
    [ -n "$list" ] || return 0
    tmp="${file}.stores.tmp"
    if jq --arg v "$list" '
        .metadata = (.metadata // {})
        | .metadata.properties = (((.metadata.properties // [])
              | map(select(.name != "bomlens:excluded-container-stores")))
            + [{name: "bomlens:excluded-container-stores", value: $v}])' "$file" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$file"
    else
        rm -f "$tmp"
    fi
}
