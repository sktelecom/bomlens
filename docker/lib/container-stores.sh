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
# at a folder inside one (an image layer) reads that folder as usual.
#
# Sourced by entrypoint.sh, which works the list out once and exports it in
# BOMLENS_CONTAINER_STORES_EXCLUDED (one relative path per line). The steps
# that read the tree (syft, Trivy in os-licenses.sh, source-file-tree.sh, which
# the source snapshot follows, and javafp.py) leave those paths out.

# The stores, relative to the root, each with its layout: docker, containerd
# and containers (Podman and CRI-O) are listed only when they hold image or
# container content, since an engine with no image still leaves its folders;
# "any" is listed when it holds any entry. A "*" stands for one folder name (a
# home folder, for rootless engines).
CONTAINER_STORE_PATHS="docker var/lib/docker
containerd var/lib/containerd
containers var/lib/containers
any var/lib/kubelet/pods
any var/lib/lxc
any var/lib/lxd
any var/lib/incus
any var/lib/machines
any var/lib/buildkit
containerd var/lib/rancher/k3s/agent/containerd
any var/snap/lxd/common/lxd
docker var/snap/docker/common/var-lib-docker
containers home/*/.local/share/containers
docker home/*/.local/share/docker
containerd home/*/.local/share/containerd"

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

# _container_store_configured <root>: the stores the root's own configuration
# moves elsewhere, as "<layout> <path>": Docker's data-root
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

# _container_store_entry <dir>...: true when one of the folders holds an entry
# other than "l" (the folder of short layer links an overlay driver keeps even
# with no layer). One level only.
_container_store_entry() {
    local d
    for d in "$@"; do
        [ -d "$d" ] && [ ! -L "$d" ] || continue
        [ -z "$(find "$d" -mindepth 1 -maxdepth 1 ! -name l -print -quit 2>/dev/null)" ] || return 0
    done
    return 1
}

# The folders of the storage drivers that hold one entry per layer.
_CONTAINER_STORE_DRIVERS="overlay2 overlay fuse-overlayfs vfs/dir btrfs/subvolumes zfs/graph aufs/diff"

# _container_store_has_content <dir> <layout>: true when the store holds image
# or container content. For docker: a layer of a storage driver, a layer in
# image/*/layerdb, a container, or a containerd snapshot (the containerd image
# store); for containerd: a snapshot or a content blob; for containers: a layer
# of a storage driver, in <dir>/storage or in <dir> itself (a graphroot); for
# any: an entry. Each check reads a few folders one level deep.
_container_store_has_content() {
    local d="$1" kind="$2" drv sub dirs=()
    case "$kind" in
        docker)
            for drv in $_CONTAINER_STORE_DRIVERS; do dirs+=("$d/$drv"); done
            for sub in "$d"/image/*/layerdb/sha256; do dirs+=("$sub"); done
            for sub in "$d"/containerd/daemon/io.containerd.snapshotter.v1.*/snapshots; do dirs+=("$sub"); done
            dirs+=("$d/containers")
            ;;
        containerd)
            for sub in "$d"/io.containerd.snapshotter.v1.*/snapshots "$d"/io.containerd.content.v1.content/blobs/*; do
                dirs+=("$sub")
            done
            ;;
        containers)
            for drv in $_CONTAINER_STORE_DRIVERS; do dirs+=("$d/storage/$drv" "$d/$drv"); done
            ;;
        *)
            [ -n "$(find "$d" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]
            return
            ;;
    esac
    _container_store_entry "${dirs[@]}"
}

# container_stores_present <root>: the stores under <root> that hold content
# (see _container_store_has_content), one relative path per line, sorted. A
# store that is missing, holds no content or is a symbolic link is not listed.
container_stores_present() {
    local root="${1%/}" line kind pattern rel
    [ -n "$root" ] && [ -d "$root" ] || return 0
    {
        while IFS= read -r line; do
            kind="${line%% *}" pattern="${line#* }"
            [ -n "$pattern" ] || continue
            case "$pattern" in
                *'*'*)
                    # One "*" folder: expanded against the tree, not the shell's
                    # working folder.
                    local head="${pattern%%\**}" tail="${pattern#*\*}" d
                    [ -d "$root/${head%/}" ] || continue
                    for d in "$root/$head"*; do
                        [ -d "$d" ] && [ ! -L "$d" ] || continue
                        printf '%s %s\n' "$kind" "${d#"$root"/}$tail"
                    done
                    ;;
                *) printf '%s %s\n' "$kind" "$pattern" ;;
            esac
        done <<< "$CONTAINER_STORE_PATHS"
        _container_store_configured "$root"
    } | while IFS= read -r line; do
        kind="${line%% *}" rel="${line#* }"
        [ -n "$rel" ] || continue
        [ -d "$root/$rel" ] && [ ! -L "$root/$rel" ] || continue
        _container_store_has_content "$root/$rel" "$kind" || continue
        printf '%s\n' "$rel"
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
# the target as the proc/sys/dev/run ones are, one per line.
container_store_trivy_args() {
    local target="${1%/}" rel
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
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
