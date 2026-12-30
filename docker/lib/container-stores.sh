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

# The stores, relative to the root. A "*" stands for one folder name (a home
# folder, for rootless engines).
CONTAINER_STORE_PATHS="var/lib/docker
var/lib/containerd
var/lib/containers
var/lib/kubelet/pods
var/lib/lxc
var/lib/lxd
var/lib/incus
var/lib/machines
var/lib/buildkit
var/lib/rancher/k3s/agent/containerd
var/snap/lxd/common/lxd
var/snap/docker/common/var-lib-docker
home/*/.local/share/containers
home/*/.local/share/docker
home/*/.local/share/containerd"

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
# moves elsewhere: Docker's data-root (etc/docker/daemon.json) and the graphroot
# of Podman and CRI-O (etc/containers/storage.conf).
_container_store_configured() {
    local root="$1" v
    if [ -f "$root/etc/docker/daemon.json" ] && command -v jq >/dev/null 2>&1; then
        v="$(jq -r '."data-root" // empty | strings' "$root/etc/docker/daemon.json" 2>/dev/null | head -1)"
        [ -z "$v" ] || _container_store_rel "$v"
    fi
    if [ -f "$root/etc/containers/storage.conf" ]; then
        v="$(sed -n 's/^[[:space:]]*graphroot[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
            "$root/etc/containers/storage.conf" 2>/dev/null | head -1)"
        [ -z "$v" ] || _container_store_rel "$v"
    fi
}

# container_stores_present <root>: the stores under <root> that hold anything,
# one relative path per line, sorted. A store that is missing, empty or a
# symbolic link is not listed.
container_stores_present() {
    local root="${1%/}" pattern rel
    [ -n "$root" ] && [ -d "$root" ] || return 0
    {
        while IFS= read -r pattern; do
            [ -n "$pattern" ] || continue
            case "$pattern" in
                *'*'*)
                    # One "*" folder: expanded against the tree, not the shell's
                    # working folder.
                    local head="${pattern%%\**}" tail="${pattern#*\*}" d
                    [ -d "$root/${head%/}" ] || continue
                    for d in "$root/$head"*; do
                        [ -d "$d" ] && [ ! -L "$d" ] || continue
                        printf '%s\n' "${d#"$root"/}$tail"
                    done
                    ;;
                *) printf '%s\n' "$pattern" ;;
            esac
        done <<< "$CONTAINER_STORE_PATHS"
        _container_store_configured "$root"
    } | while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        [ -d "$root/$rel" ] && [ ! -L "$root/$rel" ] || continue
        [ -n "$(find "$root/$rel" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ] || continue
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
