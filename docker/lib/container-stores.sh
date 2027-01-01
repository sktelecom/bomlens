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
# scan, and a FIRMWARE scan for each root filesystem it reads, leaves them out
# (BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1, true or yes reads them,
# container_stores_included), says so in a warning (container_stores_warn) and
# records them in the SBOM as bomlens:excluded-container-stores.
#
# The paths are relative to the scan target, so a scan pointed at a store or
# at a folder inside one (an image layer) reads that folder as usual. A store
# reached through a symbolic link is listed at its real path inside the root
# (a relative link that climbs past the root stays at the root, as at /); one
# that loops, or that is the root, a top-level folder or
# holds the root's package database, is not left out, nor a store of a home
# folder whose real path leaves that home, nor a folder a link inside a store
# leads to outside it (see container_stores_present).
#
# Sourced by entrypoint.sh (ROOTFS), which works the list out once and
# exports it in BOMLENS_CONTAINER_STORES_EXCLUDED (one relative path per
# line). The steps that read the tree (syft, Trivy in os-licenses.sh,
# source-file-tree.sh, which the source snapshot follows, javafp.py and the
# components template in delivered-files.py) leave those paths out.
# scan-firmware.sh (FIRMWARE) works on its own copy of the unpacked image, so
# it moves each store out of that copy before any pass reads it, and records
# the paths itself.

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
containerd var/lib/rancher/rke2/agent/containerd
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

# _container_store_unclean <text>: true when <text> holds a control character
# (any byte [[:cntrl:]] matches in the C locale: tab, line break, carriage
# return, vertical tab, form feed, the separators 0x1c to 0x1e and the rest)
# or the UTF-8 form of U+0085, U+2028, U+2029 or U+FFFD, or is not valid
# UTF-8. The lists here are one path per line and their records
# tab-separated, and the Python steps that read the list could split on any
# of the separators, so no path, name or link target with one is used. syft and
# Trivy read an invalid byte as U+FFFD, so a pattern with either would match
# other names; and bash under a UTF-8 locale reads a line break after a
# stray lead byte as part of the character, joining two lines. Valid UTF-8
# beyond ASCII is allowed: home folders and paths are often named in the
# user's language, and refusing those would leave real stores in the scan.
# Bytes above U+10FFFF (a lead byte 0xf5 to 0xff, the old 5- and 6-byte
# forms among them, or 0xf4 followed by 0x90 to 0xbf) are refused here, since
# glibc's iconv lets them through and Go reads them as U+FFFD; iconv then
# checks the rest of the encoding (stray and truncated sequences, surrogates
# and overlong forms are refused). With no iconv, any byte outside ASCII is
# refused.
_container_store_unclean() {
    local LC_ALL=C
    case "$1" in
        *[[:cntrl:]]*|*$'\xc2\x85'*|*$'\xe2\x80\xa8'*|*$'\xe2\x80\xa9'*|*$'\xef\xbf\xbd'*) return 0 ;;
    esac
    # Printable ASCII only: nothing more to check.
    case "$1" in *[![:print:]]*) ;; *) return 1 ;; esac
    case "$1" in *[$'\xf5'-$'\xff']*|*$'\xf4'[$'\x90'-$'\xbf']*) return 0 ;; esac
    command -v iconv >/dev/null 2>&1 || return 0
    printf '%s' "$1" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1 || return 0
    return 1
}

# _container_store_rel <absolute path> <what it is>: the path relative to the
# root. Nothing for an empty path; nothing, with a warning naming <what it
# is>, for one that is not a plain absolute path below the root (relative,
# "/", or with "." or ".." parts).
_container_store_rel() {
    local p="$1" what="$2"
    [ -n "$p" ] || return 0
    if _container_store_unclean "$p"; then
        echo "[WARN] the $what holds a control character, a line separator or text that is not valid UTF-8, so it is not looked at as a container store." >&2
        return 0
    fi
    case "$p" in
        /*) case "$p/" in */../*|*/./*) p="" ;; esac ;;
        *) p="" ;;
    esac
    [ -z "$p" ] || p="$(printf '%s' "$p" | sed -e 's#//*#/#g' -e 's#^/##' -e 's#/$##')"
    if [ -z "$p" ]; then
        echo "[WARN] the $what ($1) is not a plain absolute path below the root, so it is not looked at as a container store." >&2
        return 0
    fi
    printf '%s\n' "$p"
}

# _container_store_resolve <root> <relative path>: the real path of <path>
# inside <root>, relative to it, every symbolic link on the way followed as if
# <root> were /: an absolute link target is taken under <root>, and a ".."
# at <root> stays at <root>, as the kernel does at / (contain-links.py points
# the links of a firmware copy the same way). Nothing (and status 1) when a
# link loops or has a target that is not clean. The folders need not exist.
# syft reads a store reached through a link at its real path, so that is the
# path to leave out.
_container_store_resolve() {
    local root="$1" rest="$2" cur="" part next target hops=0
    ! _container_store_unclean "$rest" || return 1
    while [ -n "$rest" ]; do
        case "$rest" in
            */*) part="${rest%%/*}" rest="${rest#*/}" ;;
            *) part="$rest" rest="" ;;
        esac
        case "$part" in
            ''|.) continue ;;
            ..)
                case "$cur" in */*) cur="${cur%/*}" ;; *) cur="" ;; esac
                continue ;;
        esac
        next="${cur:+$cur/}$part"
        if [ -L "$root/$next" ]; then
            hops=$((hops + 1))
            [ "$hops" -le 40 ] || return 1
            # Read whole: $(...) alone would drop line breaks at the end. A
            # caller that rewrote the links of its own copy of the tree
            # (scan-firmware.sh) gives each one's original target through
            # container_store_link_target, so the store is found as on the
            # device.
            # The hook prints the target as it is; readlink adds a line break.
            if declare -F container_store_link_target >/dev/null 2>&1 \
               && target="$(container_store_link_target "$root/$next" && printf x)"; then
                target="${target%x}"
            else
                target="$(readlink "$root/$next" 2>/dev/null && printf x)" || return 1
                target="${target%x}"; target="${target%$'\n'}"
            fi
            [ -n "$target" ] || return 1
            if _container_store_unclean "$target"; then
                echo "[WARN] /$next is not followed for container stores: its link target holds a control character, a line separator or text that is not valid UTF-8." >&2
                return 1
            fi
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

# _container_store_values <file> <keys>: the values a storage.conf gives the
# keys (an extended regular expression of key names), one per line.
_container_store_values() {
    sed -n -E 's/^[[:space:]]*('"$2"')[[:space:]]*=[[:space:]]*"([^"]*)".*/\2/p' "$1" 2>/dev/null
}

# _container_store_user_path <value> <home> <user> <uid>: a rootless storage
# path with $HOME, $USER and $UID (also as ${...}) expanded for one user;
# nothing, with a warning, when it needs a user or uid that is not known.
_container_store_user_path() {
    local v="$1" home="$2" user="$3" uid="$4"
    v="${v//\$\{HOME\}/"$home"}"; v="${v//\$HOME/"$home"}"
    case "$v" in
        *'$USER'*|*'${USER}'*|*'$UID'*|*'${UID}'*)
            if [ -z "$user" ] || [ -z "$uid" ]; then
                echo "[WARN] the rootless storage path $1 for $home names a user or uid that /etc/passwd does not give for that home, so it is not looked at as a container store." >&2
                return 0
            fi
            v="${v//\$\{USER\}/"$user"}"; v="${v//\$USER/"$user"}"
            v="${v//\$\{UID\}/"$uid"}"; v="${v//\$UID/"$uid"}" ;;
    esac
    printf '%s\n' "$v"
}

# _container_store_conf <root> <relative path>: the real path of a
# configuration file inside the root (see _container_store_resolve), or
# nothing when there is no such file.
_container_store_conf() {
    local real
    real="$(_container_store_resolve "$1" "$2")" || return 0
    [ -n "$real" ] && [ -f "$1/$real" ] && printf '%s\n' "$1/$real"
}

# _container_store_homes <root>: the home folders in the root, as
# "home/<name>" (dot-named ones too), one per line. A name with a line break
# or a tab is skipped, with a warning: the lists are one path per line.
_container_store_homes() {
    local root="$1" homereal h name
    homereal="$(_container_store_resolve "$root" home)" || return 0
    [ -n "$homereal" ] && [ -d "$root/$homereal" ] || return 0
    for h in "$root/$homereal"/* "$root/$homereal"/.[!.]* "$root/$homereal"/..?*; do
        [ -e "$h" ] || [ -L "$h" ] || continue
        name="${h##*/}"
        if _container_store_unclean "$name"; then
            echo "[WARN] a folder in /home is not looked at for container stores: its name holds a control character, a line separator or text that is not valid UTF-8." >&2
            continue
        fi
        printf 'home/%s\n' "$name"
    done
}

# _container_store_user_vars <value>: true when a storage path names $USER or
# $UID (also as ${...}).
_container_store_user_vars() {
    case "$1" in *'$USER'*|*'${USER}'*|*'$UID'*|*'${UID}'*) return 0 ;; esac
    return 1
}

# _container_store_owner <path> <homes>: the home a store path (relative to
# the root, as configured, before any link is followed) lies in: home/<name>
# for a path under a listed home, else "-".
_container_store_owner() {
    local rel="$1" home
    while IFS= read -r home; do
        [ -n "$home" ] || continue
        case "$rel/" in "$home"/?*) printf '%s\n' "$home"; return 0 ;; esac
    done <<< "$2"
    printf -- '-\n'
}

# _container_store_emit <layout> <owner> <literal> <path> <homes>: one line for
# container_stores_present, "<layout> TAB <owner> TAB <literal> TAB <path>". An
# owner of "-" is replaced by the home the path lies in, if any.
_container_store_emit() {
    local owner="$2"
    [ "$owner" != - ] || owner="$(_container_store_owner "$4" "$5")"
    printf '%s\t%s\t%s\t%s\n' "$1" "$owner" "$3" "$4"
}

# _container_store_configured <root> <homes>: the stores the root's
# configuration names (lines as _container_store_emit writes them): Docker's
# data-root (etc/docker/daemon.json), the graphroot of Podman and CRI-O
# (etc/containers/storage.conf, or root's own
# root/.config/containers/storage.conf), the system-wide
# rootless_storage_path for each user, and the graphroot or
# rootless_storage_path in a user's home/*/.config/containers/storage.conf.
# Each path is owned by the home it lies in as written, by the home its
# $HOME was expanded for, and by the user whose storage.conf names it; a path
# with $USER or $UID expanded must be read as written (literal 1).
_container_store_configured() {
    local root="$1" homes="$2" f v rel home sysrootless="" user uid owner lit
    f="$(_container_store_conf "$root" etc/docker/daemon.json)"
    if [ -n "$f" ] && command -v jq >/dev/null 2>&1; then
        # The value whole (-j, and the x keeps line breaks at the end), from a
        # file of exactly one JSON value; a NUL, which bash cannot hold, stops
        # it. Any failure is warned about and the setting not used.
        if v="$(jq -j -s 'if length != 1 then error("not one JSON value")
                          else .[0] | if type == "object" then (."data-root" // empty | strings) else empty end
                               | if contains("\u0000") then error("NUL") else . end end' "$f" 2>/dev/null && printf x)"; then
            v="${v%x}"
            rel="$(_container_store_rel "$v" "data-root in /etc/docker/daemon.json")"
            [ -z "$rel" ] || _container_store_emit docker - 0 "$rel" "$homes"
        else
            echo "[WARN] /etc/docker/daemon.json is not one JSON value, or its data-root holds a NUL, so its data-root is not looked at as a container store." >&2
        fi
    fi
    for v in etc/containers/storage.conf root/.config/containers/storage.conf; do
        f="$(_container_store_conf "$root" "$v")"
        [ -n "$f" ] || continue
        rel="$(_container_store_rel "$(_container_store_values "$f" graphroot | head -1)" "graphroot in /$v")"
        [ -z "$rel" ] || _container_store_emit containers - 0 "$rel" "$homes"
        [ "$v" != etc/containers/storage.conf ] || sysrootless="$(_container_store_values "$f" rootless_storage_path | head -1)"
    done
    while IFS= read -r home; do
        [ -n "$home" ] || continue
        # The user that has this home in etc/passwd, for $USER and $UID.
        user="" uid=""
        f="$(_container_store_conf "$root" etc/passwd)"
        if [ -n "$f" ]; then
            IFS=: read -r user uid < <(awk -F: -v h="/$home" '$6 == h { print $1 ":" $3; exit }' "$f" 2>/dev/null)
        fi
        if [ -n "$sysrootless" ]; then
            owner=-
            case "$sysrootless" in *'$HOME'*|*'${HOME}'*) owner="$home" ;; esac
            lit=0; ! _container_store_user_vars "$sysrootless" || lit=1
            v="$(_container_store_user_path "$sysrootless" "/$home" "$user" "$uid")"
            rel="$(_container_store_rel "$v" "rootless_storage_path in /etc/containers/storage.conf, for /$home")"
            [ -z "$rel" ] || _container_store_emit containers "$owner" "$lit" "$rel" "$homes"
        fi
        f="$(_container_store_conf "$root" "$home/.config/containers/storage.conf")"
        [ -n "$f" ] || continue
        while IFS= read -r v; do
            lit=0; ! _container_store_user_vars "$v" || lit=1
            v="$(_container_store_user_path "$v" "/$home" "$user" "$uid")"
            rel="$(_container_store_rel "$v" "storage path in /$home/.config/containers/storage.conf")"
            [ -z "$rel" ] || _container_store_emit containers "$home" "$lit" "$rel" "$homes"
        done < <(_container_store_values "$f" 'graphroot|rootless_storage_path')
    done <<< "$homes"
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
                        if _container_store_unclean "${name##*/}"; then
                            echo "[WARN] a folder in /${cur} is not looked at for container content: its name holds a control character, a line separator or text that is not valid UTF-8." >&2
                            continue
                        fi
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
# (see _container_store_content), one real path relative to <root> per line,
# sorted. Each path is resolved inside <root> first (_container_store_resolve),
# so a store that is a link, or sits under one, is listed at the path syft
# reads it from. Not listed, each with a warning on stderr:
#   - a store whose path loops or has a link target that is not clean;
#   - one that is the root, a top-level folder or holds the root's package
#     database (_container_store_unsafe);
#   - a store owned by a home (a rootless store, a configured path under
#     home/<name>, a path made with $HOME, or one in the user's own
#     storage.conf) whose real path is not inside that home;
#   - a path made with $USER or $UID whose real path is not the path as
#     written (a link on its way).
# A content folder that a link inside a store leads to elsewhere counts only
# when it lies in another listed store; otherwise it is named in a warning and
# read with the root, so a user cannot have a system folder left out.
container_stores_present() {
    local root="$1" line kind pattern homes
    # Bytes, the same in every step and every reader: the paths are checked
    # to be valid UTF-8 (_container_store_unclean), and read as bytes here.
    local -x LC_ALL=C
    [ -n "$root" ] && [ -d "$root" ] || return 0
    # "/" (the host itself) becomes "", so "$root/$rel" is "/$rel".
    while [ "${root%/}" != "$root" ]; do root="${root%/}"; done
    homes="$(_container_store_homes "$root")"
    {
        while IFS= read -r line; do
            kind="${line%% *}" pattern="${line#* }"
            [ -n "$pattern" ] || continue
            case "$pattern" in
                home/'*'/*)
                    local home
                    while IFS= read -r home; do
                        [ -n "$home" ] && printf '%s\t%s\t0\t%s\n' "$kind" "$home" "$home/${pattern#home/\*/}"
                    done <<< "$homes"
                    ;;
                *) printf '%s\t-\t0\t%s\n' "$kind" "$pattern" ;;
            esac
        done <<< "$CONTAINER_STORE_PATHS"
        _container_store_configured "$root" "$homes"
    } | _container_store_check "$root" | _container_store_accept | _container_store_outermost
}

# _container_store_check <root>: reads "<layout> TAB <owner> TAB <literal> TAB
# <path>" lines
# and writes, for each store that may be left out, "S TAB <path> TAB <real
# path> TAB <1 when it holds content of its own>", and for each content folder
# a link in it leads to outside it, "C TAB <path> TAB <real path> TAB <that
# folder>". Warns about the stores it refuses.
_container_store_check() {
    local root="$1" kind owner lit rel real ownerreal why content path inside
    local -a outside
    while IFS=$'\t' read -r kind owner lit rel; do
        [ -n "$rel" ] || continue
        # Only a link fails here: one that loops or has a target that is not
        # clean.
        if ! real="$(_container_store_resolve "$root" "$rel")"; then
            echo "[WARN] container store /$rel is not left out: a link on its path loops, or has a target with a control character, a line separator or text that is not valid UTF-8." >&2
            continue
        fi
        [ -d "$root/$real" ] || continue
        # A path made with a user's name or uid names that user's folder only
        # as written: a link on the way could lead anywhere.
        if [ "$lit" = 1 ] && [ "$real" != "$rel" ]; then
            echo "[WARN] container store /$rel is not left out: it is made from a user name or uid, and a link on its path leads to /$real." >&2
            continue
        fi
        if [ "$owner" != - ]; then
            ownerreal="$(_container_store_resolve "$root" "$owner")" || ownerreal=""
            # Inside the home, not the home itself; never for an empty home.
            case "$real/" in "$ownerreal"/?*) ;; *) ownerreal="" ;; esac
            if [ -z "$ownerreal" ]; then
                echo "[WARN] container store /$rel is not left out: its real path /$real is not inside /$owner." >&2
                continue
            fi
        fi
        content="$(_container_store_content "$root" "$real" "$kind")"
        [ -n "$content" ] || continue
        why="$(_container_store_unsafe "$real")"
        if [ -n "$why" ]; then
            echo "[WARN] container store /$rel is not left out: /$real: $why." >&2
            continue
        fi
        inside=0 outside=()
        while IFS= read -r path; do
            case "$path/" in "$real/"*) inside=1 ;; *) outside+=("$path") ;; esac
        done <<< "$content"
        printf 'S\t%s\t%s\t%s\n' "$rel" "$real" "$inside"
        for path in "${outside[@]}"; do printf 'C\t%s\t%s\t%s\n' "$rel" "$real" "$path"; done
    done
}

# _container_store_accept: reads _container_store_check's lines and writes the
# real path of each store left out: one that holds content of its own, or
# whose content a link leads to inside another such store. Every other
# content folder a link leads to is named in a warning and not left out.
_container_store_accept() {
    local tag rel real val a ok
    local -a s_rel=() s_real=() s_own=() c_rel=() c_real=() c_path=() accepted=()
    while IFS=$'\t' read -r tag rel real val; do
        case "$tag" in
            S) s_rel+=("$rel") s_real+=("$real") s_own+=("$val") ;;
            C) c_rel+=("$rel") c_real+=("$real") c_path+=("$val") ;;
        esac
    done
    local i j
    for i in "${!s_real[@]}"; do [ "${s_own[$i]}" = 1 ] && accepted+=("${s_real[$i]}"); done
    for j in "${!c_path[@]}"; do
        ok=0
        for a in "${accepted[@]}"; do
            case "${c_path[$j]}/" in "$a/"*) ok=1; break ;; esac
        done
        if [ "$ok" = 1 ]; then
            accepted+=("${c_real[$j]}")
        else
            echo "[WARN] /${c_path[$j]} is not left out: a link in container store /${c_rel[$j]} leads there, outside the store." >&2
        fi
    done
    [ "${#accepted[@]}" -eq 0 ] || printf '%s\n' "${accepted[@]}"
}

# _container_store_outermost: the paths on stdin, sorted, once each, without
# those inside another one listed (a graphroot inside var/lib/containers).
_container_store_outermost() {
    LC_ALL=C sort -u | awk '{ p[NR] = $0 } END {
        for (i = 1; i <= NR; i++) {
            inside = 0
            for (j = 1; j <= NR; j++)
                if (j != i && index(p[i], p[j] "/") == 1) { inside = 1; break }
            if (!inside) print p[i]
        }
    }' | LC_ALL=C sort
}

# container_stores_included: true when BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES
# asks to read the stores as part of the root (1, true or yes, in any case).
container_stores_included() {
    case "$(printf '%s' "${BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES:-}" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes) return 0 ;;
    esac
    return 1
}

# container_store_glob_escape <text>: <text> as a glob that matches only itself
# (syft's doublestar, Trivy's --skip-dirs and find -path: a backslash quotes
# the next character).
container_store_glob_escape() {
    printf '%s' "$1" | LC_ALL=C sed 's/[][\\*?{}]/\\&/g'
}

# container_store_syft_args: syft --exclude arguments for
# BOMLENS_CONTAINER_STORES_EXCLUDED, one per line.
container_store_syft_args() {
    local rel
    local -x LC_ALL=C
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        printf '%s\n' --exclude "./$(container_store_glob_escape "$rel")/**"
    done <<< "${BOMLENS_CONTAINER_STORES_EXCLUDED:-}"
}

# container_store_trivy_args <target>: Trivy --skip-dirs arguments, given under
# the target as the proc/sys/dev/run ones are, one per line. Trivy reads a
# --skip-dirs value as comma-separated values in CSV form, so a path with a
# comma or a double quote in it is given as one quoted CSV field ("a,b", a
# quote doubled), around the glob escape.
container_store_trivy_args() {
    local target="$1" rel v
    local -x LC_ALL=C
    while [ "${target%/}" != "$target" ]; do target="${target%/}"; done
    while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        v="$(container_store_glob_escape "$target/$rel")"
        case "$v" in *[,\"]*) v="\"${v//\"/\"\"}\"" ;; esac
        printf '%s\n' --skip-dirs "$v"
    done <<< "${BOMLENS_CONTAINER_STORES_EXCLUDED:-}"
}

# container_stores_joined: BOMLENS_CONTAINER_STORES_EXCLUDED as "a/, b/".
container_stores_joined() {
    local -x LC_ALL=C
    printf '%s\n' "${BOMLENS_CONTAINER_STORES_EXCLUDED:-}" | sed -e '/^$/d' -e 's#$#/#' | paste -sd, - | sed 's/,/, /g'
}

# container_stores_warn <stores> [<where>]: the warning for the stores found
# in a root filesystem (one relative path per line, as container_stores_present
# writes them): left out, or read as part of the root when
# container_stores_included. <where>, when given, names the root after "this
# root filesystem scan" (a firmware image can hold several). On stderr.
container_stores_warn() {
    local list where="" setting
    list="$(BOMLENS_CONTAINER_STORES_EXCLUDED="$1" container_stores_joined)"
    [ -n "$list" ] || return 0
    [ -z "${2:-}" ] || where=" ($2)"
    if container_stores_included; then
        setting="BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=$BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES"
        [ -z "${2:-}" ] || setting="$2; $setting"
        echo "[WARN] container stores read as part of this root filesystem ($setting): $list. Their packages are listed with this root's distro. To list what an image holds with its own distro, scan the image itself (--image) and combine the SBOMs with --merge." >&2
    else
        echo "[WARN] container stores left out of this root filesystem scan$where: $list. They hold container images, image layers or guest systems, not this root's own packages, so this SBOM does not list what is inside them. If the device ships those images, scan each image (--image) and combine the SBOMs with --merge, or set BOMLENS_ROOTFS_INCLUDE_CONTAINER_STORES=1 to read them as part of this root." >&2
    fi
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
