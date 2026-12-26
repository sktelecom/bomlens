# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Running a scan: the execution plan, stage 1, stage 2, and an image scan.

A source scan runs the containers the engine contract describes
(docs/reference/engine-contract.md, "Execution plan"):

1. MODE=PLAN, which writes bomlens-plan.json and is checked (plan.py).
2. Stage 1, the cdxgen language image the plan names, when the plan is
   supported. When it is killed (time limit, out of memory, cancelled), a
   restore run puts the source tree back.
3. Stage 2, the BomLens image in POSTPROCESS mode, whatever stage 1 did. It
   is told stage 1's exit code, whether it ran out of memory, and its log.
4. An ownership reset, when the backend asks for one.

Every container is removed before the next one starts, and before a function
here returns or raises. Errors never carry a workspace path: a failed file
operation is reported by its kind only.
"""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlsplit

from . import backend as b
from .errors import (BomLensError, ContainerStillRunning, ContractError, EngineError, EngineWroteNoResult, PlanRejected,
                     PolicyError, ScanCancelled, ScanTimedOut)
from .images import _split, check_image, image_target, require_allowed
from .manifest import (MANIFEST_NAME, ROLE_MATCH_REVIEW_CARRY, ROLE_MATCH_REVIEW_QUEUE, ROLE_MATCH_REVIEW_STATE,
                       ROLE_MATCH_REVIEW_VALIDATION, ROLE_SBOM_CYCLONEDX, ROLE_SBOM_CYCLONEDX_REVIEWED, ROLE_VENDORED_RAW,
                       CallerConfig, EngineResult, load_manifest, read_output)
from .masking import LogMasker, secret_values_from_docker_config, secret_values_from_settings, url_host_forms
from .plan import (CONFIG_REPORT_ROLES, PLAN_FILE, PLAN_FILES_DIR, PROXY_ENV_NAMES, SOURCE_MATCH_TARGET,
                   STAGE_PASSTHROUGH_ALLOWED, Plan, Stage, is_registry_env, load_plan)
from .policy import (IMAGE_SCAN_NAMES, RUNNER_OWNED, SCAN_OPTION_NAMES, STAGE2_SOURCE_MATCH_NAMES, RunnerPolicy,
                     SecretRef)

STAGE1_LOG_NAME = "bomlens-stage1.log"
# What stage 1 did with the caller's settings files (build-prep.sh writes it;
# the runner does for a stage 1 that never started). Stage 2 reads it into the
# manifest's caller_config.
STAGE1_CONFIG_NAME = "bomlens-stage1-config.json"
# How a backend's start_error says the volumes were not set up (kubernetes.py).
MOUNT_PROBLEM = "(mount problem:"
STAGE1_LOG_MAX = 2 * 1024 * 1024
LINE_MAX = 64 * 1024
LOG_BUDGET = 16 * 1024 * 1024
PLAN_FILE_MAX = 4 * 1024 * 1024
TRIVY_DB_TARGET = "/trivy-db"
GRYPE_DB_TARGET = "/grype-db"
EXTRA_CA_TARGET = "/bomlens-ca/extra.pem"
# Where an image scan mounts the caller's registry-auth file. syft and Trivy
# read config.json in the folder DOCKER_CONFIG names, so the name is fixed.
REGISTRY_AUTH_ROLE = "registry-auth"
REGISTRY_AUTH_TARGET = "/bomlens-settings/registry/config.json"
# The source match files of stage 2, where the CLI mounts them: the scan's
# decisions file (run_source_scan's match_decisions), mounted from the
# runner's checked copy, and the version index (SOURCE_STAGE2_ROLES).
MATCH_DECISIONS_TARGET = f"{SOURCE_MATCH_TARGET}/decisions.json"
MATCH_DECISIONS_COPY = "inputs/match-decisions.json"
MATCH_DECISIONS_MAX = 8 * 1024 * 1024
VERSION_INDEX_ROLE = "scanoss-version-index"
VERSION_INDEX_TARGET = f"{SOURCE_MATCH_TARGET}/versions.sqlite3"
EXIT_NOT_RUN = 127

_TRIVY_OFFLINE = {"TRIVY_SKIP_DB_UPDATE": "true", "TRIVY_SKIP_JAVA_DB_UPDATE": "true",
                  "TRIVY_OFFLINE_SCAN": "true", "TRIVY_NO_PROGRESS": "true"}
_SCAN_ID_RE = b.SCAN_ID_RE
_PROJECT_TOKEN_RE = re.compile(r"[^A-Za-z0-9._-]+")
_LEGACY_IPV4_RE = re.compile(r"[0-9a-fA-FxX.]{1,64}")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

OnLog = Callable[[str, str], None]
OnStage = Callable[[str], None]


# ---------------------------------------------------------------- helpers

def is_loopback_proxy(value: str) -> bool:
    """Whether a proxy address names the loopback interface (the container itself)."""
    text = value.strip()
    if "://" not in text:
        text = "http://" + text
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return False
    host = (host or "").rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _LEGACY_IPV4_RE.fullmatch(host):
            return False
        try:
            address = ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback or address.is_unspecified


def project_token(value: str, default: str) -> str:
    """PROJECT_NAME / PROJECT_VERSION reduced to what BomLens names files with."""
    token = _PROJECT_TOKEN_RE.sub("_", value or "").strip("._-")[:100] or default
    return f"{token}-project" if token in ("src", "app") else token


def write_new_file(path: Path, data: bytes) -> None:
    """Write data as a new regular file, never through what a container left there."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        mode = None
    if mode is not None:
        if stat.S_ISDIR(mode):
            shutil.rmtree(path)
        else:
            path.unlink()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def read_plan_file(plan_dir: Path, rel: str) -> bytes:
    """A file under plan_dir/bomlens-plan/, opened one component at a time.

    The plan container wrote that folder, so neither the folder nor the file
    may be a link (a link to the worker's own files would be copied into a
    container). rel is "bomlens-plan/<name>", as plan.py allows it.
    """
    folder, name = rel.split("/")
    if folder != PLAN_FILES_DIR:
        raise PlanRejected("a plan file is not under bomlens-plan/")
    base = dfd = fd = -1
    try:
        base = os.open(plan_dir, os.O_RDONLY | _DIRECTORY)
        dfd = os.open(folder, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=base)
        fd = os.open(name, os.O_RDONLY | _NOFOLLOW, dir_fd=dfd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PlanRejected("a plan file is not a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(PLAN_FILE_MAX + 1)
    except OSError:
        raise PlanRejected("a plan file is missing, or is a link") from None
    finally:
        for f in (fd, dfd, base):
            if f >= 0:
                os.close(f)
    if len(data) > PLAN_FILE_MAX:
        raise PlanRejected("a plan file is too large")
    return data


class _Log:
    """Feeds a container's output to the caller and keeps its last 2 MiB,
    each line masked first (masking.py)."""

    def __init__(self, on_log: OnLog | None, stage: str, mask: Callable[[str], str] | None = None):
        self.on_log, self.stage = on_log, stage
        self.mask = mask
        self.sent = 0
        self.tail = bytearray()

    def __call__(self, line: str) -> None:
        if self.mask is not None:
            line = self.mask(line)
        data = line.encode("utf-8", "replace")
        self.tail += data + b"\n"
        if len(self.tail) > STAGE1_LOG_MAX:
            del self.tail[: len(self.tail) - STAGE1_LOG_MAX]
            # From the next whole line: a cut line could start inside a
            # "***" or a character.
            start = self.tail.find(b"\n")
            if 0 <= start < len(self.tail) - 1:
                del self.tail[: start + 1]
        if self.on_log is None or self.sent >= LOG_BUDGET:
            return
        if len(data) > LINE_MAX:
            line = data[:LINE_MAX].decode("utf-8", "ignore")
        self.sent += min(len(data), LINE_MAX) + 1
        try:
            self.on_log(self.stage, line)
        except Exception:  # a caller's logging failure must not stop the scan
            pass


@dataclass
class StageRecord:
    container: str
    image: str
    started_at: str | None = None
    ended_at: str | None = None
    exit_code: int | None = None
    oom_killed: bool = False
    timed_out: bool = False
    cancelled: bool = False
    start_error: str | None = None
    evicted: str | None = None


@dataclass
class RunResult:
    mode: str
    output_dir: Path
    manifest: EngineResult | None
    plan_status: str | None = None
    plan_reason: str | None = None
    detected_ecosystem: str | None = None
    source_restored: bool | None = None
    stages: dict[str, StageRecord] = field(default_factory=dict)
    dropped_plan_env: tuple[str, ...] = ()
    # The sha256 of the match decisions file stage 2 was given (the runner's
    # checked copy); None when the scan had none. For a match review, the
    # decisions file the review read.
    match_decisions_sha256: str | None = None
    # A match review: its action, and the sha256 of the earlier decisions a
    # carry read; None otherwise.
    review_action: str | None = None
    previous_decisions_sha256: str | None = None

    @property
    def caller_config(self) -> CallerConfig | None:
        """What stage 1 did with each settings file in caller_mounts (for an
        image scan, what the engine did with registry-auth), from the
        manifest; None when no settings file was mounted, or for an engine
        before contract 1.5.0 (1.6.0 for an image scan)."""
        return self.manifest.caller_config if self.manifest else None

    @property
    def image_read_error(self) -> str | None:
        """For an image scan whose image could not be read, why:
        registry-auth-denied, registry-tls, registry-unreachable, image-not-found,
        archive-unreadable or read-failed (contract 1.6.0); None otherwise."""
        return self.manifest.image_read_error if self.manifest else None

    @property
    def contract_version(self) -> str | None:
        return self.manifest.contract_version if self.manifest else None

    @property
    def timed_out(self) -> bool:
        return any(s.timed_out for s in self.stages.values())

    @property
    def oom_killed(self) -> bool:
        return any(s.oom_killed for s in self.stages.values())

    def as_metadata(self) -> dict:
        return {
            "mode": self.mode,
            "contract_version": self.contract_version,
            "run_status": self.manifest.run_status if self.manifest else None,
            "plan_status": self.plan_status,
            "plan_reason": self.plan_reason,
            "detected_ecosystem": self.detected_ecosystem,
            "source_restored": self.source_restored,
            "stages": {k: vars(v).copy() for k, v in self.stages.items()},
            "caller_config": self.caller_config.as_dict() if self.caller_config else None,
            "image_read_error": self.image_read_error,
            "match_decisions_sha256": self.match_decisions_sha256,
            "review_action": self.review_action,
            "previous_decisions_sha256": self.previous_decisions_sha256,
        }


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _never() -> bool:
    return False


# ---------------------------------------------------------------- the runner

class _Scan:
    def __init__(self, policy: RunnerPolicy, backend: b.Backend, scan_id: str, scan_dir: Path,
                 on_log: OnLog | None, cancel: Callable[[], bool] | None, folder: str = "bomlens"):
        if not isinstance(scan_id, str) or not _SCAN_ID_RE.fullmatch(scan_id):
            raise PolicyError("scan id must be 1-32 lower-case letters, digits or '-'")
        self.policy, self.backend, self.scan_id = policy, backend, scan_id
        self.on_log = on_log
        self.cancel = cancel or _never
        self.root = Path(os.path.abspath(policy.workspace.local_root))
        self.scan_dir = self.confined(Path(scan_dir))
        # The runner's own folder in scan_dir, which prepare() replaces:
        # bomlens for a scan, bomlens-review for a match review.
        self.engine_dir = self.scan_dir / folder
        self.count = 0
        # Set when a container could not be made to stop: nothing else may be
        # started on the same files after that.
        self.stuck = False
        self.mask = _log_masker(policy, backend, self)

    def prepare(self) -> None:
        """Make the runner's folder in scan_dir fresh. Call after the backend removed leftovers."""
        self.fresh(self.engine_dir)

    # Paths ------------------------------------------------------------
    def confined(self, path: Path) -> Path:
        """path, which must sit under the workspace root with no link in it."""
        try:
            rel = Path(os.path.abspath(path)).relative_to(self.root)
        except ValueError:
            raise PolicyError("a scan folder is not in the workspace") from None
        current = self.root
        for part in rel.parts:
            current = current / part
            try:
                st = os.lstat(current)
            except OSError:
                raise PolicyError("a scan folder does not exist") from None
            if stat.S_ISLNK(st.st_mode):
                raise PolicyError("a scan folder contains a symbolic link")
        if not re.fullmatch(r"[A-Za-z0-9._/-]*", rel.as_posix() if rel.parts else ""):
            raise PolicyError("a scan folder path has characters the runner does not mount")
        return current

    def subpath(self, path: Path) -> str:
        rel = self.confined(path).relative_to(self.root)
        return rel.as_posix() if rel.parts else ""

    def fresh(self, path: Path) -> Path:
        try:
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                st = None
            if st is not None:
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    path.unlink()
                else:
                    shutil.rmtree(path)
            path.mkdir(mode=0o775)
        except OSError as exc:
            raise EngineError(f"a scan folder could not be prepared ({errno.errorcode.get(exc.errno, 'error')})") \
                from None
        return self.confined(path)

    def ws(self, path: Path, target: str, read_only: bool) -> b.MountSpec:
        return b.MountSpec(target, b.VOLUME_WORKSPACE, self.subpath(path), read_only)

    def trivy_mount(self) -> b.MountSpec | None:
        if self.policy.trivy_db is None:
            return None
        return b.MountSpec(TRIVY_DB_TARGET, b.VOLUME_TRIVY_DB, self.policy.trivy_db_subpath, True)

    def grype_mount(self) -> b.MountSpec | None:
        if self.policy.grype_db is None or not self.policy.deep_cve:
            return None
        return b.MountSpec(GRYPE_DB_TARGET, b.VOLUME_GRYPE_DB, self.policy.grype_db_subpath, True)

    # Env --------------------------------------------------------------
    def trust_extra_ca(self, mounts: list, env: dict) -> None:
        """Mount the policy's extra CA bundle read-only into a container that
        reaches the network, and point the engine at it."""
        if self.policy.extra_ca_file is not None:
            mounts.append(self.ws(Path(self.policy.extra_ca_file), EXTRA_CA_TARGET, True))
            env["BOMLENS_EXTRA_CA_CERTS"] = EXTRA_CA_TARGET

    def owner_env(self) -> dict[str, str]:
        if self.policy.uid is None:
            return {}
        return {"HOST_UID": str(self.policy.uid), "HOST_GID": str(self.policy.gid)}

    @staticmethod
    def caller_env(values: dict, allowed) -> dict:
        """The caller's values a container takes. RunnerPolicy already refused
        runner-owned and unknown names; this keeps what this container takes."""
        out = {}
        for name, value in values.items():
            if name in RUNNER_OWNED or name not in allowed:
                continue
            if name in PROXY_ENV_NAMES and name.lower() != "no_proxy" and isinstance(value, str) \
                    and is_loopback_proxy(value):
                continue
            out[name] = value
        return out

    @property
    def nonroot_user(self) -> str | None:
        if self.policy.uid is None:
            return None
        return f"{self.policy.uid}:{self.policy.gid}"

    # Containers -------------------------------------------------------
    def run(self, stage: str, component: str, image: str, *, user, entrypoint=None, args=(), workdir=None,
            env, mounts, network, read_only_root, root, timeout,
            cancel: Callable[[], bool] | None = None) -> tuple[b.ContainerOutcome, _Log, StageRecord]:
        """Run one container. The outcome may be cancelled; the caller decides."""
        if self.stuck:
            raise ContainerStillRunning("an earlier engine container is still running")
        cancel = self.cancel if cancel is None else cancel
        self.count += 1
        label = component.removeprefix("engine-")
        name = f"bomlens-{self.scan_id}-{self.count}-{label}"
        scratch = self.fresh(self.engine_dir / f"tmp-{self.count}-{label}")
        labels = dict(self.policy.labels)
        labels.update({b.LABEL_PART_OF: b.PART_OF, b.LABEL_COMPONENT: component, b.LABEL_SCAN: self.scan_id,
                       b.LABEL_NETWORK: network})
        spec = b.ContainerSpec(
            name=name, component=component, image=image, user=user, entrypoint=entrypoint, args=tuple(args),
            workdir=workdir, env=dict(env), mounts=tuple(m for m in mounts if m is not None), network=network,
            read_only_root=read_only_root, capabilities=tuple(self.policy.root_capabilities) if root else (),
            limits=self.policy.limits, timeout=timeout, labels=labels,
            scratch_subpath=self.subpath(scratch), pull_timeout=self.policy.timeouts.pull,
            mount_timeout=self.policy.timeouts.mount if any(
                m is not None and m.volume == b.VOLUME_SECRET for m in mounts) else None)
        log = _Log(self.on_log, stage, self.mask)
        record = StageRecord(container=name, image=image, started_at=_now())
        try:
            outcome = self.backend.run(spec, log, cancel)
        except ContainerStillRunning:
            self.stuck = True
            raise
        record.ended_at = _now()
        if outcome.start_error:
            # A platform message can quote what it was given (an image or env).
            outcome.start_error = self.mask(outcome.start_error)
        record.exit_code, record.oom_killed = outcome.exit_code, outcome.oom_killed
        record.timed_out, record.start_error = outcome.timed_out, outcome.start_error
        record.cancelled, record.evicted = outcome.cancelled, outcome.evicted
        return outcome, log, record

    def run_or_cancel(self, *args, **kw):
        if self.cancel():
            raise ScanCancelled("the scan was cancelled")
        outcome, log, record = self.run(*args, **kw)
        if outcome.cancelled:
            raise ScanCancelled("the scan was cancelled")
        return outcome, log, record


def _log_masker(policy: RunnerPolicy, backend: b.Backend, scan: "_Scan") -> LogMasker:
    """The masker for every container's output: the policy's values, the
    credentials in the settings files the caller mounted from the workspace,
    and, where the backend resolves them (Docker), the SecretRef values of
    stage 1's env. A Secret the platform mounts or injects (Kubernetes) is
    never seen here: list its value in log_mask_values."""
    values = list(policy.log_mask_values)
    paths = []
    for role, source in policy.caller_mounts.items():
        if role in CONFIG_REPORT_ROLES and isinstance(source, (str, os.PathLike)):
            try:
                paths.append(scan.confined(Path(source)))
            except PolicyError:
                continue
    values += secret_values_from_settings(paths)
    auth = policy.caller_mounts.get(REGISTRY_AUTH_ROLE)
    if isinstance(auth, (str, os.PathLike)):
        try:
            values += secret_values_from_docker_config(scan.confined(Path(auth)))
        except PolicyError:
            pass
    resolve = getattr(backend, "secret_for_masking", None)
    if callable(resolve):
        for env in (policy.stage1_env, policy.stage2_env, policy.image_env):
            for name, value in env.items():
                if not isinstance(value, SecretRef):
                    continue
                try:
                    secret = resolve(value)
                except Exception:  # the masker must not stop the scan
                    secret = None
                if isinstance(secret, str):
                    values.append(secret)
                    # The engine names the match service's host in its warnings.
                    if name == "SCANOSS_API_URL":
                        values += url_host_forms(secret)
    return LogMasker(values)


def _open_in_workspace(scan: "_Scan", path: Path) -> int:
    """A file under the workspace root, opened one component at a time with
    no link followed, as a descriptor of a regular file. Raises OSError, or
    PolicyError for a path outside the workspace."""
    rel = scan.confined(path).relative_to(scan.root)
    if not rel.parts:
        raise IsADirectoryError(errno.EISDIR, "not a file")
    fds = [os.open(scan.root, os.O_RDONLY | _DIRECTORY)]
    try:
        for part in rel.parts[:-1]:
            fds.append(os.open(part, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=fds[-1]))
        fd = os.open(rel.parts[-1], os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=fds[-1])
    finally:
        for f in fds:
            os.close(f)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise IsADirectoryError(errno.EISDIR, "not a regular file")
    return fd


def _read_match_decisions(scan: "_Scan", value: "str | os.PathLike | bytes",
                          what: str = "the match decisions", contents: bool = True) -> bytes:
    """The scan's match decisions, checked as far as the runner goes: a file
    must be a regular file under the workspace with no link in its path; the
    file or the bytes given must be at most 8 MiB of UTF-8 and a JSON array
    of objects (contents=False leaves that to the engine, which reports a
    file that is not one). What each decision means the engine checks. The bytes
    returned are the ones checked, and the copy stage 2 mounts is written
    from them, so a later change to the file reaches no container."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        data = bytes(value[: MATCH_DECISIONS_MAX + 1])
    elif isinstance(value, (str, os.PathLike)) and os.fspath(value):
        try:
            fd = _open_in_workspace(scan, Path(value))
            with os.fdopen(fd, "rb") as fh:
                if os.fstat(fh.fileno()).st_nlink != 1:
                    raise IsADirectoryError(errno.EMLINK, "a file with another name")
                data = fh.read(MATCH_DECISIONS_MAX + 1)
        except (OSError, PolicyError):
            raise PolicyError(f"{what} file is missing, a link, has another name (a hard link), outside "
                              "the workspace, or not a regular file") from None
    else:
        raise PolicyError(f"{what} are given as a workspace path or bytes")
    if len(data) > MATCH_DECISIONS_MAX:
        raise PolicyError(f"{what} file is over 8 MiB")
    if not contents:
        return data
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        doc = None
    if not isinstance(doc, list) or not all(isinstance(d, dict) for d in doc):
        raise PolicyError(f"{what} file is not a JSON array of objects")
    return data


def _hand_to_stage2_user(path: Path, uid: int, gid: Optional[int], what: str = "the decisions copy",
                         to: str = "the stage 2 user") -> None:
    """Give a file the runner wrote (mode 0600) to the user stage 2 runs as,
    so that user, and no other, reads it. Root reads it as it is, and so
    does the runner's own user. Changing the owner needs the runner to run
    as root; otherwise the scan is refused before any container starts."""
    if uid == 0 or uid == os.geteuid():
        return
    try:
        os.chown(path, uid, -1 if gid is None else gid, follow_symlinks=False)
    except PermissionError:
        raise PolicyError(f"{what} cannot be given to {to}: run the runner as root, or as the uid in the "
                          "policy, to pass match decisions") from None


def _file_identity(scan: "_Scan", path: Path) -> tuple[int, int, int, int, int]:
    """Device, inode, size, modification time and change time of a regular
    file under the workspace with one link (no other name can change it),
    opened with no link followed. A write moves the change time, which a
    program cannot set back. Raises OSError or PolicyError."""
    st = _file_stat(scan, path)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _file_stat(scan: "_Scan", path: Path) -> os.stat_result:
    """The stat of a regular file under the workspace that has one link."""
    fd = _open_in_workspace(scan, path)
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    if st.st_nlink != 1:
        raise IsADirectoryError(errno.EMLINK, "a file with another name")
    return st


def _readable_by(st: os.stat_result, uid: int | None, gid: int | None) -> bool:
    """Whether the file's mode lets the container user read it: root, the
    owner, the group, or anyone. Without a uid (the image's own user) only a
    file anyone can read counts. Supplementary groups are not known here."""
    if uid == 0:
        return True
    if uid is not None and st.st_uid == uid:
        return bool(st.st_mode & stat.S_IRUSR)
    if gid is not None and st.st_gid == gid:
        return bool(st.st_mode & stat.S_IRGRP)
    return bool(st.st_mode & stat.S_IROTH)


def _check_version_index(scan: "_Scan", path: Path, source: Path) -> tuple[Path, tuple]:
    """The caller's snippet version index, mounted as it is: a regular file
    under the workspace with no link in its path and no other name, that
    stage 2's user can read, outside the source tree, the scan's bomlens
    folder and every caller_mounts path of a stage 1 role (stage 1 runs as
    root and can write in them). Returns the path and the file's identity,
    which _recheck_version_index compares just before stage 2 is created."""
    from .plan import CALLER_ROLES
    try:
        st = _file_stat(scan, path)
    except (OSError, PolicyError):
        raise PolicyError(f"mount role {VERSION_INDEX_ROLE} is missing, a link, has another name (a hard link), "
                          "or is not a regular file") from None
    index = scan.confined(path)
    if _overlaps(index, source) or _overlaps(index, scan.engine_dir):
        raise PolicyError(f"mount role {VERSION_INDEX_ROLE} is in the source or the scan's bomlens folder")
    for role, other in scan.policy.caller_mounts.items():
        if role in CALLER_ROLES and isinstance(other, (str, os.PathLike)) \
                and _overlaps(index, Path(os.path.abspath(other))):
            raise PolicyError(f"mount role {VERSION_INDEX_ROLE} is in or holds the {role} mount")
    if not _readable_by(st, scan.policy.uid, scan.policy.gid):
        raise PolicyError(f"mount role {VERSION_INDEX_ROLE} cannot be read by the user stage 2 runs as")
    return index, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _recheck_version_index(scan: "_Scan", index: Path, identity: tuple) -> None:
    """The version index is mounted by path: refuse it when the file there is
    no longer the one checked (replaced, turned into a link, or changed)."""
    try:
        now = _file_identity(scan, index)
    except (OSError, PolicyError):
        now = None
    if now != identity:
        raise PolicyError(f"mount role {VERSION_INDEX_ROLE} changed during the scan")


def _config_roles(scan: "_Scan", s1: Stage | None) -> list[str]:
    """The settings roles the caller mounts into stage 1, in contract order."""
    mounted = {m.role for m in s1.mounts} if s1 is not None else set(CONFIG_REPORT_ROLES)
    return [r for r in CONFIG_REPORT_ROLES if r in scan.policy.caller_mounts and r in mounted]


def _write_unstarted_config(scan: "_Scan", out_dir: Path, roles: list[str], reason: str,
                            start_error: str | None = None) -> None:
    """The record for a stage 1 that never started: no settings file reached
    it. Stage 2 puts it in the manifest, and fails the run when required.
    When the platform gave stage 1 up as a mount problem, the roles mounted
    from a Secret read mount-problem: the Secret or its key is one of the
    causes to check."""
    if not roles:
        return
    secret_roles = set(scan.policy.secret_mount_roles) if start_error and MOUNT_PROBLEM in start_error else set()
    record = {"version": 1, "required": bool(scan.policy.require_caller_config),
              "entries": [{"role": r, "status": "not_mounted",
                           "reason": "mount-problem" if r in secret_roles else reason} for r in roles]}
    write_new_file(out_dir / STAGE1_CONFIG_NAME, (json.dumps(record) + "\n").encode())


def _check_required_config(result: RunResult, roles: list[str]) -> None:
    """With require_caller_config, a run the engine did not fail must report
    every settings role mounted as applied or not used. An engine before
    contract 1.5.0 reports nothing, and is refused here rather than read as a
    pass."""
    if not roles or result.manifest is None or result.manifest.run_status == "failed":
        return
    cc = result.caller_config
    reported = {e.role for e in cc.entries} if cc is not None else set()
    if cc is None or not cc.required or cc.not_applied or any(r not in reported for r in roles):
        raise ContractError("require_caller_config is set, and the engine did not fail the run although it "
                            "reported no settings file as applied for every role mounted")


def _stage_hook(on_stage: OnStage | None, name: str) -> None:
    if on_stage is not None:
        on_stage(name)


def _check_plan_images(plan: Plan, policy: RunnerPolicy) -> None:
    if not plan.supported:
        return
    s1 = plan.stage(1)
    require_allowed(check_image(s1.image, s1.image_digest), policy.stage1_allowed)
    s2 = plan.stage(2)
    want = policy.stage2_image
    if (s2.image, s2.image_digest) != (want.ref, want.digest):
        raise PlanRejected("stage 2 image is not the configured engine image")


def _overlaps(a: Path, b_: Path) -> bool:
    return a == b_ or a in b_.parents or b_ in a.parents


def _wrap_os_errors(fn):
    """A failed file operation is reported without its path."""
    def wrapper(*args, **kw):
        try:
            return fn(*args, **kw)
        except OSError as exc:
            raise EngineError(f"a workspace file operation failed ({errno.errorcode.get(exc.errno, 'error')})") \
                from None
    wrapper.__name__, wrapper.__doc__ = fn.__name__, fn.__doc__
    return wrapper


@_wrap_os_errors
def run_source_scan(policy: RunnerPolicy, backend: b.Backend, *, scan_id: str, project: str, version: str,
                    scan_dir: Path, source: Path, fetch_license: bool = True,
                    match_decisions: "str | os.PathLike | bytes | None" = None,
                    on_stage: OnStage | None = None, on_log: OnLog | None = None,
                    cancel: Callable[[], bool] | None = None) -> RunResult:
    """Scan a source tree. Returns once every container has been removed.

    match_decisions is the decisions file of an earlier match review, for the
    source match (IDENTIFY_VENDORED=true): a path under the workspace or the
    file's bytes. The runner checks it and gives stage 2 a copy.

    on_stage is called with "prep", "cdxgen" and "postprocess" before each
    step; raising ScanCancelled from it (or cancel() turning true) stops the
    scan. on_log gets (stage, line) for every line a container prints.
    """
    secret_roles = policy.secret_mount_roles
    if secret_roles and not getattr(backend, "secret_mounts", False):
        raise PolicyError(f"mount role {secret_roles[0]} comes from a Kubernetes Secret, which this backend "
                          "does not mount; give a workspace path for it")
    backend.preflight()
    scan = _Scan(policy, backend, scan_id, scan_dir, on_log, cancel)
    source = scan.confined(Path(source))
    if not source.is_dir():
        raise PolicyError("the source is not a folder")
    if _overlaps(source, scan.engine_dir):
        raise PolicyError("the source and the scan's bomlens folder overlap")
    decisions = index = index_identity = None
    if match_decisions is not None:
        if not policy.source_match:
            raise PolicyError("match_decisions is for the source match; set IDENTIFY_VENDORED=true in stage2_env")
        # The copy is readable by its owner only, and the owner must be the
        # user stage 2 runs as: without uid that is the image's own user,
        # which the runner does not know (an image scan needs uid too).
        if policy.uid is None:
            raise PolicyError("match_decisions needs uid and gid in the policy: stage 2 reads the decisions copy as "
                              "that user")
        decisions = _read_match_decisions(scan, match_decisions)
    if policy.source_match and VERSION_INDEX_ROLE in policy.caller_mounts:
        index, index_identity = _check_version_index(scan, Path(policy.caller_mounts[VERSION_INDEX_ROLE]), source)
    backend.remove_leftovers(scan_id)
    scan.prepare()
    decisions_copy = None
    if decisions is not None:
        decisions_copy = scan.fresh(scan.engine_dir / "inputs") / Path(MATCH_DECISIONS_COPY).name
        write_new_file(decisions_copy, decisions)
        _hand_to_stage2_user(decisions_copy, policy.uid, policy.gid)
        result_sha = hashlib.sha256(decisions).hexdigest()
    else:
        result_sha = None
    name, ver = project_token(project, "project"), project_token(version, "0")
    owner = scan.owner_env()
    result = RunResult("source", scan.engine_dir / "out", None, match_decisions_sha256=result_sha)
    s2_image = policy.stage2_image
    try:
        # 1. The execution plan -------------------------------------------
        _stage_hook(on_stage, "prep")
        plan_dir = scan.fresh(scan.engine_dir / "plan")
        env = {"MODE": "PLAN", "PROJECT_NAME": name, "PROJECT_VERSION": ver, "HOST_OUTPUT_DIR": "/host-output",
               "FETCH_LICENSE": "true" if fetch_license else "false",
               "BOMLENS_IMAGE_REF": s2_image.ref, "BOMLENS_IMAGE_DIGEST": s2_image.digest, **owner}
        if policy.stage1_image_prefix:
            env["CDXGEN_IMAGE_PREFIX"] = policy.stage1_image_prefix
        env.update(scan.caller_env(policy.plan_build_prep_env, set(policy.plan_build_prep_env)))
        cdx = policy.stage2_env.get("CYCLONEDX_SPEC_VERSION")
        if isinstance(cdx, str):
            env["CYCLONEDX_SPEC_VERSION"] = cdx
        outcome, _, rec = scan.run_or_cancel(
            "prep", "engine-plan", policy.images.engine.run_ref, user=scan.nonroot_user, workdir="/host-output",
            env=env, mounts=[scan.ws(source, "/src", True), scan.ws(plan_dir, "/host-output", False)],
            network=b.NETWORK_NONE, read_only_root=policy.read_only_root, root=False,
            timeout=policy.timeouts.plan)
        result.stages["plan"] = rec
        if outcome.start_error:
            raise EngineError(f"the engine image could not be started ({outcome.start_error})")
        if outcome.timed_out or outcome.exit_code not in (0, 3):
            raise EngineError(f"MODE=PLAN exited {outcome.exit_code}"
                              f"{' after its time limit' if outcome.timed_out else ''}")
        plan = load_plan(plan_dir)
        _check_plan_images(plan, policy)
        result.plan_status, result.plan_reason = plan.status, plan.reason
        result.detected_ecosystem, result.dropped_plan_env = plan.detected_ecosystem, plan.dropped_env

        out_dir = scan.fresh(scan.engine_dir / "out")
        result.output_dir = out_dir
        # The checked plan and its files go into the output folder for stage
        # 2, which reads them for the input fingerprint. Stage 1 mounts its
        # copies from a folder no container writes.
        files_dir = scan.fresh(scan.engine_dir / "plan-files")
        write_new_file(out_dir / PLAN_FILE, _read_plan_json(plan_dir))
        if plan.supported:
            (out_dir / PLAN_FILES_DIR).mkdir()
            (files_dir / PLAN_FILES_DIR).mkdir()
            for m in plan.stage(1).mounts:
                if m.role == "plan-file":
                    data = read_plan_file(plan_dir, m.source)
                    write_new_file(files_dir / m.source, data)
                    write_new_file(out_dir / m.source, data)

        # 2. Stage 1 -------------------------------------------------------
        s1_exit, s1_oom, s1_reason = EXIT_NOT_RUN, False, None
        if plan.supported:
            _stage_hook(on_stage, "cdxgen")
            s1_exit, s1_oom, s1_reason = _run_stage1(scan, plan.stage(1), source, out_dir, files_dir, name, ver,
                                          fetch_license, owner, result)
        else:
            write_new_file(out_dir / STAGE1_LOG_NAME,
                           f"stage 1 did not run: the execution plan is unsupported "
                           f"({plan.reason or 'no reason given'})\n".encode())
            _write_unstarted_config(scan, out_dir, _config_roles(scan, None), "plan-unsupported")

        # 3. Stage 2 -------------------------------------------------------
        _stage_hook(on_stage, "postprocess")
        s2_src, s2_out = "/src", "/host-output"
        env2: dict = {}
        if plan.supported:
            s2 = plan.stage(2)
            s2_src, s2_out = s2.mount("source").target, s2.mount("output").target
            env2.update(s2.env)
            allowed2 = set(s2.env_passthrough)
        else:
            allowed2 = set(STAGE_PASSTHROUGH_ALLOWED[2])
            env2["SECURITY_ENRICH"] = "false"
        env2.setdefault("GENERATE_SECURITY", "true")
        env2.update(scan.caller_env(dict(policy.stage2_env), allowed2 | SCAN_OPTION_NAMES | STAGE2_SOURCE_MATCH_NAMES))
        env2.update({"MODE": "POSTPROCESS", "BOMLENS_RUN_INPUT": plan.output_file, "HOST_OUTPUT_DIR": s2_out,
                     "UPLOAD_ENABLED": "false", "PROJECT_NAME": name, "PROJECT_VERSION": ver,
                     "BOMLENS_STAGE1_EXIT": str(s1_exit), "BOMLENS_STAGE1_OOM": "true" if s1_oom else "false",
                     "BOMLENS_STAGE1_LOG": STAGE1_LOG_NAME, "BOMLENS_IMAGE_REF": s2_image.ref,
                     "BOMLENS_IMAGE_DIGEST": s2_image.digest,
                     "DEEP_LICENSE": "true" if policy.deep_license else "false",
                     "DEEP_CVE": "true" if policy.deep_cve else "false", **owner})
        if s1_reason:
            env2["BOMLENS_STAGE1_REASON"] = s1_reason
        # Stage 2 decides required itself and does not trust the record stage 1
        # wrote for it: the same two settings as for stage 1.
        config_roles = _config_roles(scan, plan.stage(1) if plan.supported else None)
        if config_roles:
            env2["BOMLENS_CALLER_CONFIG_ROLES"] = " ".join(config_roles)
        if policy.require_caller_config and config_roles:
            env2["BOMLENS_REQUIRE_CALLER_CONFIG"] = "true"
        if policy.trivy_db is not None:
            env2.update({"TRIVY_CACHE_DIR": TRIVY_DB_TARGET, **_TRIVY_OFFLINE})
        if scan.grype_mount() is not None:
            env2["GRYPE_DB_CACHE_DIR"] = GRYPE_DB_TARGET
        mounts2 = [scan.ws(source, s2_src, True), scan.ws(out_dir, s2_out, False), scan.trivy_mount(),
                   scan.grype_mount()]
        scan.trust_extra_ca(mounts2, env2)
        # The source match files, read-only: the decisions from the checked
        # copy, the version index as it is.
        if decisions_copy is not None:
            mounts2.append(scan.ws(decisions_copy, MATCH_DECISIONS_TARGET, True))
            env2["SCANOSS_DECISIONS"] = MATCH_DECISIONS_TARGET
        if index is not None:
            _recheck_version_index(scan, index, index_identity)
            mounts2.append(scan.ws(index, VERSION_INDEX_TARGET, True))
            env2["SCANOSS_VERSION_INDEX"] = VERSION_INDEX_TARGET
        outcome, _, rec = scan.run_or_cancel(
            "postprocess", "engine-stage2", s2_image.run_ref, user=scan.nonroot_user, workdir=s2_out, env=env2,
            mounts=mounts2,
            network=b.NETWORK_EGRESS if policy.stage2_network else b.NETWORK_NONE,
            read_only_root=policy.read_only_root, root=False, timeout=policy.timeouts.stage2)
        result.stages["stage2"] = rec
        result.manifest = _require_result(out_dir, outcome, "stage 2")
        _check_match_decisions(result)
        if policy.require_caller_config:
            _check_required_config(result, config_roles)
        return result
    finally:
        _reset_ownership(scan, source)


def _contract_at_least(version: str | None, want: tuple[int, int]) -> bool:
    m = re.fullmatch(r"(\d+)\.(\d+)(?:\.\d+)?(?:[-+].*)?", version or "")
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= want


def _check_match_decisions(result: RunResult) -> None:
    """The decisions file the runner gave stage 2 must be the one the engine
    reports on the vendored step (contract 1.7.0). From 1.7.0 on, a vendored
    step that is ok must report it, and as applied: an engine that says
    nothing about the file, or did not apply it, is not read as a pass."""
    if result.manifest is None or result.match_decisions_sha256 is None:
        return
    reporting = _contract_at_least(result.manifest.contract_version, (1, 7))
    for step in result.manifest.steps:
        if step.id != "vendored":
            continue
        if step.match_decisions_sha256 is None:
            if reporting and step.status == "ok":
                raise ContractError("the engine ran the source match and did not report the match decisions file "
                                    "the runner gave it")
            continue
        if step.match_decisions_sha256 != result.match_decisions_sha256:
            raise ContractError("the engine reports another match decisions file than the one the runner gave it")
        if step.status == "ok" and step.match_decisions_applied is not True:
            raise ContractError("the engine reports the source match as ok without applying the match decisions file")


def _read_plan_json(plan_dir: Path) -> bytes:
    """The plan load_plan checked (the plan container has ended)."""
    from .plan import MAX_PLAN_BYTES
    try:
        fd = os.open(plan_dir / PLAN_FILE, os.O_RDONLY | _NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(MAX_PLAN_BYTES + 1)
    except OSError:
        raise PlanRejected("the execution plan cannot be read") from None
    if len(data) > MAX_PLAN_BYTES:
        raise PlanRejected("the execution plan is too large")
    return data


def _run_stage1(scan: _Scan, s1: Stage, source: Path, out_dir: Path, files_dir: Path, name: str, ver: str,
                fetch_license: bool, owner: dict, result: RunResult) -> tuple[int, bool, str | None]:
    """Run stage 1 (and its restore when it was killed). Returns its exit code,
    out-of-memory state and, when the platform evicted it, the reason stage 2
    records (disk-space or oom; None when the log is to tell); a stage 1 that
    could not start is exit 127, which stage 2 reads as cdxgen-unavailable."""
    policy = scan.policy
    if scan.cancel():
        raise ScanCancelled("the scan was cancelled")
    guard_dir = scan.fresh(scan.engine_dir / "guard-state")
    mounts = _stage1_mounts(scan, s1, source, out_dir, files_dir, guard_dir)
    env1 = dict(s1.env)
    env1.update({"PROJECT_NAME": name, "PROJECT_VERSION": ver, "FETCH_LICENSE": "true" if fetch_license else "false"})
    env1.update(scan.caller_env(
        dict(policy.stage1_env), set(s1.env_passthrough) | {k for k in policy.stage1_env if is_registry_env(k)}))
    env1.update({k: v for k, v in owner.items() if k in s1.env_passthrough})
    scan.trust_extra_ca(mounts, env1)
    if s1.mount("guard-state"):
        env1["BOMLENS_GUARD_ID"] = f"bomlens-{scan.scan_id}"
    # The settings files mounted, so stage 1 reports one it cannot find, and
    # whether one it cannot apply stops it.
    roles = _config_roles(scan, s1)
    if roles:
        env1["BOMLENS_CALLER_CONFIG_ROLES"] = " ".join(roles)
    if policy.require_caller_config and roles:
        env1["BOMLENS_REQUIRE_CALLER_CONFIG"] = "true"
    image1 = f"{_split(s1.image)[0]}@{s1.image_digest}"
    run1 = dict(user=s1.user, entrypoint=s1.entrypoint, args=s1.args, workdir=s1.workdir, mounts=mounts,
                read_only_root=policy.stage1_read_only_root, root=s1.user is None or s1.user.split(":")[0] == "0")
    try:
        outcome, log1, rec = scan.run("cdxgen", "engine-stage1", image1, env=env1,
                                      network=b.NETWORK_EGRESS if s1.network_required else b.NETWORK_NONE,
                                      timeout=policy.timeouts.stage1, **run1)
    except ContainerStillRunning:
        raise
    except EngineError as exc:
        # The Job could not even be created: stage 2 still runs, on no SBOM.
        why = scan.mask(str(exc))
        write_new_file(out_dir / STAGE1_LOG_NAME, f"stage 1 did not start: {why}\n".encode())
        _write_unstarted_config(scan, out_dir, roles, "stage1-not-started", why)
        result.stages["stage1"] = StageRecord(container="", image=image1, start_error=why)
        return EXIT_NOT_RUN, False, None
    result.stages["stage1"] = rec
    if outcome.start_error:
        # scan.run masked it.
        write_new_file(out_dir / STAGE1_LOG_NAME, f"stage 1 did not start: {outcome.start_error}\n".encode())
        _write_unstarted_config(scan, out_dir, roles, "stage1-not-started", outcome.start_error)
        return EXIT_NOT_RUN, False, None
    tail = bytes(log1.tail)
    if outcome.evicted:
        tail += f"[bomlens-runner] stage 1 was evicted by the platform: {outcome.evicted}\n".encode()
    write_new_file(out_dir / STAGE1_LOG_NAME, tail)
    killed = outcome.killed or (outcome.cancelled and outcome.started)
    if killed and s1.mount("guard-state"):
        result.source_restored = _restore(scan, image1, run1, env1, result)
    if outcome.cancelled:
        raise ScanCancelled("the scan was cancelled")
    code = outcome.exit_code if outcome.exit_code is not None else 137
    return code, outcome.oom_killed, _eviction_reason(outcome.evicted)


def _eviction_reason(message: str | None) -> str | None:
    """The stage 1 failure reason an eviction message names: disk-space for
    ephemeral storage (an emptyDir or the container's local storage over its
    limit, or the node short of it), oom for memory; None for any other."""
    if not message:
        return None
    text = message.lower()
    if "ephemeral" in text or "emptydir" in text or "storage" in text or "disk" in text:
        return "disk-space"
    if "memory" in text:
        return "oom"
    return None


def _stage1_mounts(scan: _Scan, s1: Stage, source: Path, out_dir: Path, files_dir: Path,
                   guard_dir: Path) -> list[b.MountSpec]:
    mounts = []
    for m in s1.mounts:
        if m.role == "source":
            mounts.append(scan.ws(source, m.target, m.read_only))
        elif m.role == "output":
            mounts.append(scan.ws(out_dir, m.target, False))
        elif m.role == "plan-file":
            mounts.append(scan.ws(files_dir / m.source, m.target, True))
        elif m.role == "guard-state":
            mounts.append(scan.ws(guard_dir, m.target, False))
        elif m.role in scan.policy.caller_mounts:
            source = scan.policy.caller_mounts[m.role]
            if isinstance(source, SecretRef):
                # RunnerPolicy took a Secret only for a one-file settings
                # role, which the plan check keeps read-only.
                mounts.append(b.MountSpec.from_secret(m.target, source, m.role))
            else:
                mounts.append(scan.ws(Path(source), m.target, m.read_only))
    return mounts


def _restore(scan: _Scan, image: str, run1: dict, env1: dict, result: RunResult) -> bool:
    """Put the source back after a killed stage 1. Runs even when the scan was
    cancelled: a cancelled scan must not leave the tree changed."""
    env = dict(env1, BOMLENS_GUARD_RESTORE_ONLY="1")
    # The restore applies no settings file, so it reports and enforces none.
    env.pop("BOMLENS_CALLER_CONFIG_ROLES", None)
    env.pop("BOMLENS_REQUIRE_CALLER_CONFIG", None)
    # The restore reads no settings file: a Secret key is not mounted into it.
    run1 = dict(run1, mounts=[m for m in run1["mounts"] if m.volume != b.VOLUME_SECRET])
    try:
        outcome, _, rec = scan.run("cdxgen", "engine-restore", image, env=env, network=b.NETWORK_NONE,
                                   timeout=scan.policy.timeouts.restore, cancel=_never, **run1)
    except ContainerStillRunning:
        raise
    except BomLensError:
        return False
    result.stages["restore"] = rec
    return outcome.exit_code == 0 and not outcome.timed_out


def _reset_ownership(scan: _Scan, source: Path) -> None:
    policy = scan.policy
    if scan.stuck or not getattr(scan.backend, "reset_ownership", False) or not policy.uid:
        return
    if not os.path.isdir(scan.engine_dir):
        return
    script = f"chown -R -h {policy.uid}:{policy.gid} /w/engine /w/source 2>/dev/null; exit 0"
    try:
        scan.run("chown", "engine-chown", policy.images.engine.run_ref, user="0:0", entrypoint=("sh",),
                 args=("-c", script), env={}, mounts=[scan.ws(scan.engine_dir, "/w/engine", False),
                                                       scan.ws(source, "/w/source", False)],
                 network=b.NETWORK_NONE, read_only_root=True, root=True, timeout=policy.timeouts.chown,
                 cancel=_never)
    except ContainerStillRunning:
        raise
    except BomLensError:
        pass


def _require_result(out_dir: Path, outcome: b.ContainerOutcome, what: str) -> EngineResult:
    if not os.path.lexists(out_dir / MANIFEST_NAME):
        if outcome.start_error:
            why = f"could not start ({outcome.start_error})"
        elif outcome.timed_out:
            why = "was stopped at its time limit"
        elif outcome.oom_killed:
            why = "ran out of memory"
        else:
            why = f"exited {outcome.exit_code}"
        raise EngineWroteNoResult(f"{what} {why} without writing a result manifest")
    return load_manifest(out_dir)


@_wrap_os_errors
def run_image_scan(policy: RunnerPolicy, backend: b.Backend, *, scan_id: str, target: str, project: str,
                   version: str, scan_dir: Path, on_log: OnLog | None = None,
                   cancel: Callable[[], bool] | None = None) -> RunResult:
    """Scan a container image from its registry (MODE=IMAGE), one container."""
    ref = image_target(target)
    if not policy.uid:
        raise PolicyError("an image scan runs as a non-root uid; set uid and gid")
    auth = policy.caller_mounts.get(REGISTRY_AUTH_ROLE)
    if isinstance(auth, SecretRef):
        if not getattr(backend, "secret_mounts", False):
            raise PolicyError(f"mount role {REGISTRY_AUTH_ROLE} comes from a Kubernetes Secret, which this backend "
                              "does not mount; give a workspace path for it")
        # The kubelet writes a Secret file for root, and for the Pod's
        # fsGroup when there is one; the image scan runs as uid.
        if not getattr(backend, "secret_group_read", False):
            raise PolicyError(f"mount role {REGISTRY_AUTH_ROLE} comes from a Kubernetes Secret, which the image scan "
                              "(a non-root uid) can read only through the Pod's fsGroup; set fs_group")
    backend.preflight()
    scan = _Scan(policy, backend, scan_id, scan_dir, on_log, cancel)
    backend.remove_leftovers(scan_id)
    scan.prepare()
    out_dir = scan.fresh(scan.engine_dir / "out")
    result = RunResult("image", out_dir, None)
    env = {"GENERATE_SECURITY": "true", "SECURITY_ENRICH": "false"}
    env.update(scan.caller_env(dict(policy.image_env), IMAGE_SCAN_NAMES))
    mounts = [scan.ws(out_dir, "/host-output", False), scan.trivy_mount()]
    scan.trust_extra_ca(mounts, env)
    env.update({"MODE": "IMAGE", "TARGET_IMAGE": ref, "PROJECT_NAME": project_token(project, "project"),
                "PROJECT_VERSION": project_token(version, "0"), "HOST_OUTPUT_DIR": "/host-output",
                "UPLOAD_ENABLED": "false", "DEEP_LICENSE": "false",
                "BOMLENS_IMAGE_REF": policy.images.engine.ref, "BOMLENS_IMAGE_DIGEST": policy.images.engine.digest,
                **scan.owner_env()})
    if policy.trivy_db is not None:
        env.update({"TRIVY_CACHE_DIR": TRIVY_DB_TARGET, **_TRIVY_OFFLINE})
    # The registry credentials: a file mounted read-only, never a value in
    # the env. The engine checks it, gives its folder to syft and Trivy as
    # DOCKER_CONFIG for their reads of the image only, and reports it in
    # caller_config.
    if auth is not None:
        mounts.append(b.MountSpec.from_secret(REGISTRY_AUTH_TARGET, auth, REGISTRY_AUTH_ROLE)
                      if isinstance(auth, SecretRef) else scan.ws(Path(auth), REGISTRY_AUTH_TARGET, True))
        env["BOMLENS_REGISTRY_AUTH_FILE"] = REGISTRY_AUTH_TARGET
        if policy.require_caller_config:
            env["BOMLENS_REQUIRE_CALLER_CONFIG"] = "true"
    outcome, _, rec = scan.run_or_cancel(
        "trivy", "engine-image", policy.images.engine.run_ref, user=scan.nonroot_user, workdir="/host-output",
        env=env, mounts=mounts,
        network=b.NETWORK_EGRESS, read_only_root=policy.read_only_root, root=False, timeout=policy.timeouts.image)
    result.stages["image"] = rec
    if outcome.timed_out:
        raise ScanTimedOut("the image scan stopped at its time limit")
    result.manifest = _require_result(out_dir, outcome, "MODE=IMAGE")
    if policy.require_caller_config and auth is not None:
        _check_required_config(result, [REGISTRY_AUTH_ROLE])
    return result


# ---------------------------------------------------------------- match review

REVIEW_ACTIONS = ("apply", "state", "validate", "carry")
# The runner's folder in scan_dir for a review, beside the scan's own
# bomlens/: a review never replaces the result it reads.
REVIEW_FOLDER = "bomlens-review"
REVIEW_INPUT_TARGET = "/review-in"
REVIEW_OUTPUT_TARGET = "/host-output"
# What each action writes (the step is match-<action>).
REVIEW_OUTPUT_ROLES = {"apply": ROLE_SBOM_CYCLONEDX_REVIEWED, "state": ROLE_MATCH_REVIEW_STATE,
                       "validate": ROLE_MATCH_REVIEW_VALIDATION, "carry": ROLE_MATCH_REVIEW_CARRY}
# The scan's outputs a review reads, by role: the fixed name the engine reads
# it under, the end of its name in the scan, and which actions need it
# (validate takes the queue when the scan kept one).
_REVIEW_INPUTS = (
    (ROLE_SBOM_CYCLONEDX, "bom.json", "_bom.json", ("apply",)),
    (ROLE_VENDORED_RAW, "vendored_raw.json", "_vendored_raw.json", ("apply",)),
    (ROLE_MATCH_REVIEW_QUEUE, "vendored_review.json", "_vendored_review.json", ("state", "carry")),
)
_REVIEW_PREFIX_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}")
_CARRY_SOURCE_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,200}")


def _review_prefix(result: EngineResult) -> str:
    """The prefix of the scan's output names (demo_1.0 of demo_1.0_bom.json),
    which the review's outputs share. It is taken from the first of the
    review's inputs the scan wrote, and every other one must be named with
    it: a manifest that gives a role another file is refused."""
    prefix = None
    for role, _, suffix, _ in _REVIEW_INPUTS:
        out = result.output(role)
        if out is None:
            continue
        if prefix is None and out.path.endswith(suffix):
            prefix = out.path[: -len(suffix)]
            if not _REVIEW_PREFIX_RE.fullmatch(prefix):
                prefix = None
        if prefix is None or out.path != prefix + suffix:
            raise ContractError(f"the scan's result names its {role} output other than <name>{suffix} with the "
                                "name of its other outputs")
    if prefix is None:
        raise ContractError("the scan's result names no output the review can take the file name prefix from")
    return prefix


def _review_root(scan: "_Scan") -> None:
    """Make scan_dir/bomlens-review/, which holds a folder per review, if it
    is not there; one that is a link or not a folder is refused."""
    root = scan.scan_dir / REVIEW_FOLDER
    try:
        root.mkdir(mode=0o775)
    except FileExistsError:
        pass
    st = os.lstat(root)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PolicyError("the review folder of the scan is a link or not a folder")


@_wrap_os_errors
def run_match_review(policy: RunnerPolicy, backend: b.Backend, *, action: str, scan_id: str, scan_dir: Path,
                     result_dir: Path, decisions: "str | os.PathLike | bytes | None" = None,
                     previous_decisions: "str | os.PathLike | bytes | None" = None,
                     carry_source_id: str | None = None, on_log: OnLog | None = None,
                     cancel: Callable[[], bool] | None = None) -> RunResult:
    """One action of a source match review on the result of a finished
    source scan (MODE=REVIEW), in one container with no network.

    result_dir is the scan's output folder (RunResult.output_dir of
    run_source_scan), under the workspace; the runner reads its manifest and
    the outputs the action needs, each checked against its sha256. action:

    - apply: the scan's SBOM with decisions applied (sbom.cyclonedx.reviewed)
      and the items left (match-review.counts); needs decisions.
    - state: the state of every item for decisions (match-review.state);
      decisions may be left out.
    - validate: every entry of decisions checked (match-review.validation).
    - carry: what previous_decisions, an earlier scan's, do for this one
      (match-review.carry), each carried entry marked with carried_from =
      carry_source_id; decisions, this scan's own, may be given.

    decisions and previous_decisions are workspace paths or bytes, checked as
    run_source_scan checks match_decisions; for validate only the file is
    checked (a regular file, no link, at most 8 MiB), and the engine reports
    one that is not a JSON array. The work folder is
    scan_dir/bomlens-review/<scan_id>/, which is replaced, so reviews with
    different ids run side by side; result_dir must not be in
    scan_dir/bomlens-review/ or hold it. Read the outputs from RunResult.output_dir with read_output.
    """
    if action not in REVIEW_ACTIONS:
        raise PolicyError(f"a match review action is one of: {', '.join(REVIEW_ACTIONS)}")
    if decisions is None and action in ("apply", "validate"):
        raise PolicyError(f"the review action {action} needs decisions")
    if action == "carry":
        if previous_decisions is None:
            raise PolicyError("the review action carry needs previous_decisions")
        if not isinstance(carry_source_id, str) or not _CARRY_SOURCE_ID_RE.fullmatch(carry_source_id):
            raise PolicyError("carry_source_id must be 1 to 200 letters, digits, '.', '_', ':' or '-'")
    elif previous_decisions is not None or carry_source_id is not None:
        raise PolicyError("previous_decisions and carry_source_id are for the review action carry")
    # The copies are readable by their owner only, given to the user the
    # review runs as (as the decisions copy of a source scan).
    if not policy.uid:
        raise PolicyError("a match review runs as a non-root uid; set uid and gid")
    backend.preflight()
    scan = _Scan(policy, backend, scan_id, scan_dir, on_log, cancel, folder=f"{REVIEW_FOLDER}/{scan_id}")
    results = scan.confined(Path(result_dir))
    if not results.is_dir():
        raise PolicyError("the scan's result folder is not a folder")
    if _overlaps(results, scan.scan_dir / REVIEW_FOLDER):
        raise PolicyError("the scan's result folder and the review's folder overlap")
    inputs: dict[str, bytes] = {}
    if decisions is not None:
        inputs["decisions.json"] = _read_match_decisions(scan, decisions, contents=action != "validate")
    if previous_decisions is not None:
        inputs["previous-decisions.json"] = _read_match_decisions(scan, previous_decisions, "the previous decisions")
    scanned = load_manifest(results)
    if not _contract_at_least(scanned.contract_version, (1, 7)):
        raise ContractError("the scan's result is of an engine before contract 1.7.0, which names no match review "
                            "files")
    if scanned.input_kind != "source":
        raise ContractError("the scan's result is not of a source scan")
    for role, name, _, needed in _REVIEW_INPUTS:
        out = scanned.output(role)
        if out is None:
            if action in needed:
                raise PolicyError(f"the scan's result has no {role} output: scan with IDENTIFY_VENDORED=true and "
                                  "BOMLENS_KEEP_MATCHES=true")
            continue
        if action in needed or (action == "validate" and role == ROLE_MATCH_REVIEW_QUEUE):
            inputs[name] = read_output(results, out).data
    prefix = _review_prefix(scanned)
    backend.remove_leftovers(scan_id)
    _review_root(scan)
    scan.prepare()
    in_dir = scan.fresh(scan.engine_dir / "inputs")
    for name, data in inputs.items():
        write_new_file(in_dir / name, data)
        _hand_to_stage2_user(in_dir / name, policy.uid, policy.gid, "a review input copy", "the review user")
    out_dir = scan.fresh(scan.engine_dir / "out")
    shas = {name: hashlib.sha256(data).hexdigest() for name, data in inputs.items()}
    result = RunResult("review", out_dir, None, match_decisions_sha256=shas.get("decisions.json"),
                       review_action=action, previous_decisions_sha256=shas.get("previous-decisions.json"))
    engine = policy.images.engine
    env = {"MODE": "REVIEW", "BOMLENS_REVIEW_ACTION": action, "BOMLENS_REVIEW_PREFIX": prefix,
           "BOMLENS_REVIEW_INPUT_DIR": REVIEW_INPUT_TARGET, "HOST_OUTPUT_DIR": REVIEW_OUTPUT_TARGET,
           "UPLOAD_ENABLED": "false", "BOMLENS_IMAGE_REF": engine.ref, "BOMLENS_IMAGE_DIGEST": engine.digest}
    if action == "carry":
        env["BOMLENS_REVIEW_SOURCE_ID"] = carry_source_id
    outcome, _, rec = scan.run_or_cancel(
        "review", "engine-review", engine.run_ref, user=scan.nonroot_user, workdir=REVIEW_OUTPUT_TARGET, env=env,
        mounts=[scan.ws(in_dir, REVIEW_INPUT_TARGET, True), scan.ws(out_dir, REVIEW_OUTPUT_TARGET, False)],
        network=b.NETWORK_NONE, read_only_root=True, root=False, timeout=policy.timeouts.review)
    result.stages["review"] = rec
    if outcome.timed_out:
        raise ScanTimedOut("the match review stopped at its time limit")
    result.manifest = _require_result(out_dir, outcome, "MODE=REVIEW")
    _check_review(result, action)
    return result


def run_apply_decisions(policy: RunnerPolicy, backend: b.Backend, *, scan_id: str, scan_dir: Path, result_dir: Path,
                        decisions: "str | os.PathLike | bytes", on_log: OnLog | None = None,
                        cancel: Callable[[], bool] | None = None) -> RunResult:
    """The scan's SBOM with the decisions of a match review applied:
    run_match_review with action apply."""
    return run_match_review(policy, backend, action="apply", scan_id=scan_id, scan_dir=scan_dir,
                            result_dir=result_dir, decisions=decisions, on_log=on_log, cancel=cancel)


def run_review_state(policy: RunnerPolicy, backend: b.Backend, *, scan_id: str, scan_dir: Path, result_dir: Path,
                     decisions: "str | os.PathLike | bytes | None" = None, on_log: OnLog | None = None,
                     cancel: Callable[[], bool] | None = None) -> RunResult:
    """The state of every item of the scan's review for the decisions (none
    when left out): run_match_review with action state."""
    return run_match_review(policy, backend, action="state", scan_id=scan_id, scan_dir=scan_dir,
                            result_dir=result_dir, decisions=decisions, on_log=on_log, cancel=cancel)


def run_validate_decisions(policy: RunnerPolicy, backend: b.Backend, *, scan_id: str, scan_dir: Path,
                           result_dir: Path, decisions: "str | os.PathLike | bytes", on_log: OnLog | None = None,
                           cancel: Callable[[], bool] | None = None) -> RunResult:
    """Every entry of the decisions checked, with a fixed code for each one
    that is refused: run_match_review with action validate."""
    return run_match_review(policy, backend, action="validate", scan_id=scan_id, scan_dir=scan_dir,
                            result_dir=result_dir, decisions=decisions, on_log=on_log, cancel=cancel)


def run_carry_decisions(policy: RunnerPolicy, backend: b.Backend, *, scan_id: str, scan_dir: Path,
                        result_dir: Path, previous_decisions: "str | os.PathLike | bytes", carry_source_id: str,
                        decisions: "str | os.PathLike | bytes | None" = None, on_log: OnLog | None = None,
                        cancel: Callable[[], bool] | None = None) -> RunResult:
    """What the decisions of an earlier scan do for this one, each carried
    entry marked with carry_source_id; decisions, this scan's own, may be
    given: run_match_review with action carry."""
    return run_match_review(policy, backend, action="carry", scan_id=scan_id, scan_dir=scan_dir,
                            result_dir=result_dir, decisions=decisions, previous_decisions=previous_decisions,
                            carry_source_id=carry_source_id, on_log=on_log, cancel=cancel)


def _check_review(result: RunResult, action: str) -> None:
    """The review's manifest: an engine of contract 1.7.0 or later that ran
    MODE=REVIEW and recorded the action's step; a step that is ok lists the
    action's output and names the decisions file the runner gave it."""
    m = result.manifest
    if not _contract_at_least(m.contract_version, (1, 7)):
        raise ContractError("the engine image is before contract 1.7.0 and has no MODE=REVIEW")
    if m.input_mode != "REVIEW":
        raise ContractError("the engine did not run MODE=REVIEW")
    step = m.step(f"match-{action}")
    if step is None:
        if m.run_status != "failed":
            raise ContractError(f"the engine recorded no match-{action} step")
        return
    if step.match_decisions_sha256 is not None and step.match_decisions_sha256 != result.match_decisions_sha256:
        raise ContractError("the engine reports another decisions file than the one the runner gave it")
    if step.status == "ok":
        if result.match_decisions_sha256 is not None and step.match_decisions_sha256 is None:
            raise ContractError("the engine did not report the decisions file the runner gave it")
        if m.output(REVIEW_OUTPUT_ROLES[action]) is None:
            raise ContractError(f"the engine reports match-{action} as ok and lists no {REVIEW_OUTPUT_ROLES[action]} "
                                "output")
