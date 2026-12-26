# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""What a container platform must do for the runner.

The orchestrator decides every container completely (ContainerSpec); a
backend only runs it. A backend must not add privileges, devices, host paths
or networks the spec does not name, and when ``run`` returns or raises, the
container must have ended and been removed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterator, Mapping, Protocol

from .policy import Limits, SecretRef

# Labels every container carries. A cluster selects on them, for example a
# NetworkPolicy that denies all traffic to network=none.
LABEL_PART_OF = "app.kubernetes.io/part-of"
LABEL_COMPONENT = "app.kubernetes.io/component"
LABEL_SCAN = "bomlens.engine/scan"
LABEL_NETWORK = "bomlens.engine/network"
PART_OF = "bomlens-engine"
COMPONENTS = ("engine-plan", "engine-stage1", "engine-restore", "engine-stage2", "engine-image", "engine-chown",
              "engine-review")
NETWORK_NONE = "none"
NETWORK_EGRESS = "egress"

# Label keys and values as both platforms take them, and a scan id as the
# orchestrator takes it.
LABEL_KEY_RE = re.compile(r"([a-z0-9.-]{1,253}/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?")
LABEL_VALUE_RE = re.compile(r"([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?")
SCAN_ID_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?")

VOLUME_WORKSPACE = "workspace"
VOLUME_TRIVY_DB = "trivy-db"
VOLUME_GRYPE_DB = "grype-db"
# One key of a Kubernetes Secret, mounted read-only as the file at target.
VOLUME_SECRET = "secret"


@dataclass(frozen=True)
class MountSpec:
    target: str
    volume: str          # VOLUME_WORKSPACE, VOLUME_TRIVY_DB, VOLUME_GRYPE_DB or VOLUME_SECRET
    subpath: str         # relative to the volume root, "" for the root (and for a Secret)
    read_only: bool
    # The Secret key a VOLUME_SECRET mount is, and None for any other volume.
    secret: SecretRef | None = None
    # The caller role a VOLUME_SECRET mount is for, to name it in an error.
    role: str = ""

    @classmethod
    def from_secret(cls, target: str, ref: SecretRef, role: str = "") -> "MountSpec":
        return cls(target, VOLUME_SECRET, "", True, ref, role)


# A backend reads a container's output LINE_READ bytes at a time, and joins
# the pieces of a longer line before passing it on, so the runner masks a
# credential that a read would have cut in two. A line over LINE_JOIN_MAX is
# passed on in pieces of about that size, each cut after a space or tab where
# there is one in its last LINE_CUT_WINDOW bytes.
LINE_READ = 65536
LINE_JOIN_MAX = 1024 * 1024
LINE_CUT_WINDOW = 16384


def joined_lines(readline: Callable[[int], bytes]) -> Iterator[bytes]:
    """The lines readline(LINE_READ) gives, each whole and without its line
    break, until readline returns b""."""
    buf = bytearray()
    while True:
        raw = readline(LINE_READ)
        if not raw:
            if buf:
                yield bytes(buf)
            return
        buf += raw
        if buf.endswith(b"\n"):
            yield bytes(buf[:-1])
            buf.clear()
            continue
        # Cut only once the byte after the cut is here, to see where a
        # character starts.
        while len(buf) > LINE_JOIN_MAX:
            cut = max(buf.rfind(b" ", LINE_JOIN_MAX - LINE_CUT_WINDOW, LINE_JOIN_MAX),
                      buf.rfind(b"\t", LINE_JOIN_MAX - LINE_CUT_WINDOW, LINE_JOIN_MAX)) + 1
            if cut <= 0:
                cut = LINE_JOIN_MAX
                # Not inside a UTF-8 character; data that is all continuation
                # bytes (not text) is cut at the size.
                while 0 < cut < len(buf) and (buf[cut] & 0xC0) == 0x80:
                    cut -= 1
                if cut == 0:
                    cut = LINE_JOIN_MAX
            yield bytes(buf[:cut])
            del buf[:cut]


@dataclass(frozen=True)
class ContainerSpec:
    name: str
    component: str
    image: str           # repository@sha256:...
    user: str | None     # "uid:gid", or None for the image's own user
    entrypoint: tuple[str, ...] | None
    args: tuple[str, ...]
    workdir: str | None
    env: Mapping[str, "str | SecretRef"]
    mounts: tuple[MountSpec, ...]
    network: str         # NETWORK_NONE or NETWORK_EGRESS
    read_only_root: bool
    capabilities: tuple[str, ...]   # added after every capability is dropped
    limits: Limits
    timeout: int
    labels: Mapping[str, str]
    # A writable /tmp the container needs. The subpath is a fresh, empty
    # workspace folder a backend may use for it; a backend with memory or
    # node-local scratch (tmpfs, emptyDir) may ignore it.
    scratch_subpath: str = ""
    pull_timeout: int = 1800
    # How long a container with Secret mounts may wait for its volumes before
    # it is given up as a mount problem; None waits as long as for the image.
    mount_timeout: int | None = None

    @property
    def secret_roles(self) -> tuple[str, ...]:
        """The caller roles of the Secret mounts, for an error message."""
        return tuple(m.role or "a Secret" for m in self.mounts if m.volume == VOLUME_SECRET)


@dataclass(frozen=True)
class EngineContainer:
    """An engine container (a Docker container, or a Kubernetes Job) a
    backend found. A field the platform did not record, or recorded in a form
    the runner does not write, is None."""
    name: str
    scan_id: str | None
    component: str | None
    #: Unix time after which the container may be removed whatever it does.
    deadline: int | None
    running: bool


@dataclass
class ContainerOutcome:
    started: bool = False
    exit_code: int | None = None
    oom_killed: bool = False
    timed_out: bool = False
    cancelled: bool = False
    # Why the container never started (an image that could not be pulled).
    # Short, never a path or a value from the caller.
    start_error: str | None = None
    # Why the platform stopped a container it had started, when it says so: a
    # Kubernetes eviction's message ("Usage of EmptyDir volume ... exceeds the
    # limit"). Short, from the platform, never a value from the caller.
    evicted: str | None = None
    extra: dict = field(default_factory=dict)

    @property
    def killed(self) -> bool:
        return self.timed_out or self.oom_killed or self.exit_code in (137, 143)


class Backend(Protocol):
    #: Whether the orchestrator should run its ownership-reset container
    #: after a source scan (files stage 1 wrote as root).
    reset_ownership: bool
    #: Whether the backend mounts a Secret key (MountSpec.from_secret). A
    #: backend without this attribute is taken not to, and the orchestrator
    #: refuses a policy whose caller mounts name a Secret before any
    #: container starts.
    secret_mounts: bool

    def preflight(self) -> None:
        """Raise BackendUnavailable when the platform cannot run the scan."""

    def remove_leftovers(self, scan_label: str) -> None:
        """Remove containers an earlier attempt of this scan left behind."""

    def list_engine_containers(self, labels: Mapping[str, str] | None = None) -> list[EngineContainer]:
        """The engine containers in this backend's scope, running or not.

        labels narrows the list to containers that carry them as well. Which
        of them to remove (a scan that ended, a deadline that passed) is the
        caller's decision.
        """

    def remove_engine_container(self, name: str) -> bool:
        """Remove one engine container in scope by name, and confirm it is gone.

        Returns False when no engine container in scope has that name, so a
        name that came from elsewhere never removes another container.
        """

    def run(self, spec: ContainerSpec, on_line: Callable[[str], None],
            cancelled: Callable[[], bool]) -> ContainerOutcome:
        """Run spec to its end, feeding each output line to on_line.

        Stops the container when cancelled() turns true or the timeout passes.
        Returns only once the container has ended and been removed; raises
        ContainerStillRunning if it could not be made to end.
        """
