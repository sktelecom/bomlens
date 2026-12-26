# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""bomlens-runner: run one scan on Kubernetes from a JSON policy file.

    bomlens-runner source --policy policy.json --scan-id s1 --scan-dir /ws/s1 \
        --source /ws/s1/src --project app --version 1.0 [--match-decisions /ws/s1/decisions.json]
    bomlens-runner image --policy policy.json --scan-id s2 --scan-dir /ws/s2 \
        --target alpine:3.20 --project alpine --version 3.20
    bomlens-runner review --policy policy.json --scan-id s3 --scan-dir /ws/s1 \
        --result-dir /ws/s1/bomlens/out --action apply --decisions /ws/s1/decisions.json

The policy file is the RunnerPolicy and the backend options as JSON (see
docs/reference/engine-runner.md). With a "docker" object the scan runs on
the Docker daemon DOCKER_HOST names; otherwise on Kubernetes, through the
in-cluster API unless --api names another (for example a kubectl proxy at
http://127.0.0.1:8001). On Docker, a SecretRef {"name": n, "key": k} is
read from the runner's environment variable BOMLENS_SECRET_<N>_<K> (upper
case, other characters as "_"); those variables never reach a docker child
process. A caller mount that names a Secret is refused on Docker.
The output folder and run status are printed as JSON; the exit code is 0 for
a run that succeeded or succeeded degraded, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sys
import threading
from pathlib import Path

from . import _release
from .errors import BomLensError, PolicyError
from .docker import SECRET_ENV_PREFIX, DockerBackend, DockerOptions
from .kubernetes import KubeApi, KubernetesBackend, KubernetesOptions
from .orchestrator import REVIEW_ACTIONS, run_image_scan, run_match_review, run_source_scan
from .policy import Images, Limits, RunnerPolicy, SecretRef, Timeouts, Volume


def _secret(value: dict, what: str) -> SecretRef:
    """A {"secret": {"name": ..., "key": ...}} object as a SecretRef. A Secret
    is named by name and key only: it is always in the Job's namespace."""
    ref = value.get("secret") if len(value) == 1 else None
    if not isinstance(ref, dict) or set(ref) != {"name", "key"}:
        raise PolicyError(f"{what} names a Secret by its name and key only")
    return SecretRef(ref["name"], ref["key"])


def _env(raw: dict | None) -> dict:
    out = {}
    for name, value in (raw or {}).items():
        out[name] = _secret(value, f"env {name}") if isinstance(value, dict) and "secret" in value else value
    return out


def _caller_mounts(raw: dict | None) -> dict:
    """caller_mounts: a workspace path, or {"secret": {"name": ..., "key": ...}}, per role."""
    if not isinstance(raw or {}, dict):
        raise PolicyError("the policy's caller_mounts is not an object")
    out: dict = {}
    for role, value in (raw or {}).items():
        if isinstance(value, dict):
            out[role] = _secret(value, f"mount role {role}")
        elif isinstance(value, str) and value:
            out[role] = Path(value)
        else:
            raise PolicyError(f"mount role {role} needs a workspace path or a Secret")
    return out


def _capabilities(raw) -> tuple:
    """root_capabilities: a list of capability names; left out, the runner's own default."""
    if raw is None:
        return RunnerPolicy.__dataclass_fields__["root_capabilities"].default
    if not isinstance(raw, list):
        raise PolicyError("the policy's root_capabilities is not a list")
    if not all(isinstance(c, str) for c in raw):
        raise PolicyError("the policy's root_capabilities holds a value that is not a string")
    return tuple(raw)


def _mask_values(raw) -> tuple:
    """log_mask_values: a list of strings, or {"env": NAME} to read one from
    the runner's environment, so the policy file need not hold the value."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PolicyError("the policy's log_mask_values is not a list")
    out = []
    for item in raw:
        if isinstance(item, dict) and set(item) == {"env"} and isinstance(item["env"], str):
            value = os.environ.get(item["env"])
            if value is None:
                raise PolicyError(f"log_mask_values names {item['env']}, which is not set")
            out.append(value)
        else:
            out.append(item)
    return tuple(out)


def secret_env_name(ref: SecretRef) -> str:
    def part(text: str) -> str:
        return re.sub(r"[^A-Z0-9]", "_", text.upper())
    return f"{SECRET_ENV_PREFIX}{part(ref.name)}_{part(ref.key)}"


def _env_secret(ref: SecretRef) -> str:
    value = os.environ.get(secret_env_name(ref))
    if value is None:
        raise PolicyError(f"no environment value for the secret {ref.name}/{ref.key}")
    return value


# Every top-level key a policy file can hold. A key outside this set is a
# misspelling or a field of a newer runner, and ignoring it would run the scan
# with a setting the caller thinks is in force.
POLICY_KEYS = frozenset((
    "images", "workspace", "trivy_db", "trivy_db_subpath", "grype_db", "grype_db_subpath",
    "stage1_repositories", "stage1_image_prefix", "limits", "timeouts", "uid", "gid",
    "read_only_root", "stage1_read_only_root", "root_capabilities", "stage2_network", "labels",
    "stage1_env", "stage2_env", "image_env", "extra_ca_file", "caller_mounts",
    "deep_license", "deep_cve", "require_caller_config", "log_mask_values",
    "kubernetes", "docker",
))


def _volume(raw, what: str) -> Volume:
    if not isinstance(raw, dict) or not isinstance(raw.get("name"), str) or not raw["name"]:
        raise PolicyError(f"the policy's {what} needs a name")
    return Volume(raw["name"], Path(raw.get("local_root", "/")))


def _dataclass_from(cls, raw, what: str):
    if not isinstance(raw, dict):
        raise PolicyError(f"the policy's {what} is not an object")
    try:
        return cls(**raw)
    except TypeError:
        raise PolicyError(f"the policy's {what} object has an option the runner does not know") from None


def load_policy(path: Path) -> tuple[RunnerPolicy, "KubernetesOptions | DockerOptions"]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise PolicyError("the policy file cannot be read as JSON") from None
    if not isinstance(doc, dict):
        raise PolicyError("the policy file is not a JSON object")
    unknown = sorted(str(k) for k in doc if k not in POLICY_KEYS)
    if unknown:
        raise PolicyError(f"the policy has a key the runner does not know: {', '.join(unknown)}")
    images = doc.get("images") or {}
    if not isinstance(images, dict):
        raise PolicyError("the policy's images is not an object")
    if not images.get("engine") and _release.ENGINE_IMAGE:
        images = {"engine": _release.ENGINE_IMAGE, "deep_license": _release.DEEP_LICENSE_IMAGE or None,
                  "deep_cve": _release.DEEP_CVE_IMAGE or None, **{k: v for k, v in images.items() if v}}
    if not images.get("engine"):
        raise PolicyError("the policy names no engine image")
    ws = doc.get("workspace") or {}
    if not isinstance(ws, dict):
        raise PolicyError("the policy's workspace is not an object")
    trivy = doc.get("trivy_db")
    grype = doc.get("grype_db")
    k8s = doc.get("kubernetes") or {}
    if not isinstance(k8s, dict) or not isinstance(doc.get("docker") or {}, dict):
        raise PolicyError("the policy's kubernetes and docker settings are not objects")
    policy = RunnerPolicy(
        images=Images.parse(images["engine"], images.get("deep_license"), images.get("deep_cve")),
        workspace=Volume(ws.get("name", ""), Path(ws.get("local_root", "/"))),
        trivy_db=_volume(trivy, "trivy_db") if trivy else None,
        trivy_db_subpath=doc.get("trivy_db_subpath", ""),
        grype_db=_volume(grype, "grype_db") if grype else None,
        grype_db_subpath=doc.get("grype_db_subpath", ""),
        stage1_repositories=tuple(doc.get("stage1_repositories", ())),
        stage1_image_prefix=doc.get("stage1_image_prefix"),
        limits=_dataclass_from(Limits, doc.get("limits", {}), "limits"),
        timeouts=_dataclass_from(Timeouts, doc.get("timeouts", {}), "timeouts"),
        uid=doc.get("uid"), gid=doc.get("gid"),
        read_only_root=doc.get("read_only_root", True),
        stage1_read_only_root=doc.get("stage1_read_only_root", True),
        root_capabilities=_capabilities(doc.get("root_capabilities")),
        stage2_network=doc.get("stage2_network", False),
        labels=doc.get("labels", {}),
        stage1_env=_env(doc.get("stage1_env")), stage2_env=_env(doc.get("stage2_env")),
        image_env=_env(doc.get("image_env")),
        extra_ca_file=Path(doc["extra_ca_file"]) if doc.get("extra_ca_file") else None,
        caller_mounts=_caller_mounts(doc.get("caller_mounts")),
        deep_license=doc.get("deep_license", False), deep_cve=doc.get("deep_cve", False),
        require_caller_config=doc.get("require_caller_config", False),
        log_mask_values=_mask_values(doc.get("log_mask_values")),
    )
    if "docker" in doc:
        d = dict(doc["docker"] or {})
        d.pop("secrets", None)
        d["refuse_networks"] = tuple(d.get("refuse_networks", ()))
        try:
            return policy, DockerOptions(secrets=_env_secret, **d)
        except TypeError:
            raise PolicyError("the policy's docker object has an option the runner does not know") from None
    k8s.setdefault("workspace_claim", ws.get("name", ""))
    if trivy:
        k8s.setdefault("trivy_db_claim", trivy["name"])
    if grype:
        k8s.setdefault("grype_db_claim", grype["name"])
    if "namespace" not in k8s:
        try:
            k8s["namespace"] = KubeApi.in_cluster_namespace()
        except OSError:
            raise PolicyError("the policy names no Kubernetes namespace") from None
    k8s["tolerations"] = tuple(k8s.get("tolerations", ()))
    aliases = k8s.get("host_aliases") or ()
    if not isinstance(aliases, (list, tuple)):
        raise PolicyError("the policy's host_aliases is not a list")
    k8s["host_aliases"] = tuple(aliases)
    k8s["image_pull_secrets"] = tuple(k8s.get("image_pull_secrets", ()))
    try:
        return policy, KubernetesOptions(**k8s)
    except TypeError:
        raise PolicyError("the policy's kubernetes object has an option the runner does not know") from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bomlens-runner", description=__doc__.split("\n\n")[0])
    parser.add_argument("--version", action="version", version=_release.VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("source", "image", "review"):
        p = sub.add_parser(name)
        p.add_argument("--policy", required=True, type=Path)
        p.add_argument("--api", help="Kubernetes API address (default: in-cluster)")
        p.add_argument("--token-file", type=Path)
        p.add_argument("--ca-file")
        p.add_argument("--scan-id", required=True)
        p.add_argument("--scan-dir", required=True, type=Path)
        if name == "review":
            p.add_argument("--result-dir", required=True, type=Path,
                           help="the output folder of the source scan to review, under the workspace")
            p.add_argument("--action", required=True, choices=REVIEW_ACTIONS)
            p.add_argument("--decisions", type=Path, help="a decisions file under the workspace")
            p.add_argument("--previous-decisions", type=Path,
                           help="carry only: an earlier scan's decisions file under the workspace")
            p.add_argument("--source-id", help="carry only: the earlier scan's id, kept as carried_from")
            continue
        p.add_argument("--project", required=True)
        p.add_argument("--version", dest="project_version", required=True)
        if name == "source":
            p.add_argument("--source", required=True, type=Path)
            p.add_argument("--no-fetch-license", action="store_true")
            p.add_argument("--match-decisions", type=Path,
                           help="a match decisions file under the workspace, for IDENTIFY_VENDORED=true")
        else:
            p.add_argument("--target", required=True)
    args = parser.parse_args(argv)

    cancelled = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: cancelled.set())
    signal.signal(signal.SIGINT, lambda *_: cancelled.set())
    try:
        policy, options = load_policy(args.policy)
        if isinstance(options, DockerOptions):
            if args.api or args.token_file or args.ca_file:
                raise PolicyError("--api, --token-file and --ca-file are for Kubernetes; the policy names Docker")
            backend = DockerBackend(options)
        elif args.api:
            try:
                token = args.token_file.read_text(encoding="utf-8").strip() if args.token_file else None
            except (OSError, ValueError):
                raise PolicyError("the token file cannot be read") from None
            api = KubeApi(args.api, token=token, ca_file=args.ca_file, insecure_http=args.api.startswith("http://"))
            backend = KubernetesBackend(api, options)
        else:
            backend = KubernetesBackend(KubeApi.in_cluster(), options)
        log = lambda stage, line: print(f"[{stage}] {line}", file=sys.stderr, flush=True)  # noqa: E731
        if args.command == "review":
            result = run_match_review(policy, backend, action=args.action, scan_id=args.scan_id,
                                      scan_dir=args.scan_dir, result_dir=args.result_dir, decisions=args.decisions,
                                      previous_decisions=args.previous_decisions, carry_source_id=args.source_id,
                                      on_log=log, cancel=cancelled.is_set)
        else:
            common = dict(scan_id=args.scan_id, project=args.project, version=args.project_version,
                          scan_dir=args.scan_dir, on_log=log, cancel=cancelled.is_set)
            if args.command == "source":
                result = run_source_scan(policy, backend, source=args.source,
                                         fetch_license=not args.no_fetch_license,
                                         match_decisions=args.match_decisions, **common)
            else:
                result = run_image_scan(policy, backend, target=args.target, **common)
    except BomLensError as exc:
        print(json.dumps({"error": type(exc).__name__, "message": str(exc)}))
        return 1
    print(json.dumps({"output_dir": str(result.output_dir), **result.as_metadata()}))
    status = result.manifest.run_status if result.manifest else None
    return 0 if status in ("succeeded", "succeeded_degraded") else 1


if __name__ == "__main__":
    sys.exit(main())
