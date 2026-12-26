# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The source match in stage 2 of a source scan (IDENTIFY_VENDORED): its
switches, the match service key and address, the scan's decisions file and
the version index role."""

import hashlib
import io
import json
import os
import unittest
from unittest import mock

from _support import FakeBackend, Workspace

from bomlens_runner import backend as b
from bomlens_runner.cli import load_policy, main as cli_main
from bomlens_runner.docker import DockerBackend, DockerOptions
from bomlens_runner.errors import ContractError, PlanRejected, PolicyError
from bomlens_runner.kubernetes import KubernetesOptions, job_manifest
from bomlens_runner.masking import url_host_forms
from bomlens_runner.orchestrator import (MATCH_DECISIONS_TARGET, VERSION_INDEX_TARGET, run_image_scan,
                                         run_source_scan)
from bomlens_runner.plan import CALLER_ROLES, MOUNT_ROLES, SOURCE_STAGE2_ROLES, load_plan
from bomlens_runner.policy import SecretRef

KEY_REF = SecretRef("scan-scanoss", "api-key")
URL_REF = SecretRef("scan-scanoss", "api-url")
# Made-up values, on a host under .example only.
KEY = "aaaa-bbbb-cccc-dddd"
URL = "https://match.corp.example:8443/api/scan/direct"
SECRETS = {KEY_REF: KEY, URL_REF: URL}
DECISIONS = [{"decision": "ours", "component": "pkg:github/acme/lib", "reason": "written here"}]
ON = {"IDENTIFY_VENDORED": "true"}


class Base(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()
        self.backend = FakeBackend(self.ws.root)
        self.lines = []
        self.inputs = self.ws.root / "inputs"
        self.inputs.mkdir()
        # The runner hands the decisions copy to the stage 2 uid (1000 here):
        # the change of owner is recorded, not made.
        self.chown = mock.patch("bomlens_runner.orchestrator.os.chown").start()
        self.geteuid = mock.patch("bomlens_runner.orchestrator.os.geteuid", return_value=4242).start()
        self.addCleanup(mock.patch.stopall)

    def tearDown(self):
        self.ws.cleanup()

    def policy(self, env=None, mounts=None, **kw):
        kw.setdefault("stage2_network", True)
        return self.ws.policy(stage2_env=dict(ON, **(env or {})), caller_mounts=mounts or {}, **kw)

    def decisions(self, data=None, name="decisions.json"):
        path = self.inputs / name
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(DECISIONS if data is None else data).encode())
        return path

    def index(self, name="versions.sqlite3"):
        path = self.inputs / name
        path.write_bytes(b"SQLite format 3\0")
        return path

    def scan(self, policy, backend=None, decisions=None):
        return run_source_scan(policy, backend or self.backend, scan_id="m1", project="demo", version="1.0",
                               scan_dir=self.ws.scan_dir, source=self.ws.source, match_decisions=decisions,
                               on_log=lambda stage, line: self.lines.append(line))


class Policy(Base):
    def test_switches_reach_stage_2_only(self):
        policy = self.policy({"SCANOSS_SNIPPETS": "true", "BOMLENS_KEEP_MATCHES": "true"})
        self.assertTrue(policy.source_match)
        for name in ("IDENTIFY_VENDORED", "SCANOSS_SNIPPETS", "BOMLENS_KEEP_MATCHES",
                     "SCANOSS_API_KEY", "SCANOSS_API_URL"):
            with self.assertRaises(PolicyError, msg=name):
                self.ws.policy(image_env={name: "true"})
            with self.assertRaises(PolicyError, msg=name):
                self.ws.policy(stage1_env={name: "true"})

    def test_the_key_and_address_are_taken_only_as_a_secret_ref(self):
        for name, value in (("SCANOSS_API_KEY", KEY), ("SCANOSS_API_URL", URL)):
            with self.assertRaises(PolicyError) as cm:
                self.policy({name: value})
            self.assertNotIn(value, str(cm.exception))
            self.assertIn("SecretRef", str(cm.exception))
        self.policy({"SCANOSS_API_KEY": KEY_REF, "SCANOSS_API_URL": URL_REF})

    def test_the_source_match_needs_the_network(self):
        with self.assertRaises(PolicyError):
            self.policy(stage2_network=False)
        self.ws.policy(stage2_env={"IDENTIFY_VENDORED": "false"})
        self.assertFalse(self.ws.policy().source_match)

    def test_a_switch_is_a_plain_value(self):
        for name in ("IDENTIFY_VENDORED", "SCANOSS_SNIPPETS", "BOMLENS_KEEP_MATCHES"):
            with self.assertRaises(PolicyError, msg=name):
                self.ws.policy(stage2_network=True, stage2_env={name: SecretRef("s", "k")})

    def test_runner_owned_paths_are_refused(self):
        for name in ("SCANOSS_DECISIONS", "SCANOSS_VERSION_INDEX"):
            with self.assertRaises(PolicyError) as cm:
                self.policy({name: "/x"})
            self.assertIn("set by the runner", str(cm.exception))

    def test_roles_outside_the_plan_with_a_workspace_path_only(self):
        self.assertEqual(SOURCE_STAGE2_ROLES, ("scanoss-version-index",))
        with self.assertRaises(PolicyError):
            self.policy(mounts={"match-decisions": self.decisions()})
        for role in SOURCE_STAGE2_ROLES:
            self.assertNotIn(role, MOUNT_ROLES)
            self.assertNotIn(role, CALLER_ROLES)
            with self.assertRaises(PolicyError, msg=role):
                self.policy(mounts={role: SecretRef("s", "k")})
        policy = self.policy(mounts={"scanoss-version-index": self.index()})
        self.assertEqual(policy.secret_mount_roles, ())

    def test_the_index_and_the_decisions_need_the_source_match(self):
        with self.assertRaises(PolicyError):
            self.ws.policy(stage2_network=True, caller_mounts={"scanoss-version-index": self.index()})
        for value in (self.decisions(), json.dumps(DECISIONS).encode()):
            with self.assertRaises(PolicyError) as cm:
                self.scan(self.ws.policy(stage2_network=True), decisions=value)
            self.assertIn("IDENTIFY_VENDORED", str(cm.exception))
        self.assertEqual(self.backend.specs, [])

    def test_policy_file_form(self):
        path = self.ws.root / "policy.json"
        path.write_text(json.dumps({
            "images": {"engine": "ghcr.io/sktelecom/bomlens:1.15.0@sha256:" + "5" * 64},
            "workspace": {"name": "pvc-workspace", "local_root": str(self.ws.root)},
            "kubernetes": {"namespace": "scan"}, "stage2_network": True,
            "stage2_env": {"IDENTIFY_VENDORED": "true", "SCANOSS_SNIPPETS": "true",
                           "SCANOSS_API_KEY": {"secret": {"name": "scan-scanoss", "key": "api-key"}},
                           "SCANOSS_API_URL": {"secret": {"name": "scan-scanoss", "key": "api-url"}}},
            "caller_mounts": {"scanoss-version-index": str(self.index())}}))
        policy, _ = load_policy(path)
        self.assertEqual(policy.stage2_env["SCANOSS_API_KEY"], KEY_REF)
        self.assertEqual(policy.stage2_env["SCANOSS_API_URL"], URL_REF)

    def test_a_plan_cannot_mount_at_the_source_match_target(self):
        src = (self.ws.root.parent / "plan")
        src.mkdir()
        from _support import FIXTURES
        doc = json.loads((FIXTURES / "node-ok" / "bomlens-plan.json").read_text())
        stage2 = next(s for s in doc["stages"] if s["id"] == "postprocess")
        next(m for m in stage2["mounts"] if m["role"] == "source")["target"] = "/vendored-in/src"
        (src / "bomlens-plan.json").write_text(json.dumps(doc))
        with self.assertRaises(PlanRejected):
            load_plan(src)


class SourceScan(Base):
    def test_off_by_default_nothing_changes(self):
        self.scan(self.ws.policy())
        s2 = self.backend.spec("engine-stage2")
        self.assertFalse(any(m.target.startswith("/vendored-in") for m in s2.mounts))
        for name in ("IDENTIFY_VENDORED", "SCANOSS_DECISIONS", "SCANOSS_VERSION_INDEX", "SCANOSS_API_KEY"):
            self.assertNotIn(name, s2.env)
        self.assertFalse((self.ws.scan_dir / "bomlens" / "inputs").exists())

    def test_switches_and_references_reach_stage_2(self):
        self.scan(self.policy({"SCANOSS_SNIPPETS": "true", "BOMLENS_KEEP_MATCHES": "true",
                               "SCANOSS_API_KEY": KEY_REF, "SCANOSS_API_URL": URL_REF}))
        s2 = self.backend.spec("engine-stage2")
        self.assertEqual(s2.network, b.NETWORK_EGRESS)
        self.assertEqual((s2.env["IDENTIFY_VENDORED"], s2.env["SCANOSS_SNIPPETS"], s2.env["BOMLENS_KEEP_MATCHES"]),
                         ("true", "true", "true"))
        self.assertEqual((s2.env["SCANOSS_API_KEY"], s2.env["SCANOSS_API_URL"]), (KEY_REF, URL_REF))
        for component in ("engine-plan", "engine-stage1", "engine-chown"):
            env = self.backend.spec(component).env
            self.assertFalse(any(k.startswith("SCANOSS") or k == "IDENTIFY_VENDORED" for k in env), component)

    def test_the_decisions_copy_is_mounted_read_only(self):
        original = self.decisions()
        policy = self.policy()
        run = self.backend.run

        def change_after_the_check(spec, on_line, cancelled):
            # The caller's file changes while the scan runs: stage 2 still
            # gets the bytes the runner checked.
            if spec.component == "engine-stage1":
                original.write_text('{"not": "an array"}')
            return run(spec, on_line, cancelled)
        self.backend.run = change_after_the_check
        result = self.scan(policy, decisions=original)
        self.assertEqual(result.match_decisions_sha256, hashlib.sha256(json.dumps(DECISIONS).encode()).hexdigest())
        self.assertEqual(result.as_metadata()["match_decisions_sha256"], result.match_decisions_sha256)
        s2 = self.backend.spec("engine-stage2")
        mount = next(m for m in s2.mounts if m.target == MATCH_DECISIONS_TARGET)
        self.assertEqual(MATCH_DECISIONS_TARGET, "/vendored-in/decisions.json")
        self.assertEqual((mount.volume, mount.subpath, mount.read_only),
                         (b.VOLUME_WORKSPACE, "scan1/bomlens/inputs/match-decisions.json", True))
        self.assertEqual(s2.env["SCANOSS_DECISIONS"], MATCH_DECISIONS_TARGET)
        copy = self.ws.root / mount.subpath
        self.assertEqual(json.loads(copy.read_text()), DECISIONS)
        # Readable by its owner only, and handed to the stage 2 user.
        self.assertEqual(os.stat(copy).st_mode & 0o777, 0o600)
        self.chown.assert_called_once_with(copy, 1000, 1000, follow_symlinks=False)
        for component in ("engine-plan", "engine-stage1"):
            self.assertFalse(any(m.target.startswith("/vendored-in") for m in self.backend.spec(component).mounts))

    def test_the_version_index_is_mounted_as_it_is(self):
        index = self.index()
        self.scan(self.policy({"SCANOSS_SNIPPETS": "true"}, mounts={"scanoss-version-index": index}))
        s2 = self.backend.spec("engine-stage2")
        mount = next(m for m in s2.mounts if m.target == VERSION_INDEX_TARGET)
        self.assertEqual(VERSION_INDEX_TARGET, "/vendored-in/versions.sqlite3")
        self.assertEqual((mount.volume, mount.subpath, mount.read_only),
                         (b.VOLUME_WORKSPACE, "inputs/versions.sqlite3", True))
        self.assertEqual(s2.env["SCANOSS_VERSION_INDEX"], VERSION_INDEX_TARGET)
        self.assertNotIn("SCANOSS_DECISIONS", s2.env)

    def refused(self, role, path, *, words="", secret_text=None):
        with self.assertRaises(PolicyError) as cm:
            if role == "match-decisions":
                self.scan(self.policy(), decisions=path)
            else:
                self.scan(self.policy(mounts={role: path}))
        message = str(cm.exception)
        self.assertIn("match decisions" if role == "match-decisions" else role, message)
        self.assertIn(words, message)
        self.assertNotIn(str(self.ws.root), message)
        if secret_text:
            self.assertNotIn(secret_text, message)
        self.assertEqual(self.backend.specs, [], "no container starts")

    def test_a_decisions_file_that_is_a_link_is_refused(self):
        target = self.decisions(name="real.json")
        link = self.inputs / "link.json"
        link.symlink_to(target)
        self.refused("match-decisions", link)
        folder_link = self.ws.root / "linked"
        folder_link.symlink_to(self.inputs)
        self.refused("match-decisions", folder_link / "real.json")

    def test_a_decisions_file_outside_the_workspace_or_not_a_file_is_refused(self):
        self.refused("match-decisions", self.ws.root.parent / "elsewhere.json")
        self.refused("match-decisions", self.inputs)
        os.mkfifo(self.inputs / "fifo.json")
        self.refused("match-decisions", self.inputs / "fifo.json")
        self.refused("match-decisions", self.inputs / "missing.json")

    def test_a_decisions_file_over_8_mib_is_refused(self):
        big = b"[" + b" " * (8 * 1024 * 1024) + b"]"
        self.refused("match-decisions", self.decisions(big), words="8 MiB")
        exact = b"[" + b" " * (8 * 1024 * 1024 - 2) + b"]"
        self.scan(self.policy(), decisions=self.decisions(exact))
        self.backend.specs.clear()
        self.refused("match-decisions", big, words="8 MiB")

    def test_a_decisions_file_that_is_not_an_array_of_objects_is_refused(self):
        for data in ({"decision": "ours"}, [1, 2], [{"a": 1}, "x"], b"[{", b"\xff\xfe[]", b"", "null"):
            raw = data if isinstance(data, bytes) else (data.encode() if isinstance(data, str)
                                                        else json.dumps(data).encode())
            self.backend.specs.clear()
            self.refused("match-decisions", self.decisions(raw), words="JSON array of objects",
                         secret_text=raw.decode("utf-8", "replace") if raw else None)
            self.refused("match-decisions", raw, words="JSON array of objects")
        self.refused("match-decisions", 42, words="path or bytes")
        self.refused("match-decisions", "", words="path or bytes")
        self.scan(self.policy(), decisions=self.decisions([]))

    def test_a_version_index_that_is_a_link_or_in_the_source_is_refused(self):
        link = self.inputs / "link.sqlite3"
        link.symlink_to(self.index())
        self.refused("scanoss-version-index", link)
        inside = self.ws.source / "versions.sqlite3"
        inside.write_bytes(b"SQLite format 3\0")
        self.refused("scanoss-version-index", inside)
        self.refused("scanoss-version-index", self.inputs)

    def test_an_image_scan_takes_none_of_it(self):
        policy = self.policy({"SCANOSS_API_KEY": KEY_REF}, mounts={"scanoss-version-index": self.index()})
        run_image_scan(policy, self.backend, scan_id="i1", target="alpine:3.20", project="a", version="1",
                       scan_dir=self.ws.scan_dir)
        spec = self.backend.spec("engine-image")
        self.assertFalse(any(k.startswith("SCANOSS") or k == "IDENTIFY_VENDORED" for k in spec.env))
        self.assertFalse(any(m.target.startswith("/vendored-in") for m in spec.mounts))


    def test_decisions_given_as_bytes_are_copied(self):
        data = json.dumps(DECISIONS).encode()
        result = self.scan(self.policy(), decisions=bytearray(data))
        mount = next(m for m in self.backend.spec("engine-stage2").mounts if m.target == MATCH_DECISIONS_TARGET)
        self.assertEqual((self.ws.root / mount.subpath).read_bytes(), data)
        self.assertEqual(result.match_decisions_sha256, hashlib.sha256(data).hexdigest())

    def engine_reports(self, sha, applied=True, status="ok", version="1.7.0"):
        original = self.backend.run

        def run(spec, on_line, cancelled):
            outcome = original(spec, on_line, cancelled)
            if spec.component == "engine-stage2":
                out = self.backend.local(spec, "/host-output")
                doc = json.loads((out / "bomlens-result.json").read_text())
                doc["contract"]["version"] = version
                step = {"id": "vendored", "status": status, "reason": None if status == "ok" else "not_applied",
                        "stage": 2, "started_at": "2026-11-16T00:00:00Z", "ended_at": "2026-11-16T00:00:10Z"}
                if sha is not None:
                    step["match_decisions"] = {"sha256": sha, "bytes": 2, "applied": applied}
                doc["steps"].append(step)
                if status != "ok":
                    doc["run"]["status"] = "succeeded_degraded"
                (out / "bomlens-result.json").write_text(json.dumps(doc))
            return outcome
        self.backend.run = run

    def test_the_engine_must_report_the_copy_it_was_given(self):
        data = json.dumps(DECISIONS).encode()
        self.engine_reports(hashlib.sha256(data).hexdigest())
        result = self.scan(self.policy(), decisions=data)
        step = next(s for s in result.manifest.steps if s.id == "vendored")
        self.assertEqual((step.match_decisions_sha256, step.match_decisions_applied),
                         (result.match_decisions_sha256, True))
        self.backend = FakeBackend(self.ws.root)
        self.engine_reports("0" * 64)
        with self.assertRaises(ContractError):
            self.scan(self.policy(), decisions=data)

    def test_an_engine_that_says_nothing_about_the_decisions_is_not_a_pass(self):
        data = json.dumps(DECISIONS).encode()
        sha = hashlib.sha256(data).hexdigest()
        for kw in (dict(sha=None), dict(sha=sha, applied=False)):
            self.backend = FakeBackend(self.ws.root)
            self.engine_reports(**kw)
            with self.assertRaises(ContractError, msg=kw):
                self.scan(self.policy(), decisions=data)
        # Not applied and said so (degraded), or an engine before 1.7.0: the result is read as it is.
        for kw in (dict(sha=sha, applied=False, status="degraded"), dict(sha=None, version="1.6.0"),
                   dict(sha=None, status="degraded")):
            self.backend = FakeBackend(self.ws.root)
            self.engine_reports(**kw)
            self.scan(self.policy(), decisions=data)

    def test_the_cli_takes_a_decisions_file(self):
        path = self.ws.root / "policy.json"
        path.write_text(json.dumps({
            "images": {"engine": "ghcr.io/sktelecom/bomlens:1.15.0@sha256:" + "5" * 64},
            "workspace": {"name": "pvc-workspace", "local_root": str(self.ws.root)},
            "kubernetes": {"namespace": "scan"}}))
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("bomlens_runner.cli.run_source_scan") as run:
            run.side_effect = PolicyError("stop")
            cli_main(["source", "--policy", str(path), "--scan-id", "s1", "--scan-dir", str(self.ws.scan_dir),
                      "--source", str(self.ws.source), "--project", "p", "--version", "1",
                      "--api", "http://127.0.0.1:1", "--match-decisions", str(self.decisions())])
        self.assertEqual(run.call_args.kwargs["match_decisions"], self.inputs / "decisions.json")

    def test_a_version_index_replaced_during_the_scan_is_refused(self):
        index = self.index()
        original = self.backend.run

        def swap(spec, on_line, cancelled):
            if spec.component == "engine-stage1":
                index.unlink()
                index.symlink_to(self.ws.source / "package.json")
            return original(spec, on_line, cancelled)
        self.backend.run = swap
        with self.assertRaises(PolicyError) as cm:
            self.scan(self.policy({"SCANOSS_SNIPPETS": "true"}, mounts={"scanoss-version-index": index}))
        self.assertIn("changed during the scan", str(cm.exception))
        self.assertNotIn("engine-stage2", self.backend.components)

    def test_a_version_index_rewritten_with_its_times_restored_is_refused(self):
        index = self.index()
        before = os.stat(index)
        original = self.backend.run

        def rewrite(spec, on_line, cancelled):
            if spec.component == "engine-stage1":
                index.write_bytes(b"SQLite format 3\1")  # the same size
                os.utime(index, ns=(before.st_atime_ns, before.st_mtime_ns))
            return original(spec, on_line, cancelled)
        self.backend.run = rewrite
        with self.assertRaises(PolicyError):
            self.scan(self.policy({"SCANOSS_SNIPPETS": "true"}, mounts={"scanoss-version-index": index}))
        self.assertNotIn("engine-stage2", self.backend.components)

    def test_a_hard_linked_version_index_or_decisions_file_is_refused(self):
        index = self.index()
        os.link(index, self.inputs / "other-name.sqlite3")
        self.refused("scanoss-version-index", index, words="hard link")
        decisions = self.decisions()
        os.link(decisions, self.inputs / "other-name.json")
        self.refused("match-decisions", decisions, words="hard link")

    def test_a_version_index_in_a_stage_1_mount_is_refused(self):
        cache = self.ws.root / "cache" / "m2"
        cache.mkdir(parents=True)
        index = cache / "versions.sqlite3"
        index.write_bytes(b"SQLite format 3\0")
        with self.assertRaises(PolicyError) as cm:
            self.scan(self.policy(mounts={"scanoss-version-index": index, "cache-maven": cache}))
        self.assertIn("cache-maven", str(cm.exception))
        self.assertEqual(self.backend.specs, [])
        # A folder that holds the index is refused too.
        with self.assertRaises(PolicyError):
            self.scan(self.policy(mounts={"scanoss-version-index": index, "cache-gradle": self.ws.root / "cache"}))

    def test_a_version_index_stage_2_cannot_read_is_refused(self):
        index = self.index()
        os.chmod(index, 0o600)
        self.refused("scanoss-version-index", index, words="cannot be read")
        # The same file passes when stage 2 runs as its owner.
        self.scan(self.policy(mounts={"scanoss-version-index": index}, uid=os.stat(index).st_uid,
                              gid=os.stat(index).st_gid))

    def test_the_decisions_copy_goes_to_the_stage_2_user_only(self):
        data = json.dumps(DECISIONS).encode()
        # The runner already is that user, or stage 2 runs as root: nothing to change.
        for euid, uid in ((1000, 1000), (4242, 0)):
            self.chown.reset_mock()
            self.geteuid.return_value = euid
            self.backend = FakeBackend(self.ws.root)
            self.scan(self.policy(uid=uid, gid=uid), decisions=data)
            self.chown.assert_not_called()
        # A runner that may not change the owner is refused before any container starts.
        self.geteuid.return_value = 4242
        self.chown.side_effect = PermissionError(1, "not permitted")
        self.backend = FakeBackend(self.ws.root)
        with self.assertRaises(PolicyError) as cm:
            self.scan(self.policy(), decisions=data)
        self.assertIn("run the runner as root", str(cm.exception))
        self.assertEqual(self.backend.specs, [])

    def test_decisions_need_a_uid(self):
        self.backend = FakeBackend(self.ws.root)
        with self.assertRaises(PolicyError) as cm:
            self.scan(self.policy(uid=None, gid=None), decisions=json.dumps(DECISIONS).encode())
        self.assertIn("uid and gid", str(cm.exception))
        self.assertEqual(self.backend.specs, [])
        self.chown.assert_not_called()

    def test_readable_by(self):
        from bomlens_runner.orchestrator import _readable_by

        class St:
            def __init__(self, mode, uid=5, gid=6):
                self.st_mode, self.st_uid, self.st_gid = mode, uid, gid
        self.assertTrue(_readable_by(St(0o400), 5, 9))
        self.assertFalse(_readable_by(St(0o044), 5, 6))
        self.assertTrue(_readable_by(St(0o040), 7, 6))
        self.assertFalse(_readable_by(St(0o404), 7, 6))
        self.assertTrue(_readable_by(St(0o004), 7, 8))
        self.assertTrue(_readable_by(St(0o000), 0, 0))
        self.assertFalse(_readable_by(St(0o440), None, None))
        self.assertTrue(_readable_by(St(0o444), None, None))

    def test_a_version_index_rewritten_during_the_scan_is_refused(self):
        index = self.index()
        original = self.backend.run

        def rewrite(spec, on_line, cancelled):
            if spec.component == "engine-stage1":
                index.write_bytes(b"SQLite format 3\0 and more")
            return original(spec, on_line, cancelled)
        self.backend.run = rewrite
        with self.assertRaises(PolicyError):
            self.scan(self.policy({"SCANOSS_SNIPPETS": "true"}, mounts={"scanoss-version-index": index}))
        self.assertNotIn("engine-stage2", self.backend.components)


class Secrets(Base):
    def resolving(self):
        docker = DockerBackend(DockerOptions(workspace="w", secrets=lambda ref: SECRETS[ref]))

        class Resolving(FakeBackend):
            def secret_for_masking(self, ref):
                return docker.secret_for_masking(ref)
        return Resolving(self.ws.root)

    def test_docker_masks_the_resolved_key_address_and_host(self):
        backend = self.resolving()
        backend.logs["engine-stage2"] = [
            f"[vendored] key {KEY}",
            f"[vendored] apiurl {URL}",
            "[vendored] WARN: the match service refused the request from match.corp.example:8443 (HTTP 403).",
            "[vendored] host MATCH.CORP.EXAMPLE answered",
            "[vendored] json " + json.dumps({"url": URL}),
        ]
        result = self.scan(self.policy({"SCANOSS_API_KEY": KEY_REF, "SCANOSS_API_URL": URL_REF}), backend)
        joined = "\n".join(self.lines).lower()
        for text in (KEY, URL, "match.corp.example", "corp.example:8443"):
            self.assertNotIn(text.lower(), joined, text)
        self.assertIn("***", joined)
        metadata = json.dumps(result.as_metadata(), default=str)
        self.assertNotIn(KEY, metadata)
        self.assertNotIn("match.corp", metadata)

    def test_start_errors_are_masked_too(self):
        backend = self.resolving()
        backend.outcomes["engine-stage2"] = b.ContainerOutcome(start_error=f"bad env {KEY} for {URL}")
        backend.write_manifest = False
        with self.assertRaises(Exception) as cm:
            self.scan(self.policy({"SCANOSS_API_KEY": KEY_REF, "SCANOSS_API_URL": URL_REF}), backend)
        self.assertNotIn(KEY, str(cm.exception))
        self.assertNotIn("match.corp.example", str(cm.exception))

    def test_image_env_references_are_masked(self):
        ref = SecretRef("proxy", "url")
        proxy = "http://u:proxy-pass-5521@proxy.example:3128"
        docker = DockerBackend(DockerOptions(workspace="w", secrets=lambda r: proxy))

        class Resolving(FakeBackend):
            def secret_for_masking(self, r):
                return docker.secret_for_masking(r)
        backend = Resolving(self.ws.root)
        backend.logs["engine-image"] = ["via proxy-pass-5521 now"]
        run_image_scan(self.ws.policy(image_env={"HTTPS_PROXY": ref}), backend, scan_id="i1",
                       target="alpine:3.20", project="a", version="1", scan_dir=self.ws.scan_dir,
                       on_log=lambda stage, line: self.lines.append(line))
        self.assertNotIn("proxy-pass-5521", "\n".join(self.lines))

    def test_kubernetes_job_holds_only_the_secret_key_ref(self):
        self.scan(self.policy({"SCANOSS_API_KEY": KEY_REF, "SCANOSS_API_URL": URL_REF}),
                  decisions=self.decisions())
        spec = self.backend.spec("engine-stage2")
        opts = KubernetesOptions(namespace="scan", workspace_claim="pvc-workspace", trivy_db_claim="pvc-trivy")
        job = job_manifest(spec, opts)
        env = {e["name"]: e for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(env["SCANOSS_API_KEY"],
                         {"name": "SCANOSS_API_KEY",
                          "valueFrom": {"secretKeyRef": {"name": "scan-scanoss", "key": "api-key"}}})
        self.assertEqual(env["SCANOSS_API_URL"],
                         {"name": "SCANOSS_API_URL",
                          "valueFrom": {"secretKeyRef": {"name": "scan-scanoss", "key": "api-url"}}})
        self.assertEqual(env["SCANOSS_DECISIONS"]["value"], MATCH_DECISIONS_TARGET)
        text = json.dumps(job)
        self.assertNotIn(KEY, text)
        self.assertNotIn("match.corp", text)
        mounts = {m["mountPath"]: m for m in job["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]}
        self.assertTrue(mounts[MATCH_DECISIONS_TARGET]["readOnly"])
        self.assertEqual(mounts[MATCH_DECISIONS_TARGET]["subPath"], "scan1/bomlens/inputs/match-decisions.json")

    def test_kubernetes_never_resolves_a_secret(self):
        # The Kubernetes backend has no secret_for_masking: only the caller's
        # log_mask_values mask the values there.
        from bomlens_runner.kubernetes import KubernetesBackend
        self.assertFalse(hasattr(KubernetesBackend, "secret_for_masking"))
        self.backend.logs["engine-stage2"] = [f"key {KEY}"]
        self.scan(self.policy({"SCANOSS_API_KEY": KEY_REF}, log_mask_values=(KEY,)))
        self.assertNotIn(KEY, "\n".join(self.lines))

    def test_docker_puts_resolved_values_in_the_env_file_only(self):
        from test_docker import make, spec as docker_spec
        s = docker_spec(env={"SCANOSS_API_KEY": KEY_REF, "SCANOSS_API_URL": URL_REF})
        backend, cli = make(s, secrets=lambda ref: SECRETS[ref])
        backend.run(s, lambda line: None, lambda: False)
        argv = " ".join(cli.argv("create"))
        self.assertNotIn(KEY, argv)
        self.assertNotIn("match.corp", argv)
        self.assertIn(f"SCANOSS_API_KEY={KEY}\n", cli.env_file)


class HostForms(unittest.TestCase):
    def test_the_host_as_the_engine_prints_it(self):
        self.assertEqual(url_host_forms("https://Match.Corp.Example.:8443/api"),
                         ["match.corp.example:8443", "match.corp.example"])
        self.assertEqual(url_host_forms("https://match.corp.example:443/api"), ["match.corp.example"])
        self.assertEqual(url_host_forms("http://match.corp.example:80"), ["match.corp.example"])
        self.assertEqual(url_host_forms("match.corp.example"), ["match.corp.example"])
        self.assertEqual(url_host_forms("http://[fd00::1]:8080/"), ["[fd00::1]:8080", "[fd00::1]"])
        self.assertEqual(url_host_forms("https://abc/"), [])
        self.assertEqual(url_host_forms("https://abc:8443/"), ["abc:8443"])
        self.assertEqual(url_host_forms("https://"), [])
        self.assertEqual(url_host_forms("http://[bad"), [])
        self.assertEqual(url_host_forms("https://Bücher.Example:8443/api"),
                         ["bücher.example:8443", "bücher.example", "xn--bcher-kva.example:8443",
                          "xn--bcher-kva.example"])
        self.assertEqual(url_host_forms("https://bücher.example/"), ["bücher.example", "xn--bcher-kva.example"])


if __name__ == "__main__":
    unittest.main()
