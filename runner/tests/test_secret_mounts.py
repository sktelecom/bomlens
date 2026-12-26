# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Caller mounts whose source is a Kubernetes Secret key."""

import json
import tempfile
import unittest
from pathlib import Path

from _support import ENGINE, FakeBackend, Workspace

from bomlens_runner import backend as b
from bomlens_runner.cli import load_policy
from bomlens_runner.docker import DockerBackend, DockerOptions
from bomlens_runner.errors import EngineError, PolicyError
from bomlens_runner.kubernetes import SECRET_FILE, KubernetesBackend, KubernetesOptions, job_manifest
from bomlens_runner.orchestrator import run_source_scan
from bomlens_runner.plan import SECRET_FILE_ROLES
from bomlens_runner.policy import Limits, SecretRef

SETTINGS = "/bomlens-settings/m2/settings.xml"
GRADLE_PROPERTIES = "/bomlens-settings/gradle/gradle.properties"
SETTINGS_SECURITY = "/bomlens-settings/m2/settings-security.xml"
REF = SecretRef("scan-maven", "settings.xml")
GRADLE_REF = SecretRef("scan-gradle", "gradle.properties")
INIT_SCRIPT = "/bomlens-settings/gradle/init.gradle"
NPMRC = "/bomlens-settings/npm/npmrc"
NPM_REF = SecretRef("scan-npm", ".npmrc")


class SecretBackend(FakeBackend):
    secret_mounts = True


def container_spec(mounts, **kw):
    args = dict(name="bomlens-s1-2-stage1", component="engine-stage1",
                image="ghcr.io/cdxgen/node@sha256:" + "a" * 64, user="0:0", entrypoint=("sh",), args=("x",),
                workdir=None, env={}, mounts=tuple(mounts), network="egress", read_only_root=True,
                capabilities=("CHOWN",), limits=Limits(), timeout=100, labels={}, pull_timeout=50)
    args.update(kw)
    return b.ContainerSpec(**args)


OPTS = KubernetesOptions(namespace="scan", workspace_claim="pvc-workspace", trivy_db_claim="pvc-trivy",
                         poll_interval=0, delete_grace=1)


class Policy(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()

    def tearDown(self):
        self.ws.cleanup()

    def test_file_roles_take_a_secret(self):
        self.assertEqual(SECRET_FILE_ROLES, ("maven-settings", "maven-settings-security", "gradle-properties",
                                             "gradle-init-script", "gradle-init-script-kts", "npm-userconfig"))
        for role in SECRET_FILE_ROLES:
            policy = self.ws.policy(caller_mounts={role: REF})
            self.assertEqual(policy.secret_mount_roles, (role,))

    def test_gradle_file_roles_take_a_secret_or_a_path(self):
        for role in ("gradle-properties", "gradle-init-script", "gradle-init-script-kts"):
            self.assertEqual(self.ws.policy(caller_mounts={role: GRADLE_REF}).secret_mount_roles, (role,))
            self.assertEqual(self.ws.policy(caller_mounts={role: self.ws.root / "cfg" / "x"}).secret_mount_roles, ())

    def test_the_npm_user_config_takes_a_secret_or_a_path(self):
        self.assertEqual(self.ws.policy(caller_mounts={"npm-userconfig": NPM_REF}).secret_mount_roles,
                         ("npm-userconfig",))
        policy = self.ws.policy(caller_mounts={"npm-userconfig": self.ws.root / "cfg" / "npmrc"})
        self.assertEqual(policy.secret_mount_roles, ())

    def test_every_secret_role_is_a_read_only_settings_file(self):
        from bomlens_runner.plan import CALLER_ROLES, GRADLE_FILE_ROLES, SETTINGS_ROLES
        self.assertTrue(set(SECRET_FILE_ROLES) <= set(SETTINGS_ROLES) <= CALLER_ROLES)
        self.assertTrue(set(GRADLE_FILE_ROLES) <= set(SECRET_FILE_ROLES))
        self.assertNotIn("maven-repository", SECRET_FILE_ROLES)
        self.assertNotIn("gradle-init", SECRET_FILE_ROLES)

    def test_the_gradle_init_folder_refuses_a_secret(self):
        with self.assertRaises(PolicyError) as caught:
            self.ws.policy(caller_mounts={"gradle-init": GRADLE_REF})
        self.assertIn("not a file role", str(caught.exception))
        self.assertIn("gradle-init", str(caught.exception))
        self.assertNotIn("scan-gradle", str(caught.exception))

    def test_folder_roles_refuse_a_secret(self):
        for role in ("cache-maven", "cache-gradle", "maven-repository", "gradle-init", "gradle-cache",
                     "gradle-wrapper"):
            with self.assertRaises(PolicyError, msg=role):
                self.ws.policy(caller_mounts={role: REF})

    def test_a_source_is_a_path_or_a_secret(self):
        for bad in (None, 3, "", {"name": "a", "key": "b"}, ("a", "b")):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                self.ws.policy(caller_mounts={"maven-settings": bad})

    def test_path_and_secret_sources_mix(self):
        policy = self.ws.policy(caller_mounts={"maven-settings": REF, "cache-maven": self.ws.root / "m2"})
        self.assertEqual(policy.secret_mount_roles, ("maven-settings",))

    def test_secret_names_follow_kubernetes(self):
        for good in ("a", "scan-maven", "a.b-c", "a" * 253):
            SecretRef(good, "k")
        for bad in ("", "A", "a_b", "-a", "a-", "a..b", "a.-b", ".a", "a" * 254, "ns/name", "../x", "a b",
                    None, 3):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                SecretRef(bad, "k")

    def test_secret_keys_follow_kubernetes(self):
        for good in ("settings.xml", "_x", "a-b.c", ".npmrc", "k" * 253):
            SecretRef("s", good)
        for bad in ("", ".", "..", "..data", "a/b", "../a", "a b", "k" * 254, None):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                SecretRef("s", bad)

    def test_errors_never_carry_the_name_or_key(self):
        for name, key in (("Bad_Name", "settings.xml"), ("good", "../secret-key")):
            with self.assertRaises(PolicyError) as caught:
                SecretRef(name, key)
            self.assertNotIn(name, str(caught.exception))
            self.assertNotIn(key, str(caught.exception))


class PolicyFile(unittest.TestCase):
    BASE = {"images": {"engine": ENGINE}, "workspace": {"name": "w", "local_root": "/w"},
            "kubernetes": {"namespace": "scan"}}

    def load(self, mounts=None, **extra):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "p.json"
            doc = dict(self.BASE, **extra)
            if mounts is not None:
                doc["caller_mounts"] = mounts
            f.write_text(json.dumps(doc))
            return load_policy(f)[0]

    def test_path_and_secret_forms(self):
        policy = self.load({"maven-settings": {"secret": {"name": "scan-maven", "key": "settings.xml"}},
                            "gradle-properties": "/w/cfg/gradle.properties"})
        self.assertEqual(policy.caller_mounts["maven-settings"], REF)
        self.assertEqual(policy.caller_mounts["gradle-properties"], Path("/w/cfg/gradle.properties"))

    def test_a_secret_is_named_by_name_and_key_only(self):
        for bad in ({"secret": {"name": "s", "key": "k", "namespace": "other"}},
                    {"secret": {"name": "s"}},
                    {"secret": {"name": "s", "key": "k"}, "path": "/w/x"},
                    {"secret": "s/k"}, {"path": "/w/x"}, [], 3, ""):
            with self.assertRaises(PolicyError, msg=repr(bad)):
                self.load({"maven-settings": bad})

    def test_caller_mounts_must_be_an_object(self):
        with self.assertRaises(PolicyError):
            self.load(["maven-settings"])

    def test_env_secret_with_an_extra_field_is_a_policy_error(self):
        with self.assertRaises(PolicyError):
            self.load(stage1_env={"GOPROXY": {"secret": {"name": "s", "key": "k", "namespace": "x"}}})


class Orchestration(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()
        cfg = self.ws.root / "cfg"
        cfg.mkdir()
        (cfg / "gradle.properties").write_text("org.gradle.daemon=false\n")
        self.gradle = cfg / "gradle.properties"

    def tearDown(self):
        self.ws.cleanup()

    def scan(self, backend, policy):
        return run_source_scan(policy, backend, scan_id="s1", project="demo", version="1.0",
                               scan_dir=self.ws.scan_dir, source=self.ws.source)

    def test_a_backend_without_secret_mounts_is_refused_before_anything_runs(self):
        backend = FakeBackend(self.ws.root)
        with self.assertRaises(PolicyError) as caught:
            self.scan(backend, self.ws.policy(caller_mounts={"maven-settings": REF}))
        self.assertEqual((backend.specs, backend.preflights, backend.leftovers), ([], 0, []))
        self.assertIn("maven-settings", str(caught.exception))
        self.assertNotIn("scan-maven", str(caught.exception))

    def test_stage1_mounts_the_secret_key_read_only(self):
        backend = SecretBackend(self.ws.root)
        self.scan(backend, self.ws.policy(caller_mounts={"maven-settings": REF, "gradle-properties": self.gradle}))
        mounts = {m.target: m for m in backend.spec("engine-stage1").mounts}
        self.assertEqual(mounts[SETTINGS], b.MountSpec(SETTINGS, b.VOLUME_SECRET, "", True, REF, "maven-settings"))
        self.assertEqual(mounts[GRADLE_PROPERTIES],
                         b.MountSpec(GRADLE_PROPERTIES, b.VOLUME_WORKSPACE, "cfg/gradle.properties", True))

    def test_a_secret_and_a_workspace_file_in_one_job(self):
        backend = SecretBackend(self.ws.root)
        self.scan(backend, self.ws.policy(caller_mounts={"maven-settings": REF, "gradle-properties": self.gradle}))
        pod = job_manifest(backend.spec("engine-stage1"), OPTS)["spec"]["template"]["spec"]
        mounts = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
        self.assertEqual(mounts[SETTINGS], {"name": "caller-secret-0", "mountPath": SETTINGS, "readOnly": True,
                                            "subPath": SECRET_FILE})
        self.assertEqual(mounts[GRADLE_PROPERTIES], {"name": "workspace", "mountPath": GRADLE_PROPERTIES,
                                                     "readOnly": True, "subPath": "cfg/gradle.properties"})
        vols = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(vols["caller-secret-0"]["secret"]["items"],
                         [{"key": "settings.xml", "path": SECRET_FILE, "mode": 0o400}])
        self.assertEqual(vols["workspace"]["persistentVolumeClaim"], {"claimName": "pvc-workspace", "readOnly": False})

    def test_gradle_files_from_secrets_in_one_job(self):
        init = SecretRef("scan-gradle-init", "init.gradle")
        backend = SecretBackend(self.ws.root)
        self.scan(backend, self.ws.policy(caller_mounts={"maven-settings": REF, "gradle-properties": GRADLE_REF,
                                                         "gradle-init-script": init}))
        spec = backend.spec("engine-stage1")
        self.assertEqual(spec.secret_roles, ("maven-settings", "gradle-properties", "gradle-init-script"))
        mounts = {m.target: m for m in spec.mounts}
        self.assertEqual(mounts[GRADLE_PROPERTIES],
                         b.MountSpec(GRADLE_PROPERTIES, b.VOLUME_SECRET, "", True, GRADLE_REF, "gradle-properties"))
        self.assertEqual(mounts[INIT_SCRIPT],
                         b.MountSpec(INIT_SCRIPT, b.VOLUME_SECRET, "", True, init, "gradle-init-script"))
        pod = job_manifest(spec, OPTS)["spec"]["template"]["spec"]
        vols = {v["name"]: v["secret"] for v in pod["volumes"] if "secret" in v}
        by_target = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
        for target, ref in ((SETTINGS, REF), (GRADLE_PROPERTIES, GRADLE_REF), (INIT_SCRIPT, init)):
            entry = by_target[target]
            self.assertEqual((entry["readOnly"], entry["subPath"]), (True, SECRET_FILE), target)
            self.assertEqual(vols[entry["name"]], {"secretName": ref.name, "optional": False, "defaultMode": 0o400,
                                                   "items": [{"key": ref.key, "path": SECRET_FILE, "mode": 0o400}]})
        self.assertEqual(len(vols), 3)
        with_secret = [s.component for s in backend.specs if any(m.volume == b.VOLUME_SECRET for m in s.mounts)]
        self.assertEqual(with_secret, ["engine-stage1"])

    def test_the_npm_user_config_from_a_secret_beside_the_existing_roles(self):
        # The Maven and Gradle roles keep their mounts as before.
        backend = SecretBackend(self.ws.root)
        self.scan(backend, self.ws.policy(caller_mounts={"maven-settings": REF, "gradle-properties": self.gradle,
                                                         "npm-userconfig": NPM_REF}))
        spec = backend.spec("engine-stage1")
        self.assertEqual(spec.secret_roles, ("maven-settings", "npm-userconfig"))
        mounts = {m.target: m for m in spec.mounts}
        self.assertEqual(mounts[NPMRC], b.MountSpec(NPMRC, b.VOLUME_SECRET, "", True, NPM_REF, "npm-userconfig"))
        self.assertEqual(mounts[SETTINGS], b.MountSpec(SETTINGS, b.VOLUME_SECRET, "", True, REF, "maven-settings"))
        self.assertEqual(mounts[GRADLE_PROPERTIES],
                         b.MountSpec(GRADLE_PROPERTIES, b.VOLUME_WORKSPACE, "cfg/gradle.properties", True))
        pod = job_manifest(spec, OPTS)["spec"]["template"]["spec"]
        entry = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}[NPMRC]
        self.assertEqual((entry["readOnly"], entry["subPath"]), (True, SECRET_FILE))
        vols = {v["name"]: v["secret"] for v in pod["volumes"] if "secret" in v}
        self.assertEqual(vols[entry["name"]], {"secretName": "scan-npm", "optional": False, "defaultMode": 0o400,
                                               "items": [{"key": ".npmrc", "path": SECRET_FILE, "mode": 0o400}]})
        with_secret = [s.component for s in backend.specs if any(m.volume == b.VOLUME_SECRET for m in s.mounts)]
        self.assertEqual(with_secret, ["engine-stage1"])
        self.assertEqual(spec.env["BOMLENS_CALLER_CONFIG_ROLES"], "maven-settings gradle-properties npm-userconfig")

    def test_the_npm_user_config_from_the_workspace(self):
        npmrc = self.ws.root / "cfg" / "npmrc"
        npmrc.write_text("//npm.corp.example/:_authToken=NPMTOK-1\n")
        backend = SecretBackend(self.ws.root)
        result = self.scan(backend, self.ws.policy(caller_mounts={"npm-userconfig": npmrc}))
        mounts = {m.target: m for m in backend.spec("engine-stage1").mounts}
        self.assertEqual(mounts[NPMRC], b.MountSpec(NPMRC, b.VOLUME_WORKSPACE, "cfg/npmrc", True))
        self.assertFalse(any(m.volume == b.VOLUME_SECRET for s in backend.specs for m in s.mounts))
        # Only stage 1 gets it.
        self.assertEqual([s.component for s in backend.specs if any(m.target == NPMRC for m in s.mounts)],
                         ["engine-stage1"])
        self.assertNotIn("scan-npm", json.dumps(result.as_metadata()))

    def test_a_gradle_secret_name_and_key_stay_out_of_the_result(self):
        backend = SecretBackend(self.ws.root)
        result = self.scan(backend, self.ws.policy(caller_mounts={"gradle-properties": GRADLE_REF}))
        self.assertNotIn("scan-gradle", json.dumps(result.as_metadata()))
        for f in result.output_dir.rglob("*"):
            if f.is_file():
                self.assertNotIn(b"scan-gradle", f.read_bytes(), f.name)

    def test_only_stage1_with_a_secret_has_a_mount_wait(self):
        from bomlens_runner.policy import Timeouts
        backend = SecretBackend(self.ws.root)
        backend.outcomes["engine-stage1"] = b.ContainerOutcome(started=True, exit_code=137, oom_killed=True)
        self.scan(backend, self.ws.policy(caller_mounts={"maven-settings": REF}, timeouts=Timeouts(mount=45)))
        waits = {s.component: s.mount_timeout for s in backend.specs}
        self.assertEqual(waits, {"engine-plan": None, "engine-stage1": 45, "engine-restore": None,
                                 "engine-stage2": None, "engine-chown": None})
        self.assertEqual(backend.spec("engine-stage1").secret_roles, ("maven-settings",))

    def test_no_mount_wait_without_a_secret(self):
        backend = SecretBackend(self.ws.root)
        self.scan(backend, self.ws.policy(caller_mounts={"gradle-properties": self.gradle}))
        self.assertIsNone(backend.spec("engine-stage1").mount_timeout)

    def test_mount_wait_is_a_checked_timeout(self):
        from bomlens_runner.policy import Timeouts
        self.assertEqual(Timeouts().mount, 120)
        for bad in (5, 0, True, 30000):
            with self.assertRaises(PolicyError):
                Timeouts(mount=bad)

    def test_only_stage1_gets_the_secret(self):
        backend = SecretBackend(self.ws.root)
        backend.outcomes["engine-stage1"] = b.ContainerOutcome(started=True, exit_code=137, oom_killed=True)
        result = self.scan(backend, self.ws.policy(caller_mounts={"maven-settings": REF}))
        with_secret = [s.component for s in backend.specs if any(m.volume == b.VOLUME_SECRET for m in s.mounts)]
        self.assertEqual(with_secret, ["engine-stage1"])
        self.assertIn("engine-restore", backend.components)
        self.assertTrue(result.source_restored)

    def test_name_and_key_stay_out_of_the_result_and_the_output(self):
        backend = SecretBackend(self.ws.root)
        result = self.scan(backend, self.ws.policy(caller_mounts={"maven-settings": REF}))
        self.assertNotIn("scan-maven", json.dumps(result.as_metadata()))
        for f in result.output_dir.rglob("*"):
            if f.is_file():
                self.assertNotIn(b"scan-maven", f.read_bytes(), f.name)

    def test_the_path_form_is_unchanged(self):
        backend = SecretBackend(self.ws.root)
        self.scan(backend, self.ws.policy(caller_mounts={"gradle-properties": self.gradle}))
        mounts = {m.target: m for m in backend.spec("engine-stage1").mounts}
        self.assertEqual(mounts[GRADLE_PROPERTIES],
                         b.MountSpec(GRADLE_PROPERTIES, b.VOLUME_WORKSPACE, "cfg/gradle.properties", True))
        self.assertIsNone(mounts[GRADLE_PROPERTIES].secret)
        self.assertFalse(any(m.volume == b.VOLUME_SECRET for s in backend.specs for m in s.mounts))


class KubernetesJob(unittest.TestCase):
    def pod(self, mounts, opts=OPTS):
        return job_manifest(container_spec(mounts), opts)["spec"]["template"]["spec"]

    def test_secret_volume_and_mount(self):
        pod = self.pod([b.MountSpec("/app", b.VOLUME_WORKSPACE, "scan1/src", False),
                        b.MountSpec.from_secret(SETTINGS, REF)])
        vols = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(vols["caller-secret-0"], {"name": "caller-secret-0", "secret": {
            "secretName": "scan-maven", "optional": False, "defaultMode": 0o400,
            "items": [{"key": "settings.xml", "path": SECRET_FILE, "mode": 0o400}]}})
        self.assertEqual(sorted(vols), ["caller-secret-0", "tmp", "workspace"])
        mounts = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
        self.assertEqual(mounts[SETTINGS], {"name": "caller-secret-0", "mountPath": SETTINGS, "readOnly": True,
                                            "subPath": SECRET_FILE})

    def test_two_secrets_get_their_own_volumes(self):
        other = SecretRef("scan-maven-security", "settings-security.xml")
        pod = self.pod([b.MountSpec("/app", b.VOLUME_WORKSPACE, "scan1/src", False),
                        b.MountSpec.from_secret(SETTINGS, REF), b.MountSpec.from_secret(SETTINGS_SECURITY, other)])
        secrets = [v for v in pod["volumes"] if "secret" in v]
        self.assertEqual([(v["name"], v["secret"]["secretName"]) for v in secrets],
                         [("caller-secret-0", "scan-maven"), ("caller-secret-1", "scan-maven-security")])
        mounts = {m["mountPath"]: m["name"] for m in pod["containers"][0]["volumeMounts"]}
        self.assertEqual((mounts[SETTINGS], mounts[SETTINGS_SECURITY]), ("caller-secret-0", "caller-secret-1"))

    def test_no_namespace_and_no_claim_for_a_secret(self):
        pod = self.pod([b.MountSpec("/app", b.VOLUME_WORKSPACE, "scan1/src", False),
                        b.MountSpec.from_secret(SETTINGS, REF)])
        secret = next(v for v in pod["volumes"] if "secret" in v)
        self.assertNotIn("namespace", json.dumps(secret))
        self.assertNotIn("persistentVolumeClaim", secret)

    def test_a_secret_mount_must_be_one_read_only_key(self):
        for bad in (b.MountSpec(SETTINGS, b.VOLUME_SECRET, "", False, REF),
                    b.MountSpec(SETTINGS, b.VOLUME_SECRET, "x", True, REF),
                    b.MountSpec(SETTINGS, b.VOLUME_SECRET, "", True, None)):
            with self.assertRaises(EngineError) as caught:
                self.pod([bad])
            self.assertNotIn("scan-maven", str(caught.exception))

    def test_the_path_form_gives_the_same_job(self):
        pod = self.pod([b.MountSpec("/app", b.VOLUME_WORKSPACE, "scan1/src", False),
                        b.MountSpec(SETTINGS, b.VOLUME_WORKSPACE, "cfg/settings.xml", True)])
        self.assertEqual([v["name"] for v in pod["volumes"]], ["workspace", "tmp"])
        self.assertEqual(pod["containers"][0]["volumeMounts"], [
            {"name": "tmp", "mountPath": "/tmp"},
            {"name": "workspace", "mountPath": "/app", "readOnly": False, "subPath": "scan1/src"},
            {"name": "workspace", "mountPath": SETTINGS, "readOnly": True, "subPath": "cfg/settings.xml"}])

    def test_the_runner_never_reads_a_secret(self):
        from test_kubernetes import FakeApi, Clock, cs
        api = FakeApi([cs({"terminated": {"exitCode": 0}}, "Succeeded")])
        clock = Clock()
        backend = KubernetesBackend(api, OPTS, clock=clock, sleep=clock.sleep)
        self.assertTrue(backend.secret_mounts)
        backend.run(container_spec([b.MountSpec("/app", b.VOLUME_WORKSPACE, "scan1/src", False),
                                    b.MountSpec.from_secret(SETTINGS, REF)]), lambda line: None, lambda: False)
        self.assertFalse(any("/secrets" in path for _, path in api.calls), api.calls)


def pending_pod(ready, reason="ContainerCreating", turned=None):
    status = {"phase": "Pending",
              "containerStatuses": [{"name": "engine", "state": {"waiting": {"reason": reason}}}]}
    if ready is not None:
        cond = {"type": "PodReadyToStartContainers", "status": "True" if ready else "False"}
        if turned is not None:
            cond["lastTransitionTime"] = turned
        status["conditions"] = [cond]
    return status


WALL = 1_800_000_000  # Unix time at the fake clock's zero


def rfc3339(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class StartWait(unittest.TestCase):
    """A Pod that does not start: a mount problem or an image problem."""

    def run_until_given_up(self, status, **kw):
        from test_kubernetes import FakeApi, Clock
        api = FakeApi(status if isinstance(status, list) else [status])
        clock = Clock()
        backend = KubernetesBackend(api, OPTS, clock=clock, sleep=clock.sleep)
        mounts = [b.MountSpec("/app", b.VOLUME_WORKSPACE, "scan1/src", False)]
        if kw.pop("secret", True):
            mounts.append(b.MountSpec.from_secret(SETTINGS, REF, "maven-settings"))
        args = dict(pull_timeout=600, mount_timeout=30)
        args.update(kw)
        out = backend.run(container_spec(mounts, **args), lambda line: None, lambda: False)
        return out, clock.t

    def test_a_missing_secret_is_a_mount_problem_well_before_the_pull_limit(self):
        out, t = self.run_until_given_up(pending_pod(False))
        self.assertFalse(out.started)
        self.assertIn("mount problem", out.start_error)
        self.assertIn("maven-settings", out.start_error)
        self.assertNotIn("scan-maven", out.start_error)
        self.assertNotIn("settings.xml", out.start_error)
        self.assertLess(t, 100)

    def test_a_slow_image_is_not_cut_short_by_the_mount_wait(self):
        out, t = self.run_until_given_up(pending_pod(True, "ImagePullBackOff"))
        self.assertEqual(out.start_error, "Kubernetes: ImagePullBackOff (image problem)")
        self.assertGreater(t, 600)

    def test_without_the_condition_the_pull_limit_applies_as_before(self):
        out, t = self.run_until_given_up(pending_pod(None))
        self.assertEqual(out.start_error, "Kubernetes: the Pod did not start in time")
        self.assertGreater(t, 600)

    def test_without_a_secret_mount_there_is_no_early_mount_error(self):
        out, t = self.run_until_given_up(pending_pod(False), secret=False, mount_timeout=None)
        self.assertEqual(out.start_error, "Kubernetes: the Pod did not start in time "
                                          "(mount problem: the volumes or the Pod sandbox were not set up)")
        self.assertGreater(t, 600)

    def test_the_mount_wait_starts_when_the_condition_turns_false(self):
        # Unscheduled for 200 s (no condition), then False for 20 s, then
        # True: the Pod starts, though 200 s is past the 30 s mount wait.
        from test_kubernetes import FakeApi, Clock, cs
        states = ([{"phase": "Pending"}] * 20 + [pending_pod(False)] * 2 + [pending_pod(True)]
                  + [cs({"terminated": {"exitCode": 0}}, "Succeeded")])
        api = FakeApi(states)
        clock = Clock()
        backend = KubernetesBackend(api, OPTS, clock=clock, sleep=clock.sleep)
        out = backend.run(container_spec([b.MountSpec.from_secret(SETTINGS, REF, "maven-settings")],
                                         pull_timeout=600, mount_timeout=30), lambda line: None, lambda: False)
        self.assertEqual((out.started, out.exit_code, out.start_error), (True, 0, None))

    def test_a_late_false_condition_counts_from_when_it_is_seen(self):
        states = [{"phase": "Pending"}] * 10 + [pending_pod(False)]
        out, t = self.run_until_given_up(states)
        self.assertIn("mount problem", out.start_error)
        # First seen at 100 s; given up once 30 s have passed after that.
        self.assertGreaterEqual(t, 130)
        self.assertLess(t, 160)

    def test_a_skewed_transition_time_does_not_shorten_the_wait(self):
        # The API server writes a lastTransitionTime far behind (or ahead
        # of) the runner's clock: it is not read, so after a slow schedule
        # the wait still counts from the first False the runner sees.
        for turned in (rfc3339(WALL - 100_000), rfc3339(WALL + 100_000), "not a time"):
            states = [{"phase": "Pending"}] * 10 + [pending_pod(False, turned=turned)]
            out, t = self.run_until_given_up(states)
            self.assertIn("mount problem", out.start_error, turned)
            self.assertGreaterEqual(t, 130, turned)

    def test_flapping_restarts_the_mount_wait(self):
        # False 20 s, True, False 20 s, True, ...: no stretch of False lasts
        # the 30 s mount wait, so the Secret mount error never comes and only
        # the pull limit ends the wait.
        flap = ([pending_pod(False)] * 2 + [pending_pod(True)]) * 30
        out, t = self.run_until_given_up(flap)
        self.assertNotIn("Secret mounts of", out.start_error)
        self.assertTrue(out.start_error.startswith("Kubernetes: the Pod did not start in time ("), out.start_error)
        self.assertGreater(t, 600)

    def test_the_mount_message_names_the_other_causes(self):
        out, _ = self.run_until_given_up(pending_pod(False))
        for words in ("the Secret or its key may be missing", "workspace claim", "sandbox"):
            self.assertIn(words, out.start_error)

    def test_a_ready_pod_with_a_secret_still_starts(self):
        from test_kubernetes import FakeApi, Clock, cs
        api = FakeApi([pending_pod(False), pending_pod(True), cs({"terminated": {"exitCode": 0}}, "Succeeded")])
        clock = Clock()
        backend = KubernetesBackend(api, OPTS, clock=clock, sleep=clock.sleep)
        out = backend.run(container_spec([b.MountSpec.from_secret(SETTINGS, REF, "maven-settings")],
                                         pull_timeout=600, mount_timeout=30), lambda line: None, lambda: False)
        self.assertEqual((out.started, out.exit_code, out.start_error), (True, 0, None))


class Docker(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()

    def tearDown(self):
        self.ws.cleanup()

    def test_docker_does_not_mount_secrets(self):
        from test_docker import FakeCli
        backend = DockerBackend(DockerOptions(workspace="scan-workspace"))
        cli = FakeCli()
        backend.cli = cli
        self.assertFalse(backend.secret_mounts)
        with self.assertRaises(PolicyError) as caught:
            run_source_scan(self.ws.policy(caller_mounts={"maven-settings": REF}), backend, scan_id="s1",
                            project="demo", version="1.0", scan_dir=self.ws.scan_dir, source=self.ws.source)
        self.assertEqual(cli.calls, [])
        self.assertIn("workspace path", str(caught.exception))
        self.assertNotIn("scan-maven", str(caught.exception))

    def test_docker_refuses_a_gradle_secret(self):
        from test_docker import FakeCli
        backend = DockerBackend(DockerOptions(workspace="scan-workspace"))
        cli = FakeCli()
        backend.cli = cli
        with self.assertRaises(PolicyError) as caught:
            run_source_scan(self.ws.policy(caller_mounts={"gradle-properties": GRADLE_REF}), backend, scan_id="s1",
                            project="demo", version="1.0", scan_dir=self.ws.scan_dir, source=self.ws.source)
        self.assertEqual(cli.calls, [])
        self.assertIn("gradle-properties", str(caught.exception))
        self.assertNotIn("scan-gradle", str(caught.exception))

    def test_docker_refuses_an_npm_user_config_secret(self):
        from test_docker import FakeCli
        backend = DockerBackend(DockerOptions(workspace="scan-workspace"))
        cli = FakeCli()
        backend.cli = cli
        with self.assertRaises(PolicyError) as caught:
            run_source_scan(self.ws.policy(caller_mounts={"npm-userconfig": NPM_REF}), backend, scan_id="s1",
                            project="demo", version="1.0", scan_dir=self.ws.scan_dir, source=self.ws.source)
        self.assertEqual(cli.calls, [])
        self.assertIn("npm-userconfig", str(caught.exception))
        self.assertNotIn("scan-npm", str(caught.exception))

    def test_a_secret_mount_spec_is_refused_by_the_docker_backend(self):
        backend = DockerBackend(DockerOptions(workspace="scan-workspace"))
        with self.assertRaises(EngineError) as caught:
            backend.mount_args(b.MountSpec.from_secret(SETTINGS, REF))
        self.assertNotIn("scan-maven", str(caught.exception))
        self.assertNotIn("settings.xml", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
