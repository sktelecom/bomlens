# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Registry credentials for an image scan (the registry-auth caller role)."""

import base64
import json
import unittest

from _support import FakeBackend, Workspace, manifest, write_output

from bomlens_runner import backend as b
from bomlens_runner.cli import load_policy
from bomlens_runner.docker import DockerBackend, DockerOptions
from bomlens_runner.errors import ContractError, PolicyError
from bomlens_runner.kubernetes import SECRET_FILE, KubernetesOptions, job_manifest
from bomlens_runner.manifest import parse_manifest
from bomlens_runner.masking import LogMasker, secret_values_from_docker_config
from bomlens_runner.orchestrator import REGISTRY_AUTH_TARGET, run_image_scan, run_source_scan
from bomlens_runner.plan import CALLER_ROLES, IMAGE_SCAN_ROLES, MOUNT_ROLES
from bomlens_runner.policy import SecretRef

PULL_REF = SecretRef("scan-pull", ".dockerconfigjson")
# Made-up credentials, on hosts under .example only.
USER_PASS = "scanner:pull-pass-0451"
CONFIG = {"auths": {
    "registry.corp.example:5000": {"auth": base64.b64encode(USER_PASS.encode()).decode()},
    "https://mirror.corp.example/v1/": {"username": "robot", "password": "mirror-pass-7781"},
    "token.corp.example": {"identitytoken": "identity-token-55aa", "registrytoken": "registry-token-66bb"},
}}


class SecretBackend(FakeBackend):
    secret_mounts = True
    secret_group_read = True


class Base(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()
        self.backend = FakeBackend(self.ws.root)
        self.lines = []

    def tearDown(self):
        self.ws.cleanup()

    def config_file(self, doc=CONFIG):
        folder = self.ws.root / "registry"
        folder.mkdir(exist_ok=True)
        path = folder / "config.json"
        path.write_text(json.dumps(doc))
        return path

    def scan(self, policy, backend=None):
        return run_image_scan(policy, backend or self.backend, scan_id="i1", target="registry.corp.example:5000/app:1",
                              project="app", version="1", scan_dir=self.ws.scan_dir,
                              on_log=lambda stage, line: self.lines.append(line))

    def image_writes(self, caller_config=None, status="succeeded", exit_code=0, read_error=None):
        """The image container's manifest, with caller_config and read_error as given."""
        original = self.backend.run

        def run(spec, on_line, cancelled):
            outcome = original(spec, on_line, cancelled)
            if spec.component == "engine-image":
                out = self.backend.local(spec, "/host-output")
                outputs = [write_output(out, "app_1_bom.json", {"bomFormat": "CycloneDX"}, "sbom.cyclonedx")]
                doc = manifest(outputs=outputs, version="1.6.0")
                doc["input"] = {"kind": "image", "mode": "IMAGE", "target": "registry:x",
                                "image": {"reference": "registry:x", "source": None, "digest": None, "platform": None}}
                if read_error:
                    doc["input"]["image"]["read_error"] = read_error
                doc["run"]["status"], doc["run"]["exit_code"] = status, exit_code
                if caller_config is not None:
                    doc["caller_config"] = caller_config
                (out / "bomlens-result.json").write_text(json.dumps(doc))
            return outcome
        self.backend.run = run


class Policy(Base):
    def test_an_image_scan_role_outside_the_plan(self):
        self.assertEqual(IMAGE_SCAN_ROLES, ("registry-auth",))
        self.assertNotIn("registry-auth", MOUNT_ROLES)
        self.assertNotIn("registry-auth", CALLER_ROLES)

    def test_a_path_or_a_secret_with_any_key(self):
        self.ws.policy(caller_mounts={"registry-auth": self.config_file()})
        for key in (".dockerconfigjson", "config.json", "auth"):
            policy = self.ws.policy(caller_mounts={"registry-auth": SecretRef("scan-pull", key)})
            # A source scan does not mount it, so it is not among its Secret roles.
            self.assertEqual(policy.secret_mount_roles, ())

    def test_policy_file_form(self):
        path = self.ws.root / "policy.json"
        path.write_text(json.dumps({
            "images": {"engine": "ghcr.io/sktelecom/bomlens:1.15.0@sha256:" + "5" * 64},
            "workspace": {"name": "pvc-workspace", "local_root": str(self.ws.root)},
            "kubernetes": {"namespace": "scan", "fs_group": 1000},
            "caller_mounts": {"registry-auth": {"secret": {"name": "scan-pull", "key": ".dockerconfigjson"}}}}))
        policy, _ = load_policy(path)
        self.assertEqual(policy.caller_mounts["registry-auth"], PULL_REF)

    def test_no_credential_in_the_env(self):
        for name in ("BOMLENS_REGISTRY_AUTH_FILE", "DOCKER_CONFIG", "SYFT_REGISTRY_AUTH_PASSWORD"):
            with self.assertRaises(PolicyError, msg=name):
                self.ws.policy(image_env={name: "/x"})


class ImageScan(Base):
    def test_a_workspace_file_is_mounted_read_only_and_named_by_path(self):
        path = self.config_file()
        self.scan(self.ws.policy(caller_mounts={"registry-auth": path}))
        spec = self.backend.spec("engine-image")
        mount = next(m for m in spec.mounts if m.target == REGISTRY_AUTH_TARGET)
        self.assertEqual((mount.volume, mount.subpath, mount.read_only),
                         (b.VOLUME_WORKSPACE, "registry/config.json", True))
        self.assertEqual(REGISTRY_AUTH_TARGET, "/bomlens-settings/registry/config.json")
        self.assertEqual(spec.env["BOMLENS_REGISTRY_AUTH_FILE"], REGISTRY_AUTH_TARGET)
        self.assertNotIn("BOMLENS_REQUIRE_CALLER_CONFIG", spec.env)
        joined = json.dumps({k: str(v) for k, v in spec.env.items()})
        for secret in (USER_PASS, "pull-pass-0451", "mirror-pass-7781", "identity-token-55aa",
                       CONFIG["auths"]["registry.corp.example:5000"]["auth"]):
            self.assertNotIn(secret, joined)
        self.assertFalse(any(k.startswith(("DOCKER_", "SYFT_")) for k in spec.env))
        self.assertIsNone(spec.mount_timeout)

    def test_without_the_role_nothing_changes(self):
        self.scan(self.ws.policy())
        spec = self.backend.spec("engine-image")
        self.assertNotIn("BOMLENS_REGISTRY_AUTH_FILE", spec.env)
        self.assertNotIn(REGISTRY_AUTH_TARGET, [m.target for m in spec.mounts])

    def test_a_source_scan_does_not_mount_it(self):
        policy = self.ws.policy(caller_mounts={"registry-auth": PULL_REF})
        # A Docker-like backend: the Secret is not refused, as no stage mounts it.
        run_source_scan(policy, self.backend, scan_id="s1", project="demo", version="1.0",
                        scan_dir=self.ws.scan_dir, source=self.ws.source)
        for spec in self.backend.specs:
            self.assertNotIn(REGISTRY_AUTH_TARGET, [m.target for m in spec.mounts], spec.component)
            self.assertNotIn("BOMLENS_REGISTRY_AUTH_FILE", spec.env)

    def test_a_secret_on_kubernetes(self):
        backend = SecretBackend(self.ws.root)
        self.scan(self.ws.policy(caller_mounts={"registry-auth": PULL_REF}), backend)
        spec = backend.spec("engine-image")
        mount = next(m for m in spec.mounts if m.target == REGISTRY_AUTH_TARGET)
        self.assertEqual((mount.volume, mount.secret, mount.read_only, mount.role),
                         (b.VOLUME_SECRET, PULL_REF, True, "registry-auth"))
        self.assertEqual(spec.mount_timeout, self.ws.policy().timeouts.mount)
        self.assertEqual(spec.secret_roles, ("registry-auth",))
        self.assertNotIn("scan-pull", json.dumps({k: str(v) for k, v in spec.env.items()}))

    def test_a_secret_needs_the_pods_fs_group(self):
        backend = SecretBackend(self.ws.root)
        backend.secret_group_read = False
        with self.assertRaises(PolicyError) as caught:
            self.scan(self.ws.policy(caller_mounts={"registry-auth": PULL_REF}), backend)
        self.assertIn("fs_group", str(caught.exception))
        self.assertNotIn("scan-pull", str(caught.exception))
        self.assertEqual(backend.specs, [])

    def test_a_backend_without_secret_mounts_refuses_a_secret(self):
        with self.assertRaises(PolicyError) as caught:
            self.scan(self.ws.policy(caller_mounts={"registry-auth": PULL_REF}))
        self.assertIn("registry-auth", str(caught.exception))
        self.assertNotIn("scan-pull", str(caught.exception))
        self.assertNotIn(".dockerconfigjson", str(caught.exception))
        self.assertEqual(self.backend.specs, [])

    def test_the_log_is_masked_with_the_files_credentials(self):
        path = self.config_file()
        self.backend.logs["engine-image"] = [
            f"GET https://registry.corp.example:5000/v2/ as {USER_PASS}",
            "password pull-pass-0451 was refused", "mirror said mirror-pass-7781",
            "refresh identity-token-55aa and registry-token-66bb",
            "header " + CONFIG["auths"]["registry.corp.example:5000"]["auth"]]
        self.scan(self.ws.policy(caller_mounts={"registry-auth": path}))
        text = "\n".join(self.lines)
        for secret in ("pull-pass-0451", "mirror-pass-7781", "identity-token-55aa", "registry-token-66bb",
                       CONFIG["auths"]["registry.corp.example:5000"]["auth"]):
            self.assertNotIn(secret, text)
        self.assertIn("registry.corp.example:5000", text)

    def test_the_result_reports_hosts_and_the_read_error(self):
        self.image_writes(caller_config={"required": False, "entries": [
            {"role": "registry-auth", "status": "applied", "reason": None,
             "hosts": ["registry.corp.example:5000"]}]},
            status="failed", exit_code=1, read_error="registry-auth-denied")
        result = self.scan(self.ws.policy(caller_mounts={"registry-auth": self.config_file()}))
        self.assertEqual(result.image_read_error, "registry-auth-denied")
        entry = result.caller_config.entries[0]
        self.assertEqual((entry.role, entry.status, entry.hosts),
                         ("registry-auth", "applied", ("registry.corp.example:5000",)))
        meta = result.as_metadata()
        self.assertEqual(meta["image_read_error"], "registry-auth-denied")
        self.assertEqual(meta["caller_config"]["entries"][0]["hosts"], ["registry.corp.example:5000"])
        json.dumps(meta)


class Required(Base):
    def policy(self):
        return self.ws.policy(caller_mounts={"registry-auth": self.config_file()}, require_caller_config=True)

    def test_the_setting_reaches_the_engine(self):
        self.image_writes(caller_config={"required": True, "entries": [
            {"role": "registry-auth", "status": "applied", "reason": None, "hosts": ["registry.corp.example:5000"]}]})
        self.scan(self.policy())
        self.assertEqual(self.backend.spec("engine-image").env["BOMLENS_REQUIRE_CALLER_CONFIG"], "true")

    def test_no_setting_without_the_role(self):
        self.scan(self.ws.policy(require_caller_config=True))
        self.assertNotIn("BOMLENS_REQUIRE_CALLER_CONFIG", self.backend.spec("engine-image").env)

    def test_a_refused_file_the_engine_did_not_fail_is_a_contract_error(self):
        self.image_writes(caller_config={"required": True, "entries": [
            {"role": "registry-auth", "status": "refused", "reason": "registry-auth-creds-store"}]})
        with self.assertRaises(ContractError):
            self.scan(self.policy())

    def test_an_engine_that_reports_nothing_is_a_contract_error(self):
        self.image_writes(caller_config=None)
        with self.assertRaises(ContractError):
            self.scan(self.policy())

    def test_a_run_the_engine_failed_is_returned(self):
        self.image_writes(caller_config={"required": True, "entries": [
            {"role": "registry-auth", "status": "refused", "reason": "registry-auth-cred-helpers"}]},
            status="failed", exit_code=1)
        result = self.scan(self.policy())
        self.assertEqual(result.manifest.run_status, "failed")
        self.assertEqual(result.caller_config.not_applied[0].reason, "registry-auth-cred-helpers")


class KubernetesJob(unittest.TestCase):
    def test_an_image_pull_secret_key_as_the_config_file(self):
        spec = b.ContainerSpec(
            name="bomlens-i1-1-image", component="engine-image", image="ghcr.io/sktelecom/bomlens@sha256:" + "a" * 64,
            user="1000:1000", entrypoint=None, args=(), workdir="/host-output",
            env={"BOMLENS_REGISTRY_AUTH_FILE": REGISTRY_AUTH_TARGET},
            mounts=(b.MountSpec("/host-output", b.VOLUME_WORKSPACE, "scan1/bomlens/out", False),
                    b.MountSpec.from_secret(REGISTRY_AUTH_TARGET, PULL_REF, "registry-auth")),
            network="egress", read_only_root=True, capabilities=(), limits=b.Limits(), timeout=100, labels={},
            pull_timeout=50)
        opts = KubernetesOptions(namespace="scan", workspace_claim="pvc-workspace", fs_group=1000)
        job = job_manifest(spec, opts)
        pod = job["spec"]["template"]["spec"]
        self.assertEqual(pod["securityContext"]["fsGroup"], 1000)
        vol = next(v for v in pod["volumes"] if v["name"] == "caller-secret-0")
        self.assertEqual(vol["secret"], {"secretName": "scan-pull", "optional": False, "defaultMode": 0o400,
                                         "items": [{"key": ".dockerconfigjson", "path": SECRET_FILE, "mode": 0o400}]})
        mount = next(m for m in pod["containers"][0]["volumeMounts"] if m["mountPath"] == REGISTRY_AUTH_TARGET)
        self.assertEqual(mount, {"name": "caller-secret-0", "mountPath": REGISTRY_AUTH_TARGET, "readOnly": True,
                                 "subPath": SECRET_FILE})
        self.assertEqual(pod["containers"][0]["env"],
                         [{"name": "BOMLENS_REGISTRY_AUTH_FILE", "value": REGISTRY_AUTH_TARGET}])

    def test_the_backend_reads_a_secret_only_with_fs_group(self):
        from bomlens_runner.kubernetes import KubernetesBackend
        self.assertFalse(KubernetesBackend(None, KubernetesOptions("scan", "pvc")).secret_group_read)
        self.assertTrue(KubernetesBackend(None, KubernetesOptions("scan", "pvc", fs_group=7)).secret_group_read)


class Docker(Base):
    def backend_and_cli(self):
        from test_docker import FakeCli
        backend = DockerBackend(DockerOptions(workspace="scan-workspace", trivy_db="scan-trivy",
                                              egress_network="scan-egress"))
        cli = FakeCli()
        backend.cli = cli
        return backend, cli

    def test_a_secret_is_refused_before_any_call(self):
        backend, cli = self.backend_and_cli()
        with self.assertRaises(PolicyError) as caught:
            self.scan(self.ws.policy(caller_mounts={"registry-auth": PULL_REF}), backend)
        self.assertEqual(cli.calls, [])
        self.assertIn("workspace path", str(caught.exception))
        self.assertNotIn("scan-pull", str(caught.exception))

    def test_a_workspace_file_is_a_read_only_mount_and_no_env_value(self):
        self.scan(self.ws.policy(caller_mounts={"registry-auth": self.config_file()}))
        backend, _ = self.backend_and_cli()
        argv, env = backend.create_argv(self.backend.spec("engine-image"))
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "--mount"]
        self.assertIn(f"type=volume,src=scan-workspace,dst={REGISTRY_AUTH_TARGET},"
                      "volume-subpath=registry/config.json,volume-nocopy,readonly", mounts)
        self.assertEqual(env["BOMLENS_REGISTRY_AUTH_FILE"], REGISTRY_AUTH_TARGET)
        self.assertNotIn("DOCKER_CONFIG", env)
        self.assertNotIn("docker.sock", " ".join(argv))
        joined = " ".join(argv) + json.dumps(env)
        for secret in ("pull-pass-0451", "mirror-pass-7781", "identity-token-55aa"):
            self.assertNotIn(secret, joined)


class Masking(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()

    def tearDown(self):
        self.ws.cleanup()

    def write(self, text):
        path = self.ws.root / "config.json"
        path.write_text(text)
        return path

    def test_the_credentials_of_each_entry(self):
        values = secret_values_from_docker_config(self.write(json.dumps(CONFIG)))
        auth = CONFIG["auths"]["registry.corp.example:5000"]["auth"]
        for want in (auth, USER_PASS, "pull-pass-0451", "mirror-pass-7781", "identity-token-55aa",
                     "registry-token-66bb"):
            self.assertIn(want, values)
        self.assertNotIn("robot", values)
        self.assertNotIn("scanner", values)
        masked = LogMasker(values)(f"auth {auth} for {USER_PASS} then pull-pass-0451")
        self.assertNotIn("pull-pass-0451", masked)
        self.assertNotIn(auth, masked)

    def test_keys_in_any_case_and_given_twice(self):
        auth = base64.b64encode(b"robot:case-pass-3141").decode()
        text = ('{"Auths": {"r.example": {"AUTH": "%s", "Password": "first-pass-2718", '
                '"password": "second-pass-1618", "IdentityToken": "id-token-1414"}}}' % auth)
        values = secret_values_from_docker_config(self.write(text))
        for want in (auth, "robot:case-pass-3141", "case-pass-3141", "first-pass-2718", "second-pass-1618",
                     "id-token-1414"):
            self.assertIn(want, values)

    def test_keys_go_folds_to_ascii(self):
        text = ('{"auths": {"r.example": {"\u0131dentitytoken": "dotless-token-1732", '
                '"pa\u017fsword": "long-s-pass-5772", "\u0130DENTITYTOKEN": "dotted-token-2236"}}}')
        values = secret_values_from_docker_config(self.write(text))
        for want in ("dotless-token-1732", "long-s-pass-5772", "dotted-token-2236"):
            self.assertIn(want, values)

    def test_a_file_that_is_not_a_config_adds_nothing(self):
        for text in ("not json", "[]", "[[1, 2]]", '["ab"]', '{"auths": []}', '{"auths": {"h": "x"}}', ""):
            self.assertEqual(secret_values_from_docker_config(self.write(text)), [], text)
        self.assertEqual(secret_values_from_docker_config(self.ws.root / "missing.json"), [])

    def test_a_link_is_not_read(self):
        target = self.write(json.dumps(CONFIG))
        link = self.ws.root / "link.json"
        link.symlink_to(target)
        self.assertEqual(secret_values_from_docker_config(link), [])


class Manifest(unittest.TestCase):
    def doc(self, **kw):
        doc = manifest(version="1.6.0")
        doc["input"] = {"kind": "image", "mode": "IMAGE", "target": "x",
                        "image": {"reference": "x", "source": None, "digest": None, "platform": None}}
        doc.update(kw)
        return doc

    def test_hosts_and_read_error(self):
        doc = self.doc(caller_config={"required": False, "entries": [
            {"role": "registry-auth", "status": "applied", "reason": None, "hosts": ["a.example", "b.example:5000"]}]})
        doc["input"]["image"]["read_error"] = "image-not-found"
        result = parse_manifest(doc)
        self.assertEqual(result.image_read_error, "image-not-found")
        self.assertEqual(result.caller_config.entries[0].hosts, ("a.example", "b.example:5000"))

    def test_an_entry_without_hosts_and_a_read_image(self):
        result = parse_manifest(self.doc(caller_config={"required": False, "entries": [
            {"role": "registry-auth", "status": "refused", "reason": "registry-auth-no-auths"}]}))
        self.assertIsNone(result.image_read_error)
        self.assertIsNone(result.caller_config.entries[0].hosts)
        self.assertNotIn("hosts", result.caller_config.as_dict()["entries"][0])

    def test_hosts_must_be_names(self):
        for bad in ("a.example", [1], {"a": 1}):
            with self.assertRaises(ContractError, msg=repr(bad)):
                parse_manifest(self.doc(caller_config={"required": False, "entries": [
                    {"role": "registry-auth", "status": "applied", "reason": None, "hosts": bad}]}))


if __name__ == "__main__":
    unittest.main()
