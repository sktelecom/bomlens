# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Caller configuration: the per-role record, the opt-in failure, and the
masking of bomlens-stage1.log and on_log."""

import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from _support import ENGINE, FakeBackend, Workspace, manifest, write_output

from bomlens_runner import backend as b
from bomlens_runner.cli import load_policy, main as cli_main
from bomlens_runner.docker import DockerBackend, DockerOptions
from bomlens_runner.errors import ContractError, PolicyError
from bomlens_runner.manifest import parse_manifest
from bomlens_runner.masking import LogMasker, mask_line, secret_values_from_text
from bomlens_runner.orchestrator import STAGE1_CONFIG_NAME, STAGE1_LOG_MAX, STAGE1_LOG_NAME, _Log, run_source_scan
from bomlens_runner.policy import SecretRef

SETTINGS_XML = """<settings>
  <servers>
    <server><id>corp</id><username>deploy</username><password>MVNPASS-91q</password></server>
    <server><id>gitlab</id>
      <configuration><httpHeaders><property>
        <name>Private-Token</name><value>GLPAT-7c1e9a</value>
      </property></httpHeaders></configuration>
    </server>
  </servers>
  <mirrors><mirror><id>corp</id><url>https://mvn.corp.example/repo</url><mirrorOf>*</mirrorOf></mirror></mirrors>
</settings>
"""
SECURITY_XML = "<settingsSecurity><master>{MASTERPW-55k=}</master></settingsSecurity>\n"
GRADLE_PROPERTIES = """org.gradle.jvmargs=-Xmx2g
corpRepoUser=deploy
corpRepoPassword=GRADLEPW-12g
systemProp.https.proxyPassword=PROXYPW-34p
artifactoryToken = "ARTTOK-77a"
org.gradle.parallel=true
"""
INIT_GRADLE = """allprojects {
  repositories {
    maven {
      url "https://mvn.corp.example/repo"
      credentials { username "deploy"; password "INITPW-90i" }
    }
  }
}
"""

NPMRC = """; the operator's npm user config
//npm.corp.example/:_authToken=NPMUSER-8d2b
//npm.other.example:8443/repo/:_auth=ZGVwbG95Ok5QTUFVVEgtNjZh
//npm.other.example:8443/repo/:_password=TlBNUFctNDRx
//npm.other.example:8443/repo/:username=deploy
@corp:registry=https://npm.corp.example/
always-auth=true
"""

# Lines a resolver prints, with every kind of credential the masker covers.
STAGE1_LINES = [
    "[build-prep] maven: using the mounted settings.xml",
    "Downloading from corp: https://deploy:URLPASS-11u@mvn.corp.example/repo/a/b/1/b-1.pom",
    "[DEBUG] Authorization: Basic ZGVwbG95OkJBU0lDLTIy",
    "> GET /api/v4/packages HTTP/1.1 Private-Token: GLPAT-7c1e9a",
    "npm http fetch GET 401 https://npm.corp.example/left-pad (//npm.corp.example/:_authToken=NPMTOK-4f9a)",
    "[ERROR] password MVNPASS-91q rejected for server corp",
    "Could not resolve: credentials GRADLEPW-12g and INITPW-90i and PROXYPW-34p and ARTTOK-77a",
    "decrypting with {MASTERPW-55k=}",
    "proxy https://mirror.corp.example/registry/ answered 503",
    "always-auth=true",
]
SECRETS = ["URLPASS-11u", "ZGVwbG95OkJBU0lDLTIy", "GLPAT-7c1e9a", "NPMTOK-4f9a", "MVNPASS-91q", "GRADLEPW-12g",
           "INITPW-90i", "PROXYPW-34p", "ARTTOK-77a", "MASTERPW-55k", "mirror.corp.example/registry"]


class Base(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()
        self.backend = FakeBackend(self.ws.root)
        self.lines = []

    def tearDown(self):
        self.ws.cleanup()

    def scan(self, policy=None):
        return run_source_scan(policy or self.ws.policy(), self.backend, scan_id="s1", project="demo", version="1.0",
                               scan_dir=self.ws.scan_dir, source=self.ws.source,
                               on_log=lambda stage, line: self.lines.append((stage, line)))

    def stage2_writes(self, caller_config=None, status="succeeded", exit_code=0):
        """Stage 2's manifest: run status and caller_config as given."""
        original = self.backend.run

        def run(spec, on_line, cancelled):
            outcome = original(spec, on_line, cancelled)
            if spec.component == "engine-stage2":
                out = self.backend.local(spec, "/host-output")
                outputs = [write_output(out, "demo_1.0_bom.json", {"bomFormat": "CycloneDX"}, "sbom.cyclonedx")]
                doc = manifest(outputs=outputs, version="1.5.0")
                doc["run"]["status"], doc["run"]["exit_code"] = status, exit_code
                if caller_config is not None:
                    doc["caller_config"] = caller_config
                (out / "bomlens-result.json").write_text(json.dumps(doc))
            return outcome
        self.backend.run = run

    def settings(self):
        conf = self.ws.root / "conf"
        conf.mkdir()
        (conf / "settings.xml").write_text(SETTINGS_XML)
        (conf / "settings-security.xml").write_text(SECURITY_XML)
        (conf / "gradle.properties").write_text(GRADLE_PROPERTIES)
        (conf / "init.d").mkdir()
        (conf / "init.d" / "repos.gradle").write_text(INIT_GRADLE)
        return {"maven-settings": conf / "settings.xml", "maven-settings-security": conf / "settings-security.xml",
                "gradle-properties": conf / "gradle.properties", "gradle-init": conf / "init.d"}


class Masking(Base):
    def test_stage1_log_and_on_log_hold_no_credential(self):
        self.backend.logs["engine-stage1"] = STAGE1_LINES
        result = self.scan(self.ws.policy(caller_mounts=self.settings(),
                                          log_mask_values=("https://mirror.corp.example/registry/",)))
        saved = (result.output_dir / STAGE1_LOG_NAME).read_text()
        sent = "\n".join(line for stage, line in self.lines if stage == "cdxgen")
        for text, what in ((saved, "bomlens-stage1.log"), (sent, "on_log")):
            for secret in SECRETS:
                self.assertNotIn(secret, text, f"{what} holds {secret}")
        # The rest stays readable.
        self.assertIn("https://***@mvn.corp.example/repo/a/b/1/b-1.pom", saved)
        self.assertIn("maven: using the mounted settings.xml", saved)
        self.assertIn("always-auth=true", saved)
        self.assertIn("proxy *** answered 503", saved)

    def test_the_rules_alone_without_mounts(self):
        self.backend.logs["engine-stage1"] = ["https://u:SECRETPW-1@host.example/x", "token=TOK-ABCDEF",
                                              "Authorization: Bearer abcdefghijkl", "<password>PW-XYZ</password>"]
        result = self.scan()
        saved = (result.output_dir / STAGE1_LOG_NAME).read_text()
        self.assertEqual(saved, "https://***@host.example/x\ntoken=***\nAuthorization: Bearer ***\n"
                                "<password>***</password>\n")

    def test_masking_happens_before_the_tail_is_cut(self):
        # The saved file is the masked tail: a secret is never cut in half
        # and kept in part, wherever the cut falls in a line.
        for pad in (1, 7, 999, 1000, 4093):
            log = _Log(None, "cdxgen", LogMasker(["PW-SPLIT-1"]))
            line = "x" * pad + " password=PW-SPLIT-1 PW-SPLIT-1"
            masked_len = len(log.mask(line)) + 1
            for _ in range(STAGE1_LOG_MAX // masked_len + 3):
                log(line)
            tail = bytes(log.tail).decode()
            self.assertLessEqual(len(log.tail), STAGE1_LOG_MAX)
            self.assertGreater(len(log.tail), STAGE1_LOG_MAX - len(line) - 32)
            self.assertNotIn("PW-SPLIT", tail, pad)
            self.assertNotIn("SPLIT-1", tail, pad)
            # The tail starts at a whole line: no cut "***" or character.
            masked = log.mask(line) + "\n"
            self.assertTrue(tail.startswith(masked), pad)
            self.assertEqual(set(tail.split("\n")[:-1]), {masked[:-1]}, pad)

    def test_docker_secret_refs_of_stage1_env_are_masked(self):
        class Resolving(FakeBackend):
            def secret_for_masking(self, ref):
                return {"proxy": "http://user:PROXYSECRET-9@proxy.example:3128"}.get(ref.name)
        self.backend = Resolving(self.ws.root)
        self.backend.logs["engine-stage1"] = ["using proxy PROXYSECRET-9"]
        result = self.scan(self.ws.policy(stage1_env={"HTTPS_PROXY": SecretRef("proxy", "url")}))
        self.assertNotIn("PROXYSECRET-9", (result.output_dir / STAGE1_LOG_NAME).read_text())

    def test_docker_backend_resolves_secret_refs_for_masking_only(self):
        ref = SecretRef("proxy", "url")
        backend = DockerBackend(DockerOptions(workspace="w", secrets=lambda r: "PROXY-VALUE-1"))
        self.assertEqual(backend.secret_for_masking(ref), "PROXY-VALUE-1")
        self.assertIsNone(DockerBackend(DockerOptions(workspace="w")).secret_for_masking(ref))

        def broken(r):
            raise KeyError("no such secret")
        self.assertIsNone(DockerBackend(DockerOptions(workspace="w", secrets=broken)).secret_for_masking(ref))
        self.assertIsNone(DockerBackend(DockerOptions(workspace="w", secrets=lambda r: 42)).secret_for_masking(ref))

    def test_policy_file_reads_mask_values_from_the_environment(self):
        base = {"images": {"engine": ENGINE},
                "workspace": {"name": "w", "local_root": "/w"}, "kubernetes": {"namespace": "scan"}}
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "p.json"
            f.write_text(json.dumps(dict(base, log_mask_values=["LITERAL-VALUE", {"env": "BOMLENS_TEST_MASK"}],
                                         require_caller_config=True)))
            with mock.patch.dict(os.environ, {"BOMLENS_TEST_MASK": "FROM-ENV-VALUE"}):
                policy = load_policy(f)[0]
            self.assertEqual(policy.log_mask_values, ("LITERAL-VALUE", "FROM-ENV-VALUE"))
            self.assertTrue(policy.require_caller_config)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("BOMLENS_TEST_MASK", None)
                with self.assertRaises(PolicyError) as caught:
                    load_policy(f)
            self.assertIn("BOMLENS_TEST_MASK", str(caught.exception))
            for bad in ({"env": 3}, {"env": "X", "other": 1}, "abc"):
                f.write_text(json.dumps(dict(base, log_mask_values=[bad])))
                with self.assertRaises(PolicyError):
                    load_policy(f)
            f.write_text(json.dumps(dict(base, require_caller_config="yes")))
            with self.assertRaises(PolicyError):
                load_policy(f)

    def test_policy_file_reads_root_capabilities_and_refuses_unknown_keys(self):
        base = {"images": {"engine": ENGINE},
                "workspace": {"name": "w", "local_root": "/w"}, "kubernetes": {"namespace": "scan"}}
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "p.json"
            f.write_text(json.dumps(dict(base, root_capabilities=["CHOWN", "FOWNER"])))
            self.assertEqual(load_policy(f)[0].root_capabilities, ("CHOWN", "FOWNER"))
            f.write_text(json.dumps(base))
            self.assertEqual(load_policy(f)[0].root_capabilities,
                             ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"))
            f.write_text(json.dumps(dict(base, root_capabilities=["SYS_ADMIN"])))
            with self.assertRaises(PolicyError):
                load_policy(f)
            f.write_text(json.dumps(dict(base, root_capabilites=["CHOWN"])))
            with self.assertRaises(PolicyError) as caught:
                load_policy(f)
            self.assertIn("root_capabilites", str(caught.exception))

    def test_policy_and_command_errors_are_runner_errors_not_tracebacks(self):
        base = {"images": {"engine": ENGINE},
                "workspace": {"name": "w", "local_root": "/w"}, "kubernetes": {"namespace": "scan"}}
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "p.json"
            for bad in (dict(base, limits={"memory": 1}), dict(base, timeouts={"nope": 1}),
                        dict(base, trivy_db={"local_root": "/t"}), dict(base, limits=3), dict(base, root_capabilities=[1]),
                        dict(base, images="ghcr.io/x")):
                f.write_text(json.dumps(bad))
                with self.assertRaises(PolicyError):
                    load_policy(f)
            f.write_text("[]")
            with self.assertRaises(PolicyError):
                load_policy(f)
            f.write_text(json.dumps(base))
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                code = cli_main(["source", "--policy", str(f), "--scan-id", "s1", "--scan-dir", "/w/s1",
                                 "--source", "/w/s1/src", "--project", "p", "--version", "1",
                                 "--api", "http://127.0.0.1:1", "--token-file", str(Path(d) / "missing")])
            self.assertEqual(code, 1)
            doc = json.loads(out.getvalue())
            self.assertEqual(doc["error"], "PolicyError")

    def test_a_value_split_by_the_backend_read_size_is_masked(self):
        # A line longer than one read (64 KiB) with the secret across the
        # read boundary: the backends join the pieces before masking.
        for offset in (1, 3, 5, len("SPLIT-SECRET-77") - 1):
            line = "x" * (b.LINE_READ - offset) + " SPLIT-SECRET-77 password=RULE-SECRET-1 end"
            pieces = list(b.joined_lines(io.BytesIO((line + "\nnext\n").encode()).readline))
            self.assertEqual(pieces, [line.encode(), b"next"])
            masked = LogMasker(["SPLIT-SECRET-77"])(pieces[0].decode())
            self.assertNotIn("SPLIT-SECRET", masked)
            self.assertNotIn("RULE-SECRET", masked)
        # Through the Docker backend's reader, whose fake stream reads 64 KiB at a time.
        from test_docker import make, run
        line = "y" * (b.LINE_READ - 4) + " DOCKER-SECRET-9 tail"
        backend, cli = make(cli_kw={"lines": ["2026-12-25T00:00:00.000000001Z " + line, "2026-12-25T00:00:01Z after"]})
        _, lines = run(backend)
        self.assertEqual(lines, [line, "after"])
        self.assertNotIn("DOCKER-SECRET", LogMasker(["DOCKER-SECRET-9"])(lines[0]))

    def test_a_line_over_the_join_limit_is_cut_after_a_space(self):
        words = ("w" * 999 + " ") * (b.LINE_JOIN_MAX // 1000 + 5)
        pieces = list(b.joined_lines(io.BytesIO((words + "\n").encode()).readline))
        self.assertEqual(b"".join(pieces), words.encode())
        self.assertTrue(all(p.endswith(b" ") for p in pieces[:-1]))
        self.assertTrue(all(len(p) <= b.LINE_JOIN_MAX + b.LINE_READ for p in pieces))
        # No space to cut at: the cut falls between UTF-8 characters.
        text = "\u00e9" * (b.LINE_JOIN_MAX // 2 + 10)
        pieces = list(b.joined_lines(io.BytesIO(text.encode()).readline))
        self.assertEqual("".join(p.decode() for p in pieces), text)

    def test_a_line_of_continuation_bytes_is_cut_without_looping(self):
        data = b"\x80" * (b.LINE_JOIN_MAX + 100)
        pieces = list(b.joined_lines(io.BytesIO(data).readline))
        self.assertEqual(b"".join(pieces), data)
        self.assertEqual(len(pieces[0]), b.LINE_JOIN_MAX)
        # A cut that backs up over a multi-byte character keeps it whole.
        text = ("a" * (b.LINE_JOIN_MAX - 1) + "\u00e9" + "b" * 10).encode()
        pieces = list(b.joined_lines(io.BytesIO(text).readline))
        self.assertEqual(pieces[0], b"a" * (b.LINE_JOIN_MAX - 1))
        self.assertEqual(b"".join(pieces), text)

    def test_url_values_in_the_forms_a_tool_prints(self):
        mask = LogMasker(["https://deploy:URLPW-12@Registry.Corp.Example/npm/group/"])
        for form in ("https://registry.corp.example/npm/group", "https://registry.corp.example:443/npm/group/",
                     "sparse+https://registry.corp.example/npm/group/", "HTTPS://REGISTRY.CORP.EXAMPLE/NPM/GROUP",
                     "deploy:URLPW-12", "URLPW-12",
                     "https://deploy:URLPW-12@registry.corp.example:443/npm/group"):
            self.assertEqual(mask(f"get {form} ok"), "get *** ok", form)
        # The path alone is not masked: other registries and local folders
        # have the same path.
        npm = LogMasker(["https://registry.corp.example/npm/"])
        for text in ("GET https://registry.npmjs.org/npm/-/npm-10.tgz", "node_modules/npm/package.json",
                     "/usr/lib/node_modules/npm/bin"):
            self.assertEqual(npm(text), text)
        maven = LogMasker(["https://mvn.corp.example/maven2"])
        public = "Downloading from central: https://repo1.maven.org/maven2/org/a/b/1/b-1.pom"
        self.assertEqual(maven(public), public)
        # Another port is another address.
        self.assertIn("8443", mask("get https://registry.corp.example:8443/x ok"))
        http = LogMasker(["http://mirror.example/repo"])
        self.assertEqual(http("a http://mirror.example:80/repo/ b"), "a *** b")
        # A value that begins another leaves no tail of the longer one.
        both = LogMasker(["TOKEN-ABCD", "TOKEN-ABCD-EXTRA"])
        self.assertEqual(both("x TOKEN-ABCD-EXTRA y TOKEN-ABCD z"), "x *** y *** z")

    def test_overlapping_values_leave_no_tail(self):
        mask = LogMasker(["abcd-1234", "1234-secretvalue"])
        self.assertEqual(mask("x abcd-1234-secretvalue y"), "x *** y")
        self.assertEqual(mask("x ABCD-1234-SecretValue y"), "x *** y")
        # Overlapping matches of one value, and touching ones, become one ***.
        self.assertEqual(LogMasker(["abab"])("x ababab y"), "x *** y")
        self.assertEqual(LogMasker(["TOKEN-A1", "TOKEN-B2"])("TOKEN-A1TOKEN-B2."), "***.")

    def test_case_is_ignored_with_characters_outside_ascii(self):
        # KELVIN SIGN and dotless i match k and i when case is ignored.
        mask = LogMasker(["token-kilo-abc"])
        self.assertEqual(mask("x TO\u212aEN-\u212aILO-ABC y"), "x *** y")
        self.assertEqual(mask("\u0130 tokEN-k\u0131lo-abc"), "\u0130 ***")
        self.assertEqual(LogMasker(["p\u00e4ssw\u00f6rd-xyz"])("a P\u00c4SSW\u00d6RD-XYZ b"), "a *** b")
        self.assertEqual(LogMasker(["\u00e4\u00e4\u00e4\u00e4"])("1 \u00c4\u00e4\u00c4\u00e4 2"), "1 *** 2")

    def test_many_values_on_a_long_line_stay_fast(self):
        values = [f"https://deploy:Secret{i}x@repo.corp.example/npm/group{i}/" for i in range(256)]
        mask = LogMasker(values)
        line = ("get https://repo.corp.example/npm/other https://repo.corp.example/npm/group7 0123 "
                * 13000)[: 1 << 20]
        start = time.monotonic()
        out = mask(line)
        # About a second here; the bound only catches a return to a cost per
        # position and value.
        self.assertLess(time.monotonic() - start, 30)
        self.assertNotIn("group7", out)
        self.assertIn("npm/other", out)

    def test_encoded_forms_of_a_value_are_masked(self):
        mask = LogMasker(["p@ss w/rd\"9"])
        for form in ("p%40ss%20w%2Frd%229", "p%40ss+w%2Frd%229", "p%40ss%20w/rd%229", 'p@ss w/rd\\"9'):
            self.assertEqual(mask(f"a {form} b"), "a *** b", form)

    def test_the_engine_rules_match_the_shell_masker_lines(self):
        # tests/test-credential-masking.sh compares the whole fake log with
        # mask_log_stream; these are its lines that matter most here.
        self.assertEqual(mask_line("//npm.internal.example/:_authToken=NPMTOKEN-4f9a1c"),
                         "//npm.internal.example/:_authToken=***")
        self.assertEqual(mask_line("Looking in indexes: https://deploy:PIPPASS-77x@pypi.internal.example/simple"),
                         "Looking in indexes: https://***@pypi.internal.example/simple")
        self.assertEqual(mask_line("mavenPassword=FAKEGRADLE-12g"), "mavenPassword=***")

    def test_values_from_settings_files(self):
        self.assertEqual(secret_values_from_text(SETTINGS_XML), ["MVNPASS-91q", "GLPAT-7c1e9a"])
        self.assertEqual(secret_values_from_text(SECURITY_XML), ["{MASTERPW-55k=}"])
        self.assertEqual(secret_values_from_text(GRADLE_PROPERTIES), ["GRADLEPW-12g", "PROXYPW-34p", "ARTTOK-77a"])
        self.assertEqual(secret_values_from_text(INIT_GRADLE), ["INITPW-90i"])
        # Not values: an environment lookup, a placeholder, a yes/no setting.
        self.assertEqual(secret_values_from_text('password = System.getenv("PW")\nrepoPassword=${PW}\n'
                                                 'authEnabled=true\n'), [])
        # Names that end in Pass or Pw, or in Key after api, access, secret,
        # private or auth; not sonar.projectKey, signing.keyId, signing.key,
        # a keystore path or passive.
        self.assertEqual(secret_values_from_text("nexusPass=NPASS-1\nrepoPw=RPW-22\nsigning.secretKey=SKEY-333\n"
                                                 "artifactoryApiKey=AKEY-4444\nAWS_ACCESS_KEY=AKIA-55555\n"
                                                 "signing.privateKey=PKEY-666\nsonar.projectKey=my-project\n"
                                                 "signing.keyId=ABCD1234\nsigning.key=ARMORED-1\n"
                                                 "android.injected.signing.store.file=/k/release.keystore\n"
                                                 "keystoreFile=/k/store.jks\npassive=maybe\nbypass=false\n"),
                         ["NPASS-1", "RPW-22", "SKEY-333", "AKEY-4444", "AKIA-55555", "PKEY-666"])
        self.assertEqual(secret_values_from_text('  apiKey = "SKEY-99"\n  def keyId = "KID-1"\n'
                                                 '  projectKey "proj-1"\n'), ["SKEY-99"])
        # API key headers.
        self.assertEqual(secret_values_from_text(
            "<property><name>X-JFrog-Art-Api</name><value>AKC-ART-1</value></property>"
            "<property><name>X-Api-Key</name><value>APIKEY-22</value></property>"
            "<property><name>X-Request-Id</name><value>req-abcd</value></property>"), ["AKC-ART-1", "APIKEY-22"])

    def test_values_from_an_npm_user_config(self):
        # The token, each base64 value and what it decodes to (user:password,
        # and the password alone); not the user name, a registry or a switch.
        self.assertEqual(secret_values_from_text(NPMRC),
                         ["NPMUSER-8d2b", "ZGVwbG95Ok5QTUFVVEgtNjZh", "deploy:NPMAUTH-66a", "NPMAUTH-66a",
                          "TlBNUFctNDRx", "NPMPW-44q"])
        self.assertEqual(secret_values_from_text("_authToken=UNSCOPED-1\n//h/:_authToken=${NPM_TOKEN}\n"),
                         ["UNSCOPED-1"])

    def test_npm_user_config_lines_split_and_read_as_npm_reads_them(self):
        # A CR alone ends a line, a byte order mark or a form feed before the
        # key and quotes around it do not hide it, and the value is read
        # without an inline comment (the text as written is masked too).
        text = ("\ufeff\"//a.example/:_authToken\"=CRTOK-11aa\r//b.example/:_authToken=CRTOK-22bb ; note\r"
                "\f'//c.example/:_password' = \"TlBNUFctNDRx\" # base64\r\n"
                "//d.example/:_authToken=ESC\\;TOK-33cc;rest\n")
        values = secret_values_from_text(text)
        for value in ("CRTOK-11aa", "CRTOK-22bb", "TlBNUFctNDRx", "NPMPW-44q", "ESC;TOK-33cc"):
            self.assertIn(value, values)
        # A double-quoted key or value is read as JSON, escapes undone.
        values = secret_values_from_text('//e.example/:_authToken="JSON\\u002dTOK-44dd"\n'
                                         '"//f.example/:\\u005fauthToken"=JSONKEY-55ee\n'
                                         '//g.example/:_auth=ZGVwbG95Ok5QTUFVVEgtNjZh ;c\n')
        for value in ("JSON-TOK-44dd", "JSONKEY-55ee", "NPMAUTH-66a"):
            self.assertIn(value, values)
        values = secret_values_from_text(text)
        # The value alone is masked, so a tool that prints it is covered.
        self.assertLess(values.index("CRTOK-22bb"), values.index("CRTOK-22bb ; note"))

    def test_an_npm_user_config_from_the_workspace_masks_the_stage1_log(self):
        conf = self.ws.root / "conf"
        conf.mkdir()
        (conf / "npmrc").write_text(NPMRC)
        self.backend.logs["engine-stage1"] = [
            "npm verb token NPMUSER-8d2b", "npm http basic deploy:NPMAUTH-66a", "password NPMPW-44q rejected",
            "npm verb auth ZGVwbG95Ok5QTUFVVEgtNjZh", "[build-prep] npm: using the mounted npm user config"]
        result = self.scan(self.ws.policy(caller_mounts={"npm-userconfig": conf / "npmrc"}))
        saved = (result.output_dir / STAGE1_LOG_NAME).read_text()
        sent = "\n".join(line for stage, line in self.lines if stage == "cdxgen")
        for text in (saved, sent):
            for secret in ("NPMUSER-8d2b", "NPMAUTH-66a", "NPMPW-44q", "ZGVwbG95Ok5QTUFVVEgtNjZh"):
                self.assertNotIn(secret, text)
        self.assertIn("npm: using the mounted npm user config", saved)

    def test_mask_values_are_checked_and_not_shown(self):
        policy = self.ws.policy(log_mask_values=("SECRET-VALUE-1",))
        self.assertNotIn("SECRET-VALUE-1", repr(policy))
        for bad in (("abc",), ("a\nb-long",), (42,)):
            with self.assertRaises(PolicyError) as caught:
                self.ws.policy(log_mask_values=bad)
            self.assertNotIn("a\nb-long", str(caught.exception))
        self.assertEqual(repr(LogMasker(["SECRET-VALUE-1"])), "LogMasker(...)")

    def test_values_never_reach_a_container(self):
        self.scan(self.ws.policy(log_mask_values=("SECRET-VALUE-1",)))
        for spec in self.backend.specs:
            self.assertNotIn("SECRET-VALUE-1", json.dumps({k: str(v) for k, v in spec.env.items()}))
            self.assertNotIn("SECRET-VALUE-1", " ".join(spec.args))


class Record(Base):
    def test_default_path_is_unchanged(self):
        result = self.scan()
        env = self.backend.spec("engine-stage1").env
        self.assertNotIn("BOMLENS_CALLER_CONFIG_ROLES", env)
        self.assertNotIn("BOMLENS_REQUIRE_CALLER_CONFIG", env)
        self.assertFalse((result.output_dir / STAGE1_CONFIG_NAME).exists())
        self.assertIsNone(result.caller_config)
        self.assertIsNone(result.as_metadata()["caller_config"])

    def test_both_stages_are_told_the_roles_and_the_switch(self):
        mounts = self.settings()
        cache = self.ws.root / "cache-m2"
        cache.mkdir()
        roles = ("maven-settings", "maven-settings-security", "gradle-properties", "gradle-init")
        self.stage2_writes({"required": True, "entries": [{"role": r, "status": "applied", "reason": None}
                                                          for r in roles]})
        self.scan(self.ws.policy(caller_mounts={**mounts, "cache-maven": cache}, require_caller_config=True))
        for component in ("engine-stage1", "engine-stage2"):
            env = self.backend.spec(component).env
            self.assertEqual(env["BOMLENS_CALLER_CONFIG_ROLES"], " ".join(roles), component)
            self.assertEqual(env["BOMLENS_REQUIRE_CALLER_CONFIG"], "true", component)

    def test_required_refuses_a_run_the_engine_did_not_fail_without_a_report(self):
        policy = self.ws.policy(caller_mounts=self.settings(), require_caller_config=True)
        applied = [{"role": r, "status": "applied", "reason": None}
                   for r in ("maven-settings", "maven-settings-security", "gradle-properties", "gradle-init")]
        for caller_config in (None,  # an engine before contract 1.5.0
                              {"required": False, "entries": applied},
                              {"required": True, "entries": applied[:3]},
                              {"required": True, "entries": applied[:3] + [
                                  {"role": "gradle-init", "status": "ignored", "reason": "already-present"}]}):
            self.setUp()
            policy = self.ws.policy(caller_mounts=self.settings(), require_caller_config=True)
            self.stage2_writes(caller_config)
            with self.assertRaises(ContractError, msg=caller_config):
                self.scan(policy)
        # The engine failed the run itself, or reported every role applied.
        self.setUp()
        policy = self.ws.policy(caller_mounts=self.settings(), require_caller_config=True)
        self.stage2_writes(None, status="failed", exit_code=1)
        self.assertEqual(self.scan(policy).manifest.run_status, "failed")
        self.setUp()
        policy = self.ws.policy(caller_mounts=self.settings(), require_caller_config=True)
        self.stage2_writes({"required": True, "entries": applied})
        self.assertTrue(self.scan(policy).caller_config.required)
        # Without required, nothing is checked.
        self.setUp()
        self.stage2_writes(None)
        self.assertIsNone(self.scan(self.ws.policy(caller_mounts=self.settings())).caller_config)

    def test_a_refused_npm_user_config_fails_a_required_run(self):
        conf = self.settings()
        (self.ws.root / "conf" / "npmrc").write_text("_authToken=UNSCOPED-1\n")
        mounts = {"maven-settings": conf["maven-settings"], "npm-userconfig": self.ws.root / "conf" / "npmrc"}
        refused = {"required": True, "entries": [
            {"role": "maven-settings", "status": "applied", "reason": None},
            {"role": "npm-userconfig", "status": "refused", "reason": "npmrc-unscoped-token"}]}
        self.stage2_writes(refused)
        with self.assertRaises(ContractError):
            self.scan(self.ws.policy(caller_mounts=mounts, require_caller_config=True))
        for component in ("engine-stage1", "engine-stage2"):
            self.assertEqual(self.backend.spec(component).env["BOMLENS_CALLER_CONFIG_ROLES"],
                             "maven-settings npm-userconfig")
        # Without required the run goes on, and caller_config says why.
        self.tearDown()
        self.setUp()
        conf = self.settings()
        (self.ws.root / "conf" / "npmrc").write_text("_authToken=UNSCOPED-1\n")
        self.stage2_writes(dict(refused, required=False))
        result = self.scan(self.ws.policy(caller_mounts={"npm-userconfig": self.ws.root / "conf" / "npmrc"}))
        self.assertEqual([(e.role, e.status, e.reason) for e in result.caller_config.not_applied],
                         [("npm-userconfig", "refused", "npmrc-unscoped-token")])
        # The engine failed the required run itself: the result says so.
        self.tearDown()
        self.setUp()
        conf = self.settings()
        (self.ws.root / "conf" / "npmrc").write_text("_authToken=UNSCOPED-1\n")
        self.stage2_writes(refused, status="failed", exit_code=1)
        result = self.scan(self.ws.policy(caller_mounts={"npm-userconfig": self.ws.root / "conf" / "npmrc"},
                                          require_caller_config=True))
        self.assertEqual(result.manifest.run_status, "failed")

    def test_required_without_settings_mounts_is_a_plain_run(self):
        cache = self.ws.root / "cache-m2"
        cache.mkdir()
        result = self.scan(self.ws.policy(caller_mounts={"cache-maven": cache}, require_caller_config=True))
        for component in ("engine-stage1", "engine-stage2"):
            env = self.backend.spec(component).env
            self.assertNotIn("BOMLENS_REQUIRE_CALLER_CONFIG", env, component)
            self.assertNotIn("BOMLENS_CALLER_CONFIG_ROLES", env, component)
        self.assertEqual(result.manifest.run_status, "succeeded")
        self.assertIsNone(result.caller_config)
        result = self.scan(self.ws.policy(require_caller_config=True))
        self.assertEqual(result.manifest.run_status, "succeeded")

    def test_the_restore_neither_reports_nor_enforces(self):
        self.backend.outcomes["engine-stage1"] = b.ContainerOutcome(started=True, exit_code=137, timed_out=True)
        self.stage2_writes(None, status="failed", exit_code=1)
        self.scan(self.ws.policy(caller_mounts=self.settings(), require_caller_config=True))
        env = self.backend.spec("engine-restore").env
        self.assertEqual(env["BOMLENS_GUARD_RESTORE_ONLY"], "1")
        self.assertNotIn("BOMLENS_REQUIRE_CALLER_CONFIG", env)
        self.assertNotIn("BOMLENS_CALLER_CONFIG_ROLES", env)

    def test_the_caller_cannot_set_them_itself(self):
        for name in ("BOMLENS_CALLER_CONFIG_ROLES", "BOMLENS_REQUIRE_CALLER_CONFIG"):
            with self.assertRaises(PolicyError):
                self.ws.policy(stage1_env={name: "true"})

    def test_a_stage1_that_did_not_start_is_recorded_as_not_mounted(self):
        self.backend.outcomes["engine-stage1"] = b.ContainerOutcome(start_error="Kubernetes: the Pod did not start in time")
        seen = {}
        stage2 = self.backend.run

        def run(spec, on_line, cancelled):
            if spec.component == "engine-stage2":
                out = self.backend.local(spec, "/host-output")
                seen.update(json.loads((out / STAGE1_CONFIG_NAME).read_text()))
            return stage2(spec, on_line, cancelled)
        self.backend.run = run
        # The engine fails such a required run (tests/test-engine-contract.sh).
        self.stage2_writes(None, status="failed", exit_code=1)
        self.scan(self.ws.policy(caller_mounts=self.settings(), require_caller_config=True))
        self.assertEqual(seen["version"], 1)
        self.assertTrue(seen["required"])
        self.assertEqual([(e["role"], e["status"], e["reason"]) for e in seen["entries"]],
                         [(r, "not_mounted", "stage1-not-started") for r in
                          ("maven-settings", "maven-settings-security", "gradle-properties", "gradle-init")])

    def test_a_mount_problem_names_the_secret_roles(self):
        class SecretBackend(FakeBackend):
            secret_mounts = True
        self.backend = SecretBackend(self.ws.root)
        self.backend.outcomes["engine-stage1"] = b.ContainerOutcome(
            start_error="Kubernetes: the Pod did not start in time (mount problem: its volumes, among them the "
                        "Secret mounts of maven-settings, or its sandbox were not set up after 120 s)")
        seen = {}
        original = self.backend.run

        def run(spec, on_line, cancelled):
            if spec.component == "engine-stage2":
                seen.update(json.loads((self.backend.local(spec, "/host-output") / STAGE1_CONFIG_NAME).read_text()))
            return original(spec, on_line, cancelled)
        self.backend.run = run
        conf = self.settings()
        self.scan(self.ws.policy(caller_mounts={"maven-settings": SecretRef("scan-maven", "settings.xml"),
                                                "gradle-properties": conf["gradle-properties"]}))
        self.assertEqual([(e["role"], e["reason"]) for e in seen["entries"]],
                         [("maven-settings", "mount-problem"), ("gradle-properties", "stage1-not-started")])

    def test_a_mount_problem_names_a_gradle_secret_role(self):
        class SecretBackend(FakeBackend):
            secret_mounts = True
        self.backend = SecretBackend(self.ws.root)
        self.backend.outcomes["engine-stage1"] = b.ContainerOutcome(
            start_error="Kubernetes: the Pod did not start in time (mount problem: its volumes, among them the "
                        "Secret mounts of gradle-properties, or its sandbox were not set up after 120 s)")
        seen = {}
        original = self.backend.run

        def run(spec, on_line, cancelled):
            if spec.component == "engine-stage2":
                seen.update(json.loads((self.backend.local(spec, "/host-output") / STAGE1_CONFIG_NAME).read_text()))
            return original(spec, on_line, cancelled)
        self.backend.run = run
        conf = self.settings()
        self.scan(self.ws.policy(caller_mounts={"maven-settings": conf["maven-settings"],
                                                "gradle-properties": SecretRef("scan-gradle", "gradle.properties")}))
        self.assertEqual([(e["role"], e["status"], e["reason"]) for e in seen["entries"]],
                         [("maven-settings", "not_mounted", "stage1-not-started"),
                          ("gradle-properties", "not_mounted", "mount-problem")])

    def test_start_errors_are_masked(self):
        self.backend.outcomes["engine-stage1"] = b.ContainerOutcome(
            start_error="pull of registry.example/x failed: https://u:STARTPW-5@registry.example token=TOK-START-1")
        result = self.scan(self.ws.policy(log_mask_values=("registry.example/x",)))
        saved = (result.output_dir / STAGE1_LOG_NAME).read_text()
        for text in (saved, result.stages["stage1"].start_error):
            for secret in ("STARTPW-5", "TOK-START-1", "registry.example/x"):
                self.assertNotIn(secret, text)
        self.setUp()
        from bomlens_runner.errors import EngineError
        self.backend.raise_on["engine-stage1"] = EngineError("Job refused: password=JOBPW-77 for https://a:JOBPW-78@h")
        result = self.scan()
        saved = (result.output_dir / STAGE1_LOG_NAME).read_text()
        for text in (saved, result.stages["stage1"].start_error):
            self.assertNotIn("JOBPW-77", text)
            self.assertNotIn("JOBPW-78", text)

    def test_unsupported_plan_with_settings(self):
        self.backend.plan_fixture = "android-unsupported"
        conf = self.settings()
        result = self.scan(self.ws.policy(caller_mounts={"maven-settings": conf["maven-settings"]}))
        record = json.loads((result.output_dir / STAGE1_CONFIG_NAME).read_text())
        self.assertEqual(record["entries"], [{"role": "maven-settings", "status": "not_mounted",
                                              "reason": "plan-unsupported"}])
        self.assertFalse(record["required"])

    def test_run_result_reads_caller_config_from_the_manifest(self):
        caller_config = {"required": True, "entries": [
            {"role": "maven-settings", "status": "applied", "reason": None},
            {"role": "gradle-init", "path": "init.d/repos.gradle", "status": "ignored", "reason": "already-present"},
            {"role": "npmrc", "status": "refused", "reason": "npmrc-unscoped-token"}]}
        original = self.backend.run

        def run(spec, on_line, cancelled):
            outcome = original(spec, on_line, cancelled)
            if spec.component == "engine-stage2":
                out = self.backend.local(spec, "/host-output")
                outputs = [write_output(out, "demo_1.0_bom.json", {"bomFormat": "CycloneDX"}, "sbom.cyclonedx")]
                doc = manifest(outputs=outputs, version="1.5.0")
                doc["caller_config"] = caller_config
                (out / "bomlens-result.json").write_text(json.dumps(doc))
            return outcome
        self.backend.run = run
        result = self.scan()
        cc = result.caller_config
        self.assertTrue(cc.required)
        self.assertEqual([e.role for e in cc.not_applied], ["gradle-init", "npmrc"])
        self.assertEqual(cc.entries[1].path, "init.d/repos.gradle")
        self.assertEqual(result.as_metadata()["caller_config"], caller_config)


class ManifestField(unittest.TestCase):
    def test_absent_is_none_and_bad_forms_are_refused(self):
        self.assertIsNone(parse_manifest(manifest()).caller_config)
        for bad in ({"entries": []}, {"required": "yes", "entries": []}, {"required": False, "entries": [{}]},
                    {"required": False}):
            doc = manifest()
            doc["caller_config"] = bad
            with self.assertRaises(ContractError):
                parse_manifest(doc)

    def test_unknown_status_is_kept(self):
        doc = manifest(version="1.9.0")
        doc["caller_config"] = {"required": False, "entries": [{"role": "x", "status": "later", "reason": None}]}
        entry = parse_manifest(doc).caller_config.entries[0]
        self.assertEqual(entry.status, "later")
        self.assertFalse(entry.applied)


if __name__ == "__main__":
    unittest.main()
