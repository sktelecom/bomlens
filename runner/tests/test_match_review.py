# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""A source match review on the result of a finished scan (run_match_review,
MODE=REVIEW): what the runner reads, copies and mounts, what it refuses, and
the review manifest it checks. The last class runs the engine's REVIEW mode
from this checkout when bash 4, jq and python3 are at hand."""

import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from _support import FakeBackend, Workspace

from bomlens_runner import (REVIEW_ACTIONS, backend as b, run_apply_decisions, run_carry_decisions,
                            run_match_review, run_review_state, run_validate_decisions)
from bomlens_runner.cli import main as cli_main
from bomlens_runner.errors import ContractError, PolicyError, ScanTimedOut
from bomlens_runner.manifest import SENSITIVE_ROLES
from bomlens_runner.policy import RUNNER_OWNED

REPO = Path(__file__).resolve().parents[2]
DECISIONS = [{"decision": "ours", "component": "pkg:github/acme/libbar", "reason": "written here"}]
PREVIOUS = [{"decision": "coincidence", "component": "pkg:github/acme/libfoo"}]
RAW = {"src/a.c": [{"id": "file", "matched": "100%", "lines": "all", "purl": ["pkg:github/acme/libfoo"],
                    "component": "libfoo", "version": "1.2.0", "licenses": [{"name": "MIT"}], "file_hash": "aa11"}],
       "src/c.c": [{"id": "snippet", "matched": "62%", "lines": "10-60", "oss_lines": "200-250",
                    "purl": ["pkg:github/acme/libbar"], "component": "libbar", "version": "3.0",
                    "licenses": [{"name": "GPL-2.0-only"}], "file_hash": "cc33"}]}


def _component(name, version):
    purl = f"pkg:github/acme/{name}@{version}"
    return {"type": "library", "name": name, "version": version, "purl": purl, "bom-ref": purl,
            "properties": [{"name": "bomlens:identifiedBy", "value": "scanoss"}]}


BOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
       "metadata": {"component": {"type": "application", "name": "demo", "version": "1.0"}},
       "components": [_component("libfoo", "1.2.0"), _component("libbar", "3.0")]}


def _queue():
    """The queue snippet-review.py index writes for RAW, without a source folder."""
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "raw.json"
        raw.write_text(json.dumps(RAW))
        out = subprocess.run([sys.executable, str(REPO / "docker/lib/snippet-review.py"), "index", str(raw)],
                             capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def _manifest(outputs, version="1.7.0", mode="POSTPROCESS", steps=(), status="succeeded", exit_code=0):
    return {"contract": {"name": "bomlens-engine", "version": version},
            "engine": {"version": "1.20.0", "image": None, "image_digest": None},
            "input": {"kind": "sbom" if mode == "REVIEW" else "source", "mode": mode, "target": None},
            "run": {"status": status, "reason": None, "started_at": "2026-12-26T00:00:00Z",
                    "ended_at": "2026-12-26T00:00:01Z", "exit_code": exit_code},
            "steps": list(steps), "tools": {}, "engines": [], "data_sources": {}, "outputs": list(outputs)}


def _entry(folder: Path, name: str, data: bytes, role: str) -> dict:
    (folder / name).write_bytes(data)
    return {"role": role, "path": name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


class ReviewBackend(FakeBackend):
    """Plays the review container: writes the manifest a REVIEW run writes,
    with the action's step and output. `review` replaces what it writes."""

    def __init__(self, root):
        super().__init__(root)
        self.review = None
        self.seen_inputs = {}

    def run(self, spec, on_line, cancelled):
        if spec.component != "engine-review":
            return super().run(spec, on_line, cancelled)
        self.specs.append(spec)
        in_dir, out = self.local(spec, "/review-in"), self.local(spec, "/host-output")
        self.seen_inputs = {p.name: p.read_bytes() for p in in_dir.iterdir()}
        outcome = self.outcomes.get(spec.component, b.ContainerOutcome(started=True, exit_code=0))
        if self.review is not None:
            self.review(spec, out, on_line)
            return outcome
        action = spec.env["BOMLENS_REVIEW_ACTION"]
        prefix = spec.env["BOMLENS_REVIEW_PREFIX"]
        name, role = {"apply": ("_bom.reviewed.json", "sbom.cyclonedx.reviewed"),
                      "state": ("_match_state.json", "match-review.state"),
                      "validate": ("_match_validation.json", "match-review.validation"),
                      "carry": ("_match_carry.json", "match-review.carry")}[action]
        step = {"id": f"match-{action}", "status": "ok", "reason": None, "stage": 2,
                "started_at": "2026-12-26T00:00:00Z", "ended_at": "2026-12-26T00:00:01Z"}
        if "decisions.json" in self.seen_inputs:
            data = self.seen_inputs["decisions.json"]
            step["match_decisions"] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "applied": True}
        entry = _entry(out, prefix + name, b'{"schema":1}', role)
        (out / "bomlens-result.json").write_text(json.dumps(_manifest([entry], mode="REVIEW", steps=[step])))
        return outcome


class Base(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()
        self.backend = ReviewBackend(self.ws.root)
        self.chown = mock.patch("bomlens_runner.orchestrator.os.chown").start()
        mock.patch("bomlens_runner.orchestrator.os.geteuid", return_value=4242).start()
        self.addCleanup(mock.patch.stopall)
        self.results = self.ws.scan_dir / "bomlens" / "out"
        self.results.mkdir(parents=True)
        self.queue = _queue()
        self.write_result()
        self.inputs = self.ws.root / "inputs"
        self.inputs.mkdir()
        self.lines = []

    def tearDown(self):
        self.ws.cleanup()

    def write_result(self, version="1.7.0", queue=True, raw=True, kind="source", bom_name="demo_1.0_bom.json"):
        outputs = [_entry(self.results, bom_name, json.dumps(BOM).encode(), "sbom.cyclonedx")]
        if raw:
            outputs.append(_entry(self.results, "demo_1.0_vendored_raw.json", json.dumps(RAW).encode(),
                                  "vendored.raw"))
        if queue:
            outputs.append(_entry(self.results, "demo_1.0_vendored_review.json", json.dumps(self.queue).encode(),
                                  "match-review.queue"))
        manifest = _manifest(outputs, version=version)
        manifest["input"]["kind"] = kind
        (self.results / "bomlens-result.json").write_text(json.dumps(manifest))

    def file(self, doc, name="decisions.json"):
        path = self.inputs / name
        path.write_text(json.dumps(doc))
        return path

    def review(self, action="apply", policy=None, scan_id="r1", **kw):
        kw.setdefault("decisions", self.file(DECISIONS) if action in ("apply", "validate") else None)
        if action == "carry":
            kw.setdefault("previous_decisions", self.file(PREVIOUS, "previous.json"))
            kw.setdefault("carry_source_id", "scan-1")
        return run_match_review(policy or self.ws.policy(), self.backend, action=action, scan_id=scan_id,
                                scan_dir=self.ws.scan_dir, result_dir=kw.pop("result_dir", self.results),
                                on_log=lambda stage, line: self.lines.append(line), **kw)


class Review(Base):
    def test_apply_runs_one_container_with_no_network(self):
        result = self.review()
        self.assertEqual(self.backend.components, ["engine-review"])
        spec = self.backend.spec("engine-review")
        self.assertEqual((spec.network, spec.read_only_root, spec.user, spec.capabilities, spec.timeout),
                         (b.NETWORK_NONE, True, "1000:1000", (), 300))
        self.assertEqual(spec.image, self.ws.policy().images.engine.run_ref)
        self.assertEqual({k: spec.env[k] for k in ("MODE", "BOMLENS_REVIEW_ACTION", "BOMLENS_REVIEW_PREFIX",
                                                    "BOMLENS_REVIEW_INPUT_DIR", "HOST_OUTPUT_DIR")},
                         {"MODE": "REVIEW", "BOMLENS_REVIEW_ACTION": "apply", "BOMLENS_REVIEW_PREFIX": "demo_1.0",
                          "BOMLENS_REVIEW_INPUT_DIR": "/review-in", "HOST_OUTPUT_DIR": "/host-output"})
        self.assertNotIn("BOMLENS_REVIEW_SOURCE_ID", spec.env)
        mounts = {m.target: (m.volume, m.subpath, m.read_only) for m in spec.mounts}
        self.assertEqual(mounts, {"/review-in": (b.VOLUME_WORKSPACE, "scan1/bomlens-review/r1/inputs", True),
                                  "/host-output": (b.VOLUME_WORKSPACE, "scan1/bomlens-review/r1/out", False)})
        self.assertEqual(spec.labels[b.LABEL_COMPONENT], "engine-review")
        self.assertIn("engine-review", b.COMPONENTS)
        self.assertEqual((result.mode, result.review_action, result.output_dir),
                         ("review", "apply", self.ws.scan_dir / "bomlens-review" / "r1" / "out"))
        self.assertEqual(result.manifest.output("sbom.cyclonedx.reviewed").path, "demo_1.0_bom.reviewed.json")
        self.assertEqual(result.as_metadata()["review_action"], "apply")
        self.assertIn("review", result.stages)

    def test_the_inputs_are_copies_of_the_checked_outputs_under_fixed_names(self):
        result = self.review()
        seen = self.backend.seen_inputs
        self.assertEqual(sorted(seen), ["bom.json", "decisions.json", "vendored_raw.json"])
        self.assertEqual(seen["bom.json"], (self.results / "demo_1.0_bom.json").read_bytes())
        self.assertEqual(seen["vendored_raw.json"], (self.results / "demo_1.0_vendored_raw.json").read_bytes())
        self.assertEqual(json.loads(seen["decisions.json"]), DECISIONS)
        self.assertEqual(result.match_decisions_sha256, hashlib.sha256(seen["decisions.json"]).hexdigest())
        in_dir = self.ws.scan_dir / "bomlens-review" / "r1" / "inputs"
        for name in seen:
            self.assertEqual(stat.S_IMODE(os.lstat(in_dir / name).st_mode), 0o600, name)
        handed = sorted(Path(c.args[0]).name for c in self.chown.call_args_list)
        self.assertEqual(handed, sorted(seen))
        self.assertTrue(all(c.args[1:3] == (1000, 1000) for c in self.chown.call_args_list))
        # The scan's own result is left as it was.
        self.assertTrue((self.results / "bomlens-result.json").is_file())

    def test_each_action_takes_what_it_needs(self):
        want = {"state": ["vendored_review.json"], "validate": ["decisions.json", "vendored_review.json"],
                "carry": ["previous-decisions.json", "vendored_review.json"]}
        for action, names in want.items():
            result = self.review(action)
            self.assertEqual(sorted(self.backend.seen_inputs), names, action)
            self.assertEqual(result.manifest.step(f"match-{action}").status, "ok")
        spec = self.backend.specs[-1]
        self.assertEqual(spec.env["BOMLENS_REVIEW_SOURCE_ID"], "scan-1")
        self.assertEqual(result.previous_decisions_sha256,
                         hashlib.sha256(json.dumps(PREVIOUS).encode()).hexdigest())
        self.assertIsNone(result.match_decisions_sha256)
        self.review("state", decisions=json.dumps(DECISIONS).encode())
        self.assertEqual(sorted(self.backend.seen_inputs), ["decisions.json", "vendored_review.json"])

    def test_reviews_with_different_ids_keep_their_own_folders(self):
        first = self.review("state")
        second = self.review("validate", scan_id="r2")
        root = self.ws.scan_dir / "bomlens-review"
        self.assertEqual((first.output_dir, second.output_dir), (root / "r1" / "out", root / "r2" / "out"))
        self.assertEqual(sorted(p.name for p in (root / "r1" / "inputs").iterdir()), ["vendored_review.json"])
        self.assertEqual(sorted(p.name for p in (root / "r2" / "inputs").iterdir()),
                         ["decisions.json", "vendored_review.json"])
        self.assertTrue((root / "r1" / "out" / "demo_1.0_match_state.json").is_file())
        self.assertTrue((root / "r2" / "out" / "demo_1.0_match_validation.json").is_file())
        self.assertEqual(self.backend.leftovers[-2:], ["r1", "r2"])

    def test_validate_takes_a_file_the_engine_reports(self):
        for data in (b'{"not": "a list"}', b"\xff\xfe", b"[1, 2]", b"not json"):
            self.review("validate", decisions=data)
            self.assertEqual(self.backend.seen_inputs["decisions.json"], data)
        path = self.inputs / "object.json"
        path.write_bytes(b"{}")
        self.review("validate", decisions=path)
        self.assertEqual(self.backend.seen_inputs["decisions.json"], b"{}")
        for action in ("apply", "state"):
            with self.assertRaises(PolicyError, msg=action):
                self.review(action, decisions=b'{"not": "a list"}')

    def test_validate_without_a_queue(self):
        self.write_result(queue=False)
        self.review("validate")
        self.assertEqual(sorted(self.backend.seen_inputs), ["decisions.json"])
        for action in ("state", "carry"):
            with self.assertRaises(PolicyError, msg=action) as cm:
                self.review(action)
            self.assertIn("BOMLENS_KEEP_MATCHES", str(cm.exception))

    def test_apply_needs_the_raw_result(self):
        self.write_result(raw=False)
        with self.assertRaises(PolicyError):
            self.review()
        self.assertEqual(self.backend.specs, [])

    def test_run_apply_decisions(self):
        result = run_apply_decisions(self.ws.policy(), self.backend, scan_id="r1", scan_dir=self.ws.scan_dir,
                                     result_dir=self.results, decisions=json.dumps(DECISIONS).encode())
        self.assertEqual(result.review_action, "apply")
        self.assertEqual(self.backend.spec("engine-review").env["BOMLENS_REVIEW_ACTION"], "apply")
        self.assertEqual(REVIEW_ACTIONS, ("apply", "state", "validate", "carry"))

    def test_the_wrappers_call_run_match_review_with_their_action(self):
        import bomlens_runner.orchestrator as orch
        common = dict(scan_id="r1", scan_dir=self.ws.scan_dir, result_dir=self.results)
        cases = [
            (run_review_state, {}, dict(action="state", decisions=None)),
            (run_review_state, {"decisions": b"[]"}, dict(action="state", decisions=b"[]")),
            (run_validate_decisions, {"decisions": b"[]"}, dict(action="validate", decisions=b"[]")),
            (run_carry_decisions, {"previous_decisions": b"[1]", "carry_source_id": "s-1"},
             dict(action="carry", decisions=None, previous_decisions=b"[1]", carry_source_id="s-1")),
            (run_carry_decisions, {"previous_decisions": b"[1]", "carry_source_id": "s-1", "decisions": b"[2]"},
             dict(action="carry", decisions=b"[2]", previous_decisions=b"[1]", carry_source_id="s-1")),
        ]
        for wrapper, given, want in cases:
            with mock.patch.object(orch, "run_match_review", return_value="done") as run:
                got = wrapper("policy", "backend", on_log=print, cancel=None, **common, **given)
            self.assertEqual(got, "done")
            run.assert_called_once()
            self.assertEqual(run.call_args.args, ("policy", "backend"))
            kw = run.call_args.kwargs
            for key, value in want.items():
                self.assertEqual(kw.get(key), value, (wrapper.__name__, key))
            self.assertEqual({k: kw[k] for k in common}, common)
            self.assertIs(kw["on_log"], print)

    def test_the_wrappers_run_their_container(self):
        state = run_review_state(self.ws.policy(), self.backend, scan_id="r1", scan_dir=self.ws.scan_dir,
                                 result_dir=self.results)
        self.assertEqual(state.review_action, "state")
        self.assertEqual(sorted(self.backend.seen_inputs), ["vendored_review.json"])
        valid = run_validate_decisions(self.ws.policy(), self.backend, scan_id="r2", scan_dir=self.ws.scan_dir,
                                       result_dir=self.results, decisions=self.file(DECISIONS))
        self.assertEqual(valid.review_action, "validate")
        carry = run_carry_decisions(self.ws.policy(), self.backend, scan_id="r3", scan_dir=self.ws.scan_dir,
                                    result_dir=self.results, previous_decisions=self.file(PREVIOUS, "p.json"),
                                    carry_source_id="scan-1")
        self.assertEqual(carry.review_action, "carry")
        self.assertEqual(self.backend.specs[-1].env["BOMLENS_REVIEW_SOURCE_ID"], "scan-1")
        with self.assertRaises(PolicyError):
            run_carry_decisions(self.ws.policy(), self.backend, scan_id="r4", scan_dir=self.ws.scan_dir,
                                result_dir=self.results, previous_decisions=b"[]", carry_source_id="bad id")


class KubernetesJob(Base):
    def test_the_review_job(self):
        from bomlens_runner.kubernetes import KubernetesOptions, job_manifest
        self.review()
        job = job_manifest(self.backend.spec("engine-review"),
                           KubernetesOptions(namespace="scan", workspace_claim="pvc-workspace"))
        labels = job["metadata"]["labels"]
        self.assertEqual((labels[b.LABEL_COMPONENT], labels[b.LABEL_NETWORK]), ("engine-review", b.NETWORK_NONE))
        pod = job["spec"]["template"]["spec"]
        sc = pod["containers"][0]["securityContext"]
        self.assertTrue(sc["readOnlyRootFilesystem"])
        self.assertEqual(sc["runAsUser"], 1000)
        mounts = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
        self.assertTrue(mounts["/review-in"]["readOnly"])
        self.assertEqual(mounts["/review-in"]["subPath"], "scan1/bomlens-review/r1/inputs")
        self.assertNotIn("written here", json.dumps(job))


class Refused(Base):
    def assert_refused(self, error, **kw):
        with self.assertRaises(error):
            self.review(**kw)
        self.assertEqual(self.backend.specs, [])

    def test_arguments(self):
        self.assert_refused(PolicyError, action="publish")
        self.assert_refused(PolicyError, action="apply", decisions=None)
        self.assert_refused(PolicyError, action="validate", decisions=None)
        self.assert_refused(PolicyError, action="carry", carry_source_id=None)
        self.assert_refused(PolicyError, action="carry", carry_source_id="a b")
        self.assert_refused(PolicyError, action="carry", carry_source_id="x" * 201)
        self.assert_refused(PolicyError, action="carry", previous_decisions=None)
        self.assert_refused(PolicyError, action="state", carry_source_id="scan-1")
        self.assert_refused(PolicyError, action="state", previous_decisions=b"[]")
        self.assert_refused(PolicyError, policy=self.ws.policy(uid=None, gid=None))

    def test_a_policy_with_no_uid_or_uid_0(self):
        for uid, gid in ((0, 0), (None, None)):
            with self.assertRaises(PolicyError, msg=uid) as cm:
                self.review(policy=self.ws.policy(uid=uid, gid=gid))
            self.assertEqual(str(cm.exception), "a match review runs as a non-root uid; set uid and gid", uid)
        self.assertEqual(self.backend.specs, [])
        self.assertEqual(self.backend.leftovers, [])

    def test_an_input_named_as_another_output(self):
        # The SBOM's role given the name of another file the scan wrote.
        texts = self.results / "demo_1.0_vendored_texts.json"
        texts.write_text(json.dumps(BOM))
        self.write_result(bom_name="demo_1.0_vendored_texts.json")
        self.assert_refused(ContractError)
        self.assert_refused(ContractError, action="state")
        self.write_result(bom_name="other_bom.json")
        self.assert_refused(ContractError, action="state")

    def test_a_result_that_is_not_of_a_source_scan(self):
        for kind in ("sbom", "image", "firmware"):
            self.write_result(kind=kind)
            self.assert_refused(ContractError)

    def test_a_review_folder_that_is_a_link(self):
        elsewhere = self.ws.root / "elsewhere"
        elsewhere.mkdir()
        (self.ws.scan_dir / "bomlens-review").symlink_to(elsewhere)
        self.assert_refused(PolicyError)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_an_output_changed_after_the_scan(self):
        (self.results / "demo_1.0_vendored_raw.json").write_text(json.dumps({"src/x.c": []}))
        self.assert_refused(ContractError)

    def test_an_output_that_is_a_link(self):
        target = self.results / "demo_1.0_bom.json"
        data = target.read_bytes()
        (self.ws.root / "elsewhere.json").write_bytes(data)
        target.unlink()
        target.symlink_to(self.ws.root / "elsewhere.json")
        self.assert_refused(ContractError)

    def test_the_decisions_file(self):
        real = self.file(DECISIONS)
        link = self.inputs / "link.json"
        link.symlink_to(real)
        self.assert_refused(PolicyError, decisions=link)
        os.link(real, self.inputs / "hard.json")
        self.assert_refused(PolicyError, decisions=real)
        self.assert_refused(PolicyError, decisions=b'{"not": "a list"}')
        self.assert_refused(PolicyError, decisions=b"[" + b" " * (8 * 1024 * 1024) + b"]")
        self.assert_refused(PolicyError, action="validate", decisions=b"[" + b" " * (8 * 1024 * 1024) + b"]")
        self.assert_refused(PolicyError, action="validate", decisions=link)
        outside = Path(self.ws.tmp.name) / "outside.json"
        outside.write_text("[]")
        self.assert_refused(PolicyError, decisions=outside)
        self.assert_refused(PolicyError, action="carry", previous_decisions=link)

    def test_the_result_folder(self):
        link = self.ws.scan_dir / "out-link"
        link.symlink_to(self.results)
        self.assert_refused(PolicyError, result_dir=link)
        self.assert_refused(PolicyError, result_dir=Path(self.ws.tmp.name))
        inside = self.ws.scan_dir / "bomlens-review" / "r2" / "out"
        inside.mkdir(parents=True)
        shutil.copytree(self.results, inside, dirs_exist_ok=True)
        self.assert_refused(PolicyError, result_dir=inside)
        self.assert_refused(PolicyError, result_dir=self.ws.scan_dir)

    def test_a_scan_of_an_engine_before_contract_1_7(self):
        self.write_result(version="1.6.0")
        self.assert_refused(ContractError)

    def test_review_settings_are_runner_owned(self):
        for name in ("BOMLENS_REVIEW_ACTION", "BOMLENS_REVIEW_PREFIX", "BOMLENS_REVIEW_INPUT_DIR",
                     "BOMLENS_REVIEW_SOURCE_ID"):
            self.assertIn(name, RUNNER_OWNED)
            with self.assertRaises(PolicyError, msg=name):
                self.ws.policy(stage2_env={name: "x"})


class ReviewManifest(Base):
    def write(self, steps, outputs=(), version="1.7.0", mode="REVIEW", status="succeeded", exit_code=0):
        def review(spec, out, on_line):
            entries = [_entry(out, f"demo_1.0{n}", b'{"schema":1}', r) for n, r in outputs]
            (out / "bomlens-result.json").write_text(json.dumps(
                _manifest(entries, version=version, mode=mode, steps=steps, status=status, exit_code=exit_code)))
        self.backend.review = review

    @staticmethod
    def step(action="apply", status="ok", sha=None, reason=None):
        s = {"id": f"match-{action}", "status": status, "reason": reason, "stage": 2,
             "started_at": "2026-12-26T00:00:00Z", "ended_at": "2026-12-26T00:00:01Z"}
        if sha:
            s["match_decisions"] = {"sha256": sha, "bytes": 1, "applied": status == "ok"}
        return s

    def sha(self):
        return hashlib.sha256(json.dumps(DECISIONS).encode()).hexdigest()

    def test_an_image_before_contract_1_7(self):
        self.write([], version="1.6.0", mode="REVIEW", status="failed", exit_code=1)
        with self.assertRaises(ContractError):
            self.review()

    def test_another_mode(self):
        self.write([self.step(sha=self.sha())], [("_bom.reviewed.json", "sbom.cyclonedx.reviewed")], mode="SOURCE")
        with self.assertRaises(ContractError):
            self.review()

    def test_another_decisions_file(self):
        self.write([self.step(sha="0" * 64)], [("_bom.reviewed.json", "sbom.cyclonedx.reviewed")])
        with self.assertRaises(ContractError):
            self.review()

    def test_ok_without_the_decisions_file_or_the_output(self):
        self.write([self.step()], [("_bom.reviewed.json", "sbom.cyclonedx.reviewed")])
        with self.assertRaises(ContractError):
            self.review()
        self.write([self.step(sha=self.sha())])
        with self.assertRaises(ContractError):
            self.review()

    def test_no_step(self):
        self.write([])
        with self.assertRaises(ContractError):
            self.review()
        self.write([], status="failed", exit_code=1)
        self.assertEqual(self.review().manifest.run_status, "failed")

    def test_nothing_applies(self):
        self.write([self.step(status="skipped", reason="no_match", sha=self.sha())], status="succeeded_degraded")
        result = self.review()
        self.assertEqual(result.manifest.step("match-apply").reason, "no_match")
        self.assertIsNone(result.manifest.output("sbom.cyclonedx.reviewed"))

    def test_no_manifest_and_time_limit(self):
        self.backend.review = lambda spec, out, on_line: None
        with self.assertRaises(Exception) as cm:
            self.review()
        self.assertEqual(type(cm.exception).__name__, "EngineWroteNoResult")
        self.backend.outcomes["engine-review"] = b.ContainerOutcome(started=True, timed_out=True)
        with self.assertRaises(ScanTimedOut):
            self.review()


class Cli(Base):
    def test_review_subcommand(self):
        policy = self.ws.root / "policy.json"
        policy.write_text(json.dumps({
            "images": {"engine": "ghcr.io/sktelecom/bomlens:1.15.0@sha256:" + "5" * 64},
            "workspace": {"name": "pvc-workspace", "local_root": str(self.ws.root)},
            "uid": 1000, "gid": 1000, "docker": {}}))
        with mock.patch("bomlens_runner.cli.run_match_review") as run, mock.patch("bomlens_runner.cli.DockerBackend"):
            run.return_value.as_metadata.return_value = {"mode": "review"}
            run.return_value.output_dir = Path("/x")
            run.return_value.manifest.run_status = "succeeded"
            with redirect_stdout(io.StringIO()) as out:
                code = cli_main(["review", "--policy", str(policy), "--scan-id", "r1", "--scan-dir",
                                 str(self.ws.scan_dir), "--result-dir", str(self.results), "--action", "carry",
                                 "--previous-decisions", "/ws/prev.json", "--source-id", "scan-1"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["mode"], "review")
        kw = run.call_args.kwargs
        self.assertEqual((kw["action"], kw["carry_source_id"], kw["previous_decisions"], kw["decisions"]),
                         ("carry", "scan-1", Path("/ws/prev.json"), None))


def _engine_ready() -> bool:
    if not all(shutil.which(t) for t in ("bash", "jq", "python3")):
        return False
    try:
        out = subprocess.run(["bash", "-c", "echo ${BASH_VERSINFO[0]}"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return out.stdout.strip().isdigit() and int(out.stdout.strip()) >= 4


@unittest.skipUnless(_engine_ready(), "needs bash 4, jq and python3")
class Engine(Base):
    """The engine's REVIEW mode from this checkout, given what the runner
    gives the container (its env, with the two mounts as local folders)."""

    def setUp(self):
        super().setUp()
        self.backend.review = self.engine
        self.sensitive = None

    def engine(self, spec, out, on_line):
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "TMPDIR")}
        env.update(spec.env)
        env.update({"BOMLENS_REVIEW_INPUT_DIR": str(self.backend.local(spec, "/review-in")),
                    "HOST_OUTPUT_DIR": str(out), "BOMLENS_LIBDIR": str(REPO / "docker/lib")})
        done = subprocess.run(["bash", str(REPO / "docker/entrypoint.sh")], cwd=out, env=env, capture_output=True,
                              text=True, timeout=120)
        for line in (done.stdout + done.stderr).splitlines():
            on_line(line)

    def test_each_action(self):
        want = {"apply": "sbom.cyclonedx.reviewed", "state": "match-review.state",
                "validate": "match-review.validation", "carry": "match-review.carry"}
        for action, role in want.items():
            result = self.review(action)
            m = result.manifest
            self.assertEqual((m.run_status, m.input_kind, m.input_mode), ("succeeded", "sbom", "REVIEW"), action)
            step = m.step(f"match-{action}")
            self.assertEqual(step.status, "ok", action)
            self.assertTrue(step.counts, action)
            out = m.output(role)
            self.assertEqual(out.sensitive, role in SENSITIVE_ROLES, action)
            from bomlens_runner import read_output
            doc = read_output(result.output_dir, out).document
            if action == "apply":
                self.assertEqual([c["name"] for c in doc["components"]], ["libfoo"])
                self.assertEqual(m.output("match-review.counts").path, "demo_1.0_match_counts.json")
            elif action == "carry":
                self.assertEqual([e["carried_from"] for e in doc["entries"]], ["scan-1"])
            self._check_schema(role, doc)
            raw = json.loads((result.output_dir / "bomlens-result.json").read_text())
            marked = {o["role"]: o.get("sensitive", False) for o in raw["outputs"]}
            self.assertEqual(marked[role], role in ("match-review.state", "match-review.carry"), action)
            self._check_schema(None, raw)
            for o in raw["outputs"]:
                mode = stat.S_IMODE(os.lstat(result.output_dir / o["path"]).st_mode)
                self.assertEqual(mode, 0o600, (action, o["path"], oct(mode)))

    def test_no_reason_or_declared_name_reaches_the_log(self):
        decisions = [{"decision": "ours", "component": "pkg:github/acme/libbar", "reason": "secret-reason-q7"},
                     {"decision": "declared", "component": "pkg:github/acme/libfoo", "declared_as": "inner-name-z3"},
                     {"decision": "ours", "reviewer": "kim-x9", "reason": "half-done-w2"}]
        result = self.review(decisions=json.dumps(decisions).encode())
        self.assertEqual(result.manifest.step("match-apply").status, "ok")
        self.assertTrue(any("left out (ours)" in line for line in self.lines), self.lines)
        for action in ("apply", "state", "carry"):
            self.lines.clear()
            kw = {"previous_decisions": json.dumps(decisions).encode()} if action == "carry" else {}
            self.review(action, decisions=json.dumps(decisions).encode(), **kw)
            for text in ("secret-reason-q7", "inner-name-z3", "kim-x9", "half-done-w2"):
                self.assertFalse(any(text in line for line in self.lines), (action, text, self.lines))

    def test_validate_reports_a_file_that_is_not_a_list(self):
        for data, code in ((b"\xff\xfe[]", "not_utf8"), (b"[{", "not_json"), (b'{"a": 1}', "not_a_list")):
            result = self.review("validate", decisions=data)
            m = result.manifest
            self.assertEqual((m.run_status, m.step("match-validate").status), ("succeeded", "ok"), code)
            from bomlens_runner import read_output
            doc = read_output(result.output_dir, m.output("match-review.validation")).document
            self.assertEqual((doc["ok"], doc["file_error"], doc["entries"]), (False, code, []), code)
            step = m.step("match-validate")
            self.assertEqual((step.counts["file_errors"], step.detail),
                             (1, f"the decisions file is not valid: {code}"), code)
            self._check_schema("match-review.validation", doc)

    def test_only_later_marks(self):
        later = [{"decision": "later", "component": "pkg:github/acme/libbar", "reviewer": "kim-x9"}]
        result = self.review(decisions=json.dumps(later).encode())
        step = result.manifest.step("match-apply")
        self.assertEqual((step.status, step.reason), ("skipped", "no_match"))
        self.assertIn("only later marks", step.detail)
        result = self.review(decisions=json.dumps(DECISIONS[:0] + [{"decision": "ours", "component": "pkg:x/none",
                                                                    "reason": "r"}]).encode())
        self.assertNotIn("later", result.manifest.step("match-apply").detail)

    def test_nothing_applies(self):
        result = self.review(decisions=json.dumps([{"decision": "ours", "component": "pkg:x/none",
                                                    "reason": "r"}]).encode())
        m = result.manifest
        step = m.step("match-apply")
        self.assertEqual((m.run_status, step.status, step.reason), ("succeeded_degraded", "skipped", "no_match"))
        self.assertIsNone(m.output("sbom.cyclonedx.reviewed"))
        self.assertEqual(step.match_decisions_sha256, result.match_decisions_sha256)
        self.assertFalse(step.match_decisions_applied)

    def test_the_decisions_reason_is_not_logged_as_given(self):
        # A decision that is not complete is warned about by count, not quoted.
        self.review("state", decisions=json.dumps(DECISIONS + [{"decision": "add", "reviewer": "kim-x9"}]).encode())
        self.assertTrue(any("1 decision(s) are not complete" in line for line in self.lines), self.lines)
        self.assertFalse(any("kim-x9" in line for line in self.lines), self.lines)

    def _check_schema(self, role, doc):
        try:
            import jsonschema
        except ImportError:
            return
        if role == "sbom.cyclonedx.reviewed":
            return
        if role is None:
            schema = json.loads((REPO / "schemas/engine-result-1.json").read_text())
            self.assertEqual(list(jsonschema.Draft202012Validator(schema).iter_errors(doc)), [])
            return
        schema = json.loads((REPO / "schemas/match-review-1.json").read_text())
        name = role.split(".")[1]
        sub = {k: v for k, v in schema.items() if k != "anyOf"}
        sub["$ref"] = f"#/$defs/{name}"
        errors = list(jsonschema.Draft202012Validator(sub).iter_errors(doc))
        self.assertEqual(errors, [], role)


if __name__ == "__main__":
    unittest.main()
