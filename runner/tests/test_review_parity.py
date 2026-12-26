# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The review the engine runs (MODE=REVIEW, docker/lib/match-review.sh) and the
review the web UI serves (docker/web/server.py) come from the same functions
of docker/lib/snippet-review.py. This runs both production paths on the same
inputs, with no container, and asserts the same documents.

The engine path is match_review_run of match-review.sh, sourced in bash with
the environment the engine gives it (the input folder, the output folder, the
action) and with the step bookkeeping of engine-result.sh stubbed. The server
path is the module-level functions of server.py that its handlers call.

Nothing is normalized except what differs by design:
- the server keeps no document for validate (its import endpoint answers with
  a refusal code), so validate is compared to match_import_refusal on the two
  facts both state: whether the file is a decisions file and whether any
  decision of it names an item of the scan;
- the server's item view has more fields than the engine's state document, so
  the items are compared on the fields the engine's document has.
The decisions the server works with are the ones it stores: each entry cleaned
(known fields, texts within their limits) and merged into the saved list.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_match_review import BOM, DECISIONS, PREVIOUS, RAW, _queue

REPO = Path(__file__).resolve().parents[2]
MATCH_REVIEW = REPO / "docker/lib/match-review.sh"
STATE_FIELDS = ("id", "key", "kind", "tier", "state", "decision", "previous")
OUTPUTS = {"state": "match_state.json", "validate": "match_validation.json", "carry": "match_carry.json",
           "apply": "bom.reviewed.json"}
HARNESS = r"""
set -u
ARTIFACTS=()
er_phase() { ER_PHASE_STARTED=now; }
er_phase_end() { :; }
er_record() { printf '%s\n' "$*" >> "$HOST_OUTPUT_DIR/steps.log"; }
_er_sha256() { sha256sum "$1" | cut -d' ' -f1; }
. "$LIBDIR/match-review.sh"
match_review_run
"""

_server = None


def server():
    """docker/web/server.py as a module, with its library folder pinned to the repository's."""
    global _server
    if _server is None:
        spec = importlib.util.spec_from_file_location("bomlens_web_server", REPO / "docker/web/server.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if Path(module.LIB_DIR).resolve() != (REPO / "docker/lib").resolve():
            raise AssertionError(f"the server reads its library from {module.LIB_DIR}, not this repository")
        _server = module
    return _server


class Parity(unittest.TestCase):
    # The decisions of the cases: one that covers an item, one for an item that is not in this scan, a `later`
    # mark, an entry that is not complete, one with a field the review does not know and one with a reason over
    # its limit.
    MIXED = DECISIONS + [{"decision": "ours", "component": "pkg:github/acme/absent", "reason": "elsewhere"},
                         {"decision": "later", "component": "pkg:github/acme/libfoo"},
                         {"decision": "ours"},
                         {"decision": "coincidence", "component": "pkg:github/acme/libfoo", "note": "unknown field"},
                         {"decision": "ours", "component": "pkg:github/acme/libfoo", "reason": "x" * 2001}]

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name).resolve()
        self.srv = server()
        self.review = self.srv._match_review()
        self.assertEqual(Path(self.review.__file__ if hasattr(self.review, "__file__") else
                              self.review.__spec__.origin).resolve(), REPO / "docker/lib/snippet-review.py")
        self.queue = _queue()
        self.items = self.srv._review_items(self.queue)
        self.count = 0

    def engine(self, action, files, source_id=None):
        """One run of match_review_run: its output document (None when it wrote none) and its exit code."""
        self.count += 1
        inp, out = self.dir / f"in{self.count}", self.dir / f"out{self.count}"
        inp.mkdir()
        out.mkdir()
        for name, doc in files.items():
            (inp / name).write_text(json.dumps(doc))
        env = dict(os.environ, LIBDIR=str(REPO / "docker/lib"), BOMLENS_REVIEW_ACTION=action,
                   BOMLENS_REVIEW_PREFIX="p", BOMLENS_REVIEW_INPUT_DIR=str(inp), HOST_OUTPUT_DIR=str(out))
        if source_id:
            env["BOMLENS_REVIEW_SOURCE_ID"] = source_id
        run = subprocess.run(["bash", "-c", HARNESS], env=env, capture_output=True, text=True)
        written = out / f"p_{OUTPUTS[action]}"
        return (json.loads(written.read_text()) if written.exists() else None), run.returncode, run.stderr

    def stored(self, listed):
        """The saved decisions of the server after an import of this list, and which of them count."""
        entries = []
        self.review.merge_decisions(entries, self.srv.match_stored_entries(listed))
        return entries

    def test_state(self):
        for name, listed in (("none", None), ("one", DECISIONS), ("mixed", self.MIXED)):
            files = {"vendored_review.json": self.queue}
            if listed is not None:
                files["decisions.json"] = listed
            got, rc, err = self.engine("state", files)
            self.assertEqual(rc, 0, err)
            done = self.srv.match_done(self.stored(listed or []))
            views = self.srv.match_item_views(self.items, done)
            self.assertEqual({k: got[k] for k in ("counts", "tabs")}, self.srv.match_review_numbers(self.items, done),
                             name)
            self.assertEqual(got["items"], [{k: v.get(k) for k in STATE_FIELDS} for v in views], name)
            self.assertTrue(got["items"])
            if name == "mixed":
                self.assertEqual(sum(1 for i in got["items"] if i["state"] == "decided"), 2)

    def test_carry(self):
        previous = PREVIOUS + [{"decision": "ours", "component": "pkg:github/acme/libbar", "reason": "before",
                                "note": "unknown field"}]
        for name, listed in (("none", None), ("one", DECISIONS), ("mixed", self.MIXED)):
            files = {"vendored_review.json": self.queue, "previous-decisions.json": previous}
            if listed is not None:
                files["decisions.json"] = listed
            got, rc, err = self.engine("carry", files, source_id="scan-1")
            self.assertEqual(rc, 0, err)
            usable, recheck, decided, carried = self.srv.match_carry_numbers(
                self.items, previous, self.stored(listed or []), "scan-1")
            self.assertEqual((got["usable"], got["needsRecheck"], got["alreadyDecided"]), (usable, recheck, decided),
                             name)
            self.assertEqual(got["entries"], carried, name)
            self.assertTrue(all(e["carried_from"] == "scan-1" for e in got["entries"]))
        self.assertTrue(carried or decided)

    def test_validate(self):
        cases = {"good": DECISIONS, "unmatched": [DECISIONS[0] | {"component": "pkg:github/acme/absent"}],
                 "entry not an object": DECISIONS + ["text"], "not a list": {"decision": "ours"},
                 "an incomplete entry": DECISIONS + [{"decision": "ours"}]}
        for name, doc in cases.items():
            got, rc, err = self.engine("validate", {"decisions.json": doc, "vendored_review.json": self.queue})
            self.assertEqual(rc, 0, err)
            refusal, _ = self.srv.match_import_refusal(doc, self.items)
            not_a_file = bool(got.get("file_error")) or any(e["reason"] == "malformed" for e in got["entries"])
            self.assertEqual(not_a_file, refusal == "malformed", name)
            if not not_a_file:
                self.assertEqual(got["applies"] is False, refusal == "no_match", name)

    def test_apply(self):
        undone = DECISIONS + [{"decision": "later", "component": DECISIONS[0]["component"]}]
        for name, listed in (("one", DECISIONS), ("mixed", self.MIXED), ("undone by a later mark", undone),
                             ("none that holds", [{"decision": "ours", "component": "pkg:github/acme/absent",
                                                   "reason": "elsewhere"}])):
            got, rc, err = self.engine("apply", {"bom.json": BOM, "vendored_raw.json": RAW, "decisions.json": listed})
            self.assertEqual(rc, 0, err)
            reviewed, applied = self.srv.match_apply_reviewed(json.loads(json.dumps(BOM)), RAW, self.stored(listed))
            # no reviewed SBOM when no decision holds: the engine writes no file, the server answers 422
            self.assertEqual(got, reviewed, name)
        self.assertIsNone(reviewed)


if __name__ == "__main__":
    unittest.main()
