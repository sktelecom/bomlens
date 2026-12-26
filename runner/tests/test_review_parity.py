# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The review the engine runs (MODE=REVIEW, docker/lib/match-review.sh) and the
review the web UI serves (docker/web/server.py) come from the same functions
of docker/lib/snippet-review.py. This runs both paths on the same inputs, with
no container, and asserts the same documents.

The engine path is the command line of snippet-review.py with the arguments
match-review.sh gives it. The server path is the code the server's handlers
run: the functions of the loaded module, called as the handlers call them.

Nothing is normalized except the two things that differ by design:
- the server keeps no document for validate (its import endpoint answers with
  a refusal code), so validate is compared to import_check, which that
  endpoint uses, on the one fact both state: whether the file is a decisions
  file and whether any decision names an item of the scan;
- the server's item view carries more fields than the engine's state document,
  so the items are compared on the fields the engine's document has.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_match_review import BOM, DECISIONS, PREVIOUS, RAW, _queue  # noqa: F401

REPO = Path(__file__).resolve().parents[2]
TOOL = REPO / "docker/lib/snippet-review.py"
STATE_FIELDS = ("id", "key", "kind", "tier", "state", "decision", "previous")

_server = None


def server():
    """docker/web/server.py as a module, as the UI's tests load it."""
    global _server
    if _server is None:
        spec = importlib.util.spec_from_file_location("bomlens_web_server", REPO / "docker/web/server.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _server = module
    return _server


class Parity(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.queue = _queue()
        self.items = server()._review_items(self.queue)
        self.review = server()._match_review()
        self.write("queue.json", self.queue)
        self.write("raw.json", RAW)
        self.write("bom.json", BOM)

    def write(self, name, doc):
        path = self.dir / name
        path.write_text(doc if isinstance(doc, str) else json.dumps(doc))
        return str(path)

    def engine(self, *args, code=0):
        run = subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True)
        self.assertEqual(run.returncode, code, run.stderr)
        return run

    def served(self, entries):
        """The decisions the server keeps for its handlers: the complete ones."""
        return [d for d in entries if self.review.valid(d)]

    # The decisions of the cases: one that covers an item, one for an item that
    # is not in this scan, one `later` mark and one entry that is not complete.
    MIXED = DECISIONS + [{"decision": "ours", "component": "pkg:github/acme/absent", "reason": "elsewhere"},
                         {"decision": "later", "component": "pkg:github/acme/libfoo"},
                         {"decision": "ours"}]

    def test_state(self):
        for name, entries in (("none", None), ("one", DECISIONS), ("mixed", self.MIXED)):
            args = ["state", str(self.dir / "queue.json"), "--quiet"]
            if entries is not None:
                args += ["--decisions", self.write(f"dec-{name}.json", entries)]
            got = json.loads(self.engine(*args).stdout)
            done = self.served(entries or [])
            views = [server().match_item_view(i, done) for i in self.items]
            self.assertEqual(got["counts"], self.review.tally(self.items, done), name)
            self.assertEqual(got["tabs"], self.review.state_tabs(self.items, done), name)
            self.assertEqual(got["items"], [{k: v.get(k) for k in STATE_FIELDS} for v in views], name)
            self.assertTrue(got["items"])

    def test_carry(self):
        previous = PREVIOUS + [{"decision": "ours", "component": "pkg:github/acme/libbar", "reason": "before"}]
        for name, entries in (("none", None), ("one", DECISIONS)):
            args = ["carry", str(self.dir / "queue.json"), "--from", self.write("previous.json", previous),
                    "--source-id", "scan-1", "--quiet"]
            if entries is not None:
                args += ["--decisions", self.write(f"cur-{name}.json", entries)]
            got = json.loads(self.engine(*args).stdout)
            usable, recheck, decided, carried = self.review.carry_plan(
                self.items, previous, self.served(entries or []), "scan-1")
            self.assertEqual((got["usable"], got["needsRecheck"], got["alreadyDecided"]), (usable, recheck, decided),
                             name)
            self.assertEqual(got["entries"], carried, name)
            self.assertTrue(all(e["carried_from"] == "scan-1" for e in got["entries"]))
        self.assertTrue(got["alreadyDecided"] or got["usable"])

    def test_validate(self):
        cases = {"good": DECISIONS, "unmatched": [DECISIONS[0] | {"component": "pkg:github/acme/absent"}],
                 "entry not an object": DECISIONS + ["text"], "not a list": {"decision": "ours"},
                 "an incomplete entry": DECISIONS + [{"decision": "ours"}]}
        for name, doc in cases.items():
            got = json.loads(self.engine("validate", self.write("dec.json", doc), "--review",
                                         str(self.dir / "queue.json"), "--file-errors").stdout)
            refusal = self.review.import_check(doc, self.items)
            # What both state: a file that is not a decisions file, and one
            # whose decisions name no item of the scan.
            not_a_file = bool(got.get("file_error")) or any(
                e["reason"] == "malformed" for e in got["entries"])
            self.assertEqual(not_a_file, refusal == "malformed", name)
            if not not_a_file:
                self.assertEqual(got["applies"] is False, refusal == "no_match", name)

    def test_apply(self):
        for name, entries in (("one", DECISIONS), ("mixed", self.MIXED)):
            out = self.dir / f"reviewed-{name}.json"
            run = self.engine("apply-bom", str(self.dir / "bom.json"), str(self.dir / "raw.json"),
                              self.write(f"apply-{name}.json", entries), "--out", str(out), "--quiet")
            summary = json.loads(run.stderr.strip().splitlines()[-1])
            document = json.loads(json.dumps(BOM))
            reviewed, applied = self.review.apply_to_bom(document, self.review.read_raw(str(self.dir / "raw.json")),
                                                         self.served(entries))
            self.assertEqual(json.loads(out.read_text()), reviewed, name)
            self.assertEqual(summary, applied, name)

    def test_apply_with_no_decision_that_holds(self):
        entries = [{"decision": "ours", "component": "pkg:github/acme/absent", "reason": "elsewhere"}]
        run = self.engine("apply-bom", str(self.dir / "bom.json"), str(self.dir / "raw.json"),
                          self.write("none.json", entries), code=2)
        reviewed, applied = self.review.apply_to_bom(json.loads(json.dumps(BOM)), RAW, self.served(entries))
        self.assertIsNone(reviewed)
        self.assertEqual(json.loads(run.stderr.strip().splitlines()[-1]), applied)


if __name__ == "__main__":
    unittest.main()
