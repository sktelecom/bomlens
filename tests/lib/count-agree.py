#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# count-agree.py <sbom.json>... : for each SBOM, in each run mode that reads it
# differently, print the software component count as the web server reads it
# (result summary, Recent list, diagnostics) and as the engine's closing summary
# writes it (refresh_summary_counts in docker/lib/pipeline-step.sh), and whether
# they agree. Exit status 1 when one pair disagrees. Needs python3, bash and jq,
# no Docker. Set COUNT_AGREE_TSV=<file> to keep the table.
#
# An AI SBOM has no closing summary (the engine writes none), so that column is
# empty for it; every other reader is compared.
import json, os, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = tempfile.mkdtemp(prefix="count-agree-")
os.environ["SBOM_OUTPUT_DIR"] = OUT
sys.path.insert(0, os.path.join(ROOT, "docker", "web"))
import server  # noqa: E402

LIB = os.path.join(ROOT, "docker", "lib")
MODES = os.environ.get("COUNT_AGREE_MODES", "SOURCE ANALYZE IMAGE FIRMWARE MERGE").split()


def is_ai(doc):
    """validate-sbom.sh's IS_AI: a model, or a dataset a collector marked, at the
    root or at the top of components[], AI usage items aside. The engine writes no
    closing summary then."""
    meta = doc.get("metadata")
    root = meta.get("component") if isinstance(meta, dict) else None
    def usage(c):
        return any(isinstance(p, dict) and p.get("name") == "bomlens:ai:usage" for p in (c.get("properties") or []))

    for c in ([root] if isinstance(root, dict) else []) + [c for c in (doc.get("components") or []) if isinstance(c, dict)]:
        if usage(c):
            continue  # validate-sbom.sh measures the document without its AI usage items
        if c.get("type") == "machine-learning-model":
            return True
        if c.get("type") == "data" and any(isinstance(p, dict) and p.get("name") == "bomlens:dataset:collectedBy"
                                           for p in (c.get("properties") or [])):
            return True
    return False


def closing_summary_count(path, mode):
    res = os.path.join(OUT, "count.result")
    with open(res, "w") as f:
        f.write("components\t0\nlicensed\t0\n")
    subprocess.run(["bash", "-c", '. "$1/pipeline-step.sh"; refresh_summary_counts "$2" "$3"', "_", LIB, path, res],
                   env=dict(os.environ, MODE=mode), check=True, stderr=subprocess.DEVNULL)
    for line in open(res).read().splitlines():
        k, _, v = line.partition("\t")
        if k == "components":
            return int(v)
    return None


def jq_count(path, mode):
    """sp_software, the definition every reader follows."""
    r = subprocess.run(["jq", "-r", open(os.path.join(LIB, "source-project.jq")).read() + "\nsp_software | length", path],
                       env=dict(os.environ, MODE=mode), capture_output=True, text=True)
    return int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip().isdigit() else None


def head_count(path, mode):
    """RB_NCOMP, the count the heads of the risk, security and conformance reports print."""
    r = subprocess.run(["bash", "-c", '. "$1/report-common.sh"; report_bom_facts "$2"; printf %s "$RB_NCOMP"', "_", LIB, path],
                       env=dict(os.environ, MODE=mode), capture_output=True, text=True)
    return int(r.stdout.strip()) if r.stdout.strip().isdigit() else None


def notice_unexplained(path, mode):
    """True when the NOTICE total differs from the software count by something its
    Counted line does not name (it prints such a remainder as "other")."""
    prefix = os.path.join(OUT, "notice")
    subprocess.run(["bash", os.path.join(LIB, "generate-notice.sh"), path, prefix, "X"],
                   env=dict(os.environ, MODE=mode), check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        text = open(prefix + "_NOTICE.txt").read()
    except OSError:
        return False
    for suffix in ("_NOTICE.txt", "_NOTICE.html"):
        try:
            os.remove(prefix + suffix)
        except OSError:
            pass
    return any(l.startswith("Counted:") and " other entr" in l for l in text.splitlines())


def conformance_count(path, mode):
    """softwareComponentCount of the conformance report validate-sbom.sh writes."""
    prefix = os.path.join(OUT, "val")
    subprocess.run(["bash", os.path.join(LIB, "validate-sbom.sh"), path, prefix, "X"],
                   env=dict(os.environ, MODE=mode), check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        n = json.load(open(prefix + "_conformance.json")).get("softwareComponentCount")
    except (OSError, ValueError):
        n = None
    for suffix in ("_conformance.json", "_conformance.md", "_conformance.html", "_conformance.result", "_summary.result"):
        try:
            os.remove(prefix + suffix)
        except OSError:
            pass
    return n


def main(files):
    bad = 0
    rows = []
    for n, src in enumerate(files):
        try:
            doc = json.load(open(src))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
            continue
        for mode in MODES:
            run = "ca%d%s_1.0" % (n, mode.lower())
            os.makedirs(os.path.join(OUT, run))
            path = os.path.join(OUT, run, run + "_bom.json")
            shutil.copyfile(src, path)
            server.write_scanmeta(os.path.join(OUT, run), {"source": "folder", "mode": mode})
            server.record_file_mode(server.run_file(run, "_bom.json"), mode)
            s = server.sbom_summary(run)
            if s is None:
                continue
            listed = {r["id"]: r for r in server.list_scans()}.get(run, {}).get("components")
            diag = server._diag_sbom_facts(run)
            ai = is_ai(doc)
            closing = None if ai else closing_summary_count(path, mode)
            conf = None if os.environ.get("COUNT_AGREE_CONFORMANCE") == "0" else conformance_count(path, mode)
            jqn, head = jq_count(path, mode), head_count(path, mode)
            got = (s["components"], listed, diag[0] if diag else None)
            unexplained = os.environ.get("COUNT_AGREE_NOTICE") != "0" and notice_unexplained(path, mode)
            ok = not unexplained and len(set(got)) == 1 and all(x is None or x == got[0] for x in (closing, conf, jqn, head))
            bad += not ok
            rows.append((os.path.relpath(src, ROOT) if src.startswith(ROOT) else src, mode, s["components"],
                         listed, got[2], closing, conf, jqn, head, s.get("componentRows", ""), s.get("fileEntries", ""),
                         "ok" if ok else "DISAGREE"))
            shutil.rmtree(os.path.join(OUT, run), ignore_errors=True)
    for r in rows:
        print("\t".join(str(x) for x in r))
    print("runs %d, disagree %d" % (len(rows), bad), file=sys.stderr)
    keep = os.environ.get("COUNT_AGREE_TSV")
    if keep:
        with open(keep, "w") as f:
            f.write("sbom\tmode\tserver\tscans\tdiag\tclosing\tconformance\tjq\thead\trows\tfiles\tverdict\n")
            for r in rows:
                f.write("\t".join(str(x) for x in r) + "\n")
    shutil.rmtree(OUT, ignore_errors=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
