#!/usr/bin/env python3
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Correct the Conan packages of a source SBOM from the Conan dependency graph.

Usage: conan-graph.py <source_dir> <sbom.json>
       conan-graph.py --apply <sbom.json> <graph.json>   (tests: no conan run)

cdxgen reads conanfile.txt line by line, so it lists only the packages written
there: a package a recipe requires (libpng requires zlib) is missing. With
the conan client this image carries, `conan graph info --format=json` resolves
the graph from the recipes alone (no binary is built or downloaded) and the
graph becomes the record of the Conan packages:

  - the packages of the host context that are not test requirements are the
    components; a package of the build context (tool_requires and what they
    require) or a test requirement is removed;
  - a package a recipe requires is added (bomlens:dependencySource=conan graph);
  - a component with no license takes the one its recipe declares
    (bomlens:licenseSource=conan recipe); a license already there is kept;
  - the dependency tree follows the graph.

Only conanfile.txt at the root of the tree is read, the same file cdxgen reads.
It is copied to a temporary folder first, so the scanned tree is never written
to. A committed conan.lock is left to cdxgen, which reads it already. The
profile is fixed (Linux, gcc, Release, this machine's architecture) so a scan
resolves the same way on any host; CONAN_HOME, when the caller sets one, keeps
its own remotes and profiles. When the graph cannot be resolved (no network,
Conan Center not reachable, a recipe error) nothing changes and the SBOM keeps
the packages conanfile.txt lists.
"""
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote, unquote

SELFDIR = Path(__file__).resolve().parent
TIMEOUT = 600


def log(msg):
    print("[conan] " + msg, file=sys.stderr)


def spdx_ids():
    try:
        return set(json.loads((SELFDIR / "cdx-spdx-ids.json").read_text())["ids"])
    except (OSError, ValueError, KeyError, TypeError):
        return set()


KNOWN = spdx_ids()


def conan_coords(purl):
    m = re.match(r"^pkg:conan/(?:[^@?#]*/)?([^/@?#]+)@([^?#]+)", str(purl or ""))
    if not m:
        return None
    return unquote(m.group(1)), unquote(m.group(2))


def key(name, version):
    return str(name).lower() + "@" + str(version)


def purl_for(name, version, user, channel):
    q = []
    if channel:
        q.append("channel=" + quote(str(channel), safe=""))
    if user:
        q.append("user=" + quote(str(user), safe=""))
    return ("pkg:conan/" + quote(str(name), safe="") + "@" + quote(str(version), safe="")
            + ("?" + "&".join(q) if q else ""))


def license_entries(lic):
    items = lic if isinstance(lic, list) else [lic]
    out = []
    for s in items:
        if not isinstance(s, str) or not s.strip():
            continue
        t = " ".join(s.split())
        if t in KNOWN:
            out.append({"license": {"id": t}})
            continue
        tok = re.sub(r"[()]", " ", t).split()
        expr = (len(tok) > 1 and len(tok) % 2 == 1 and all(
            (w in ("OR", "AND", "WITH")) if i % 2 else (w.rstrip("+") in KNOWN)
            for i, w in enumerate(tok)))
        out.append({"expression": t} if expr else {"license": {"name": t}})
    return out


def has_license(c):
    lic = c.get("licenses")
    if lic is None:
        return False
    if not isinstance(lic, list):
        return True
    for e in lic:
        if not isinstance(e, dict):
            continue
        if e.get("expression"):
            return True
        l = e.get("license") or {}
        if isinstance(l, dict) and any(l.get(k) for k in ("id", "name", "url", "text")):
            return True
    return False


def ref_of(c):
    return c.get("bom-ref") or c.get("purl")


def apply_graph(bom, graph):
    """Rewrite bom's Conan packages from a `conan graph info` graph. Returns
    (added, removed, licensed)."""
    comps = bom.get("components")
    nodes = graph.get("nodes")
    if not isinstance(comps, list) or not isinstance(nodes, dict):
        return 0, 0, 0
    root_id = next(iter(graph.get("root") or {}), "0")
    shipped = {}
    for nid, n in nodes.items():
        if nid == root_id or not isinstance(n, dict) or not n.get("name") or not n.get("version"):
            continue
        if n.get("context") != "host" or n.get("test") is True:
            continue
        shipped[nid] = n
    by_key = {key(n["name"], n["version"]): n for n in shipped.values()}

    removed = set()
    kept = []
    for c in comps:
        co = conan_coords(c.get("purl"))
        if co and key(*co) not in by_key:
            removed.add(ref_of(c))
            continue
        kept.append(c)
    comps = kept

    added = licensed = 0
    node_ref = {}
    for nid, n in shipped.items():
        k = key(n["name"], n["version"])
        c = next((x for x in comps if conan_coords(x.get("purl"))
                  and key(*conan_coords(x.get("purl"))) == k), None)
        if c is None:
            purl = purl_for(n["name"], n["version"], n.get("user"), n.get("channel"))
            c = {"type": "library", "name": n["name"], "version": str(n["version"]),
                 "purl": purl, "bom-ref": purl, "scope": "required"}
            if isinstance(n.get("description"), str) and n["description"].strip():
                c["description"] = n["description"].strip()
            refs = []
            if isinstance(n.get("homepage"), str) and re.match(r"^https?://", n["homepage"]):
                refs.append({"type": "website", "url": n["homepage"]})
            if isinstance(n.get("url"), str) and re.match(r"^https?://", n["url"]):
                refs.append({"type": "distribution", "url": n["url"]})
            if refs:
                c["externalReferences"] = refs
            c["properties"] = [{"name": "bomlens:dependencySource", "value": "conan graph"}]
            comps.append(c)
            added += 1
        if not has_license(c) and n.get("license"):
            entries = license_entries(n["license"])
            if entries:
                c["licenses"] = entries
                c["properties"] = [p for p in (c.get("properties") or [])
                                   if p.get("name") != "bomlens:licenseSource"]
                c["properties"].append({"name": "bomlens:licenseSource", "value": "conan recipe"})
                licensed += 1
        node_ref[nid] = ref_of(c)
    bom["components"] = comps

    def direct(n):
        out = []
        for d, e in ((n or {}).get("dependencies") or {}).items():
            if isinstance(e, dict) and e.get("direct") and not e.get("build") \
                    and not e.get("test") and d in node_ref:
                out.append(node_ref[d])
        return out

    deps = bom.get("dependencies") if isinstance(bom.get("dependencies"), list) else []
    deps = [d for d in deps if isinstance(d, dict) and d.get("ref") not in removed]
    for d in deps:
        d["dependsOn"] = [x for x in (d.get("dependsOn") or []) if x not in removed]

    def set_deps(ref, lst):
        e = next((d for d in deps if d.get("ref") == ref), None)
        if e is None:
            e = {"ref": ref, "dependsOn": []}
            deps.append(e)
        for x in lst:
            if x not in e["dependsOn"]:
                e["dependsOn"].append(x)

    for nid, n in shipped.items():
        set_deps(node_ref[nid], direct(n))
    root_ref = ((bom.get("metadata") or {}).get("component") or {}).get("bom-ref")
    if root_ref:
        set_deps(root_ref, direct(nodes.get(root_id)))
    bom["dependencies"] = deps
    return added, len(removed), licensed


def write_profile(home):
    arch = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "armv8",
            "arm64": "armv8"}.get(platform.machine().lower(), "x86_64")
    prof = Path(home) / "profiles"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "default").write_text(
        "[settings]\narch=%s\nbuild_type=Release\ncompiler=gcc\ncompiler.cppstd=gnu17\n"
        "compiler.libcxx=libstdc++11\ncompiler.version=13\nos=Linux\n" % arch)


def resolve(src):
    """The graph of <src>/conanfile.txt, or None (with the reason logged)."""
    conan = shutil.which("conan")
    if not conan:
        log("no conan client in this image; the packages conanfile.txt lists are kept as written")
        return None
    with tempfile.TemporaryDirectory(prefix="bomlens-conan-") as tmp:
        work = Path(tmp) / "project"
        work.mkdir()
        shutil.copyfile(Path(src) / "conanfile.txt", work / "conanfile.txt")
        env = dict(os.environ)
        if not env.get("CONAN_HOME"):
            env["CONAN_HOME"] = str(Path(tmp) / "home")
            write_profile(env["CONAN_HOME"])
        # A TLS-inspecting proxy's bundle (extra-ca.sh) is what conan should trust too.
        ca = env.get("REQUESTS_CA_BUNDLE") or env.get("SSL_CERT_FILE")
        cmd = [conan, "graph", "info", str(work / "conanfile.txt"), "--format=json"]
        if ca and os.path.isfile(ca):
            cmd += ["-cc", "core.net.http:cacert_path=" + ca]
        try:
            p = subprocess.run(cmd, cwd=str(work), env=env, capture_output=True,
                               text=True, timeout=TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            log("resolving the dependency graph timed out after %ds; the packages conanfile.txt lists are kept as written" % TIMEOUT)
            return None
        except OSError as e:
            log("could not run conan (%s); the packages conanfile.txt lists are kept as written" % e)
            return None
        graph = None
        try:
            graph = json.loads(p.stdout).get("graph")
        except ValueError:
            pass
        if p.returncode != 0 or not isinstance(graph, dict) or graph.get("error"):
            last = [l for l in (p.stderr or "").splitlines() if l.strip()][-3:]
            log("could not resolve the dependency graph (offline, or the Conan remote is not reachable?); "
                "the packages conanfile.txt lists are kept as written")
            for l in last:
                log("  conan said: " + l.strip())
            return None
        return graph


def main(argv):
    if len(argv) == 4 and argv[1] == "--apply":
        sbom, graph_path = Path(argv[2]), Path(argv[3])
        graph = json.loads(graph_path.read_text()).get("graph") or {}
    elif len(argv) == 3:
        src, sbom = Path(argv[1]), Path(argv[2])
        if not (src / "conanfile.txt").is_file():
            return 0
        if (src / "conan.lock").is_file():
            log("conan.lock found; the packages it locks are kept as read")
            return 0
        graph = None
    else:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        bom = json.loads(sbom.read_text())
    except (OSError, ValueError) as e:
        log("cannot read %s (%s); skipped" % (sbom, e))
        return 0
    if graph is None:
        log("resolving the dependency graph of conanfile.txt (conan graph info)")
        graph = resolve(src)
        if graph is None:
            return 0
    added, removed, licensed = apply_graph(bom, graph)
    tmp = sbom.with_name(sbom.name + ".conan.tmp")
    tmp.write_text(json.dumps(bom, indent=2) + "\n")
    tmp.replace(sbom)
    log("graph resolved: added %d package(s) the recipes require, removed %d build or test "
        "requirement(s), filled %d license(s) from the recipes" % (added, removed, licensed))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
